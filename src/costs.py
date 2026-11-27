"""Measure same-key migration and fresh-key rotation with synthetic endpoints and encrypted records."""

import argparse
import asyncio
import hashlib
import json
import os
import pathlib
import random
import time
import uuid

from counters import wire_tx_delta
from crypto_core import combine_and_decrypt, digest, encrypt_record, rewrap_record
from experiment import Experiment


async def trial(
    config, folder, scheme, devices, records_count, repeat, network="unshaped", payload_bytes=1024
):
    ex = Experiment(config, folder)
    old, _ = await ex.epoch(list("ABCDEFG"), 3)
    old_key_id = hashlib.sha256(old["public_key"].encode()).hexdigest()
    pattern = b"synthetic industrial measurement|"
    payload = (pattern * (1 + payload_bytes // len(pattern)))[:payload_bytes]
    records = [
        encrypt_record(old["public_key"], ex.group, old_key_id, str(i), payload)
        for i in range(records_count)
    ]
    cohort = uuid.uuid4().hex
    r = await ex.call(
        "N",
        "DEVICE_INIT",
        cohort=cohort,
        count=devices,
        key_id=old_key_id,
        public_key=old["public_key"],
    )
    if r.get("devices_initialized") != devices:
        raise RuntimeError("device_fixture_failed")
    before = await ex.all(list("ABCDEFGH"), "STATUS")
    initial_cipher_digest = digest(records)
    started = time.monotonic()
    pending, retired = await ex.epoch(
        list("ABCDEFH"), 3, old, fresh_key=(scheme == "fresh_key"), activate=False
    )
    protocol_ready = time.monotonic()
    new_key_id = hashlib.sha256(pending["public_key"].encode()).hexdigest()
    counters = {
        "device_updates": 0,
        "dek_rewrap_count": 0,
        "device_rollout_s": 0.0,
        "dek_rewrap_s": 0.0,
    }

    async def rollout():
        start = time.monotonic()
        for first in range(0, devices, 100):
            ids = list(range(first, min(devices, first + 100)))
            reply = await ex.call(
                "N",
                "DEVICE_UPDATE",
                cohort=cohort,
                ids=ids,
                key_id=new_key_id,
                public_key=pending["public_key"],
            )
            if not reply.get("ok") or reply.get("acknowledged") != ids:
                raise RuntimeError("device_ack_failed")
            counters["device_updates"] += len(ids)
        counters["device_rollout_s"] = time.monotonic() - start

    migrated = list(records)

    async def rewrap_all():
        start = time.monotonic()
        limit = asyncio.Semaphore(8)

        async def one(index):
            async with limit:
                parts = await ex.partials(records[index], old, old["members"][: old["threshold"]])
                new = rewrap_record(records[index], old, parts, pending["public_key"], new_key_id)
                if new["payload"] != records[index]["payload"]:
                    raise AssertionError("bulk_payload_was_modified")
                migrated[index] = new
                counters["dek_rewrap_count"] += 1

        await asyncio.gather(*(one(i) for i in range(records_count)))
        # A real local synthetic envelope store is committed; no plaintext DEK.
        envelopes = [{k: v for k, v in record.items() if k != "payload"} for record in migrated]
        with (ex.out / "migrated-envelopes.json").open("w") as stream:
            json.dump(envelopes, stream, separators=(",", ":"))
            stream.flush()
            os.fsync(stream.fileno())
        counters["dek_rewrap_s"] = time.monotonic() - start

    if scheme == "fresh_key":
        await asyncio.gather(rollout(), rewrap_all())
    await ex.all(pending["members"], "ACTIVATE", state_digest=pending["state_digest"])
    await ex.all(retired, "RETIRE", state_digest=old["state_digest"])
    # Readiness includes first successful new-committee decrypt when M>0.
    if records_count:
        parts = await ex.partials(migrated[0], pending, ["A", "B", "H"])
        if combine_and_decrypt(migrated[0], pending, parts) != payload:
            raise AssertionError("business_not_ready")
    business_ready = time.monotonic()
    timed_after = await ex.all(list("ABCDEFGH"), "STATUS")
    # Audit all records after the timed interval. No sampling is hidden.
    validation_start = time.monotonic()
    limit = asyncio.Semaphore(8)

    async def validate(index):
        async with limit:
            parts = await ex.partials(migrated[index], pending, ["A", "B", "H"])
            if combine_and_decrypt(migrated[index], pending, parts) != payload:
                raise AssertionError("record_validation_failed")

    await asyncio.gather(*(validate(i) for i in range(records_count)))
    final_devices = await ex.call(
        "N", "DEVICE_STATUS", cohort=cohort, key_id=new_key_id, public_key=pending["public_key"]
    )
    if final_devices.get("matching_current_key") != devices:
        raise AssertionError("device_config_mismatch")
    after = await ex.all(list("ABCDEFGH"), "STATUS")
    same_payload = all(a["payload"] == b["payload"] for a, b in zip(records, migrated))
    if scheme == "same_key" and digest(migrated) != initial_cipher_digest:
        raise AssertionError("same_key_envelope_changed")
    result = {
        "status": "passed",
        "scheme": scheme,
        "D": devices,
        "M": records_count,
        "repeat": repeat,
        "coordination_model": "trusted_coordinator_vss",
        "network": network,
        "device_model": "synthetic endpoint records; batches of up to 100 acknowledged after a SQLite commit",
        "payload_bytes": len(payload),
        "protocol_to_pending_s": protocol_ready - started,
        "business_ready_s": business_ready - started,
        "post_timing_all_record_validation_s": time.monotonic() - validation_start,
        "device_and_rewrap_parallel": True,
        "all_records_validated": records_count,
        "payload_bytes_unchanged": same_payload,
        "same_public_key": pending["public_key"] == old["public_key"],
        **counters,
        "partial_request_model": "group, U, full ciphertext digest; unchanged payload not transmitted",
        "migration_store_model": "only changed envelope metadata is persisted; unchanged payload not rewritten",
        "participant_cpu_s_through_readiness_status": sum(
            b["cpu_user_s"] + b["cpu_system_s"] - a["cpu_user_s"] - a["cpu_system_s"]
            for a, b in zip(before, timed_after)
        ),
        "participant_wire_tx_bytes_through_readiness_status": wire_tx_delta(before, timed_after),
        "participant_peer_application_bytes": sum(
            b["peer_application_bytes_sent"] - a["peer_application_bytes_sent"]
            for a, b in zip(before, after)
        ),
        "participant_cpu_s_including_postvalidation": sum(
            b["cpu_user_s"] + b["cpu_system_s"] - a["cpu_user_s"] - a["cpu_system_s"]
            for a, b in zip(before, after)
        ),
    }
    (ex.out / "cost-result.json").write_text(json.dumps(result, indent=2))
    return result


async def main(config, folder, repeats):
    root = pathlib.Path(folder)
    root.mkdir(parents=True, exist_ok=False)
    cases = [(0, 0), (1000, 0), (0, 20), (1000, 20), (1000, 100)]
    jobs = [
        (s, d, m, r) for r in range(repeats) for d, m in cases for s in ["same_key", "fresh_key"]
    ]
    random.Random(42).shuffle(jobs)  # Public scheduling seed only.
    (root / "schedule.json").write_text(
        json.dumps({"seed": 42, "jobs": jobs, "type": "matched_business_cost"}, indent=2)
    )
    results = []
    for index, (scheme, d, m, r) in enumerate(jobs):
        result = await trial(
            config, root / ("%03d-%s-D%d-M%d-r%d" % (index, scheme, d, m, r)), scheme, d, m, r
        )
        results.append(result)
        (root / "results.json").write_text(json.dumps(results, indent=2))
        print(
            json.dumps(
                {
                    k: result[k]
                    for k in [
                        "scheme",
                        "D",
                        "M",
                        "repeat",
                        "status",
                        "business_ready_s",
                        "protocol_to_pending_s",
                        "device_updates",
                        "dek_rewrap_count",
                    ]
                }
            ),
            flush=True,
        )
    (root / "summary.json").write_text(
        json.dumps(
            {
                "status": "passed",
                "trials": len(results),
                "coordination_model": "trusted_coordinator_vss",
                "repeats_per_case_per_scheme": repeats,
                "observed_results": results,
                "limitations": [
                    "trusted selector",
                    "no asynchronous recovery/agreement",
                    "synthetic devices",
                ],
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--config", required=True)
    p.add_argument("--output", required=True)
    p.add_argument("--repeats", type=int, default=2)
    a = p.parse_args()
    asyncio.run(main(json.loads(pathlib.Path(a.config).read_text()), a.output, a.repeats))
