"""Input-validation and availability checks for the trusted-coordinator prototype."""

import argparse
import asyncio
import datetime
import json
import pathlib
import uuid

from crypto_core import combine_and_decrypt, encrypt_record
from experiment import Experiment


async def run(ex):
    old, _ = await ex.epoch(list("ABCDEFG"), 3)
    record = encrypt_record(
        old["public_key"], ex.group, "fault-fixture", "historical", b"fault-fixture-plaintext"
    )
    state, _ = await ex.epoch(
        list("ABCDEFH"), 3, old, faults={"E": "wrong_constant", "F": "bad_share", "G": "withhold"}
    )
    statuses = await ex.all(state["members"], "STATUS")
    ex.check(
        "wrong_constant_rejected_all_new_receivers",
        all("constant_commitment_mismatch" in s["rejections"] for s in statuses),
    )
    ex.check(
        "corrupt_share_rejected_at_target", "invalid_feldman_share" in statuses[0]["rejections"]
    )
    ex.check("bad_or_missing_dealers_excluded", not set("EFG").intersection(state["selected"]))
    parts = await ex.partials(record, state, ["A", "B", "H"])
    ex.check(
        "history_decrypts_after_excluding_bad_dealers",
        combine_and_decrypt(record, state, parts) == b"fault-fixture-plaintext",
    )
    bogus = await ex.call("A", "DEAL", sid="old-session", dealer="A", recipient="A")
    ex.check("stale_deal_rejected", bogus.get("error") == "stale_or_unknown_session")
    await ex.call("A", "STATUS")
    # The certificate is CONTROL while the claimed dealer is A.
    desc = state["sid"]
    # A wrong descriptor must fail before any attempt to parse a supplied secret.
    bogus = await ex.call("A", "DEAL", sid=desc, descriptor_digest="00", dealer="A", recipient="A")
    ex.check("descriptor_binding_rejected", bogus.get("error") == "descriptor_binding")
    from crypto_core import digest

    bogus = await ex.call(
        "A", "DEAL", sid=desc, descriptor_digest=digest(ex.last_session), dealer="A", recipient="A"
    )
    ex.check("valid_session_forged_sender_rejected", bogus.get("error") == "dealer_identity")
    wrong = await ex.call(
        "A",
        "PARTIAL",
        record=record,
        epoch=state["epoch"] - 1,
        state_digest=old["state_digest"],
        request_id=uuid.uuid4().hex,
    )
    ex.check("stale_epoch_request_rejected", wrong.get("error") == "epoch_or_state_binding")
    # Below threshold is an explicit availability failure; old active service survives.
    failed = False
    try:
        await ex.epoch(list("ABCDEFH"), 3, state, faults={n: "withhold" for n in "CDEFH"})
    except RuntimeError as err:
        failed = str(err) == "common_deliveries_below_threshold"
    ex.check("below_old_threshold_fails_closed", failed)
    after = await ex.all(state["members"], "STATUS")
    ex.check(
        "failed_migration_does_not_activate",
        all(s["active"]["state_digest"] == state["state_digest"] for s in after),
    )
    parts = await ex.partials(record, state, ["A", "B", "H"])
    ex.check(
        "old_committee_remains_available_after_abort",
        combine_and_decrypt(record, state, parts) == b"fault-fixture-plaintext",
    )
    report = {
        "status": "passed",
        "coordination_model": "trusted_coordinator_vss",
        "utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "checks": ex.checks,
        "measurements": ex.measurements,
        "notes": [
            "Three injected faulty providers exceed n=7 f=2 model; this is an input-validation/exclusion test, not a Byzantine-tolerance claim.",
            "Missing/corrupt provider shares are excluded by the trusted common-set controller, not recovered by ACSS.",
            "The below-threshold test deliberately exceeds availability assumptions.",
        ],
    }
    (ex.out / "summary.json").write_text(json.dumps(report, indent=2))
    print(
        json.dumps(
            {
                "status": "passed",
                "checks_passed": len(ex.checks),
                "coordination_model": report["coordination_model"],
            }
        )
    )


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--config", required=True)
    p.add_argument("--output", required=True)
    a = p.parse_args()
    ex = Experiment(json.loads(pathlib.Path(a.config).read_text()), a.output)
    try:
        asyncio.run(run(ex))
    except Exception as e:
        (ex.out / "failure.json").write_text(
            json.dumps(
                {
                    "status": "failed",
                    "type": type(e).__name__,
                    "message": str(e),
                    "checks": ex.checks,
                },
                indent=2,
            )
        )
        raise
