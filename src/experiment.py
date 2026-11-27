"""Trusted coordinator for share migration, epoch activation and threshold decryption."""

import argparse
import asyncio
import copy
import datetime
import hashlib
import json
import pathlib
import time
import uuid

from crypto_core import canonical, combine_and_decrypt, digest, encrypt_record
from transport import context, rpc


class Experiment:
    def __init__(self, config, out):
        self.cfg, self.out = config, pathlib.Path(out)
        self.out.mkdir(parents=True, exist_ok=False)
        self.tls = context(config["tls_dir"])
        self.group = "research-" + uuid.uuid4().hex
        self.measurements, self.checks = [], []
        self.events = self.out / "controller-events.jsonl"

    def log(self, obj):
        with self.events.open("a") as stream:
            stream.write(json.dumps(obj, sort_keys=True) + "\n")

    async def call(self, node, command, **values):
        started = time.monotonic()
        result, size = await rpc(
            self.cfg["peers"], node, dict(command=command, **values), self.tls, timeout=90
        )
        # Request contents can contain record ciphertexts, but never secret shares.
        self.log(
            {
                "node": node,
                "command": command,
                "elapsed_s": time.monotonic() - started,
                "application_request_bytes": size,
                "application_response_bytes": 4 + len(canonical(result)),
                "ok": result.get("ok"),
                "error": result.get("error"),
            }
        )
        return result

    async def all(self, nodes, command, **values):
        results = await asyncio.gather(*[self.call(n, command, **values) for n in nodes])
        for node, result in zip(nodes, results):
            if not result.get("ok"):
                raise RuntimeError("%s %s: %s" % (node, command, result.get("error")))
        return results

    def check(self, name, passed, **details):
        item = dict(name=name, passed=bool(passed), **details)
        self.checks.append(item)
        self.log({"check": item})
        if not passed:
            raise AssertionError(name)

    async def epoch(
        self, members, threshold, previous=None, faults=None, fresh_key=False, activate=True
    ):
        started = time.monotonic()
        dealers = members if previous is None or fresh_key else previous["members"]
        session = {
            "sid": uuid.uuid4().hex,
            "group": self.group,
            "epoch": 0 if previous is None else previous["epoch"] + 1,
            "mode": "dkg" if previous is None or fresh_key else "reshare",
            "members": members,
            "dealers": dealers,
            "threshold": threshold,
            "parent_digest": "genesis" if previous is None else previous["state_digest"],
        }
        if session["mode"] == "dkg":
            session["minimum_dealers"] = len(members) - (len(members) - 1) // 3
        else:
            session.update(
                {
                    "old_threshold": previous["threshold"],
                    "public_key": previous["public_key"],
                    "old_verifiers": previous["verifiers"],
                }
            )
        self.last_session = session
        await self.all(sorted(set(members + dealers)), "PREPARE", session=session)
        contribution_start = time.monotonic()
        contributions = await asyncio.gather(
            *[
                self.call(n, "CONTRIBUTE", sid=session["sid"], fault=(faults or {}).get(n, "none"))
                for n in dealers
            ]
        )
        if not all(r.get("ok") for r in contributions):
            raise RuntimeError("contribution_command_failed")
        statuses = await self.all(members, "STATUS")
        common = set(dealers)
        for status in statuses:
            common.intersection_update(status["received"])
        selected = sorted(common)
        minimum = session.get("old_threshold", session.get("minimum_dealers"))
        if len(selected) < minimum:
            raise RuntimeError("common_deliveries_below_threshold")
        if session["mode"] == "reshare":
            selected = selected[: previous["threshold"]]
        combined = await self.all(members, "COMBINE", sid=session["sid"], selected=selected)
        states = [c["public"] for c in combined]
        self.check("common_state_epoch_%d" % session["epoch"], all(s == states[0] for s in states))
        state = states[0]
        if previous is not None:
            self.check(
                ("fresh_public_key_epoch_%d" if fresh_key else "same_public_key_epoch_%d")
                % state["epoch"],
                (state["public_key"] != previous["public_key"])
                if fresh_key
                else (state["public_key"] == previous["public_key"]),
            )
            overlap = set(members).intersection(previous["members"])
            self.check(
                "new_randomized_verifiers_epoch_%d" % state["epoch"],
                all(state["verifiers"][n] != previous["verifiers"][n] for n in overlap),
            )
        before_activation = time.monotonic()
        retired = [] if previous is None else sorted(set(previous["members"]) - set(members))
        if activate:
            await self.all(members, "ACTIVATE", state_digest=state["state_digest"])
            if retired:
                await self.all(retired, "RETIRE", state_digest=previous["state_digest"])
        self.measurements.append(
            {
                "epoch": state["epoch"],
                "old_n": len(dealers),
                "new_n": len(members),
                "new_threshold": threshold,
                "mode": session["mode"],
                "total_controller_wall_s": time.monotonic() - started,
                "share_distribute_combine_s": before_activation - contribution_start,
                "selected": selected,
                "faults": faults or {},
                "activated": activate,
                "coordination_model": "trusted_coordinator_vss",
            }
        )
        (self.out / ("epoch-%02d-public.json" % state["epoch"])).write_text(
            json.dumps(state, indent=2)
        )
        return state, retired

    async def partials(self, record, state, nodes=None, request_id=None):
        # A DEK envelope operation does not transmit the unchanged data body.
        # The public proof still binds the full canonical ciphertext digest.
        descriptor = {"group": record["group"], "U": record["U"]}
        return await self.all(
            nodes or state["members"],
            "PARTIAL",
            record=descriptor,
            record_digest=digest(record),
            epoch=state["epoch"],
            state_digest=state["state_digest"],
            request_id=request_id or uuid.uuid4().hex,
        )

    def expect_decrypt_reject(self, name, record, state, responses):
        rejected = False
        try:
            combine_and_decrypt(record, state, responses)
        except ValueError:
            rejected = True
        self.check(name, rejected)

    async def run(self):
        chain = [
            (list("ABCDEFG"), 3),
            (list("ABCDEFH"), 3),
            (list("ABCDEFHIJK"), 4),
            (list("ABCDHIJ"), 3),
            (list("ABCDHIL"), 3),
            (list("ABCDHIM"), 3),
        ]
        state, _ = await self.epoch(*chain[0])
        original_key = state["public_key"]
        key_id = hashlib.sha256(original_key.encode()).hexdigest()
        plaintexts = [b"Synthetic historical record %d" % i for i in range(3)]
        records = [
            encrypt_record(original_key, self.group, key_id, "history-%d" % i, p)
            for i, p in enumerate(plaintexts)
        ]
        original_cipher_digest = digest(records)
        (self.out / "historical-ciphertexts.json").write_text(json.dumps(records, indent=2))
        initial = await self.partials(records[0], state)
        self.check(
            "initial_threshold_decryption",
            combine_and_decrypt(records[0], state, initial) == plaintexts[0],
        )
        self.expect_decrypt_reject(
            "threshold_minus_one", records[0], state, initial[: state["threshold"] - 1]
        )
        self.expect_decrypt_reject(
            "duplicate_identity_not_threshold", records[0], state, [initial[0]] * state["threshold"]
        )
        bad = copy.deepcopy(initial[: state["threshold"]])
        bad[0]["proof"]["z"] = str(int(bad[0]["proof"]["z"]) + 1)
        self.expect_decrypt_reject("invalid_dleq_proof", records[0], state, bad)
        changed = copy.deepcopy(records[0])
        changed["record_id"] += "-tampered"
        self.expect_decrypt_reject("ciphertext_context_replay", changed, state, initial)
        for members, threshold in chain[1:]:
            previous = state
            state, retired = await self.epoch(members, threshold, state)
            for index, record in enumerate(records):
                # Include the newly joined node in a minimal threshold subset.
                joined = sorted(set(members) - set(previous["members"]))
                use = joined[:threshold]
                use += [n for n in members if n not in use][: threshold - len(use)]
                parts = await self.partials(record, state, use)
                self.check(
                    "history_%d_after_epoch_%d" % (index, state["epoch"]),
                    combine_and_decrypt(record, state, parts) == plaintexts[index],
                    participants=use,
                )
            self.expect_decrypt_reject(
                "old_partials_rejected_epoch_%d" % state["epoch"], records[0], state, initial
            )
            for node in retired:
                response = await self.call(
                    node,
                    "PARTIAL",
                    record=records[0],
                    epoch=previous["epoch"],
                    state_digest=previous["state_digest"],
                    request_id=uuid.uuid4().hex,
                )
                self.check(
                    "retired_%s_rejected_epoch_%d" % (node, state["epoch"]),
                    response.get("error") == "inactive_or_retired_node",
                )
        self.check(
            "all_five_handoffs_keep_original_public_key", state["public_key"] == original_key
        )
        self.check(
            "historical_ciphertext_bytes_unchanged", digest(records) == original_cipher_digest
        )
        final_statuses = await self.all(list("ABCDEFGHIJKLM"), "STATUS")
        report = {
            "status": "passed",
            "utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "coordination_model": "trusted_coordinator_vss",
            "setup": self.cfg.get("execution_mode", "operator-provided nodes"),
            "main_secret_generation": "independent CSPRNG dealer polynomials; no central master scalar",
            "authentication": "mutual TLS 1.3 with certificate identity binding",
            "cryptography": "BLS12-381 G1 Feldman shares, DLEQ partial decryption, HKDF-SHA256, AES-256-GCM",
            "limitations": [
                "trusted common-set selector and epoch activation",
                "no ACSS missing-share recovery",
                "no asynchronous Byzantine agreement",
                "no adaptive-corruption proof",
                "logical share retirement; no physical secure-erasure claim",
            ],
            "measurements": self.measurements,
            "checks": self.checks,
            "final_node_status": final_statuses,
        }
        (self.out / "summary.json").write_text(json.dumps(report, indent=2))
        print(
            json.dumps(
                {
                    "status": report["status"],
                    "checks_passed": len(self.checks),
                    "epochs": len(chain),
                    "coordination_model": report["coordination_model"],
                }
            ),
            flush=True,
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    experiment = Experiment(json.loads(pathlib.Path(args.config).read_text()), args.output)
    try:
        asyncio.run(experiment.run())
    except Exception as exc:
        (experiment.out / "failure.json").write_text(
            json.dumps(
                {
                    "status": "failed",
                    "type": type(exc).__name__,
                    "message": str(exc),
                    "checks": experiment.checks,
                    "measurements": experiment.measurements,
                },
                indent=2,
            )
        )
        raise
