"""Run reviewer workloads on private loopback processes or inspect the measurement schedule."""

import argparse
import asyncio
import json
import random
import tempfile
from pathlib import Path

import faults
import formal
from costs import trial
from crypto_core import GROUP_BACKEND
from experiment import Experiment
from loopback import local_committee

PROFILES = ("LAN", "Regional", "WAN", "Stressed", "PartitionLAN")
ROLES = {
    "smoke": "ABCDE",
    "chain": "ABCDEFGHIJKLM",
    "checks": "ABCDEFGH",
    "continuity": "ABCDEFGH",
    "cost": "ABCDEFGHN",
}


def write_result(file, result):
    file.write_text(json.dumps(result, indent=2, allow_nan=False) + "\n", encoding="utf-8")


async def paired_costs(runtime, output, args):
    rows = []
    order = random.Random(42)
    for repeat in range(args.repeats):
        schemes = ["same_key", "fresh_key"]
        order.shuffle(schemes)
        for scheme in schemes:
            index = len(rows)
            folder = output / f"{index:04d}-{scheme}"
            result = await trial(
                runtime, folder, scheme, args.devices, args.records, repeat, "Loopback", 4096
            )
            rotation = scheme == "fresh_key"
            if (
                result["same_public_key"] == rotation
                or result["device_updates"] != (args.devices if rotation else 0)
                or result["dek_rewrap_count"] != (args.records if rotation else 0)
                or result["all_records_validated"] != args.records
                or not result["payload_bytes_unchanged"]
            ):
                raise AssertionError("business-readiness acceptance checks failed")
            job = dict(kind="cost", scheme=scheme, D=args.devices, M=args.records, repeat=repeat)
            rows.append(dict(result, job=job, index=index, profile="Loopback", pilot=False))
            print(
                json.dumps(
                    {
                        key: result[key]
                        for key in (
                            "scheme",
                            "repeat",
                            "same_public_key",
                            "device_updates",
                            "dek_rewrap_count",
                            "business_ready_s",
                        )
                    }
                ),
                flush=True,
            )
    write_result(output / "results.json", rows)
    return {
        "status": "passed",
        "pairs": args.repeats,
        "devices": args.devices,
        "records": args.records,
    }


async def run_case(runtime, output, args):
    if args.workload == "cost":
        return await paired_costs(runtime, output, args)
    ex = Experiment(runtime, output / "trial")
    if args.workload == "smoke":
        result = await formal.handoff(ex, {"kind": "handoff", "n": 4, "k": 2})
        checks = {item["name"]: item["passed"] for item in result["checks"]}
        return {
            "status": result["status"],
            "threshold": result["k"],
            "public_key_preserved": result["same_public_key"],
            "historical_record_decrypted": checks["historical_decrypt_including_new_member"],
            "below_threshold_rejected": checks["below_threshold_reject"],
        }
    if args.workload == "chain":
        await ex.run()
        return {"status": "passed", "handoffs": len(ex.measurements) - 1, "checks": len(ex.checks)}
    if args.workload == "checks":
        await faults.run(ex)
        return {"status": "passed", "checks": len(ex.checks)}
    result = await formal.continuity(ex)
    write_result(output / "continuity.json", result)
    return {
        key: result[key]
        for key in (
            "status",
            "planned_request_count",
            "successful_requests",
            "first_attempt_failures",
        )
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="workload", required=True)
    for name, description in {
        "smoke": "replace one member in a four-node committee",
        "chain": "run five successive replacements, expansions and contractions",
        "checks": "exercise share, sender and epoch validation",
        "continuity": "send decryption requests throughout a seven-node handoff",
        "cost": "compare same-key and fresh-key business readiness in matched pairs",
    }.items():
        cli = commands.add_parser(name, help=description)
        cli.add_argument("--output", type=Path, help="save observations in a new directory")
        if name == "cost":
            cli.add_argument("--devices", type=int, default=10, help="synthetic endpoint records")
            cli.add_argument("--records", type=int, default=3, help="encrypted historical records")
            cli.add_argument("--repeats", type=int, default=1, help="complete matched pairs")
    commands.add_parser("schedule", help="list the planned workload counts")
    args = parser.parse_args()
    if args.workload == "schedule":
        blocks = {name: formal.schedule(name) for name in PROFILES}
        counts = {name: len(jobs) for name, jobs in blocks.items()}
        cost_jobs = sum(job["kind"] == "cost" for jobs in blocks.values() for job in jobs)
        print(
            json.dumps(
                {"profiles": counts, "total": sum(counts.values()), "cost_pairs": cost_jobs // 2}
            )
        )
        return
    if args.workload == "cost" and (
        not 0 <= args.devices <= 20000 or args.records < 0 or args.repeats < 1
    ):
        parser.error(
            "use 0–20000 devices, a nonnegative record count and at least one matched pair"
        )
    with tempfile.TemporaryDirectory(prefix="committee-") as temporary:
        root = Path(temporary)
        output = args.output if args.output is not None else root / "observations"
        output.mkdir(parents=True, exist_ok=False)
        with local_committee(root / "roles", list(ROLES[args.workload])) as runtime:
            summary = asyncio.run(run_case(runtime, output, args))
        summary.update(
            workload=args.workload, transport="loopback-mTLS", group_backend=GROUP_BACKEND
        )
        write_result(output / "outcome.json", summary)
        print(json.dumps(summary), flush=True)


if __name__ == "__main__":
    main()
