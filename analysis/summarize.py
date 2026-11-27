"""Summarize completed measurement blocks, preserving workload and matched-pair boundaries."""

import argparse
import csv
import json
from collections import defaultdict
from pathlib import Path

import numpy as np


def load_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def read_block(folder):
    rows = load_json(folder / "results.json")
    if not rows or any(row.get("status") != "passed" or row.get("pilot", False) for row in rows):
        raise ValueError("expected a complete block of successful non-pilot runs")
    if [row["index"] for row in rows] != list(range(len(rows))):
        raise ValueError("missing, reordered or duplicate trial indices")
    if (folder / "schedule.json").exists():
        schedule = load_json(folder / "schedule.json")
        summary = load_json(folder / "summary.json")
        if (
            summary["status"] != "passed"
            or summary.get("pilot", False)
            or summary["planned"] != len(rows)
            or schedule["jobs"] != [row["job"] for row in rows]
            or any(row["profile"] != schedule["profile"] for row in rows)
        ):
            raise ValueError("results disagree with the completed measurement schedule")
    else:
        summary = load_json(folder / "outcome.json")
        if (
            summary["status"] != "passed"
            or summary["workload"] != "cost"
            or 2 * summary["pairs"] != len(rows)
            or any(row["profile"] != "Loopback" for row in rows)
        ):
            raise ValueError("expected a complete local matched-cost run")
    return rows


def statistics(samples):
    values = np.asarray(samples, dtype=float)
    if not len(values) or not np.isfinite(values).all():
        raise ValueError("a measured series contains missing or nonfinite samples")
    rng = np.random.default_rng(42)
    medians = np.median(rng.choice(values, size=(10000, len(values))), axis=1)
    interval = np.quantile(medians, [0.025, 0.975]).tolist()
    return {
        "N": len(values),
        "median": float(np.median(values)),
        "p95": float(np.quantile(values, 0.95)),
        "median_bootstrap_95CI": json.dumps(interval),
    }


def save_csv(path, rows):
    if rows:
        with path.open("x", encoding="utf-8", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=rows[0].keys())
            writer.writeheader()
            writer.writerows(rows)


def cost_pairs(rows):
    grouped = defaultdict(dict)
    for row in rows:
        if row["job"]["kind"] != "cost":
            continue
        key = row["profile"], row["D"], row["M"], row["repeat"]
        scheme = row["scheme"]
        if scheme in grouped[key]:
            raise ValueError(f"duplicate scheme for matched pair {key}")
        grouped[key][scheme] = row
    for key, runs in grouped.items():
        if set(runs) != {"same_key", "fresh_key"}:
            raise ValueError(f"incomplete matched pair {key}")
        a, b = runs["same_key"], runs["fresh_key"]
        if abs(a["index"] - b["index"]) != 1:
            raise ValueError("paired measurements must be adjacent in the same block")
        yield key, a, b


def service_requests(folder, row):
    requests = load_json(folder / f"{row['index']:04d}-continuity" / "requests.json")
    if (
        len(requests) != row["planned_request_count"]
        or len(requests) != row["observed_request_count"]
        or [item["sequence"] for item in requests] != list(range(len(requests)))
    ):
        raise ValueError("service request sequence is incomplete")
    for item in requests:
        if abs(item["scheduled_s"] - 0.1 * item["sequence"]) > 1e-5:
            raise ValueError("service request deviates from the open-loop arrival schedule")
    return requests


def summarize(folders, output):
    pairs = {}
    handoffs = defaultdict(list)
    costs = defaultdict(list)
    differences = defaultdict(list)
    requests = defaultdict(list)
    full_profiles = set()
    for folder in folders:
        rows = read_block(folder)
        if (folder / "schedule.json").exists():
            profile = rows[0]["profile"]
            if profile in full_profiles:
                raise ValueError(f"multiple measurement blocks for profile {profile}")
            full_profiles.add(profile)
        for (profile, devices, records, repeat), same, fresh in cost_pairs(rows):
            key = profile, devices, records, repeat
            if key in pairs:
                raise ValueError(f"the inputs contain overlapping pairs {key}")
            delta = fresh["business_ready_s"] - same["business_ready_s"]
            pairs[key] = {
                "profile": profile,
                "D": devices,
                "M": records,
                "repeat": repeat,
                "same_index": same["index"],
                "fresh_index": fresh["index"],
                "same_ready_s": same["business_ready_s"],
                "fresh_ready_s": fresh["business_ready_s"],
                "fresh_minus_same_s": delta,
            }
            differences[profile, devices, records].append(delta)
            for row in (same, fresh):
                for metric in (
                    "protocol_to_pending_s",
                    "business_ready_s",
                    "device_rollout_s",
                    "dek_rewrap_s",
                ):
                    costs[profile, devices, records, row["scheme"], metric].append(row[metric])
        for row in rows:
            job = row["job"]
            kind = job["kind"]
            if kind == "chain":
                for epoch in row["measurements"][1:]:
                    handoffs[
                        row["profile"],
                        kind,
                        str(epoch["epoch"]),
                        epoch["new_n"],
                        epoch["new_threshold"],
                    ].append(epoch["total_controller_wall_s"])
            elif kind in {"handoff", "scale", "slow", "partition", "refusal"}:
                condition = str(job.get("count", job.get("delay_s", "")))
                handoffs[row["profile"], kind, condition, row["new_n"], row["k"]].append(
                    row["handoff_s"]
                )
            elif kind == "continuity":
                for item in service_requests(folder, row):
                    requests[row["profile"], item["phase"]].append(item)
    cost_stats = [
        dict(profile=p, D=d, M=m, scheme=s, metric=t, **statistics(v))
        for (p, d, m, s, t), v in sorted(costs.items())
    ]
    paired_stats = [
        dict(profile=p, D=d, M=m, **statistics(v)) for (p, d, m), v in sorted(differences.items())
    ]
    handoff_stats = [
        dict(profile=p, kind=kind, condition=c, new_n=n, threshold=k, **statistics(v))
        for (p, kind, c, n, k), v in sorted(handoffs.items())
    ]
    phases = []
    for (profile, phase), items in sorted(requests.items()):
        latencies = [r["finished_s"] - r["scheduled_s"] for r in items if r["status"] == "success"]
        failures = sum(bool(r["attempts"]) and not r["attempts"][0]["ok"] for r in items)
        phases.append(
            dict(
                profile=profile,
                phase=phase,
                requests=len(items),
                successes=len(latencies),
                first_attempt_failures=failures,
                successful_latency_p95_s=float(np.quantile(latencies, 0.95)) if latencies else None,
            )
        )
    output.mkdir(parents=True, exist_ok=False)
    save_csv(output / "paired_cost_raw.csv", [pairs[k] for k in sorted(pairs)])
    save_csv(output / "paired_cost_differences.csv", paired_stats)
    save_csv(output / "cost_statistics.csv", cost_stats)
    save_csv(output / "handoff_statistics.csv", handoff_stats)
    save_csv(output / "continuity_phases.csv", phases)
    print(
        json.dumps(
            {
                "matched_pairs": len(pairs),
                "handoff_conditions": len(handoff_stats),
                "service_requests": sum(len(items) for items in requests.values()),
            }
        )
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("blocks", nargs="+", type=Path, help="completed measurement directories")
    parser.add_argument("--output", type=Path, required=True, help="new destination directory")
    args = parser.parse_args()
    summarize(args.blocks, args.output)
