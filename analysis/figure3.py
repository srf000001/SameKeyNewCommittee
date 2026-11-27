"""Render the two business-readiness panels from matched timing observations."""

import argparse
import csv
import json
from collections import defaultdict
from pathlib import Path

from summarize import statistics

CONDITIONS = {
    "LAN": [(0, 0), (0, 100), (0, 1000)],
    "WAN": [(0, 0), (0, 100), (1000, 0), (1000, 100)],
}


def plot(source, destination):
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    pairs = defaultdict(dict)
    with source.open(encoding="utf-8-sig", newline="") as stream:
        for row in csv.DictReader(stream):
            condition = row["profile"], int(row["D"]), int(row["M"])
            repeat = int(row["repeat"])
            if repeat in pairs[condition]:
                raise ValueError(f"duplicate repeat {repeat} for {condition}")
            pairs[condition][repeat] = row
    points = {}
    for profile, conditions in CONDITIONS.items():
        for d, m in conditions:
            by_repeat = pairs[profile, d, m]
            if set(by_repeat) != set(range(20)):
                raise ValueError(f"{profile} D={d} M={m} requires 20 complete matched pairs")
            for field in ("same_ready_s", "fresh_ready_s"):
                values = [float(by_repeat[i][field]) for i in range(20)]
                if min(values) <= 0:
                    raise ValueError("latencies on a logarithmic axis must be positive")
                points[profile, d, m, field] = statistics(values)
    fig, axes = plt.subplots(1, 2, figsize=(7.2, 3.3), sharey=True, layout="constrained")
    for axis, (profile, conditions) in zip(axes, CONDITIONS.items(), strict=True):
        for field, label, color, marker in (
            ("same_ready_s", "Same-key resharing", "#237659", "s"),
            ("fresh_ready_s", "Fresh-key rotation", "#915521", "D"),
        ):
            values = [points[profile, d, m, field] for d, m in conditions]
            medians = [v["median"] for v in values]
            intervals = [json.loads(v["median_bootstrap_95CI"]) for v in values]
            errors = [
                [m - lo for m, (lo, _) in zip(medians, intervals)],
                [hi - m for m, (_, hi) in zip(medians, intervals)],
            ]
            axis.errorbar(
                range(len(conditions)),
                medians,
                yerr=errors,
                capsize=3,
                marker=marker,
                color=color,
                linewidth=1.3,
                label=label,
            )
        axis.set_xticks(range(len(conditions)), labels=[f"{d:,}\n{m:,}" for d, m in conditions])
        axis.set_xlabel("Endpoints (top) / envelopes (bottom)")
        axis.set_title(profile)
        axis.set_yscale("log")
        axis.grid(axis="y", which="major", color="#d6d6d6", linewidth=0.7)
    axes[0].set_ylabel("Business-readiness latency (s)")
    axes[0].legend(fontsize=8)
    try:
        with destination.open("xb") as stream:
            fig.savefig(stream, format=destination.suffix.lstrip("."), dpi=300)
    finally:
        plt.close(fig)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pairs", type=Path, help="paired_cost_raw.csv from a LAN and WAN campaign")
    parser.add_argument("figure", type=Path, help="new PDF, SVG or PNG")
    args = parser.parse_args()
    plot(args.pairs, args.figure)
