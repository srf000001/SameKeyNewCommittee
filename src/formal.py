"""Repeated handoffs, service-continuity trials and paired business-readiness measurements."""

import argparse
import asyncio
import json
import pathlib
import random
import time

from costs import trial as cost_trial
from counters import wire_tx_delta
from crypto_core import combine_and_decrypt, encrypt_record
from experiment import Experiment
from faults import run as security_run

COORDINATION_MODEL = "trusted_coordinator_vss"


def schedule(profile, pilot=False):
    jobs = []

    def add(kind, number, **params):
        jobs.extend(dict(kind=kind, repeat=i, **params) for i in range(number))

    if pilot:
        add("handoff", 3)
        if profile == "PartitionLAN":
            add("partition", 1, delay_s=5)
        if profile == "LAN":
            add("security", 1)
            add("continuity", 1)
            add("slow", 1, delay_s=5)
            add("cost", 1, scheme="same_key", D=100, M=10)
            add("cost", 1, scheme="fresh_key", D=100, M=10)
        return jobs
    if profile in ["LAN", "WAN"]:
        add("chain", 20)
        for count in [1, 2]:
            add("refusal", 20, count=count)
        add("security", 10)
        add("continuity", 10)
        if profile == "LAN":
            for n, k in [(4, 2), (10, 4), (13, 5)]:
                add("scale", 10, n=n, k=k)
            for seconds in [5, 20]:
                add("slow", 5, delay_s=seconds)
            cases = [(0, 0), (100, 0), (1000, 0), (10000, 0), (0, 100), (0, 1000), (1000, 100)]
        else:
            cases = [(0, 0), (1000, 0), (0, 100), (1000, 100)]
        # Adjacent matched pair; randomized case/block and within-pair order.
        pairs = [(d, m, r) for r in range(20) for d, m in cases]
        rng = random.Random(42 + len(profile))
        rng.shuffle(pairs)
        costs = []
        for d, m, r in pairs:
            schemes = ["same_key", "fresh_key"]
            rng.shuffle(schemes)
            costs.extend(dict(kind="cost", repeat=r, scheme=s, D=d, M=m) for s in schemes)
        random.Random(42).shuffle(jobs)
        jobs += costs
    elif profile in ["Regional", "Stressed"]:
        add("handoff", 20)
    elif profile == "PartitionLAN":
        for seconds in [5, 20]:
            add("partition", 5, delay_s=seconds)
    else:
        raise ValueError("unknown_profile")
    return jobs


def metrics(before, after):
    return {
        "participant_cpu_s": sum(
            b["cpu_user_s"] + b["cpu_system_s"] - a["cpu_user_s"] - a["cpu_system_s"]
            for a, b in zip(before, after)
        ),
        "participant_peer_request_bytes": sum(
            b["peer_application_bytes_sent"] - a["peer_application_bytes_sent"]
            for a, b in zip(before, after)
        ),
        "participant_wire_tx_bytes": wire_tx_delta(before, after),
        "participant_lifetime_peak_rss_kib": max(
            (s["max_rss_kib"] for s in after if s["max_rss_kib"] is not None), default=None
        ),
        "counter_boundary": "STATUS snapshots include observer traffic; peak RSS is lifetime, not trial peak",
    }


async def handoff(ex, job):
    n, k = job.get("n", 7), job.get("k", 3)
    members = list("ABCDEFGHIJKLM"[:n])
    new = list(members)
    new[-1] = "N" if n == 13 else "ABCDEFGHIJKLM"[n]
    # N is never a committee member in the n=13 scale test: refresh in place.
    if n == 13:
        new = list(members)
    old, _ = await ex.epoch(members, k)
    record = encrypt_record(old["public_key"], ex.group, "stable-key", "old", b"historical")
    faults = {}
    if job["kind"] == "refusal":
        faults = {n: "withhold" for n in members[-job["count"] :]}
    if job["kind"] == "slow":
        faults = {members[-1]: {"delay_s": job["delay_s"]}}
    union = sorted(set(members + new))
    before = await ex.all(union, "STATUS")
    if job["kind"] == "partition":
        flag = ex.out / "start.flag"
        print(
            json.dumps(
                {"event": "partition_ready", "trial": ex.out.name, "seconds": job["delay_s"]}
            ),
            flush=True,
        )
        limit = time.monotonic() + 90
        while not flag.exists():
            if time.monotonic() > limit:
                raise TimeoutError("partition_start_timeout")
            await asyncio.sleep(0.05)
    start = time.monotonic()
    state, _ = await ex.epoch(new, k, old, faults=faults)
    end = time.monotonic()
    if job["kind"] == "partition":
        ex.check(
            "network_injection_overlaps_timed_handoff",
            end - start >= job["delay_s"] - 1,
            observed_handoff_s=end - start,
            injected_s=job["delay_s"],
        )
    after = await ex.all(union, "STATUS")
    use = [new[-1]] + [n for n in new if n != new[-1]][: k - 1]
    parts = await ex.partials(record, state, use)
    ex.check(
        "historical_decrypt_including_new_member",
        combine_and_decrypt(record, state, parts) == b"historical",
    )
    fresh = encrypt_record(state["public_key"], ex.group, "stable-key", "new", b"new epoch")
    ex.check(
        "new_epoch_record_decrypts",
        combine_and_decrypt(fresh, state, await ex.partials(fresh, state, use)) == b"new epoch",
    )
    if faults and job["kind"] == "refusal":
        ex.check("withheld_dealers_excluded", not set(faults).intersection(state["selected"]))
    ex.expect_decrypt_reject("below_threshold_reject", record, state, parts[:-1])
    return {
        "status": "passed",
        "handoff_s": end - start,
        "old_n": n,
        "new_n": len(new),
        "k": k,
        "same_public_key": old["public_key"] == state["public_key"],
        "members_changed": members != new,
        "selected": state["selected"],
        "checks": ex.checks,
        "measurements": ex.measurements,
        **metrics(before, after),
    }


async def continuity(ex):
    old, _ = await ex.epoch(list("ABCDEFG"), 3)
    record = encrypt_record(old["public_key"], ex.group, "same-key", "service", b"service payload")
    current = [old]
    entries = []
    tasks = []
    inflight = [0]
    start = time.monotonic()
    stop = [False]

    async def request(seq, scheduled):
        item = {
            "sequence": seq,
            "scheduled_s": scheduled - start,
            "started_s": time.monotonic() - start,
            "attempts": [],
        }
        if inflight[0] >= 64:
            item.update(status="client_queue_overflow", finished_s=time.monotonic() - start)
            entries.append(item)
            return
        inflight[0] += 1
        try:
            for attempt in range(3):
                state = current[0]
                nodes = ["A", "B", "C"] if state["epoch"] == 0 else ["A", "B", "H"]
                begun = time.monotonic()
                try:
                    parts = await ex.partials(record, state, nodes)
                    if combine_and_decrypt(record, state, parts) != b"service payload":
                        raise AssertionError("wrong_plaintext")
                    item["attempts"].append(
                        {"epoch": state["epoch"], "ok": True, "elapsed_s": time.monotonic() - begun}
                    )
                    item["status"] = "success"
                    break
                except (RuntimeError, ValueError, asyncio.TimeoutError) as error:
                    item["attempts"].append(
                        {
                            "epoch": state["epoch"],
                            "ok": False,
                            "error_type": type(error).__name__,
                            "error": str(error)[:100],
                            "elapsed_s": time.monotonic() - begun,
                        }
                    )
                    await asyncio.sleep(0.05)
            else:
                item["status"] = "failed_after_three_attempts"
        finally:
            inflight[0] -= 1
            item["finished_s"] = time.monotonic() - start
            entries.append(item)

    async def generator():
        seq = 0
        while not stop[0]:
            scheduled = start + seq * 0.1
            await asyncio.sleep(max(0, scheduled - time.monotonic()))
            if stop[0]:
                break
            tasks.append(asyncio.ensure_future(request(seq, scheduled)))
            seq += 1

    gen = asyncio.ensure_future(generator())
    await asyncio.sleep(2)
    begin = time.monotonic() - start
    new, _ = await ex.epoch(list("ABCDEFH"), 3, old)
    current[0] = new
    activated = time.monotonic() - start
    await asyncio.sleep(2)
    stop[0] = True
    await gen
    await asyncio.gather(*tasks)
    entries.sort(key=lambda r: r["sequence"])
    for item in entries:
        item["phase"] = (
            "before"
            if item["scheduled_s"] < begin
            else ("during" if item["scheduled_s"] < activated else "after")
        )
    (ex.out / "requests.json").write_text(json.dumps(entries, indent=2))
    successes = [r for r in entries if r["status"] == "success"]
    finishes = sorted(r["finished_s"] for r in successes)
    gaps = [b - a for a, b in zip(finishes, finishes[1:])]
    return {
        "status": "passed",
        "measurement_success_definition": "run completed and correctness held; individual request failures are retained",
        "planned_request_count": len(tasks),
        "observed_request_count": len(entries),
        "successful_requests": len(successes),
        "failed_requests": len(entries) - len(successes),
        "first_attempt_failures": sum(
            bool(r["attempts"]) and not r["attempts"][0]["ok"] for r in entries
        ),
        "max_success_completion_gap_s": max(gaps) if gaps else None,
        "handoff_begin_s": begin,
        "route_updated_s": activated,
        "handoff_s": activated - begin,
        "client": "open-loop 10 Hz, cap 64, max 3 attempts, 50 ms retry wait; no request omitted",
        "phases": {
            phase: {
                "requests": sum(r["phase"] == phase for r in entries),
                "successes": sum(r["phase"] == phase and r["status"] == "success" for r in entries),
            }
            for phase in ["before", "during", "after"]
        },
        "checks": ex.checks,
        "measurements": ex.measurements,
    }


async def main(config, folder, profile, pilot):
    root = pathlib.Path(folder)
    root.mkdir(parents=True, exist_ok=False)
    jobs = schedule(profile, pilot)
    spec = {
        "coordination_model": COORDINATION_MODEL,
        "profile": profile,
        "pilot": pilot,
        "public_schedule_seed": 42,
        "payload_bytes_cost": 4096,
        "observation_timeout_s_per_job": 900,
        "jobs": jobs,
        "failure_policy": "retain failed record and stop",
    }
    (root / "schedule.json").write_text(json.dumps(spec, indent=2))
    results = []
    for index, job in enumerate(jobs):
        target = root / ("%04d-%s" % (index, job["kind"]))
        started = time.monotonic()
        try:

            async def execute(job, target):
                if job["kind"] == "cost":
                    return await cost_trial(
                        config,
                        target,
                        job["scheme"],
                        job["D"],
                        job["M"],
                        job["repeat"],
                        profile,
                        4096,
                    )
                ex = Experiment(config, target)
                if job["kind"] == "chain":
                    await ex.run()
                    r = json.loads((target / "summary.json").read_text())
                    return dict(
                        status="passed",
                        checks=r["checks"],
                        measurements=r["measurements"],
                        chain_handoffs_s=sum(
                            m["total_controller_wall_s"] for m in r["measurements"][1:]
                        ),
                    )
                if job["kind"] == "security":
                    await security_run(ex)
                    return json.loads((target / "summary.json").read_text())
                if job["kind"] == "continuity":
                    return await continuity(ex)
                return await handoff(ex, job)

            result = await asyncio.wait_for(execute(job, target), timeout=900)
        except Exception as error:
            result = {
                "status": "timeout" if isinstance(error, asyncio.TimeoutError) else "failed",
                "error_type": type(error).__name__,
                "error": str(error)[:300],
            }
        result.update(
            job=job,
            index=index,
            profile=profile,
            coordination_model=COORDINATION_MODEL,
            pilot=pilot,
            wall_s=time.monotonic() - started,
        )
        target.mkdir(exist_ok=True)
        (target / "result.json").write_text(json.dumps(result, indent=2))
        results.append(result)
        (root / "results.json").write_text(json.dumps(results, indent=2))
        progress = {
            "event": "job_finished",
            "profile": profile,
            "pilot": pilot,
            "index": index,
            "total": len(jobs),
            "job": job,
            "status": result["status"],
            "wall_s": result["wall_s"],
        }
        (root / "progress.json").write_text(json.dumps(progress, indent=2))
        print(json.dumps(progress), flush=True)
        if result["status"] != "passed":
            break
    passed = len(results) == len(jobs) and all(r["status"] == "passed" for r in results)
    (root / "summary.json").write_text(
        json.dumps(
            {
                "status": "passed" if passed else "incomplete",
                "profile": profile,
                "pilot": pilot,
                "coordination_model": COORDINATION_MODEL,
                "planned": len(jobs),
                "executed": len(results),
                "passed": sum(r["status"] == "passed" for r in results),
                "failures": sum(r["status"] != "passed" for r in results),
            },
            indent=2,
        )
    )
    if not passed:
        raise RuntimeError("measurement_block_incomplete")


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--config", required=True)
    p.add_argument("--output", required=True)
    p.add_argument("--profile", required=True)
    p.add_argument("--pilot", action="store_true")
    a = p.parse_args()
    asyncio.run(main(json.loads(pathlib.Path(a.config).read_text()), a.output, a.profile, a.pilot))
