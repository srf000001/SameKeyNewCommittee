"""Per-process resource counters and optional Linux network interface counters."""

import os
import sys
from pathlib import Path

try:
    import resource
except ImportError:  # Windows
    resource = None


def node_counters(interface):
    cpu = os.times()
    peak_kib = None
    if resource is not None:
        peak_kib = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        if sys.platform == "darwin":
            peak_kib //= 1024
    wire = None
    if interface:
        if Path(interface).name != interface or interface in {".", ".."}:
            raise ValueError("expected a network interface name")
        stats = Path("/sys/class/net") / interface / "statistics"
        keys = ("tx_bytes", "rx_bytes", "tx_packets", "rx_packets")
        wire = {key: int((stats / key).read_text()) for key in keys}
    return {
        "cpu_user_s": cpu.user,
        "cpu_system_s": cpu.system,
        "max_rss_kib": peak_kib,
        "experiment_interface_counters": wire,
    }


def wire_tx_delta(before, after):
    if len(before) != len(after):
        raise ValueError("inconsistent participant snapshots")
    pairs = zip(before, after)
    total = 0
    for first, last in pairs:
        start = first["experiment_interface_counters"]
        stop = last["experiment_interface_counters"]
        if start is None or stop is None:
            return None
        total += stop["tx_bytes"] - start["tx_bytes"]
    return total
