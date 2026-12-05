"""Inspect temporal coverage of source PCAP files."""

import json
import math
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import dpkt


ROOT = Path("data/raw/ciciot2023")
WINDOW_SECONDS = 5


def inspect(path):
    windows = Counter()

    total = 0
    first = None
    last = None
    previous = None
    out_of_order = 0

    with path.open("rb") as f:
        reader = dpkt.pcap.Reader(f)

        for timestamp, packet in reader:
            ts = float(timestamp)

            if previous is not None and ts < previous:
                out_of_order += 1

            previous = ts

            first = ts if first is None else min(first, ts)
            last = ts if last is None else max(last, ts)

            window = int(ts // WINDOW_SECONDS)

            windows[window] += 1
            total += 1

    if not total:
        raise ValueError(f"Empty capture: {path}")

    first_window = min(windows)
    last_window = max(windows)

    complete = sorted(
        count for window, count in windows.items()
        if first_window < window < last_window
    )

    p95 = (
        complete[math.ceil(len(complete) * 0.95) - 1]
        if complete else None
    )

    return {
        "capture": str(path.relative_to(ROOT)),
        "total_packets": total,
        "first_utc": datetime.fromtimestamp(
            first, timezone.utc
        ).isoformat(),
        "last_utc": datetime.fromtimestamp(
            last, timezone.utc
        ).isoformat(),
        "duration_seconds": round(last - first, 3),
        "occupied_windows": len(windows),
        "interior_occupied_windows": len(complete),
        "max_packets_per_window": max(windows.values()),
        "interior_window_p95_packets": p95,
        "out_of_order_packets": out_of_order,
    }


def main():
    for path in sorted(ROOT.rglob("*.pcap")):
        if "recon_portscan" in path.parts:
            continue

        print(f"\nInspecting: {path.name}", flush=True)

        print(
            json.dumps(inspect(path), indent=2),
            flush=True,
        )


if __name__ == "__main__":
    main()
