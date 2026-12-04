"""Validate and analyze the pilot IoT flow dataset."""

import argparse
import csv
import json
import math
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path


FEATURES = [
    "protocol",
    "duration_ms",
    "total_packets",
    "forward_packets",
    "backward_packets",
    "total_bytes",
    "forward_bytes",
    "backward_bytes",
    "mean_packet_size",
    "min_packet_size",
    "max_packet_size",
    "syn_count",
    "ack_count",
    "fin_count",
    "rst_count",
]


def percentage(part, total):
    return round(100 * part / total, 2) if total else 0


def utc_time(timestamp):
    return datetime.fromtimestamp(
        timestamp, timezone.utc
    ).isoformat()


def analyze(path):
    classes = Counter()
    captures = defaultdict(Counter)
    windows = defaultdict(Counter)
    signatures = defaultdict(lambda: [0, 0])

    with open(path, newline="") as file:
        reader = csv.DictReader(file)

        for line, row in enumerate(reader, start=2):
            source = row["source_capture"]
            label = int(row["label"])
            protocol = row["protocol"]
            window = int(row["window_start"])

            values = {
                name: float(row[name])
                for name in FEATURES
                if name != "protocol"
            }

            if label not in (0, 1):
                raise ValueError(f"Invalid label at line {line}")

            if protocol not in ("TCP", "UDP"):
                raise ValueError(f"Invalid protocol at line {line}")

            if any(
                not math.isfinite(v) or v < 0
                for v in values.values()
            ):
                raise ValueError(f"Invalid feature at line {line}")

            packets = int(row["total_packets"])
            size = int(row["total_bytes"])
            duration = values["duration_ms"]

            valid = (
                packets > 0
                and packets == (
                    int(row["forward_packets"])
                    + int(row["backward_packets"])
                )
                and size == (
                    int(row["forward_bytes"])
                    + int(row["backward_bytes"])
                )
                and 0 <= duration <= 5000
                and values["min_packet_size"]
                    <= values["mean_packet_size"]
                    <= values["max_packet_size"]
                and abs(
                    size / packets
                    - values["mean_packet_size"]
                ) < 0.001
                and all(
                    values[name] <= packets
                    for name in (
                        "syn_count",
                        "ack_count",
                        "fin_count",
                        "rst_count",
                    )
                )
            )

            if not valid:
                raise ValueError(f"Inconsistent flow at line {line}")

            classes[label] += 1

            stats = captures[source]

            stats["flows"] += 1
            stats["packets"] += packets
            stats["single_packet"] += int(packets == 1)
            stats["zero_duration"] += int(duration == 0)
            stats["max_packets_per_flow"] = max(
                stats["max_packets_per_flow"], packets
            )
            stats[protocol] += 1

            windows[source][window] += 1

            signature = (
                protocol,
                *(values[name] for name in FEATURES
                  if name != "protocol"),
            )

            signatures[signature][label] += 1

    total = sum(classes.values())

    print("=== DATASET SUMMARY ===")
    print(f"Total flows: {total}")
    print(f"Benign: {classes[0]}")
    print(f"Malicious: {classes[1]}")
    print(f"Majority baseline: {percentage(max(classes.values()), total)}%")

    print("\n=== FEATURE DUPLICATES ===")

    conflicts = [
        counts for counts in signatures.values()
        if counts[0] and counts[1]
    ]

    print(f"Unique feature vectors: {len(signatures)}")
    print(f"Repeated feature rows: {total - len(signatures)}")
    print(f"Conflicting feature vectors: {len(conflicts)}")
    print(f"Rows with conflicting labels: {sum(map(sum, conflicts))}")

    print("\n=== CAPTURE ANALYSIS ===")

    for source, stats in captures.items():
        counts = windows[source]

        first = min(counts)
        last = max(counts)

        boundary_flows = counts[first]

        if last != first:
            boundary_flows += counts[last]

        result = {
            "capture": source,
            "flows": stats["flows"],
            "packets": stats["packets"],
            "single_packet_percent": percentage(
                stats["single_packet"], stats["flows"]
            ),
            "zero_duration_percent": percentage(
                stats["zero_duration"], stats["flows"]
            ),
            "tcp_flows": stats["TCP"],
            "udp_flows": stats["UDP"],
            "first_window_utc": utc_time(first),
            "last_window_utc": utc_time(last),
            "window_span_seconds": last - first + 5,
            "occupied_windows": len(counts),
            "max_flows_per_window": max(counts.values()),
            "max_packets_per_flow": stats["max_packets_per_flow"],
            "boundary_window_flows": boundary_flows,
        }

        print(json.dumps(result, indent=2))

    print("\nAll flow consistency checks passed.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--input",
        type=Path,
        default=Path(
            "data/processed/ciciot2023/pilot/dataset.csv"
        ),
    )

    args = parser.parse_args()
    analyze(args.input)
