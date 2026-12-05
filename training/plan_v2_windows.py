"""Inventory raw CICIoT2023 capture windows without decoding payloads.

Interior occupied windows are candidates, not proof of uninterrupted capture.
This script does not assign flow labels, select splits or train models.
"""

import argparse
import csv
import json
import os
import struct
import tempfile
from collections import Counter
from pathlib import Path

CAPTURES = (
    ("benign", "benign/BenignTraffic.pcap"),
    ("benign", "benign/BenignTraffic1.pcap"),
    ("benign", "benign/BenignTraffic2.pcap"),
    ("benign", "benign/BenignTraffic3.pcap"),
    ("dos_tcp", "attacks/dos_tcp/DoS-TCP_Flood.pcap"),
    ("dos_tcp", "attacks/dos_tcp/DoS-TCP_Flood1.pcap"),
    ("dos_udp", "attacks/dos_udp/DoS-UDP_Flood.pcap"),
    ("dos_udp", "attacks/dos_udp/DoS-UDP_Flood1.pcap"),
)


def scan_capture(path, window_seconds=5, *, allow_truncated_tail=False):
    if window_seconds <= 0:
        raise ValueError("Window must be positive")
    counts = Counter()
    first = latest = previous = None
    total = backward = max_lag = cross_window_late = 0
    truncated_tail = None
    window_us = window_seconds * 1_000_000
    with path.open("rb") as source:
        header = source.read(24)
        if len(header) != 24:
            raise ValueError(f"Truncated PCAP header: {path}")
        endian = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">"}.get(header[:4])
        if endian is None:
            raise ValueError(f"Expected classic microsecond PCAP: {path}")
        major, minor, _, _, snaplen, linktype = struct.unpack(endian + "HHIIII", header[4:])
        if (major, minor) != (2, 4) or linktype != 1 or not snaplen:
            raise ValueError(f"Unsupported PCAP format: {path}")
        unpack = struct.Struct(endian + "IIII").unpack
        while True:
            record_offset = source.tell()
            record = source.read(16)
            if not record:
                break
            if len(record) != 16:
                raise ValueError(f"Truncated record header: {path}")
            seconds, microseconds, captured, original = unpack(record)
            if microseconds >= 1_000_000 or captured > snaplen or captured > original:
                raise ValueError(f"Invalid record header: {path}, packet {total + 1}")
            payload = source.read(captured)
            if len(payload) != captured:
                if not allow_truncated_tail:
                    raise ValueError(f"Truncated packet: {path}, packet {total + 1}")
                timestamp = seconds * 1_000_000 + microseconds
                if latest is not None and timestamp < latest:
                    raise ValueError(f"Unordered truncated tail: {path}")
                truncated_tail = {
                    "record_number": total + 1,
                    "record_offset": record_offset,
                    "expected_captured_bytes": captured,
                    "available_captured_bytes": len(payload),
                    "timestamp_us": timestamp,
                }
                break
            timestamp = seconds * 1_000_000 + microseconds
            if previous is not None and timestamp < previous:
                backward += 1
            if latest is not None and timestamp < latest:
                max_lag = max(max_lag, latest - timestamp)
                if timestamp // window_us < latest // window_us:
                    cross_window_late += 1
            first = timestamp if first is None else min(first, timestamp)
            latest = timestamp if latest is None else max(latest, timestamp)
            previous = timestamp
            counts[timestamp // window_us * window_seconds] += 1
            total += 1
    if not total:
        raise ValueError(f"Empty PCAP: {path}")
    starts = sorted(counts)
    interior = starts[1:-1]
    report = {
        "raw_packets": total,
        "first_timestamp_us": first,
        "last_timestamp_us": latest,
        "occupied_windows": len(starts),
        "interior_occupied_windows": len(interior),
        "empty_windows_between_boundaries": (starts[-1] - starts[0]) // window_seconds + 1 - len(starts),
        "max_raw_packets_per_window": max(counts.values()),
        "max_raw_packets_per_interior_window": max((counts[w] for w in interior), default=0),
        "backward_timestamp_events": backward,
        "max_lag_behind_latest_us": max_lag,
        "late_packets_crossing_window": cross_window_late,
    }
    if allow_truncated_tail:
        report["truncated_tail"] = truncated_tail
    return report, counts


def build_inventory(root, output, window_seconds=5):
    if output.exists():
        raise FileExistsError(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    reports = []
    with tempfile.TemporaryDirectory(dir=output.parent) as temp:
        stage = Path(temp) / "result"
        stage.mkdir()
        with (stage / "windows.csv").open("w", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(["capture_group", "source_capture", "window_start", "raw_packets", "boundary_window"])
            for group, relative in CAPTURES:
                report, counts = scan_capture(root / relative, window_seconds)
                report = {"capture_group": group, "source_capture": relative, **report}
                reports.append(report)
                starts = sorted(counts)
                for start in starts:
                    writer.writerow([group, relative, start, counts[start], int(start in (starts[0], starts[-1]))])
                print(json.dumps(report, indent=2), flush=True)
        result = {"window_seconds": window_seconds, "captures": reports}
        (stage / "inventory.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        os.rename(stage, output)
    print(f"Output: {output}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path("data/raw/ciciot2023"))
    parser.add_argument("--output", type=Path, default=Path("data/processed/ciciot2023/v2_inventory"))
    parser.add_argument("--window", type=int, default=5)
    args = parser.parse_args()
    build_inventory(args.root, args.output, args.window)


if __name__ == "__main__":
    main()
