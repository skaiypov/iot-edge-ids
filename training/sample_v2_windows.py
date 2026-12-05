"""Select chronological CICIoT2023 windows and extract ordered PCAP samples.

The inventory defines candidate windows, not guaranteed uninterrupted traffic.
Selection uses only window times and capture groups, not ML feature values.
"""

import argparse
import csv
import json
import os
import struct
import tempfile
from collections import Counter, defaultdict
from pathlib import Path

from training.plan_v2_windows import CAPTURES


SPLIT_COUNTS = {"train": 24, "validation": 12, "test": 12}
GUARD_SECONDS = 60
MAX_WINDOW_PACKETS = 200_000
MAX_WINDOW_BYTES = 256 * 1024 * 1024
FIELDS = ["capture_group", "source_capture", "window_start", "raw_packets", "split", "sample_pcap"]


def select_windows(inventory):
    groups = defaultdict(list)
    with (inventory / "windows.csv").open(newline="") as source:
        for row in csv.DictReader(source):
            if int(row["boundary_window"]):
                continue
            row["window_start"] = int(row["window_start"])
            row["raw_packets"] = int(row["raw_packets"])
            groups[row["capture_group"]].append(row)

    expected = {group for group, _ in CAPTURES}
    if set(groups) != expected:
        raise ValueError("Unexpected capture groups")
    selected = []
    splits = {}
    for group, rows in sorted(groups.items()):
        rows.sort(key=lambda row: row["window_start"])
        starts = [row["window_start"] for row in rows]
        if len(set(starts)) != len(starts):
            raise ValueError(f"Overlapping interior windows: {group}")
        n = len(rows)
        first_cut = starts[n * 60 // 100]
        second_cut = starts[n * 80 // 100]
        pools = {
            "train": [r for r in rows if r["window_start"] + 5 <= first_cut - GUARD_SECONDS],
            "validation": [r for r in rows if r["window_start"] >= first_cut + GUARD_SECONDS and r["window_start"] + 5 <= second_cut - GUARD_SECONDS],
            "test": [r for r in rows if r["window_start"] >= second_cut + GUARD_SECONDS],
        }
        splits[group] = {"candidate_windows": n, "cut_1": first_cut, "cut_2": second_cut, "eligible_windows": {s: len(p) for s, p in pools.items()}}
        for split, count in SPLIT_COUNTS.items():
            pool = pools[split]
            if len(pool) < count:
                raise ValueError(f"Too few eligible windows: {group}/{split}: {len(pool)}")
            for i in range(count):
                row = dict(pool[(2 * i + 1) * len(pool) // (2 * count)])
                row["split"] = split
                row["sample_pcap"] = str(Path("pcaps") / split / group / Path(row["source_capture"]).name)
                selected.append(row)
    return selected, splits


def extract_capture(path, selected, stage):
    """Read once, buffer only a selected window, then sort by integer time."""
    targets = {row["window_start"]: row for row in selected}
    if len(targets) != len(selected):
        raise ValueError("Duplicate selected window")
    outputs = {}
    counts = Counter()
    current = None
    buffer = []
    buffered_bytes = 0
    reordered = 0
    total = 0

    def flush():
        nonlocal reordered, buffered_bytes
        if current not in targets:
            return
        row = targets[current]
        if len(buffer) != row["raw_packets"]:
            raise ValueError(f"Inventory count mismatch: {path}, {current}")
        # Python sort is stable for identical timestamps.
        if any(a[0] > b[0] for a, b in zip(buffer, buffer[1:])):
            reordered += 1
            buffer.sort(key=lambda item: item[0])
        target = outputs[row["sample_pcap"]]
        for _, record, payload in buffer:
            target.write(record)
            target.write(payload)
        counts[current] = len(buffer)
        buffer.clear()
        buffered_bytes = 0

    try:
        with path.open("rb") as source:
            header = source.read(24)
            endian = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">"}.get(header[:4])
            if len(header) != 24 or endian is None:
                raise ValueError(f"Invalid classic microsecond PCAP: {path}")
            major, minor, _, _, snaplen, linktype = struct.unpack(endian + "HHIIII", header[4:])
            if (major, minor) != (2, 4) or linktype != 1 or not snaplen:
                raise ValueError(f"Unsupported PCAP: {path}")
            unpack = struct.Struct(endian + "IIII").unpack
            for relative in sorted({r["sample_pcap"] for r in selected}):
                output = stage / relative
                output.parent.mkdir(parents=True, exist_ok=True)
                outputs[relative] = output.open("wb")
                outputs[relative].write(header)
            while True:
                record = source.read(16)
                if not record:
                    break
                if len(record) != 16:
                    raise ValueError(f"Truncated record: {path}")
                seconds, micros, captured, original = unpack(record)
                if micros >= 1_000_000 or captured > snaplen or captured > original:
                    raise ValueError(f"Invalid record: {path}")
                payload = source.read(captured)
                if len(payload) != captured:
                    raise ValueError(f"Truncated packet: {path}")
                total += 1
                window = seconds // 5 * 5
                if current is not None and window < current:
                    raise ValueError(f"Late packet crosses window boundary: {path}")
                if window != current:
                    flush()
                    current = window
                if current in targets:
                    buffered_bytes += captured + 16
                    if len(buffer) >= MAX_WINDOW_PACKETS or buffered_bytes > MAX_WINDOW_BYTES:
                        raise RuntimeError(f"Selected window exceeds buffer limit: {path}, {current}")
                    buffer.append((seconds * 1_000_000 + micros, record, payload))
            flush()
        if set(counts) != set(targets):
            raise ValueError(f"Missing selected windows: {path}")
    finally:
        for target in outputs.values():
            target.close()
    return {"scanned_packets": total, "selected_windows": len(counts), "selected_raw_packets": sum(counts.values()), "reordered_windows": reordered}


def build(root, inventory, output):
    if output.exists():
        raise FileExistsError(output)
    info = json.loads((inventory / "inventory.json").read_text())
    if info["window_seconds"] != 5:
        raise ValueError("Expected five-second inventory")
    if any(r["late_packets_crossing_window"] for r in info["captures"]):
        raise ValueError("Inventory contains cross-window late packets")
    rows, splits = select_windows(inventory)
    by_capture = defaultdict(list)
    for row in rows:
        by_capture[row["source_capture"]].append(row)
    expected_counts = {r["source_capture"]: r["raw_packets"] for r in info["captures"]}
    output.parent.mkdir(parents=True, exist_ok=True)
    reports = []
    with tempfile.TemporaryDirectory(dir=output.parent) as temporary:
        stage = Path(temporary) / "result"
        stage.mkdir()
        for group, relative in CAPTURES:
            if relative not in by_capture:
                continue
            result = extract_capture(root / relative, by_capture[relative], stage)
            if result["scanned_packets"] != expected_counts[relative]:
                raise ValueError(f"Capture packet count changed: {relative}")
            report = {"source_capture": relative, **result}
            reports.append(report)
            print(json.dumps(report), flush=True)
        with (stage / "manifest.csv").open("w", newline="") as target:
            writer = csv.DictWriter(target, fieldnames=FIELDS, extrasaction="ignore")
            writer.writeheader()
            writer.writerows(rows)
        summary = []
        for group in sorted(splits):
            for split in SPLIT_COUNTS:
                subset = [r for r in rows if r["capture_group"] == group and r["split"] == split]
                summary.append({"capture_group": group, "split": split, "windows": len(subset), "raw_packets": sum(r["raw_packets"] for r in subset), "first_window": min(r["window_start"] for r in subset), "last_window": max(r["window_start"] for r in subset)})
        report = {"window_seconds": 5, "guard_seconds_each_side": GUARD_SECONDS, "selection": "midpoint ranks of occupied interior windows within chronological group splits", "split_boundaries": splits, "summary": summary, "captures": reports}
        (stage / "sampling_report.json").write_text(json.dumps(report, indent=2) + "\n")
        os.rename(stage, output)
    print(json.dumps(summary, indent=2))
    print(f"Output: {output}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path("data/raw/ciciot2023"))
    parser.add_argument("--inventory", type=Path, default=Path("data/processed/ciciot2023/v2_inventory"))
    parser.add_argument("--output", type=Path, default=Path("data/processed/ciciot2023/v2_samples"))
    args = parser.parse_args()
    build(args.root, args.inventory, args.output)


if __name__ == "__main__":
    main()
