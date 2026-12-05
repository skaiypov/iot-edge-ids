"""Build split-specific CICIoT2023 feature tables from selected windows.

Labels describe capture scenarios, not verified individual connections.
No endpoint identifiers are written to the feature tables. The manifest
provides window provenance; the aggregate's artificial file boundaries
are not grounds for excluding sampled interior windows.
"""
import argparse
import csv
import json
import os
import shutil
import tempfile
from collections import Counter, defaultdict
from pathlib import Path

from src.features.flow_aggregator import FIELDS
from src.features.flow_aggregator_v2 import FLOW_FEATURES, WINDOW_FEATURES, V2_FIELDS, aggregate
from src.features.packet_reader import extract_packets
from training.plan_v2_windows import CAPTURES, scan_capture
from training.sample_v2_windows import select_windows, SPLIT_COUNTS

BASE_FEATURES = FIELDS[5:]
FEATURES = BASE_FEATURES + FLOW_FEATURES + WINDOW_FEATURES
META = ["source_capture", "capture_group", "window_start", "split", "label"]
GROUP_LABELS = {"benign": 0, "dos_tcp": 1, "dos_udp": 1}


def read_manifest(samples, inventory):
    expected, _ = select_windows(inventory)
    fields = ["capture_group", "source_capture", "window_start", "raw_packets", "split", "sample_pcap"]
    with (samples / "manifest.csv").open(newline="") as f:
        reader = csv.DictReader(f)
        if reader.fieldnames != fields:
            raise ValueError("Unexpected manifest schema")
        rows = list(reader)
    for row in rows:
        row["window_start"] = int(row["window_start"])
        row["raw_packets"] = int(row["raw_packets"])
    def signature(row):
        return tuple(row[field] for field in fields)
    if sorted(map(signature, rows)) != sorted(map(signature, expected)):
        raise ValueError("Manifest differs from deterministic window selection")
    return rows


def build(samples, inventory, output):
    if output.exists():
        raise FileExistsError(output)
    if len(FEATURES) != 29 or len(set(FEATURES)) != 29:
        raise ValueError("Unexpected feature schema")
    rows = read_manifest(samples, inventory)
    groups = defaultdict(list)
    for row in rows:
        groups[row["sample_pcap"]].append(row)
    output.parent.mkdir(parents=True, exist_ok=True)
    summaries = defaultdict(Counter)
    window_reports = []
    with tempfile.TemporaryDirectory(dir=output.parent) as temporary:
        temp = Path(temporary)
        stage = temp / "result"
        stage.mkdir()
        from contextlib import ExitStack
        with ExitStack() as stack:
            writers = {}
            for split in SPLIT_COUNTS:
                f = stack.enter_context((stage / f"{split}.csv").open("w", newline=""))
                writers[split] = csv.DictWriter(f, fieldnames=META + FEATURES)
                writers[split].writeheader()
            for relative, selected in sorted(groups.items()):
                first = selected[0]
                group, split, source = (first[k] for k in ("capture_group", "split", "source_capture"))
                if any((r["capture_group"], r["split"], r["source_capture"]) != (group, split, source) for r in selected):
                    raise ValueError("Mixed provenance in sampled PCAP")
                expected = {r["window_start"]: r["raw_packets"] for r in selected}
                path = samples / relative
                report, counts = scan_capture(path)
                if dict(counts) != expected or report["backward_timestamp_events"]:
                    raise ValueError(f"Sample counts or packet order mismatch: {relative}")
                parsed = Counter()
                flows = Counter()
                with tempfile.TemporaryDirectory(dir=temp) as work:
                    packets = Path(work) / "packets.csv"
                    features = Path(work) / "flows.csv"
                    extract_packets(path, packets)
                    # An all-unsupported sample is reported, rather than fabricated.
                    with packets.open(newline="") as f:
                        reader = csv.reader(f)
                        next(reader)
                        has_packets = next(reader, None) is not None
                    if has_packets:
                        result = aggregate(packets, features, window_seconds=5, max_flows=200_000)
                        with features.open(newline="") as f:
                            reader = csv.DictReader(f)
                            if reader.fieldnames != V2_FIELDS:
                                raise ValueError("Unexpected aggregate schema")
                            for row in reader:
                                start = int(row["window_start"])
                                if start not in expected:
                                    raise ValueError("Unselected window in features")
                                n = int(row["total_packets"])
                                if n <= 0:
                                    raise ValueError("Invalid flow packet count")
                                parsed[start] += n
                                flows[start] += 1
                                writers[split].writerow({
                                    "source_capture": source, "capture_group": group,
                                    "window_start": start, "split": split,
                                    "label": GROUP_LABELS[group],
                                    **{key: row[key] for key in FEATURES},
                                })
                        if sum(parsed.values()) != result["packets"] or sum(flows.values()) != result["flows"] or len(flows) != result["windows"]:
                            raise ValueError("Aggregate count mismatch")
                for start, raw in sorted(expected.items()):
                    if not 0 <= parsed[start] <= raw:
                        raise ValueError("Parsed count exceeds original packet count")
                    r = {"source_capture": source, "capture_group": group, "split": split,
                         "window_start": start, "raw_packets": raw, "parsed_packets": parsed[start],
                         "skipped_packets": raw - parsed[start], "flows": flows[start]}
                    window_reports.append(r)
                    s = summaries[(split, group)]
                    s.update({"windows": 1, "windows_with_flows": int(flows[start] > 0),
                              "raw_packets": raw, "parsed_packets": parsed[start],
                              "skipped_packets": raw - parsed[start], "flows": flows[start]})
                print(json.dumps({"sample": relative, "windows": len(expected), "raw_packets": sum(expected.values()), "parsed_packets": sum(parsed.values()), "flows": sum(flows.values())}), flush=True)
        if len(window_reports) != len(rows):
            raise ValueError("Window report count mismatch")
        for split in SPLIT_COUNTS:
            for group in GROUP_LABELS:
                if not summaries[(split, group)]["flows"]:
                    raise ValueError(f"No supported flows: {split}/{group}")
        with (stage / "window_report.csv").open("w", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=list(window_reports[0]))
            writer.writeheader()
            writer.writerows(window_reports)
        shutil.copyfile(samples / "manifest.csv", stage / "manifest.csv")
        summary = [{"split": split, "capture_group": group, **dict(s)} for (split, group), s in sorted(summaries.items())]
        result = {"dataset": "CICIoT2023", "window_seconds": 5,
                  "label_scope": "capture_scenario", "split_scope": "chronological_occupied_windows_with_guard",
                  "feature_sets": {"A": BASE_FEATURES, "B": BASE_FEATURES + FLOW_FEATURES, "C": FEATURES},
                  "metadata_columns": META, "protocol_encoding": "TCP or UDP; encode at training time",
                  "window_context": "all supported packets in each selected window",
                  "boundary_policy": "retain inventory-selected interior windows; no claim of uninterrupted capture",
                  "summary": summary}
        (stage / "report.json").write_text(json.dumps(result, indent=2) + "\n")
        os.rename(stage, output)
    print(json.dumps(summary, indent=2))
    print(f"Output: {output}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--samples", type=Path, default=Path("data/processed/ciciot2023/v2_samples"))
    parser.add_argument("--inventory", type=Path, default=Path("data/processed/ciciot2023/v2_inventory"))
    parser.add_argument("--output", type=Path, default=Path("data/processed/ciciot2023/v2_dataset"))
    args = parser.parse_args()
    build(args.samples, args.inventory, args.output)


if __name__ == "__main__":
    main()
