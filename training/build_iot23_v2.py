"""Build external IoT-23 V2 features using audited connection labels.

All supported packets contribute to aggregation, before label filtering.
No model is loaded or trained. Endpoint identifiers are not exported.
"""
import argparse
import csv
import json
import os
import tempfile
from collections import Counter
from decimal import Decimal
from itertools import groupby, zip_longest
from pathlib import Path

from src.features.packet_reader import extract_packets
from src.features.flow_aggregator_v2 import aggregate, V2_FIELDS
from training.build_dataset_v2 import FEATURES
from training.plan_v2_windows import scan_capture
from training.iot23_labels import read_connections
from training.match_iot23 import ConnectionIndex, packet_key
from training.audit_iot23_flows import single_packet_points, packet_status, flush_window

META = ["source_capture", "scenario", "window_start", "boundary_window",
        "label_evidence", "label"]
BENIGN = ("interval_benign", "point_benign")
MALICIOUS = ("interval_malicious", "point_malicious")
WINDOW_US = 5_000_000
KNOWN_TAIL = "CTU-Honeypot-Capture-5-1/2018-09-21-capture.pcap"


def copy_complete_prefix(source, target, size):
    """Copy only verified complete PCAP records; never edit the source."""
    with source.open("rb") as src, target.open("xb") as dst:
        remaining = size
        while remaining:
            block = src.read(min(remaining, 1024 * 1024))
            if not block:
                raise ValueError("PCAP changed during prefix copy")
            dst.write(block)
            remaining -= len(block)



def packet_windows(path, index, verified, packet_counts):
    def window(row):
        return int(Decimal(row["timestamp"]) * 1_000_000) // WINDOW_US * 5
    with path.open(newline="") as f:
        for start, rows in groupby(csv.DictReader(f), window):
            evidence = {}
            for row in rows:
                ts = int(Decimal(row["timestamp"]) * 1_000_000)
                key = packet_key(row)
                status = packet_status(index.match(key, ts), verified)
                evidence.setdefault(key, Counter())[status] += 1
                packet_counts[status] += 1
            yield start, evidence


def feature_windows(path):
    with path.open(newline="") as f:
        reader = csv.DictReader(f)
        if reader.fieldnames != V2_FIELDS:
            raise ValueError("Unexpected V2 schema")
        yield from groupby(reader, lambda row: int(row["window_start"]))


def build_capture(root, pcap, log, expected, writer, temp):
    scenario = str(pcap.parent.relative_to(root))
    relative = pcap.relative_to(root).as_posix()
    raw, raw_windows = scan_capture(pcap, allow_truncated_tail=(relative == KNOWN_TAIL))
    tail = raw.get("truncated_tail")
    if tail is not None and tail["record_number"] != 398313:
        raise ValueError(f"Unexpected truncated record: {relative}: {tail}")
    if raw["backward_timestamp_events"]:
        raise ValueError(f"Unordered raw packets: {scenario}")
    connections = list(read_connections(log))
    missing, verified = single_packet_points(log, connections)
    index = ConnectionIndex(connections)
    packet_counts, audit_counts, retained = Counter(), Counter(), Counter()
    with tempfile.TemporaryDirectory(dir=temp) as work:
        packets = Path(work) / "packets.csv"
        flows = Path(work) / "flows.csv"
        input_pcap = pcap
        if tail is not None:
            input_pcap = Path(work) / "complete_prefix.pcap"
            copy_complete_prefix(pcap, input_pcap, tail["record_offset"])
            print(json.dumps({"scenario": scenario, "discarded_truncated_tail": tail}), flush=True)
        extract_packets(input_pcap, packets)
        result = aggregate(packets, flows, window_seconds=5, max_flows=200_000)
        boundary = {min(raw_windows), max(raw_windows)}
        if tail is not None:
            boundary.add(tail["timestamp_us"] // WINDOW_US * 5)
        for p, a in zip_longest(packet_windows(packets, index, verified, packet_counts),
                                feature_windows(flows)):
            if p is None or a is None or p[0] != a[0]:
                raise ValueError(f"Window join mismatch: {scenario}")
            start, evidence = p
            n_flows = len(evidence)
            seen = set()
            n_packets = 0
            for row in a[1]:
                key = packet_key(row)
                if key not in evidence or key in seen:
                    raise ValueError(f"Flow key mismatch: {scenario}/{start}")
                seen.add(key)
                counts = evidence[key]
                n = sum(counts.values())
                if n != int(row["total_packets"]):
                    raise ValueError("Flow packet count mismatch")
                n_packets += n
                benign = sum(counts[s] for s in BENIGN)
                malicious = sum(counts[s] for s in MALICIOUS)
                # Reject all unresolved or mixed labels; do not alter features.
                if benign + malicious != n or (benign and malicious):
                    continue
                label = int(bool(malicious))
                point = bool(counts["point_benign"] + counts["point_malicious"])
                edge = int(start in boundary or int(row["boundary_window"]))
                writer.writerow({
                    "source_capture": str(pcap.relative_to(root)),
                    "scenario": scenario, "window_start": start,
                    "boundary_window": edge,
                    "label_evidence": "verified_point_included" if point else "interval_only",
                    "label": label, **{name: row[name] for name in FEATURES},
                })
                retained[f"label_{label}"] += 1
                if not edge:
                    retained[f"interior_label_{label}"] += 1
                    if not point:
                        retained[f"interior_interval_label_{label}"] += 1
            if len(seen) != n_flows or n_packets > raw_windows[start]:
                raise ValueError("Window accounting mismatch")
            # Reuse original audited accounting (clears evidence).
            flush_window(evidence, audit_counts)

    actual = {
        "supported_missing_duration": len(missing),
        "verified_single_packet_connections": len(verified),
        "unverified_missing_duration": len(missing - verified),
        "parsed_packets": sum(packet_counts.values()),
        "packet_status": dict(sorted(packet_counts.items())),
        **{name: audit_counts[name] for name in (
            "total_flows", "interval_only_benign", "interval_only_malicious",
            "clean_benign", "clean_malicious", "clean_with_points_benign",
            "clean_with_points_malicious", "mixed_flows", "incomplete_flows",
            "flows_with_unresolved_packets")},
    }
    for name, value in actual.items():
        if expected[name] != value:
            raise ValueError(f"Previous audit mismatch: {scenario}/{name}: "
                             f"{value} != {expected[name]}. "
                             "Do not bypass this check; reconcile the audit first.")
    if (result["packets"] != actual["parsed_packets"]
            or result["flows"] != actual["total_flows"]
            or retained["label_0"] != actual["clean_benign"]
            or retained["label_1"] != actual["clean_malicious"]):
        raise ValueError("Final aggregate accounting mismatch")
    return {"scenario": scenario, "raw_packets": raw["raw_packets"],
            "skipped_packets": raw["raw_packets"] - result["packets"],
            "aggregate_windows": result["windows"],
            "truncated_tail": tail,
            "discarded_truncated_records": int(tail is not None),
            **actual, **{key: retained[key] for key in (
                "label_0", "label_1", "interior_label_0", "interior_label_1",
                "interior_interval_label_0", "interior_interval_label_1")}}


def build(root, audit_path, output):
    if output.exists():
        raise FileExistsError(output)
    if len(FEATURES) != 29 or len(set(FEATURES)) != 29:
        raise ValueError("Unexpected feature list")
    old = json.loads(audit_path.read_text())
    expected = {r["scenario"]: r for r in old}
    logs = sorted(root.rglob("conn.log.labeled"))
    if len(logs) != 6 or len(old) != 6 or len(expected) != 6:
        raise ValueError("Expected exactly six audited scenarios")
    output.parent.mkdir(parents=True, exist_ok=True)
    reports = []
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        stage = Path(tmp) / "result"
        stage.mkdir()
        with (stage / "external.csv").open("w", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=META + FEATURES)
            writer.writeheader()
            for log in logs:
                pcaps = list(log.parent.parent.glob("*.pcap"))
                if len(pcaps) != 1:
                    raise ValueError(f"Unexpected PCAP count: {log}")
                scenario = str(pcaps[0].parent.relative_to(root))
                r = build_capture(root, pcaps[0], log, expected[scenario],
                                  writer, Path(tmp))
                reports.append(r)
                print(json.dumps(r), flush=True)
        if {r["scenario"] for r in reports} != set(expected):
            raise ValueError("Scenario set mismatch")
        totals = {k: sum(r[k] for r in reports) for k in (
            "raw_packets", "parsed_packets", "skipped_packets", "discarded_truncated_records", "total_flows",
            "mixed_flows", "incomplete_flows", "label_0", "label_1",
            "interior_label_0", "interior_label_1",
            "interior_interval_label_0", "interior_interval_label_1")}
        if not totals["interior_label_0"] or not totals["interior_label_1"]:
            raise ValueError("Primary external subset lacks one class")
        report = {
            "dataset": "IoT-23 (six selected scenarios)", "window_seconds": 5,
            "features": FEATURES, "metadata_columns": META,
            "label_scope": "unanimous verified packet-to-connection label evidence",
            "boundary_policy": "retain all clean flows; flag first/last raw or parsed occupied window",
            "primary_evaluation": "boundary_window == 0; both verified point and interval evidence",
            "sensitivity_evaluation": "all clean flows; interior interval-only subset",
            "context": "all supported observed packets from complete PCAP records, including excluded flows",
            "raw_packet_count_policy": "complete PCAP records only; discarded incomplete records reported separately",
            "truncated_tail_policy": "only known final Echo record 398313 may be discarded; strict elsewhere; previous audit must match",
            "scenarios": reports, "totals": totals,
        }
        (stage / "report.json").write_text(json.dumps(report, indent=2) + "\n")
        os.rename(stage, output)
    print("Previous label audit: PASS (6 scenarios)")
    print(json.dumps(totals, indent=2))
    print(f"Output: {output}")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--root", type=Path, default=Path("data/raw/iot23/official_full"))
    p.add_argument("--audit", type=Path, default=Path("data/processed/iot23/flow_label_audit.json"))
    p.add_argument("--output", type=Path, default=Path("data/processed/iot23/v2_dataset"))
    a = p.parse_args()
    build(a.root, a.audit, a.output)


if __name__ == "__main__":
    main()
