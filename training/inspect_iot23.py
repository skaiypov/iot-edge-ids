"""Inspect IoT-23 captures and connection labels."""

import json

from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import dpkt

from training.iot23_labels import read_connections


ROOT = Path("data/raw/iot23/official_full")


def utc_time(timestamp_us):
    return datetime.fromtimestamp(
        timestamp_us / 1_000_000,
        timezone.utc,
    ).isoformat()


def inspect_pcap(path):
    first = None
    last = None
    previous = None

    packets = 0
    out_of_order = 0

    with path.open("rb") as file:
        reader = dpkt.pcap.Reader(file)

        if reader.datalink() != dpkt.pcap.DLT_EN10MB:
            raise ValueError("Unsupported link type")

        for timestamp, packet in reader:
            ts = round(float(timestamp) * 1_000_000)

            first = ts if first is None else min(first, ts)
            last = ts if last is None else max(last, ts)

            if previous is not None and ts < previous:
                out_of_order += 1

            previous = ts
            packets += 1

    if not packets:
        raise ValueError("Empty PCAP")

    return first, last, packets, out_of_order


def inspect_scenario(pcap, log):
    first, last, packets, out_of_order = inspect_pcap(pcap)

    labels = Counter()
    protocols = Counter()
    detailed_labels = Counter()
    supported_labels = Counter()

    total = 0
    supported = 0
    missing_duration = 0
    unknown_labels = 0

    first_connection = None
    last_connection = None

    starts_inside_pcap = 0
    starts_before_pcap = 0
    starts_after_pcap = 0

    for connection in read_connections(log):
        total += 1

        labels[connection.raw_label] += 1
        protocols[connection.protocol] += 1

        detailed_labels[connection.detailed_label] += 1

        if connection.label is None:
            unknown_labels += 1

        if not connection.supported:
            continue

        supported += 1
        supported_labels[connection.raw_label] += 1

        if connection.duration_us is None:
            missing_duration += 1

        ts = connection.start_us

        first_connection = (
            ts if first_connection is None
            else min(first_connection, ts)
        )

        last_connection = (
            ts if last_connection is None
            else max(last_connection, ts)
        )

        if first <= ts <= last:
            starts_inside_pcap += 1

        elif ts < first:
            starts_before_pcap += 1

        else:
            starts_after_pcap += 1

    if total == 0:
        raise ValueError("Empty connection log")

    return {
        "scenario": str(pcap.parent.relative_to(ROOT)),
        "pcap": pcap.name,
        "pcap_packets": packets,
        "pcap_first_utc": utc_time(first),
        "pcap_last_utc": utc_time(last),
        "pcap_duration_seconds": (last - first) / 1_000_000,
        "out_of_order_packets": out_of_order,
        "total_connections": total,
        "label_distribution": dict(labels),
        "protocol_distribution": dict(protocols),
        "detailed_labels": dict(detailed_labels),
        "unknown_labels": unknown_labels,
        "supported_connections": supported,
        "supported_label_distribution": dict(supported_labels),
        "supported_missing_duration": missing_duration,
        "supported_first_utc": (
            utc_time(first_connection)
            if first_connection is not None else None
        ),
        "supported_last_utc": (
            utc_time(last_connection)
            if last_connection is not None else None
        ),
        "supported_starts_inside_pcap": starts_inside_pcap,
        "supported_starts_before_pcap": starts_before_pcap,
        "supported_starts_after_pcap": starts_after_pcap,
        "temporal_coverage_percent": (
            round(100 * starts_inside_pcap / supported, 4)
            if supported else None
        ),
    }


def main():
    logs = sorted(ROOT.rglob("conn.log.labeled"))

    if len(logs) != 6:
        raise ValueError(f"Expected 6 logs, found {len(logs)}")

    for log in logs:
        scenario = log.parent.parent
        pcaps = list(scenario.glob("*.pcap"))

        if len(pcaps) != 1:
            raise ValueError(f"Unexpected PCAP count: {scenario}")

        print(f"\nInspecting: {scenario.name}", flush=True)

        result = inspect_scenario(pcaps[0], log)

        print(json.dumps(result, indent=2), flush=True)


if __name__ == "__main__":
    main()
