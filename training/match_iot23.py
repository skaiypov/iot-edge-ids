"""Inspect packet-to-connection matching in IoT-23."""

import csv
import json
import tempfile

from collections import Counter, defaultdict
from decimal import Decimal
from pathlib import Path

from training.iot23_labels import read_connections
from src.features.packet_reader import extract_packets


ROOT = Path("data/raw/iot23/official_full")
OUTPUT = Path("data/processed/iot23")

TOLERANCE_US = 1


class ConnectionIndex:

    def __init__(self, connections):
        self.groups = defaultdict(list)
        self.positions = {}
        self.active = {}

        for connection in connections:
            if connection.supported:
                self.groups[connection.flow_key].append(
                    connection
                )

        for group in self.groups.values():
            group.sort(key=lambda c: c.start_us)

    def match(self, key, timestamp):
        group = self.groups.get(key)

        if not group:
            return []

        position = self.positions.get(key, 0)
        active = self.active.get(key, [])

        while (
            position < len(group)
            and group[position].start_us
                <= timestamp + TOLERANCE_US
        ):
            active.append(group[position])
            position += 1

        active = [
            connection for connection in active
            if (
                connection.end_us
                if connection.end_us is not None
                else connection.start_us
            ) >= timestamp - TOLERANCE_US
        ]

        self.positions[key] = position
        self.active[key] = active

        return active


def packet_key(row):
    src = (
        row["src_ip"],
        int(row["src_port"]),
    )

    dst = (
        row["dst_ip"],
        int(row["dst_port"]),
    )

    return (
        row["protocol"],
        tuple(sorted((src, dst))),
    )


def inspect_matching(pcap, log):
    connections = list(read_connections(log))
    index = ConnectionIndex(connections)

    counts = Counter()
    labels = Counter()
    point_labels = Counter()
    matched_uids = set()
    previous_timestamp = None

    with tempfile.TemporaryDirectory(
        dir=OUTPUT
    ) as temporary:

        packets = Path(temporary) / "packets.csv"

        extract_packets(pcap, packets)

        with packets.open(newline="") as file:

            for row in csv.DictReader(file):

                timestamp = int(
                    Decimal(row["timestamp"])
                    * 1_000_000
                )

                if (
                    previous_timestamp is not None
                    and timestamp < previous_timestamp
                ):
                    raise ValueError(
                        "Unordered packet timestamps"
                    )

                previous_timestamp = timestamp

                candidates = index.match(
                    packet_key(row),
                    timestamp,
                )

                counts["total"] += 1

                if not candidates:
                    counts["unmatched"] += 1
                    continue

                if len(candidates) > 1:
                    counts["ambiguous"] += 1

                    if len({
                        c.label for c in candidates
                    }) > 1:
                        counts["ambiguous_labels"] += 1

                    continue

                connection = candidates[0]

                if connection.label is None:
                    counts["unknown_label"] += 1
                    continue

                matched_uids.add(connection.uid)

                if connection.duration_us is None:
                    counts["point_match"] += 1
                    point_labels[connection.raw_label] += 1
                else:
                    counts["matched"] += 1
                    labels[connection.raw_label] += 1

    total = counts["total"]

    supported_connections = sum(
        c.supported for c in connections
    )

    uniquely_matched = (
        counts["matched"] + counts["point_match"]
    )

    return {
        "scenario": str(pcap.parent.relative_to(ROOT)),
        "parsed_packets": total,
        "matched_packets": counts["matched"],
        "point_matched_packets": counts["point_match"],
        "unmatched_packets": counts["unmatched"],
        "ambiguous_packets": counts["ambiguous"],
        "ambiguous_label_packets": counts["ambiguous_labels"],
        "unknown_label_packets": counts["unknown_label"],
        "matched_packet_labels": dict(labels),
        "point_match_labels": dict(point_labels),
        "supported_connections": supported_connections,
        "connections_with_unique_matches": len(matched_uids),
        "strict_packet_coverage_percent": (
            round(100 * counts["matched"] / total, 4)
            if total else None
        ),
        "unique_candidate_coverage_percent": (
            round(100 * uniquely_matched / total, 4)
            if total else None
        ),
        "connection_coverage_percent": (
            round(
                100 * len(matched_uids)
                / supported_connections, 4
            )
            if supported_connections else None
        ),
    }


def main():
    OUTPUT.mkdir(parents=True, exist_ok=True)

    results = []

    for log in sorted(ROOT.rglob("conn.log.labeled")):
        scenario = log.parent.parent
        pcaps = list(scenario.glob("*.pcap"))

        if len(pcaps) != 1:
            raise ValueError(
                f"Unexpected PCAP count: {scenario}"
            )

        print(
            f"\nProcessing: {scenario.name}",
            flush=True,
        )

        result = inspect_matching(pcaps[0], log)

        results.append(result)

        print(
            json.dumps(result, indent=2),
            flush=True,
        )

    path = OUTPUT / "matching_report.json"

    path.write_text(
        json.dumps(results, indent=2)
    )

    print("\nMatching report:", path)


if __name__ == "__main__":
    main()
