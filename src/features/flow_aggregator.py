"""Aggregate packet metadata into bidirectional network flows."""

import argparse
import csv
from decimal import Decimal
from pathlib import Path


FIELDS = [
    "window_start",
    "src_ip",
    "dst_ip",
    "src_port",
    "dst_port",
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


class Flow:
    """Maintain statistics for a bidirectional network flow."""

    def __init__(self, src, dst, protocol, timestamp, window):
        self.src = src
        self.dst = dst
        self.protocol = protocol
        self.window = window

        self.start = timestamp
        self.end = timestamp

        self.forward_packets = 0
        self.backward_packets = 0

        self.forward_bytes = 0
        self.backward_bytes = 0

        self.min_size = None
        self.max_size = 0

        self.syn_count = 0
        self.ack_count = 0
        self.fin_count = 0
        self.rst_count = 0

    def update(self, src, timestamp, size, flags):
        self.end = timestamp

        if src == self.src:
            self.forward_packets += 1
            self.forward_bytes += size
        else:
            self.backward_packets += 1
            self.backward_bytes += size

        if self.min_size is None or size < self.min_size:
            self.min_size = size

        self.max_size = max(self.max_size, size)

        self.syn_count += int(bool(flags & 0x02))
        self.ack_count += int(bool(flags & 0x10))
        self.fin_count += int(bool(flags & 0x01))
        self.rst_count += int(bool(flags & 0x04))

    def to_row(self):
        total_packets = (
            self.forward_packets + self.backward_packets
        )

        total_bytes = (
            self.forward_bytes + self.backward_bytes
        )

        return {
            "window_start": self.window,
            "src_ip": self.src[0],
            "dst_ip": self.dst[0],
            "src_port": self.src[1],
            "dst_port": self.dst[1],
            "protocol": self.protocol,
            "duration_ms": round(
                (self.end - self.start) / 1000, 3
            ),
            "total_packets": total_packets,
            "forward_packets": self.forward_packets,
            "backward_packets": self.backward_packets,
            "total_bytes": total_bytes,
            "forward_bytes": self.forward_bytes,
            "backward_bytes": self.backward_bytes,
            "mean_packet_size": round(
                total_bytes / total_packets, 4
            ),
            "min_packet_size": self.min_size,
            "max_packet_size": self.max_size,
            "syn_count": self.syn_count,
            "ack_count": self.ack_count,
            "fin_count": self.fin_count,
            "rst_count": self.rst_count,
        }


def aggregate_flows(
    input_path,
    output_path,
    window_seconds=5,
    max_flows=4096,
):
    """Aggregate chronologically ordered packet records."""

    if window_seconds <= 0 or max_flows <= 0:
        raise ValueError("Window and flow limit must be positive")

    flows = {}
    current_window = None
    previous_timestamp = None
    total_packets = 0
    total_flows = 0

    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    window_us = window_seconds * 1_000_000

    with open(input_path, newline="") as input_file:
        reader = csv.DictReader(input_file)

        with output_path.open("w", newline="") as output_file:
            writer = csv.DictWriter(
                output_file, fieldnames=FIELDS
            )
            writer.writeheader()

            for row in reader:
                timestamp = int(
                    Decimal(row["timestamp"]) * 1_000_000
                )

                if (
                    previous_timestamp is not None
                    and timestamp < previous_timestamp
                ):
                    raise ValueError(
                        "Packet timestamps are not ordered"
                    )

                previous_timestamp = timestamp

                window = (
                    timestamp // window_us
                ) * window_seconds

                if current_window != window:
                    for flow in flows.values():
                        writer.writerow(flow.to_row())
                        total_flows += 1

                    flows.clear()
                    current_window = window

                src = (
                    row["src_ip"],
                    int(row["src_port"]),
                )

                dst = (
                    row["dst_ip"],
                    int(row["dst_port"]),
                )

                protocol = row["protocol"]

                endpoints = tuple(sorted((src, dst)))
                key = (protocol, endpoints)

                if key not in flows:
                    if len(flows) >= max_flows:
                        raise RuntimeError(
                            "Active flow limit exceeded"
                        )

                    flows[key] = Flow(
                        src,
                        dst,
                        protocol,
                        timestamp,
                        window,
                    )

                flows[key].update(
                    src,
                    timestamp,
                    int(row["ip_length"]),
                    int(row["tcp_flags"]),
                )

                total_packets += 1

            for flow in flows.values():
                writer.writerow(flow.to_row())
                total_flows += 1

    print(f"Processed packets: {total_packets}")
    print(f"Generated flows: {total_flows}")
    print(f"Window duration: {window_seconds} s")
    print(f"Output: {output_path}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Aggregate packets into network flows"
    )

    parser.add_argument("input")
    parser.add_argument("output")
    parser.add_argument(
        "--window", type=int, default=5
    )
    parser.add_argument(
        "--max-flows", type=int, default=4096
    )

    args = parser.parse_args()

    aggregate_flows(
        args.input,
        args.output,
        args.window,
        args.max_flows,
    )
