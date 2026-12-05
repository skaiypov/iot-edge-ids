"""Aggregate ordered packet metadata with flow and window statistics.

A diagnostic core for V2. Input must be ordered and represent a continuous
capture segment. The first and last occupied windows may be partial. This
module does not assign labels, sample windows or perform live monitoring.
"""

import argparse
import csv
import math
import os
import tempfile
from decimal import Decimal
from pathlib import Path

from src.features.flow_aggregator import FIELDS, Flow


FLOW_FEATURES = [
    "flow_packets_per_window_second",
    "flow_bytes_per_window_second",
    "mean_interarrival_ms",
    "packet_size_std",
    "forward_packet_ratio",
    "syn_ratio",
    "ack_ratio",
    "rst_ratio",
]

WINDOW_FEATURES = [
    "window_packets_per_second",
    "window_bytes_per_second",
    "window_active_flows",
    "window_single_packet_flow_ratio",
    "window_syn_ratio",
    "window_udp_ratio",
]

V2_FIELDS = FIELDS + FLOW_FEATURES + WINDOW_FEATURES + ["boundary_window"]


class ExtendedFlow(Flow):
    def __init__(self, *args):
        super().__init__(*args)
        self.size_squared_sum = 0

    def update(self, src, timestamp, size, flags):
        super().update(src, timestamp, size, flags)
        self.size_squared_sum += size * size

    def extended_row(self, seconds):
        row = self.to_row()
        n = row["total_packets"]
        size_sum = row["total_bytes"]
        variance = max(0.0, self.size_squared_sum / n - (size_sum / n) ** 2)
        row.update({
            "flow_packets_per_window_second": n / seconds,
            "flow_bytes_per_window_second": size_sum / seconds,
            "mean_interarrival_ms": (self.end - self.start) / (1000 * (n - 1)) if n > 1 else 0.0,
            "packet_size_std": math.sqrt(variance),
            "forward_packet_ratio": self.forward_packets / n,
            "syn_ratio": self.syn_count / n,
            "ack_ratio": self.ack_count / n,
            "rst_ratio": self.rst_count / n,
        })
        return row


def aggregate(input_path, output_path, window_seconds=5, max_flows=200_000):
    if window_seconds <= 0 or max_flows <= 0:
        raise ValueError("Window and flow limit must be positive")

    input_path = Path(input_path)
    output_path = Path(output_path)
    if input_path.resolve() == output_path.resolve():
        raise ValueError("Input and output must be different files")
    if output_path.exists():
        raise FileExistsError(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    window_us = window_seconds * 1_000_000
    flows = {}
    current = None
    first_window = None
    previous = None
    total_packets = total_flows = total_windows = 0

    def flush(writer, boundary):
        nonlocal total_flows, total_windows
        if not flows:
            return
        n = sum(f.forward_packets + f.backward_packets for f in flows.values())
        size = sum(f.forward_bytes + f.backward_bytes for f in flows.values())
        context = {
            "window_packets_per_second": n / window_seconds,
            "window_bytes_per_second": size / window_seconds,
            "window_active_flows": len(flows),
            "window_single_packet_flow_ratio": sum(f.forward_packets + f.backward_packets == 1 for f in flows.values()) / len(flows),
            "window_syn_ratio": sum(f.syn_count for f in flows.values()) / n,
            "window_udp_ratio": sum(f.forward_packets + f.backward_packets for f in flows.values() if f.protocol == "UDP") / n,
        }
        for flow in flows.values():
            row = flow.extended_row(window_seconds)
            row.update(context)
            row["boundary_window"] = int(boundary)
            writer.writerow(row)
        total_flows += len(flows)
        total_windows += 1
        flows.clear()

    # A failed run must not leave a partial result at the final path.
    with tempfile.TemporaryDirectory(dir=output_path.parent) as temporary:
        staging = Path(temporary) / "flows.csv"
        with input_path.open(newline="") as source, staging.open("w", newline="") as target:
            reader = csv.DictReader(source)
            writer = csv.DictWriter(target, fieldnames=V2_FIELDS)
            writer.writeheader()
            for row in reader:
                timestamp = int(Decimal(row["timestamp"]) * 1_000_000)
                if previous is not None and timestamp < previous:
                    raise ValueError("Packet timestamps are not ordered")
                previous = timestamp
                window = timestamp // window_us * window_seconds
                if current != window:
                    flush(writer, current == first_window)
                    current = window
                    if first_window is None:
                        first_window = window
                src = (row["src_ip"], int(row["src_port"]))
                dst = (row["dst_ip"], int(row["dst_port"]))
                protocol = row["protocol"]
                size = int(row["ip_length"])
                flags = int(row["tcp_flags"])
                if protocol not in ("TCP", "UDP") or size <= 0:
                    raise ValueError("Invalid packet metadata")
                key = (protocol, tuple(sorted((src, dst))))
                if key not in flows:
                    if len(flows) >= max_flows:
                        raise RuntimeError(f"Flow limit exceeded in window {window}")
                    flows[key] = ExtendedFlow(src, dst, protocol, timestamp, window)
                flows[key].update(src, timestamp, size, flags)
                total_packets += 1
            flush(writer, True)
        if not total_packets:
            raise ValueError("No supported packets in input")
        os.replace(staging, output_path)
    return {"packets": total_packets, "flows": total_flows, "windows": total_windows}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input")
    parser.add_argument("output")
    parser.add_argument("--window", type=int, default=5)
    parser.add_argument("--max-flows", type=int, default=200_000)
    args = parser.parse_args()
    result = aggregate(args.input, args.output, args.window, args.max_flows)
    for key, value in result.items():
        print(f"{key}: {value}")
    print(f"Output: {args.output}")


if __name__ == "__main__":
    main()
