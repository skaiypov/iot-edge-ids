"""Extract network packet metadata from PCAP files."""

import argparse
import csv
import socket
from pathlib import Path

import dpkt


FIELDS = [
    "timestamp",
    "src_ip",
    "dst_ip",
    "src_port",
    "dst_port",
    "protocol",
    "ip_length",
    "captured_length",
    "tcp_flags",
]


def extract_packets(input_path, output_path):
    processed = 0
    skipped = 0

    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    with open(input_path, "rb") as pcap_file:
        reader = dpkt.pcap.Reader(pcap_file)

        if reader.datalink() != dpkt.pcap.DLT_EN10MB:
            raise ValueError("Unsupported PCAP link type")

        with output_path.open("w", newline="") as csv_file:
            writer = csv.DictWriter(csv_file, fieldnames=FIELDS)
            writer.writeheader()

            for timestamp, buffer in reader:
                try:
                    ethernet = dpkt.ethernet.Ethernet(buffer)
                    ip = ethernet.data

                    if not isinstance(ip, dpkt.ip.IP):
                        skipped += 1
                        continue

                    if ip.offset or ip.mf:
                        skipped += 1
                        continue

                    transport = ip.data

                    if isinstance(transport, dpkt.tcp.TCP):
                        protocol = "TCP"
                        flags = transport.flags

                    elif isinstance(transport, dpkt.udp.UDP):
                        protocol = "UDP"
                        flags = 0

                    else:
                        skipped += 1
                        continue

                    writer.writerow({
                        "timestamp": f"{timestamp:.6f}",
                        "src_ip": socket.inet_ntoa(ip.src),
                        "dst_ip": socket.inet_ntoa(ip.dst),
                        "src_port": transport.sport,
                        "dst_port": transport.dport,
                        "protocol": protocol,
                        "ip_length": ip.len,
                        "captured_length": len(buffer),
                        "tcp_flags": flags,
                    })

                    processed += 1

                except (dpkt.UnpackError, ValueError):
                    skipped += 1

    print(f"Processed packets: {processed}")
    print(f"Skipped packets: {skipped}")
    print(f"Output: {output_path}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Extract packet metadata from PCAP"
    )

    parser.add_argument("input")
    parser.add_argument("output")

    args = parser.parse_args()
    extract_packets(args.input, args.output)
