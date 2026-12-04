"""Build labeled flow datasets from CICIoT2023 PCAP files."""

import argparse
import csv
import json
import re
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path


CATEGORIES = {
    "benign": ("Benign", 0),
    "attacks/dos_tcp": ("DoS-TCP_Flood", 1),
    "attacks/dos_udp": ("DoS-UDP_Flood", 1),
    "attacks/recon_portscan": ("Recon-PortScan", 1),
}

METADATA_FIELDS = [
    "source_capture",
    "attack_type",
    "label",
]

EXPECTED_COUNTS = {
    "benign": 4,
    "attacks/dos_tcp": 2,
    "attacks/dos_udp": 2,
    "attacks/recon_portscan": 1,
}


def run_command(command):
    result = subprocess.run(
        command,
        text=True,
        capture_output=True,
    )

    if result.stdout:
        print(result.stdout.strip(), flush=True)

    if result.stderr:
        print(result.stderr.strip(), flush=True)

    result.check_returncode()
    return result.stdout


def extract_count(text, name):
    match = re.search(
        rf"{re.escape(name)}:\s*(\d+)",
        text,
    )

    if not match:
        raise ValueError(f"Missing counter: {name}")

    return int(match.group(1))


def discover_files(root):
    captures = []

    for directory, (attack_type, label) in CATEGORIES.items():
        folder = root / directory
        files = sorted(folder.glob("*.pcap"))

        if len(files) != EXPECTED_COUNTS[directory]:
            raise ValueError(
                f"Unexpected file count in {folder}: "
                f"{len(files)}"
            )

        for path in files:
            if path.stat().st_size <= 24:
                raise ValueError(f"Empty PCAP: {path}")

            captures.append((path, attack_type, label))

    return captures


def build_dataset(root, output, packet_limit, window):
    if packet_limit <= 0 or window <= 0:
        raise ValueError("Parameters must be positive")

    captures = discover_files(root)

    if output.exists():
        raise FileExistsError(
            f"Output directory already exists: {output}"
        )

    output.parent.mkdir(parents=True, exist_ok=True)

    report = {
        "dataset": "CICIoT2023",
        "sampling": "first_n_packets_per_capture",
        "packet_limit": packet_limit,
        "max_flows": packet_limit,
        "window_seconds": window,
        "label_scope": "capture_scenario",
        "captures": [],
    }

    class_counts = Counter()
    attack_counts = Counter()

    with tempfile.TemporaryDirectory(
        dir=output.parent
    ) as temporary_directory:

        temporary = Path(temporary_directory)
        staging = temporary / "result"
        staging.mkdir()

        dataset_path = staging / "dataset.csv"

        with dataset_path.open("w", newline="") as destination:
            writer = None

            for index, (path, attack_type, label) in enumerate(
                captures, start=1
            ):
                print(
                    f"\n[{index}/{len(captures)}] {path.name}",
                    flush=True,
                )

                sample = temporary / "sample.pcap"
                packets = temporary / "packets.csv"
                flows = temporary / "flows.csv"

                run_command([
                    "tcpdump",
                    "-r", str(path),
                    "-c", str(packet_limit),
                    "-w", str(sample),
                ])

                reader_output = run_command([
                    sys.executable,
                    "-m", "src.features.packet_reader",
                    str(sample),
                    str(packets),
                ])

                processed = extract_count(
                    reader_output,
                    "Processed packets",
                )

                skipped = extract_count(
                    reader_output,
                    "Skipped packets",
                )

                run_command([
                    sys.executable,
                    "-m", "src.features.flow_aggregator",
                    str(packets),
                    str(flows),
                    "--window", str(window),
                    "--max-flows", str(packet_limit),
                ])

                flow_count = 0
                source_capture = str(path.relative_to(root))

                with flows.open(newline="") as flow_file:
                    reader = csv.DictReader(flow_file)

                    fields = (
                        reader.fieldnames + METADATA_FIELDS
                    )

                    if writer is None:
                        writer = csv.DictWriter(
                            destination,
                            fieldnames=fields,
                        )
                        writer.writeheader()

                    elif writer.fieldnames != fields:
                        raise ValueError("Feature schema mismatch")

                    for row in reader:
                        row.update({
                            "source_capture": source_capture,
                            "attack_type": attack_type,
                            "label": label,
                        })

                        writer.writerow(row)
                        flow_count += 1

                if flow_count == 0:
                    raise ValueError(f"No flows from {path}")

                class_counts[str(label)] += flow_count
                attack_counts[attack_type] += flow_count

                report["captures"].append({
                    "source_capture": source_capture,
                    "attack_type": attack_type,
                    "label": label,
                    "source_size_bytes": path.stat().st_size,
                    "processed_packets": processed,
                    "skipped_packets": skipped,
                    "generated_flows": flow_count,
                })

                sample.unlink()
                packets.unlink()
                flows.unlink()

        report["total_flows"] = sum(class_counts.values())
        report["class_distribution"] = dict(class_counts)
        report["attack_distribution"] = dict(attack_counts)

        report["total_processed_packets"] = sum(
            entry["processed_packets"]
            for entry in report["captures"]
        )

        report["total_skipped_packets"] = sum(
            entry["skipped_packets"]
            for entry in report["captures"]
        )

        with (staging / "report.json").open("w") as report_file:
            json.dump(report, report_file, indent=4)

        staging.rename(output)

    print("\nDataset successfully created.")
    print(json.dumps(report, indent=4))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Build a labeled IoT network flow dataset"
    )

    parser.add_argument(
        "--root",
        type=Path,
        default=Path("data/raw/ciciot2023"),
    )

    parser.add_argument(
        "--output",
        type=Path,
        default=Path("data/processed/ciciot2023/pilot"),
    )

    parser.add_argument(
        "--packets",
        type=int,
        default=50000,
    )

    parser.add_argument(
        "--window",
        type=int,
        default=5,
    )

    args = parser.parse_args()

    build_dataset(
        args.root,
        args.output,
        args.packets,
        args.window,
    )
