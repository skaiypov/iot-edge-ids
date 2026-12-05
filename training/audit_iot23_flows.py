"""Audit label coverage for five-second bidirectional IoT-23 flows."""

import csv
import json
import tempfile
from collections import Counter
from decimal import Decimal
from pathlib import Path

from src.features.packet_reader import extract_packets
from training.iot23_labels import read_connections
from training.match_iot23 import ConnectionIndex, packet_key

ROOT = Path('data/raw/iot23/official_full')
OUTPUT = Path('data/processed/iot23')
WINDOW_US = 5_000_000


def single_packet_points(log, connections):
    """Check missing-duration records against Zeek packet counts."""
    missing = {c.uid for c in connections
               if c.supported and c.duration_us is None}
    checked = set()
    verified = set()
    for line in log.read_text(encoding='utf-8').splitlines():
        if not line.strip() or line.startswith('#'):
            continue
        fields = line.split('\t', 20)
        uid = fields[1]
        if uid not in missing:
            continue
        if uid in checked:
            raise ValueError(f'Duplicate point UID: {uid}')
        checked.add(uid)
        try:
            orig, resp = int(fields[16]), int(fields[18])
        except ValueError:
            continue
        if orig >= 0 and resp >= 0 and orig + resp == 1:
            verified.add(uid)
    if checked != missing:
        raise ValueError('Missing duration records not found in log')
    return missing, verified


def packet_status(candidates, verified):
    if not candidates:
        return 'unmatched'
    if len(candidates) != 1:
        return 'ambiguous'
    c = candidates[0]
    if c.label not in (0, 1):
        return 'unknown_label'
    label = 'benign' if c.label == 0 else 'malicious'
    if c.duration_us is None:
        if c.uid not in verified:
            return 'unverified_point'
        return 'point_' + label
    return 'interval_' + label


def flush_window(flows, summary):
    for counts in flows.values():
        summary['total_flows'] += 1
        benign = counts['interval_benign'] + counts['point_benign']
        malicious = counts['interval_malicious'] + counts['point_malicious']
        unresolved = sum(counts.values()) - benign - malicious
        points = counts['point_benign'] + counts['point_malicious']
        if unresolved:
            summary['flows_with_unresolved_packets'] += 1
        if benign and malicious:
            summary['mixed_flows'] += 1
        elif unresolved:
            summary['incomplete_flows'] += 1
        else:
            label = 'benign' if benign else 'malicious'
            summary['clean_' + label] += 1
            if points:
                summary['clean_with_points_' + label] += 1
            else:
                summary['interval_only_' + label] += 1
    flows.clear()


def audit(pcap, log):
    connections = list(read_connections(log))
    missing, verified = single_packet_points(log, connections)
    index = ConnectionIndex(connections)
    packet_counts = Counter()
    flow_counts = Counter()
    flows = {}
    previous = None
    current_window = None
    with tempfile.TemporaryDirectory(dir=OUTPUT) as temp:
        path = Path(temp) / 'packets.csv'
        extract_packets(pcap, path)
        with path.open(newline='') as file:
            for row in csv.DictReader(file):
                ts = int(Decimal(row['timestamp']) * 1_000_000)
                if previous is not None and ts < previous:
                    raise ValueError('Unordered packet timestamps')
                previous = ts
                window = ts // WINDOW_US
                if window != current_window:
                    flush_window(flows, flow_counts)
                    current_window = window
                key = packet_key(row)
                status = packet_status(index.match(key, ts), verified)
                packet_counts[status] += 1
                if key not in flows:
                    flows[key] = Counter()
                flows[key][status] += 1
        flush_window(flows, flow_counts)

    total = flow_counts['total_flows']
    clean = flow_counts['clean_benign'] + flow_counts['clean_malicious']
    strict = (flow_counts['interval_only_benign']
              + flow_counts['interval_only_malicious'])
    if total != clean + flow_counts['mixed_flows'] + flow_counts['incomplete_flows']:
        raise ValueError('Flow accounting mismatch')
    return {
        'scenario': str(pcap.parent.relative_to(ROOT)),
        'supported_missing_duration': len(missing),
        'verified_single_packet_connections': len(verified),
        'unverified_missing_duration': len(missing - verified),
        'parsed_packets': sum(packet_counts.values()),
        'packet_status': dict(sorted(packet_counts.items())),
        'total_flows': total,
        'interval_only_benign': flow_counts['interval_only_benign'],
        'interval_only_malicious': flow_counts['interval_only_malicious'],
        'clean_benign': flow_counts['clean_benign'],
        'clean_malicious': flow_counts['clean_malicious'],
        'clean_with_points_benign': flow_counts['clean_with_points_benign'],
        'clean_with_points_malicious': flow_counts['clean_with_points_malicious'],
        'mixed_flows': flow_counts['mixed_flows'],
        'incomplete_flows': flow_counts['incomplete_flows'],
        'flows_with_unresolved_packets': flow_counts['flows_with_unresolved_packets'],
        'strict_flow_coverage_percent': round(100 * strict / total, 4) if total else None,
        'clean_flow_coverage_percent': round(100 * clean / total, 4) if total else None,
    }


def main():
    OUTPUT.mkdir(parents=True, exist_ok=True)
    logs = sorted(ROOT.rglob('conn.log.labeled'))
    if len(logs) != 6:
        raise ValueError(f'Expected six logs, found {len(logs)}')
    results = []
    for log in logs:
        pcaps = list(log.parent.parent.glob('*.pcap'))
        if len(pcaps) != 1:
            raise ValueError(f'Unexpected PCAP count: {log}')
        result = audit(pcaps[0], log)
        results.append(result)
        print(json.dumps(result, indent=2), flush=True)
    path = OUTPUT / 'flow_label_audit.json'
    temporary = path.with_suffix('.tmp')
    temporary.write_text(json.dumps(results, indent=2) + '\n', encoding='utf-8')
    temporary.replace(path)
    print('Report:', path)


if __name__ == '__main__':
    main()
