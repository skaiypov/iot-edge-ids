"""Sample development-only IoT-23 windows and retain overlapping Zeek records.

No labels are used in window selection. No model is loaded. Original data stays intact.
"""
import argparse
import bisect
import json
import os
import tempfile
from decimal import Decimal
from pathlib import Path

from training.plan_v2_windows import scan_capture
from training.sample_v2_windows import extract_capture
from training.build_iot23_v2 import copy_complete_prefix

LIMITS = {1: 4096, 8: None, 21: None, 33: 128, 42: None}
ROLES = {1: 'train', 8: 'train', 21: 'validation', 33: 'train', 42: 'validation'}
US = 1_000_000
# Conservative padding for the original matcher's +/- 1 us tolerance.
PAD = 5
MAX_LABEL_RECORDS = 1_000_000


def select_windows(counts, limit, tail=None):
    candidates = sorted(counts)[1:-1]
    if tail is not None:
        edge = tail['timestamp_us'] // (5 * US) * 5
        candidates = [w for w in candidates if w != edge]
    if not candidates:
        raise ValueError('No interior occupied windows')
    if limit is None or len(candidates) <= limit:
        return candidates
    return [candidates[(2*i+1)*len(candidates)//(2*limit)] for i in range(limit)]


def filter_labels(source, target, windows):
    """Keep all potentially matching records, including long connections.

    The original record is retained unchanged. No assumption of log time ordering.
    Padding only affects the candidate filter, not the later exact label matching.
    """
    starts = [w * US for w in windows]
    total = retained = 0
    with source.open(encoding='utf-8') as src, target.open('x', encoding='utf-8') as dst:
        for line in src:
            if line.startswith('#') or not line.strip():
                dst.write(line)
                continue
            fields = line.rstrip('\n').split('\t', 20)
            if len(fields) != 21 or len(fields[-1].split(maxsplit=2)) != 3:
                raise ValueError(f'Malformed Zeek record {total+1}: {source}')
            total += 1
            start = int(Decimal(fields[0]) * US)
            # Skip starts after the last selected window, but never skip an
            # earlier connection solely because its start is outside a window.
            if start > starts[-1] + 5*US + PAD:
                continue
            duration = 0 if fields[8] == '-' else int(Decimal(fields[8]) * US)
            if duration < 0:
                raise ValueError(f'Negative duration in {source}: {total}')
            end = start + duration
            i = bisect.bisect_right(starts, end + PAD) - 1
            if i >= 0 and starts[i] + 5*US + PAD >= start:
                retained += 1
                if retained > MAX_LABEL_RECORDS:
                    raise RuntimeError(f'Candidate label limit exceeded: {source}')
                dst.write(line)
    return {'original_connection_records': total, 'candidate_connection_records': retained}


def build(root, manifest, output):
    if output.exists():
        raise FileExistsError(output)
    spec = json.loads(manifest.read_text())
    rows = [r for r in spec['scenarios'] if r['role'] in ('train', 'validation') and not r['previously_seen']]
    selected = {int(r['scenario'].split('-')[-2]): r for r in rows}
    if len(rows) != 5 or set(selected) != set(LIMITS):
        raise ValueError('Unexpected development scenario set')
    for n, r in selected.items():
        if r['role'] != ROLES[n] or r['scenario'] != f'CTU-IoT-Malware-Capture-{n}-1':
            raise ValueError('Unexpected development split')
        for key in ('pcap', 'labels'):
            path = Path(r[key])
            if path.is_absolute() or '..' in path.parts or not (root / path).is_file():
                raise ValueError(f'Invalid input: {path}')
    output.parent.mkdir(parents=True, exist_ok=True)
    reports = []
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        temp = Path(tmp)
        stage = temp / 'result'
        stage.mkdir()
        for n, r in sorted(selected.items()):
            pcap, log = root / r['pcap'], root / r['labels']
            print(f"Scanning {r['scenario']} ({r['role']})", flush=True)
            raw, counts = scan_capture(pcap, allow_truncated_tail=n == 42)
            tail = raw.get('truncated_tail')
            if n == 42:
                expected = {'record_number': 24485, 'record_offset': 2908099,
                            'expected_captured_bytes': 91, 'available_captured_bytes': 45,
                            'timestamp_us': 1547157358547251}
                if tail != expected:
                    raise ValueError(f'Unexpected Trojan tail: {tail}')
            if raw['backward_timestamp_events']:
                raise ValueError(f'Unexpected timestamp disorder: {pcap}')
            windows = select_windows(counts, LIMITS[n], tail)
            target_pcap = str(Path('samples') / r['pcap'])
            target_log = stage / 'samples' / r['labels']
            target_log.parent.mkdir(parents=True, exist_ok=True)
            targets = [{'window_start': w, 'raw_packets': counts[w], 'sample_pcap': target_pcap} for w in windows]
            input_pcap = pcap
            if tail:
                input_pcap = temp / 'complete_prefix.pcap'
                copy_complete_prefix(pcap, input_pcap, tail['record_offset'])
            print(f"Extracting {len(windows)} windows", flush=True)
            extracted = extract_capture(input_pcap, targets, stage)
            if tail:
                input_pcap.unlink()
            if extracted['scanned_packets'] != raw['raw_packets']:
                raise ValueError('PCAP count changed')
            print('Filtering overlapping Zeek records', flush=True)
            labels = filter_labels(log, target_log, windows)
            if not labels['candidate_connection_records']:
                raise ValueError('No candidate labels')
            report = {'scenario': r['scenario'], 'role': r['role'],
                      'pcap': target_pcap, 'labels': str(target_log.relative_to(stage)),
                      'source_pcap': r['pcap'], 'source_labels': r['labels'],
                      'source_inventory': raw, 'window_limit': LIMITS[n],
                      **extracted, **labels}
            (stage / (r['scenario'] + '_windows.json')).write_text(json.dumps(targets, indent=2)+'\n')
            reports.append(report)
            print(json.dumps(report), flush=True)
        (stage / 'report.json').write_text(json.dumps({'window_seconds': 5, 'scenarios': reports}, indent=2)+'\n')
        if output.exists():
            raise FileExistsError(output)
        os.rename(stage, output)
    print('Output:', output)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--root', type=Path, default=Path('data/raw/iot23/v3_development'))
    p.add_argument('--manifest', type=Path, default=Path('docs/experiments/iot23_v3_split.json'))
    p.add_argument('--output', type=Path, default=Path('data/processed/iot23/v3_samples'))
    a = p.parse_args()
    build(a.root, a.manifest, a.output)


if __name__ == '__main__':
    main()
