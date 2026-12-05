"""Audit sampled IoT-23 development captures and build V2-compatible features.

Only the five development scenarios are read. No test data or models are used.
The existing V2 label audit and builder must agree exactly before publication.
"""
import argparse
import csv
import hashlib
import json
import os
import tempfile
from collections import Counter
from pathlib import Path

import training.audit_iot23_flows as audit_module
from training.build_iot23_v2 import build_capture, META, FEATURES
from training.plan_v2_windows import scan_capture

ROLES = {1: 'train', 8: 'train', 21: 'validation', 33: 'train', 42: 'validation'}
EXPECTED = {1: (4096, 85812, 58110), 8: (11147, 23619, 10400),
            21: (16822, 50270, 3285), 33: (128, 405689, 405531),
            42: (2682, 24458, 4426)}


def digest(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for block in iter(lambda: f.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


def load_inputs(samples, manifest):
    spec = json.loads(manifest.read_text())
    report = json.loads((samples / 'report.json').read_text())
    if report['window_seconds'] != 5:
        raise ValueError('Expected five-second windows')
    selected = {r['scenario']: r for r in spec['scenarios']
                if r['role'] in ('train', 'validation') and not r['previously_seen']}
    expected_names = {f'CTU-IoT-Malware-Capture-{n}-1' for n in ROLES}
    rows = {r['scenario']: r for r in report['scenarios']}
    if set(selected) != expected_names or set(rows) != expected_names or len(report['scenarios']) != 5:
        raise ValueError('Unexpected scenario set')
    result = []
    for n, role in ROLES.items():
        name = f'CTU-IoT-Malware-Capture-{n}-1'
        r, m = rows[name], selected[name]
        if r['role'] != role or m['role'] != role:
            raise ValueError(f'Split mismatch: {name}')
        if tuple(r[k] for k in ('selected_windows', 'selected_raw_packets', 'candidate_connection_records')) != EXPECTED[n]:
            raise ValueError(f'Sampling counts differ from reviewed run: {name}')
        for field in ('pcap', 'labels'):
            rel = Path(m[field])
            if rel.is_absolute() or '..' in rel.parts or r[field] != str(Path('samples') / rel) or r['source_' + field] != m[field]:
                raise ValueError(f'Path mismatch: {name}/{field}')
        pcap, log = samples / r['pcap'], samples / r['labels']
        windows = json.loads((samples / (name + '_windows.json')).read_text())
        counts = {w['window_start']: w['raw_packets'] for w in windows}
        if len(windows) != EXPECTED[n][0] or len(counts) != len(windows) or sum(counts.values()) != EXPECTED[n][1]:
            raise ValueError(f'Window manifest mismatch: {name}')
        if any(w['sample_pcap'] != r['pcap'] for w in windows):
            raise ValueError(f'Window path mismatch: {name}')
        raw, actual = scan_capture(pcap)
        if actual != counts or raw['raw_packets'] != EXPECTED[n][1] or raw['backward_timestamp_events']:
            raise ValueError(f'Sampled PCAP integrity mismatch: {name}')
        with log.open(encoding='utf-8') as f:
            lines = sum(1 for line in f if line.strip() and not line.startswith('#'))
        if lines != EXPECTED[n][2]:
            raise ValueError(f'Candidate label count mismatch: {name}')
        result.append((name, role, pcap, log, r))
    return result


def build(samples, manifest, output):
    if output.exists():
        raise FileExistsError(output)
    if len(FEATURES) != 29 or len(set(FEATURES)) != 29:
        raise ValueError('Unexpected V2 feature schema')
    inputs = load_inputs(samples, manifest)
    output.parent.mkdir(parents=True, exist_ok=True)
    reports = []
    hashes = {str(p): digest(p) for p in [manifest, samples / 'report.json'] +
              [p for _, _, pcap, log, _ in inputs for p in (pcap, log)]}
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        temp = Path(tmp)
        stage = temp / 'result'
        stage.mkdir()
        # The existing audit uses these module settings for relative paths and
        # temporary CSV location. Restore them even if a capture fails.
        old_root, old_output = audit_module.ROOT, audit_module.OUTPUT
        audit_module.ROOT, audit_module.OUTPUT = samples / 'samples', temp
        try:
            for role in ('train', 'validation'):
                with (stage / (role + '.csv')).open('w', newline='') as f:
                    writer = csv.DictWriter(f, fieldnames=META + FEATURES)
                    writer.writeheader()
                    for name, split, pcap, log, sampled in inputs:
                        if split != role:
                            continue
                        print(f'Auditing {name} ({role})', flush=True)
                        audit = audit_module.audit(pcap, log)
                        if audit['scenario'] != name:
                            raise ValueError('Audit scenario mismatch')
                        print(f'Building features: {name}', flush=True)
                        r = build_capture(samples / 'samples', pcap, log, audit, writer, temp)
                        if r['scenario'] != name or r['raw_packets'] != sampled['selected_raw_packets']:
                            raise ValueError('Builder/source mismatch')
                        if r['total_flows'] != r['label_0'] + r['label_1'] + r['mixed_flows'] + r['incomplete_flows']:
                            raise ValueError('Flow accounting mismatch')
                        r.update(role=role, selected_windows=sampled['selected_windows'],
                                 candidate_connection_records=sampled['candidate_connection_records'],
                                 source_truncated_tail=sampled['source_inventory'].get('truncated_tail'),
                                 clean_flow_coverage_percent=audit['clean_flow_coverage_percent'],
                                 strict_flow_coverage_percent=audit['strict_flow_coverage_percent'])
                        reports.append(r)
                        print(json.dumps(r), flush=True)
        finally:
            audit_module.ROOT, audit_module.OUTPUT = old_root, old_output
        totals = {}
        for role in ('train', 'validation'):
            subset = [r for r in reports if r['role'] == role]
            keys = ('raw_packets', 'parsed_packets', 'skipped_packets', 'total_flows',
                    'mixed_flows', 'incomplete_flows', 'label_0', 'label_1',
                    'interior_label_0', 'interior_label_1',
                    'interior_interval_label_0', 'interior_interval_label_1')
            totals[role] = {k: sum(r[k] for r in subset) for k in keys}
            counts = Counter()
            with (stage / (role + '.csv')).open(newline='') as f:
                reader = csv.DictReader(f)
                if reader.fieldnames != META + FEATURES:
                    raise ValueError('Output schema mismatch')
                for row in reader:
                    label = row['label']
                    counts['label_' + label] += 1
                    if row['boundary_window'] == '0':
                        counts['interior_label_' + label] += 1
                        if row['label_evidence'] == 'interval_only':
                            counts['interior_interval_label_' + label] += 1
            if any(counts[k] != totals[role][k] for k in keys if 'label_' in k):
                raise ValueError('Output row accounting mismatch')
            if not totals[role]['interior_label_0'] or not totals[role]['interior_label_1']:
                print(f'WARNING: {role} lacks one class in interior subset', flush=True)
        if any(digest(Path(p)) != h for p, h in hashes.items()):
            raise ValueError('Input files changed during build')
        report = {'dataset': 'IoT-23 V3 new development scenarios only',
                  'window_seconds': 5, 'features': FEATURES, 'metadata': META,
                  'boundary_policy': 'V2 conservative first/last occupied raw or parsed sampled window; source boundary windows already excluded by sampling.',
                  'label_policy': 'All parsed packets contribute to features; retain only fully resolved single-class flows; verified single-packet points allowed.',
                  'input_sha256': hashes, 'scenarios': reports, 'totals': totals,
                  'output_sha256': {r + '.csv': digest(stage / (r + '.csv')) for r in ('train', 'validation')}}
        (stage / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
        if output.exists():
            raise FileExistsError(output)
        os.rename(stage, output)
    print('Totals:', json.dumps(totals, indent=2), flush=True)
    print('Output:', output, flush=True)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--samples', type=Path, default=Path('data/processed/iot23/v3_samples'))
    p.add_argument('--manifest', type=Path, default=Path('docs/experiments/iot23_v3_split.json'))
    p.add_argument('--output', type=Path, default=Path('data/processed/iot23/v3_development_features'))
    a = p.parse_args()
    build(a.samples, a.manifest, a.output)


if __name__ == '__main__':
    main()
