"""Metadata-only streaming audit; no labels, payload output or transformations."""
import argparse
import hashlib
import json
from pathlib import Path
import sys
from datetime import datetime, timezone
from collections import Counter

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src.features.capture_reader_v4 import read_frames, CaptureError

NS = 1_000_000_000
# Broad screening range, not a cleaning rule; dates outside are flagged only.
LOW = int(datetime(2016,1,1,tzinfo=timezone.utc).timestamp())*NS
HIGH = int(datetime(2018,1,1,tzinfo=timezone.utc).timestamp())*NS


def audit(path):
    counts = Counter()
    links = Counter()
    interfaces = set()
    prev = prev_valid = lo = hi = None
    largest_back = largest_gap = 0
    error = None
    try:
        for frame in read_frames(path):
            counts['frames'] += 1
            links[frame.link_type] += 1
            interfaces.add((frame.section,frame.interface))
            t = frame.timestamp_ns
            lo = t if lo is None else min(lo,t)
            hi = t if hi is None else max(hi,t)
            valid = LOW <= t < HIGH
            counts['outside_screening_range'] += int(not valid)
            counts['truncated_frames'] += int(frame.captured_length < frame.original_length)
            counts['captured_gt_original'] += int(frame.captured_length > frame.original_length)
            if prev is not None:
                d = t-prev
                if d < 0:
                    counts['inversions'] += 1
                    counts['inversions_gt_1ms'] += int(d < -1_000_000)
                    counts['inversions_gt_1s'] += int(d < -NS)
                    largest_back = max(largest_back,-d)
                elif d == 0:
                    counts['timestamp_ties'] += 1
            if valid and prev_valid is not None:
                d = t-prev_valid
                counts['valid_gaps_gt_300s'] += int(d > 300*NS)
                largest_gap = max(largest_gap,d)
            if valid:
                prev_valid = t
            prev = t
    except CaptureError as exc:
        error = str(exc)
    with path.open('rb') as f:
        digest = hashlib.file_digest(f,'sha256').hexdigest()
    keys = ('frames','outside_screening_range','truncated_frames','captured_gt_original','inversions','inversions_gt_1ms','inversions_gt_1s','timestamp_ties','valid_gaps_gt_300s')
    return {'file':path.name,'bytes':path.stat().st_size,'sha256':digest,
            'status':'read_error' if error else 'complete','error':error,
            **{k:counts[k] for k in keys},'link_types':dict(links),'observed_interfaces':len(interfaces),
            'min_timestamp_ns':lo,'max_timestamp_ns':hi,'max_backward_ns':largest_back,
            'max_valid_forward_gap_ns':largest_gap}


def reference_records(path):
    result = {}
    name = None
    for line in path.read_text(encoding='utf-8',errors='replace').splitlines():
        if line.startswith('File name:'):
            name = Path(line.split(':',1)[1].strip()).name
            if name in result:
                raise ValueError(f'Duplicate reference capture: {name}')
            result[name] = {}
        elif name is not None:
            for field,key in [('Number of packets','frames'),('SHA256','sha256'),('Strict time order','strict_time_order')]:
                if line.startswith(field+':'):
                    value = line.split(':',1)[1].strip()
                    if key == 'frames':
                        value = int(value.replace(',',''))
                    elif key == 'strict_time_order':
                        if value not in ('True','False'):
                            raise ValueError(f'Unexpected time order: {value}')
                        value = value == 'True'
                    result[name][key] = value
    return result


def compare_reference(rows, reference):
    differences = []
    if set(reference) != {r['file'] for r in rows}:
        differences.append('Capture inventory differs from reference')
    for row in rows:
        expected = reference.get(row['file'],{})
        for key,value in [('frames',row['frames']),('sha256',row['sha256']),('strict_time_order',row['inversions']==0)]:
            if expected.get(key) != value:
                differences.append(f"{row['file']}: {key}: observed={value}, reference={expected.get(key)}")
    return differences


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--captures',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True)
    p.add_argument('--reference',type=Path,required=True,help='Existing capinfos report')
    a = p.parse_args()
    reference = reference_records(a.reference)
    paths = sorted(p for p in a.captures.iterdir() if p.is_file() and p.suffix.lower() in {'.pcap','.pcapng'})
    if not paths:
        raise SystemExit('No captures found')
    if a.output.exists():
        raise SystemExit('Output already exists; choose a new path')
    rows = []
    for i,path in enumerate(paths,1):
        print(f'[{i}/{len(paths)}] {path.name}',flush=True)
        row = audit(path)
        rows.append(row)
        print(f"  {row['status']}: frames={row['frames']} inversions={row['inversions']} outside_range={row['outside_screening_range']} truncated={row['truncated_frames']}",flush=True)
        if row['error']:
            print(f"  ERROR: {row['error']}",flush=True)
    differences = compare_reference(rows,reference)
    report = {'reference_differences':differences,'schema_version':1,'scope':'UNSW metadata-only; not an eligibility or label decision',
              'screening_range_utc':['2016-01-01','2018-01-01 (exclusive)'], 'captures':rows}
    a.output.parent.mkdir(parents=True,exist_ok=True)
    with a.output.open('x',encoding='utf-8') as f:
        json.dump(report,f,indent=2,allow_nan=False)
        f.write('\n')
    errors = [r['file'] for r in rows if r['status'] != 'complete']
    print(f'AUDIT COMPLETE: {len(rows)} captures; read errors: {errors}')
    print(f'REFERENCE COMPARISON: {"FAIL" if differences else "PASS"}')
    for difference in differences:
        print(difference)
    # Canary is an anticipated input error, not a successful parse.
    if differences or set(errors) != {'CanaryCamera_7c70bc5d5edc.pcap'}:
        return 2
    return 0

if __name__ == '__main__':
    sys.exit(main())
