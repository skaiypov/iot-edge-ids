"""Offline PCAP-to-alert demonstrator for IoT Edge IDS v0.1."""

import argparse
import csv
import json
import tempfile
import time
from datetime import datetime, timezone
from html import escape
from pathlib import Path

from src.features.packet_reader import extract_packets
from src.features.flow_aggregator import aggregate_flows
from src.features.schema import encode_row
from src.detection.lightweight_tree import LightweightTree


def analyze_capture(model, source, name, work, max_flows):
    packets = work / 'packets.csv'
    flows = work / 'flows.csv'
    start = time.perf_counter()
    extract_packets(source, packets)
    aggregate_flows(packets, flows, window_seconds=model.window_seconds,
                    max_flows=max_flows)
    result = {'name': name, 'file': source.name, 'packets': 0,
              'flows': 0, 'benign': 0, 'suspicious': 0, 'alerts': []}
    with flows.open(newline='') as stream:
        for row in csv.DictReader(stream):
            prediction = model.predict(encode_row(row))
            if prediction not in (0, 1):
                raise ValueError('Unexpected prediction')
            result['flows'] += 1
            result['packets'] += int(row['total_packets'])
            result['suspicious' if prediction else 'benign'] += 1
            if prediction and len(result['alerts']) < 20:
                result['alerts'].append({k: row[k] for k in (
                    'window_start', 'src_ip', 'src_port', 'dst_ip',
                    'dst_port', 'protocol', 'total_packets', 'total_bytes')})
    if not result['flows']:
        raise ValueError(f'No supported flows in {source}')
    result['seconds'] = round(time.perf_counter() - start, 3)
    result['suspicious_percent'] = 100 * result['suspicious'] / result['flows']
    return result


def render(results, model_name, window, max_flows):
    """Render a compact, print-friendly technical report."""
    def e(value):
        return escape(str(value), quote=True)

    overview = []
    details = []
    for r in results:
        overview.append(f'''<tr>
<th scope="row">{e(r['name'])}<small>{e(r['file'])}</small></th>
<td>{r['packets']:,}</td><td>{r['flows']:,}</td><td>{r['benign']:,}</td>
<td class="{'flag' if r['suspicious'] else ''}">{r['suspicious']:,}</td>
<td>{r['suspicious_percent']:.2f}%</td><td>{r['seconds']:.3f}</td></tr>''')
        if not r['alerts']:
            details.append(f'''<section class="capture"><h3>{e(r['name'])}</h3>
<p class="note">No suspicious predictions.</p></section>''')
            continue
        alerts = ''.join(
            '<tr>' + ''.join(f'<td>{e(v)}</td>' for v in (
                datetime.fromtimestamp(int(a['window_start']), timezone.utc).strftime('%Y-%m-%d %H:%M:%S'),
                f"{a['src_ip']}:{a['src_port']}",
                f"{a['dst_ip']}:{a['dst_port']}", a['protocol'],
                a['total_packets'], a['total_bytes'])) + '</tr>'
            for a in r['alerts'])
        details.append(f'''<section class="capture"><h3>{e(r['name'])}</h3>
<p class="note">Showing {len(r['alerts']):,} of {r['suspicious']:,} suspicious flow records (first 20 at most).</p>
<div class="tablewrap"><table class="events"><thead><tr><th scope="col">Window start (UTC)</th><th scope="col">Source</th><th scope="col">Destination</th><th scope="col">Protocol</th><th scope="col">Packets</th><th scope="col">IP bytes</th></tr></thead><tbody>{alerts}</tbody></table></div></section>''')

    return f'''<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>IoT Edge IDS | Offline Report</title>
<style>
* {{ box-sizing: border-box; }}
body {{ margin: 0; background: #fff; color: #20252b; font: 14px/1.5 Arial, Helvetica, sans-serif; }}
main {{ max-width: 1100px; margin: 0 auto; padding: 32px 28px; }}
header {{ border-bottom: 2px solid #303841; padding-bottom: 16px; }}
.kicker {{ font-size: 11px; letter-spacing: .08em; text-transform: uppercase; color: #626a72; }}
h1 {{ font-size: 27px; font-weight: 600; margin: 3px 0 4px; }}
h2 {{ font-size: 17px; font-weight: 600; margin: 24px 0 9px; }}
h3 {{ font-size: 14px; font-weight: 600; margin: 12px 0 2px; }}
p {{ margin: 4px 0; }}
.note, small {{ color: #59616a; }}
small {{ display: block; font-weight: normal; font-size: 11px; }}
.meta {{ display: flex; flex-wrap: wrap; gap: 5px 22px; margin-top: 12px; font-size: 12px; }}
.meta span {{ white-space: nowrap; }}
.tablewrap {{ overflow-x: auto; }}
table {{ width: 100%; border-collapse: collapse; font-size: 13px; font-variant-numeric: tabular-nums; }}
th, td {{ text-align: left; padding: 8px 9px; border-bottom: 1px solid #d9dde0; }}
thead th {{ background: #f2f3f4; color: #3f4850; font-size: 11px; font-weight: 600; border-top: 1px solid #c6cbd0; border-bottom: 1px solid #aeb5bc; vertical-align: bottom; }}
.overview td, .overview thead th:not(:first-child) {{ text-align: right; }}
.overview td {{ white-space: nowrap; }}
.overview tbody th {{ font-weight: 600; }}
.flag {{ color: #962f2c; font-weight: 600; }}
.events td {{ font: 12px/1.45 ui-monospace, SFMono-Regular, Consolas, monospace; white-space: nowrap; }}
.events td:nth-last-child(-n+2), .events th:nth-last-child(-n+2) {{ text-align: right; }}
.capture {{ margin-bottom: 14px; }}
footer {{ margin-top: 22px; padding-top: 10px; border-top: 1px solid #aeb5bc; color: #4f575e; font-size: 12px; }}
@media (max-width: 600px) {{ main {{ padding: 16px; }} }}
@page {{ size: A4; margin: 12mm; }}
@media print {{
  body {{ font-size: 10pt; }} main {{ max-width: none; padding: 0; }}
  h1 {{ font-size: 19pt; }} h2 {{ font-size: 12pt; margin-top: 15px; }}
  h3 {{ font-size: 10pt; }} header {{ padding-bottom: 10px; }}
  table {{ font-size: 8.5pt; }} thead th {{ font-size: 8pt; }}
  th, td {{ padding: 4px 5px; }} .events td {{ font-size: 8pt; }}
  .tablewrap {{ overflow: visible; }} .events td {{ white-space: normal; overflow-wrap: anywhere; }}
  .overview td {{ white-space: normal; }}
  thead {{ display: table-header-group; }} tr {{ break-inside: avoid; }}
  h2, h3 {{ break-after: avoid; }} footer {{ font-size: 8pt; margin-top: 10px; }}
}}
</style></head><body><main>
<header><div class="kicker">Research prototype / v0.1</div><h1>IoT Edge IDS</h1>
<p class="note">Offline network traffic analysis</p>
<div class="meta"><span>Model: <b>{e(model_name)}</b></span><span>Window: <b>{window} s</b></span><span>Flow limit: <b>{max_flows:,}</b></span></div></header>
<h2>Capture summary</h2>
<div class="tablewrap"><table class="overview"><thead><tr><th scope="col">Capture / input</th><th scope="col">Parsed packets</th><th scope="col">Flow records</th><th scope="col">Predicted benign</th><th scope="col">Predicted suspicious</th><th scope="col">Suspicious (%)</th><th scope="col">Pipeline (s)</th></tr></thead><tbody>{''.join(overview)}</tbody></table></div>
<h2>Suspicious flow records</h2>
{''.join(details)}
<footer><b>Scope and limitations.</b> Predictions are not verified attack labels. Input names are display-only; no labels are supplied to the classifier. This is an offline demonstration using pilot data, not live monitoring or an independent accuracy evaluation. Ethernet IPv4 TCP/UDP only; unordered or over-capacity captures may be rejected. Pipeline time includes CSV extraction, aggregation and inference, excluding model loading and report generation.</footer>
</main></body></html>'''


def render_summary(summary_path):
    """Refresh the existing HTML report without running inference again."""
    with summary_path.open(encoding='utf-8') as stream:
        summary = json.load(stream)
    if summary.get('mode') != 'offline_demo':
        raise ValueError('Expected an offline demonstration summary')
    html = render(summary['captures'], summary['model'],
                  summary['window_seconds'], summary['max_flows'])
    output = summary_path.with_name('index.html')
    temporary = output.with_suffix('.html.tmp')
    temporary.write_text(html, encoding='utf-8')
    temporary.replace(output)
    print(f'Report refreshed: {output}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--render-summary', type=Path, help='Refresh HTML from an existing summary.json')
    parser.add_argument('--model', type=Path)
    parser.add_argument('--capture', nargs=2, action='append',
                        metavar=('DISPLAY_NAME', 'PCAP_PATH'))
    parser.add_argument('--output', type=Path)
    parser.add_argument('--max-flows', type=int, default=50000)
    args = parser.parse_args()
    if args.render_summary is not None:
        if args.model or args.capture or args.output:
            parser.error('--render-summary cannot be combined with capture processing options')
        render_summary(args.render_summary)
        return
    if not (args.model and args.capture and args.output):
        parser.error('--model, --capture and --output are required for capture processing')
    if args.max_flows <= 0:
        parser.error('--max-flows must be positive')
    if args.output.exists():
        parser.error('Output directory already exists; choose a new path')
    model = LightweightTree(args.model)
    if model.window_seconds != 5:
        raise ValueError('Expected pilot model with 5-second windows')
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=args.output.parent) as tmp:
        work = Path(tmp)
        results = []
        for name, capture in args.capture:
            print(f'\n=== {name} ===', flush=True)
            result = analyze_capture(model, Path(capture), name, work,
                                     args.max_flows)
            results.append(result)
            print(f"Flows: {result['flows']} | Benign: {result['benign']} | "
                  f"Suspicious: {result['suspicious']} | "
                  f"Time: {result['seconds']} s", flush=True)
        staging = work / 'report'
        staging.mkdir()
        (staging / 'index.html').write_text(render(results, args.model.name,
            model.window_seconds, args.max_flows), encoding='utf-8')
        (staging / 'summary.json').write_text(json.dumps({
            'mode': 'offline_demo', 'model': args.model.name,
            'window_seconds': model.window_seconds, 'max_flows': args.max_flows,
            'captures': results}, indent=2, allow_nan=False), encoding='utf-8')
        staging.rename(args.output)
    print(f'\nReport: {args.output / "index.html"}')


if __name__ == '__main__':
    main()
