"""Offline PCAP-to-alert demonstrator for IoT Edge IDS v0.1."""

import argparse
import csv
import json
import tempfile
import time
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
    def e(value):
        return escape(str(value), quote=True)

    cards = []
    for r in results:
        alerts = ''.join(
            '<tr>' + ''.join(f'<td>{e(v)}</td>' for v in (
                a['window_start'], a['src_ip'] + ':' + a['src_port'],
                a['dst_ip'] + ':' + a['dst_port'], a['protocol'],
                a['total_packets'], a['total_bytes'])) + '</tr>'
            for a in r['alerts'])
        if not alerts:
            alerts = '<tr><td colspan="6">No suspicious predictions</td></tr>'
        percent = r['suspicious_percent']
        cards.append(f'''<section><h2>{e(r['name'])}</h2>
<p class="muted">Input: {e(r['file'])}</p>
<div class="grid">
<div class="metric">Parsed packets<strong>{r['packets']:,}</strong></div>
<div class="metric">Flow records<strong>{r['flows']:,}</strong></div>
<div class="metric normal">Predicted benign<strong>{r['benign']:,}</strong></div>
<div class="metric alert">Predicted suspicious<strong>{r['suspicious']:,}</strong></div>
</div><div class="bar"><div style="width:{percent:.6f}%"></div></div>
<p>{percent:.2f}% predicted suspicious · Pipeline time: {r['seconds']:.3f} s</p>
<h3>First {len(r['alerts'])} suspicious flow records (maximum 20)</h3>
<div class="tablewrap"><table><thead><tr><th>Window (Unix UTC)</th><th>Source</th><th>Destination</th><th>Protocol</th><th>Packets</th><th>IP bytes</th></tr></thead><tbody>{alerts}</tbody></table></div></section>''')
    return f'''<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>IoT Edge IDS | Offline MVP</title><style>
*{{box-sizing:border-box}}body{{background:#f0f4f8;color:#14243a;font:16px system-ui,sans-serif;margin:0}}main{{max-width:1200px;margin:auto;padding:32px 24px}}header{{background:#14243a;color:white;padding:28px;border-radius:16px}}h1{{margin:8px 0;font-size:36px}}h2{{margin:0}}.badge{{color:#b5e5ff;font-weight:700;letter-spacing:1px;font-size:13px}}section{{background:white;padding:24px;margin-top:22px;border:1px solid #dce4ec;border-radius:14px}}.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px}}.metric{{background:#edf3f8;padding:16px;border-radius:10px;font-size:14px}}strong{{display:block;font-size:28px;margin-top:6px}}.normal{{color:#146445;background:#e7f5ed}}.alert{{color:#9b3527;background:#fceee9}}.bar{{height:12px;background:#b7dfc8;border-radius:10px;margin-top:20px;overflow:hidden}}.bar div{{height:100%;background:#c3543b}}.muted{{color:#526379}}.tablewrap{{overflow-x:auto}}table{{border-collapse:collapse;width:100%;font-size:13px}}td,th{{padding:10px;text-align:left;border-bottom:1px solid #e1e8ef;white-space:nowrap}}th{{background:#edf3f8}}footer{{margin-top:20px;color:#526379;font-size:14px;line-height:1.6}}
</style></head><body><main><header><div class="badge">OFFLINE RESEARCH PROTOTYPE · V0.1</div><h1>IoT Edge IDS</h1><p>PCAP → Packet metadata → Bidirectional flows → Decision Tree → Alerts</p><p>Model: {e(model_name)} · Window: {window} s · Flow limit: {max_flows:,}</p></header>
{''.join(cards)}<footer>Predictions are not verified attack labels. Input names are display-only; no labels are supplied to the classifier. This report is an offline demonstration, not a live monitoring dashboard or an independent accuracy evaluation. The pipeline supports Ethernet IPv4 TCP/UDP only and may reject unordered or over-capacity captures. Processing time includes CSV extraction, aggregation and inference, excluding model loading and report generation.</footer></main></body></html>'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--model', type=Path, required=True)
    parser.add_argument('--capture', nargs=2, action='append', required=True,
                        metavar=('DISPLAY_NAME', 'PCAP_PATH'))
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--max-flows', type=int, default=50000)
    args = parser.parse_args()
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
