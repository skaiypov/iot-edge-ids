"""Development-only threshold audit of saved V3 B classifiers.
No fitting, no final test data, no overwrite of trained models.
Run from the repository root with the research environment.
"""
import argparse
import json
import os
import tempfile
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from threadpoolctl import threadpool_limits

from training.train_diverse_v3 import (
    ROOT, SPLIT, SOURCES, EXPECTED, FEATURES, ENCODING,
    require, read_source, evaluate, model_input, sha256,
)

TRAINING = ROOT / 'v3_supervised_comparison'
RECORDED = Path('docs/experiments/v3_supervised_comparison.json')
DOMAINS = ('CICIoT2023', 'IoT-23')
FAMILIES = ('decision_tree', 'logistic_regression', 'random_forest', 'lightgbm')
VARIANTS = ('class_balanced', 'domain_class_scenario_balanced')
TARGETS = (1, 5, 10)


def constrained_cutoff(scores, labels, domains, target_percent):
    """Lowest strict > cutoff satisfying the empirical FPR cap in both domains.

    Ties at cutoff are benign. Integer counts avoid floating-point cap errors.
    A cutoff of 1.0 is allowed, and means no positive prediction for scores <=1.
    """
    limits = {}
    for domain in DOMAINS:
        benign = np.sort(scores[(labels == 0) & (domains == domain)])
        require(len(benign) > 0, f'No benign validation data: {domain}')
        allowed = len(benign) * target_percent // 100
        limits[domain] = float(benign[len(benign) - allowed - 1])
    return max(limits.values()), limits


def flatten(r):
    base = {k: r[k] for k in ('model', 'variant', 'rule', 'target_fpr_percent', 'cutoff')}
    cic, iot = (r['by_domain'][d] for d in DOMAINS)
    return {**base, 'mean_domain_BA': r['mean_domain_balanced_accuracy'],
            'cic_BA': cic['balanced_accuracy'], 'cic_recall': cic['recall'], 'cic_fpr': cic['fpr'],
            'iot_BA': iot['balanced_accuracy'], 'iot_recall': iot['recall'], 'iot_fpr': iot['fpr'],
            'iot_interval_BA': r['iot23_interval_only']['balanced_accuracy'],
            'model_bytes': r['model_bytes']}


def run(output):
    require(not output.exists(), f'Output exists: {output}')
    report_path = TRAINING / 'report.json'
    require(sha256(report_path) == sha256(RECORDED), 'Recorded training report differs')
    report = json.loads(report_path.read_text())
    require(report['features'] == FEATURES and report['protocol_encoding'] == ENCODING, 'Training schema mismatch')
    hashes = {report_path: sha256(report_path), RECORDED: sha256(RECORDED)}
    sources = [(folder, name, role, domain) for folder, name, role, domain in SOURCES if role == 'validation']
    require(len(sources) == 2, 'Unexpected validation sources')
    # Check the development manifest and validation inputs recorded during fit.
    for path in [SPLIT] + [p for folder, name, _, _ in sources for p in (folder / 'report.json', folder / (name + '.csv'))]:
        h = sha256(path)
        require(h == report['input_sha256'][str(path)], f'Input changed: {path}')
        hashes[path] = h
    spec = json.loads(SPLIT.read_text())
    frame = pd.concat([read_source(*s, spec) for s in sources], ignore_index=True)
    require(tuple(np.bincount(frame.label, minlength=2)) == EXPECTED['validation'], 'Validation counts differ')
    x = np.ascontiguousarray(frame[FEATURES].to_numpy(dtype=np.float32))
    frame = frame.drop(columns=FEATURES)
    y = frame.label.to_numpy()
    domains = frame.domain.to_numpy()
    models = [r for r in report['results'] if r['variant'] in VARIANTS]
    require(len(models) == 8 and {(r['model'], r['variant']) for r in models} == {(f, v) for f in FAMILIES for v in VARIANTS}, 'Unexpected model list')
    results = []
    for saved in models:
        family, variant = saved['model'], saved['variant']
        relative = f'models/{family}_B_{variant}.joblib'
        require(saved['model_path'] == relative, 'Unexpected model path')
        path = TRAINING / relative
        h = sha256(path)
        require(h == saved['model_sha256'] and path.stat().st_size == saved['model_bytes'], f'Model changed: {path}')
        hashes[path] = h
        bundle = joblib.load(path)  # trusted local model created by train_diverse_v3
        require(bundle['features'] == FEATURES and bundle['protocol_encoding'] == ENCODING, 'Model schema mismatch')
        model = bundle['model']
        require(list(model.classes_) == [0, 1], 'Unexpected class order')
        data = model_input(x, family)
        with threadpool_limits(limits=2):
            default = model.predict(data)
            scores = np.asarray(model.predict_proba(data)[:, 1], dtype=np.float64)
        require(scores.shape == y.shape and np.isfinite(scores).all() and ((scores >= 0) & (scores <= 1)).all(), 'Invalid scores')
        base = {'model': family, 'variant': variant, 'model_path': str(path), 'model_sha256': h, 'model_bytes': saved['model_bytes']}
        original = evaluate(frame, default)
        for domain in DOMAINS:
            for key in ('tn', 'fp', 'fn', 'tp'):
                require(original['by_domain'][domain][key] == saved['by_domain'][domain][key], f'Default prediction mismatch: {family}/{variant}/{domain}')
        results.append({**base, 'rule': 'estimator_predict', 'target_fpr_percent': None, 'cutoff': None, **original})
        for target in TARGETS:
            cutoff, limits = constrained_cutoff(scores, y, domains, target)
            pred = (scores > cutoff).astype(np.int8)
            evaluated = evaluate(frame, pred)
            for domain in DOMAINS:
                m = evaluated['by_domain'][domain]
                require(m['fp'] * 100 <= target * (m['tn'] + m['fp']), 'FPR cap violated')
            results.append({**base, 'rule': 'score_strictly_greater_than_cutoff', 'target_fpr_percent': target,
                            'cutoff': cutoff, 'domain_minimum_cutoffs': limits, **evaluated})
        print(f'Audited {family} / {variant}', flush=True)
    require(all(sha256(p) == h for p, h in hashes.items()), 'An input changed during audit')
    table = pd.DataFrame([flatten(r) for r in results])
    details = pd.DataFrame([{**{k: r[k] for k in ('model', 'variant', 'rule', 'target_fpr_percent', 'cutoff')}, **g}
                            for r in results for g in r['by_group']])
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output.parent) as temp:
        stage = Path(temp) / 'result'
        stage.mkdir()
        (stage / 'report.json').write_text(json.dumps({
            'scope': 'development validation only; exploratory threshold audit, not final selection',
            'score': 'weighted estimator predict_proba positive-class score; not calibrated risk',
            'decision_rule': 'score > cutoff; ties benign', 'target_fpr_percent': list(TARGETS),
            'features': FEATURES, 'input_sha256': {str(p): h for p, h in hashes.items()},
            'results': results}, indent=2) + '\n')
        table.to_csv(stage / 'comparison.csv', index=False)
        details.to_csv(stage / 'scenario_metrics.csv', index=False)
        require(not output.exists(), f'Output exists: {output}')
        os.rename(stage, output)
    print(table.to_string(index=False), flush=True)
    print('Output:', output, flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=ROOT / 'v3_threshold_audit')
    run(parser.parse_args().output)
