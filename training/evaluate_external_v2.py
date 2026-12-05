"""Evaluate frozen CICIoT2023 flow models on six IoT-23 scenarios.

No training, threshold tuning, or modification of input files. Window metrics
average class-specific rates over windows containing that class, including
mixed-label windows. Only load trusted locally generated Joblib bundles.
"""
import argparse
import json
import tempfile
from pathlib import Path
from time import perf_counter

import joblib
import lightgbm
import numpy as np
import pandas as pd
import sklearn
from threadpoolctl import threadpool_limits

from training.evaluate_internal_v2 import ENCODING, sha256, verify_models
from training.compare_trees_v2 import SETS

META = ['source_capture', 'scenario', 'window_start', 'boundary_window',
        'label_evidence', 'label']
KEYS = ['scenario', 'source_capture', 'window_start']
SUBSETS = {'primary': 'interior_label_', 'all_clean': 'label_',
           'interior_interval_only': 'interior_interval_label_'}


def load_external(dataset):
    report = json.loads((dataset / 'report.json').read_text())
    if (report['features'] != SETS['C'] or report['metadata_columns'] != META
            or report['window_seconds'] != 5):
        raise ValueError('External dataset schema mismatch')
    path = dataset / 'external.csv'
    if pd.read_csv(path, nrows=0).columns.tolist() != META + SETS['C']:
        raise ValueError('External CSV columns mismatch')
    frame = pd.read_csv(path, dtype={f: 'float32' for f in SETS['C'] if f != 'protocol'})
    if frame.empty or frame[META].isna().any().any():
        raise ValueError('Missing metadata')
    if not frame.label.isin([0, 1]).all() or not frame.boundary_window.isin([0, 1]).all():
        raise ValueError('Invalid label or boundary flag')
    if not frame.label_evidence.isin(['interval_only', 'verified_point_included']).all():
        raise ValueError('Invalid label evidence')
    if not np.isfinite(frame.window_start).all() or (frame.window_start % 5 != 0).any():
        raise ValueError('Unaligned window')
    expected = {r['scenario']: r for r in report['scenarios']}
    if len(expected) != 6 or len(report['scenarios']) != 6 or set(frame.scenario) != set(expected):
        raise ValueError('Unexpected scenarios')
    if not frame.source_capture.str.rsplit('/', n=1).str[0].eq(frame.scenario).all():
        raise ValueError('Scenario/path mismatch')
    if (frame.groupby('scenario').source_capture.nunique() != 1).any():
        raise ValueError('Expected one capture per scenario')
    if (frame.groupby(KEYS).boundary_window.nunique() != 1).any():
        raise ValueError('Inconsistent boundary flag')
    interior = frame.boundary_window.eq(0).to_numpy()
    masks = {'primary': interior, 'all_clean': np.ones(len(frame), dtype=bool),
             'interior_interval_only': interior & frame.label_evidence.eq('interval_only').to_numpy()}
    y = frame.label.to_numpy(dtype=np.int8)
    for name, mask in masks.items():
        prefix = SUBSETS[name]
        for label in (0, 1):
            key = prefix + str(label)
            if int((mask & (y == label)).sum()) != report['totals'][key]:
                raise ValueError(f'Subset total mismatch: {key}')
            for scenario, r in expected.items():
                n = int((mask & (y == label) & frame.scenario.eq(scenario).to_numpy()).sum())
                if n != r[key]:
                    raise ValueError(f'Scenario total mismatch: {scenario}/{key}')
        if set(y[mask]) != {0, 1}:
            raise ValueError(f'Subset lacks a class: {name}')
    encoded = frame.protocol.map(ENCODING)
    if encoded.isna().any():
        raise ValueError('Unknown protocol')
    frame['protocol'] = encoded.astype('float32')
    x = frame[SETS['C']].to_numpy(dtype=np.float32, copy=True)
    if not np.isfinite(x).all() or (x < 0).any():
        raise ValueError('Invalid features')
    ids, unique = pd.factorize(pd.MultiIndex.from_frame(frame[KEYS]), sort=False)
    windows = unique.to_frame(index=False)
    windows.columns = KEYS
    return x, y, ids, windows, masks


def divide(a, b):
    return float(a / b) if b else None


def confusion_metrics(counts):
    tn, fp, fn, tp = map(int, counts)
    recall, fpr = divide(tp, tp + fn), divide(fp, fp + tn)
    return dict(tn=tn, fp=fp, fn=fn, tp=tp,
                flows=tn+fp+fn+tp, accuracy=divide(tn+tp, tn+fp+fn+tp),
                precision=divide(tp, tp+fp), recall=recall, fpr=fpr,
                f1=divide(2*tp, 2*tp+fp+fn),
                balanced_accuracy=None if recall is None or fpr is None else (1-fpr+recall)/2)


def window_summary(counts):
    tn, fp, fn, tp = counts.T
    benign, attack = tn+fp, fn+tp
    b, a = benign > 0, attack > 0
    fpr = float(np.mean(fp[b] / benign[b])) if b.any() else None
    recall = float(np.mean(tp[a] / attack[a])) if a.any() else None
    return dict(windows=int((b | a).sum()), benign_windows=int(b.sum()),
                attack_windows=int(a.sum()), mixed_label_windows=int((b & a).sum()),
                mean_window_fpr=fpr, mean_window_attack_recall=recall,
                window_balanced_accuracy=None if fpr is None or recall is None else (1-fpr+recall)/2)


def evaluate_subset(y, pred, ids, windows, mask):
    # Four confusion cells per window. A window can contain both classes.
    counts = np.bincount(4*ids[mask] + 2*y[mask] + pred[mask],
                         minlength=4*len(windows)).reshape(-1, 4)
    occupied = counts.sum(axis=1) > 0
    detail = windows.loc[occupied].copy()
    for i, field in enumerate(('tn', 'fp', 'fn', 'tp')):
        detail[field] = counts[occupied, i]
    result = {**confusion_metrics(counts.sum(axis=0)), **window_summary(counts)}
    scenarios = {}
    for scenario in sorted(windows.scenario.unique()):
        c = counts[windows.scenario.eq(scenario).to_numpy()]
        scenarios[scenario] = {**confusion_metrics(c.sum(axis=0)), **window_summary(c)}
    result['by_scenario'] = scenarios
    mixed = (counts[:, :2].sum(axis=1)>0) & (counts[:, 2:].sum(axis=1)>0)
    c = counts[mixed]
    result['mixed_label_windows_only'] = {**confusion_metrics(c.sum(axis=0)), **window_summary(c)}
    return result, detail


def evaluate(root, manifest_path, output):
    if output.exists():
        raise FileExistsError(output)
    manifest_hash = sha256(manifest_path)
    manifest = json.loads(manifest_path.read_text())
    models = verify_models(root, manifest)
    print('Frozen model and report hashes: PASS (12 models, 2 reports)', flush=True)
    dataset = root / 'data/processed/iot23/v2_dataset'
    hashes = {f: sha256(dataset / f) for f in ('external.csv', 'report.json')}
    x, y, ids, windows, masks = load_external(dataset)
    print('External schema and subset counts: PASS', flush=True)
    for name, mask in masks.items():
        print(name, np.bincount(y[mask], minlength=2).tolist(), flush=True)
    results, details, scenarios = [], [], []

    def record(family, name, pred, elapsed=None, digest=None):
        if pred.shape != y.shape or not np.isin(pred, [0, 1]).all():
            raise ValueError('Invalid predictions')
        pred = pred.astype(np.int8, copy=False)
        for subset, mask in masks.items():
            r, detail = evaluate_subset(y, pred, ids, windows, mask)
            meta = dict(model=family, feature_set=name, subset=subset)
            r = {**meta, 'prediction_seconds_all_clean': elapsed, 'model_sha256': digest, **r}
            results.append(r)
            for scenario, values in r['by_scenario'].items():
                scenarios.append({**meta, 'scenario': scenario, **values})
            for k, v in meta.items():
                detail[k] = v
            details.append(detail)
            if subset == 'primary':
                print(json.dumps(r), flush=True)

    record('always_attack', None, np.ones_like(y))
    for m in models:
        family, name = m['model'], m['feature_set']
        path = root / m['path']
        if sha256(path) != m['sha256']:
            raise ValueError('Model changed after verification')
        bundle = joblib.load(path)
        if bundle['features'] != m['features'] or bundle['protocol_encoding'] != ENCODING:
            raise ValueError('Bundle schema mismatch')
        model = bundle['model']
        if list(model.classes_) != [0, 1] or model.n_features_in_ != len(m['features']):
            raise ValueError('Estimator schema mismatch')
        a = np.ascontiguousarray(x[:, [SETS['C'].index(f) for f in m['features']]])
        if family == 'lightgbm':
            a = pd.DataFrame(a, columns=m['features'])
        with threadpool_limits(limits=2):
            start = perf_counter()
            pred = model.predict(a)
            elapsed = perf_counter()-start
        record(family, name, pred, elapsed, m['sha256'])
        del a, pred, model, bundle
    if sha256(manifest_path) != manifest_hash or any(sha256(dataset/f) != h for f,h in hashes.items()):
        raise ValueError('Input changed during evaluation')
    report = dict(scope='Frozen supervised models; six selected IoT-23 scenarios; no retraining',
                  primary_feature_set='B', primary_subset='primary',
                  subset_definitions={'primary':'interior clean flows', 'all_clean':'all clean flows',
                                      'interior_interval_only':'interior clean interval-only flows'},
                  window_metric_definition='Average class-specific rates across windows containing that class; mixed windows contribute to both',
                  manifest_sha256=manifest_hash, dataset_sha256=hashes,
                  versions=dict(sklearn=sklearn.__version__, lightgbm=lightgbm.__version__,
                                numpy=np.__version__, pandas=pd.__version__, joblib=joblib.__version__),
                  results=results)
    flat = pd.DataFrame([{k:v for k,v in r.items() if k not in ('by_scenario','mixed_label_windows_only')} for r in results])
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        stage = Path(tmp)/'result'
        stage.mkdir()
        (stage/'report.json').write_text(json.dumps(report, indent=2, allow_nan=False)+'\n')
        flat.to_csv(stage/'comparison.csv', index=False)
        pd.DataFrame(scenarios).to_csv(stage/'scenario_metrics.csv', index=False)
        pd.concat(details, ignore_index=True).to_csv(stage/'window_metrics.csv', index=False)
        stage.rename(output)
    print(flat.loc[flat.subset.eq('primary'), ['model','feature_set','balanced_accuracy','fpr','recall','window_balanced_accuracy']].to_string(index=False))
    print('Output:', output)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--manifest', type=Path, default=Path('docs/experiments/v2_evaluation_manifest.json'))
    p.add_argument('--output', type=Path, default=Path('data/processed/iot23/v2_external_test'))
    args = p.parse_args()
    evaluate(Path.cwd(), args.manifest, args.output)
