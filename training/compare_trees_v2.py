"""Compare fixed Decision Trees on train/validation only.

All labels describe capture scenarios. Window metrics weight windows equally
within each class; they are not estimates from independent scenarios.
"""
import argparse
import json
from pathlib import Path
from time import perf_counter

import numpy as np
import pandas as pd
from sklearn.tree import DecisionTreeClassifier

BASE = ['protocol', 'duration_ms', 'total_packets', 'forward_packets',
        'backward_packets', 'total_bytes', 'forward_bytes', 'backward_bytes',
        'mean_packet_size', 'min_packet_size', 'max_packet_size',
        'syn_count', 'ack_count', 'fin_count', 'rst_count']
EXTRA = ['flow_packets_per_window_second', 'flow_bytes_per_window_second',
         'mean_interarrival_ms', 'packet_size_std', 'forward_packet_ratio',
         'syn_ratio', 'ack_ratio', 'rst_ratio']
CONTEXT = ['window_packets_per_second', 'window_bytes_per_second',
           'window_active_flows', 'window_single_packet_flow_ratio',
           'window_syn_ratio', 'window_udp_ratio']
SETS = {'A': BASE, 'B': BASE + EXTRA, 'C': BASE + EXTRA + CONTEXT}
META = ['source_capture', 'capture_group', 'window_start', 'split', 'label']
KEYS = ['capture_group', 'source_capture', 'window_start']
LABELS = {'benign': 0, 'dos_tcp': 1, 'dos_udp': 1}
PARAMS = {'max_depth': 8, 'min_samples_leaf': 20, 'random_state': 42,
          'criterion': 'gini'}


def load_split(root, split):
    path = root / f'{split}.csv'
    if pd.read_csv(path, nrows=0).columns.tolist() != META + SETS['C']:
        raise ValueError(f'Unexpected columns: {path}')
    numeric = {f: 'float32' for f in SETS['C'] if f != 'protocol'}
    frame = pd.read_csv(path, dtype={**numeric, 'label': 'int8'})
    if frame.empty or not frame[META].notna().all().all():
        raise ValueError(f'Empty split or missing metadata: {split}')
    if not frame['split'].eq(split).all() or not frame['label'].eq(frame['capture_group'].map(LABELS)).all():
        raise ValueError(f'Invalid labels or split: {split}')
    encoded = frame['protocol'].map({'TCP': 6, 'UDP': 17})
    if encoded.isna().any():
        raise ValueError('Unexpected protocol')
    frame['protocol'] = encoded.astype('float32')
    x = frame[SETS['C']].to_numpy(dtype=np.float32, copy=True)
    y = frame['label'].to_numpy(dtype=np.int8, copy=True)
    if not np.isfinite(x).all() or (x < 0).any() or set(np.unique(y)) != {0, 1}:
        raise ValueError(f'Invalid features or class distribution: {split}')
    ids, unique = pd.factorize(pd.MultiIndex.from_frame(frame[KEYS]), sort=False)
    windows = unique.to_frame(index=False)
    windows.columns = KEYS
    windows['label'] = windows['capture_group'].map(LABELS)
    if not np.array_equal(y, windows['label'].to_numpy()[ids]):
        raise ValueError('Mixed labels in a scenario window')
    return x, y, ids, windows


def weights(y, ids, windows):
    n = len(y)
    class_counts = np.bincount(y, minlength=2)
    class_w = n / (2 * class_counts[y])
    per_window = np.bincount(ids, minlength=len(windows))
    windows_per_class = np.bincount(windows['label'].to_numpy(dtype=int), minlength=2)
    window_w = n / (2 * windows_per_class[y] * per_window[ids])
    for w in (class_w, window_w):
        if not np.isclose(w.sum(), n) or not np.allclose(np.bincount(y, weights=w), n / 2):
            raise ValueError('Invalid weights')
    return {'unweighted': None, 'class_balanced': class_w, 'class_window_balanced': window_w}


def divide(a, b):
    return float(a / b) if b else None


def metrics(y, pred, ids, windows):
    tn, fp, fn, tp = np.bincount(2 * y + pred, minlength=4).tolist()
    recall = divide(tp, tp + fn)
    fpr = divide(fp, fp + tn)
    window_counts = np.bincount(ids, minlength=len(windows))
    correct = np.bincount(ids, weights=(y == pred), minlength=len(windows))
    rates = correct / window_counts
    wlabels = windows['label'].to_numpy()
    benign = rates[wlabels == 0]
    attack = rates[wlabels == 1]
    by_group = {}
    for group in LABELS:
        mask = windows['capture_group'].eq(group).to_numpy()
        if mask.any():
            by_group[group] = {'windows': int(mask.sum()),
                               'mean_window_correct_rate': float(rates[mask].mean()),
                               'worst_window_correct_rate': float(rates[mask].min())}
    return {'tn': tn, 'fp': fp, 'fn': fn, 'tp': tp,
            'accuracy': divide(tn + tp, len(y)),
            'precision': divide(tp, tp + fp), 'recall': recall, 'fpr': fpr,
            'f1': divide(2 * tp, 2 * tp + fp + fn),
            'balanced_accuracy': (recall + 1 - fpr) / 2,
            'mean_window_fpr': float(1 - benign.mean()),
            'mean_window_attack_recall': float(attack.mean()),
            'window_balanced_accuracy': float((benign.mean() + attack.mean()) / 2),
            'by_scenario': by_group}


def compare(root, output):
    if output.exists():
        raise FileExistsError(output)
    report = json.loads((root / 'report.json').read_text())
    if report['feature_sets'] != SETS or report['metadata_columns'] != META or report['window_seconds'] != 5:
        raise ValueError('Dataset schema differs from the declared feature sets')
    x, y, ids, windows = load_split(root, 'train')
    xv, yv, iv, wv = load_split(root, 'validation')
    if set(map(tuple, windows[KEYS].to_numpy())) & set(map(tuple, wv[KEYS].to_numpy())):
        raise ValueError('Train and validation share windows')
    for group in LABELS:
        train_times = windows.loc[windows['capture_group'].eq(group), 'window_start']
        val_times = wv.loc[wv['capture_group'].eq(group), 'window_start']
        if train_times.empty or val_times.empty or train_times.max() >= val_times.min():
            raise ValueError(f'Chronological split mismatch: {group}')
    ws = weights(y, ids, windows)
    results = []
    dummy = {'model': 'always_attack', 'feature_set': None, 'weighting': None,
             **metrics(yv, np.ones_like(yv), iv, wv)}
    results.append(dummy)
    print(json.dumps(dummy), flush=True)
    for name, cols in SETS.items():
        a = np.ascontiguousarray(x[:, :len(cols)])
        b = np.ascontiguousarray(xv[:, :len(cols)])
        for strategy, w in ws.items():
            model = DecisionTreeClassifier(**PARAMS)
            start = perf_counter()
            model.fit(a, y, sample_weight=w)
            seconds = perf_counter() - start
            start = perf_counter()
            pred = model.predict(b)
            prediction_seconds = perf_counter() - start
            result = {'model': 'decision_tree', 'feature_set': name, 'weighting': strategy,
                      'fit_seconds': seconds, 'validation_prediction_seconds': prediction_seconds,
                      'nodes': model.tree_.node_count, 'depth': model.get_depth(),
                      'feature_importance': dict(zip(cols, model.feature_importances_.tolist())),
                      **metrics(yv, pred, iv, wv)}
            results.append(result)
            print(json.dumps(result), flush=True)
        del a, b
    output.mkdir(parents=True)
    (output / 'report.json').write_text(json.dumps({'parameters': PARAMS,
        'training_rows': len(y), 'validation_rows': len(yv),
        'training_windows': len(windows), 'validation_windows': len(wv),
        'evaluation_scope': 'validation only; scenario-level labels',
        'selection_status': 'no final model selected', 'results': results}, indent=2) + '\n')
    flat = pd.DataFrame([{k: v for k, v in r.items() if not isinstance(v, dict)} for r in results])
    flat.to_csv(output / 'comparison.csv', index=False)
    print(flat[['model', 'feature_set', 'weighting', 'balanced_accuracy', 'fpr', 'recall', 'window_balanced_accuracy']].to_string(index=False))
    print('Output:', output)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--dataset', type=Path, default=Path('data/processed/ciciot2023/v2_dataset'))
    parser.add_argument('--output', type=Path, default=Path('data/processed/ciciot2023/v2_tree_comparison'))
    args = parser.parse_args()
    compare(args.dataset, args.output)
