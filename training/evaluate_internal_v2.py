"""Evaluate frozen supervised models on the CICIoT2023 temporal test split.

Run from the repository root. Never fit or tune an estimator here.
Only load trusted local joblib files created by the training scripts.
"""
import argparse
import hashlib
import json
import tempfile
from pathlib import Path
from time import perf_counter

import joblib
import numpy as np
import pandas as pd
import sklearn
import lightgbm
from threadpoolctl import threadpool_limits

from training.compare_trees_v2 import SETS, META, KEYS, LABELS, load_split, metrics
from training.compare_flow_models_v2 import FEATURE_SETS

ENCODING = {"TCP": 6, "UDP": 17}
FAMILIES = ("decision_tree", "logistic_regression", "random_forest", "lightgbm")
SPLITS = {"train": 24, "validation": 12, "test": 12}


def sha256(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def verify_models(root, manifest):
    if (manifest["protocol_encoding"] != ENCODING or manifest["window_seconds"] != 5
            or manifest["decision_rule"] != "Saved estimator predict; no threshold tuning"):
        raise ValueError("Unexpected frozen evaluation protocol")
    models = manifest["models"]
    if len(models) != 12 or {(m["model"], m["feature_set"]) for m in models} != {
            (family, name) for family in FAMILIES for name in FEATURE_SETS}:
        raise ValueError("Unexpected frozen model set")
    expected_reports = {f"data/processed/ciciot2023/{folder}/report.json" for folder in
                        ("v2_flow_comparison", "v2_lightgbm_comparison")}
    if len(manifest["reports"]) != 2 or {r["path"] for r in manifest["reports"]} != expected_reports:
        raise ValueError("Unexpected report paths")
    for r in manifest["reports"]:
        if sha256(root / r["path"]) != r["sha256"]:
            raise ValueError(f"Report hash mismatch: {r['path']}")
    for m in models:
        family, name = m["model"], m["feature_set"]
        folder = "v2_lightgbm_comparison" if family == "lightgbm" else "v2_flow_comparison"
        expected = f"data/processed/ciciot2023/{folder}/models/{family}_{name}.joblib"
        if (m["path"] != expected or m["features"] != FEATURE_SETS[name]
                or m["role"] != ("primary" if name == "B" else "secondary_ablation")):
            raise ValueError(f"Manifest mismatch: {family}/{name}")
        path = root / expected
        if path.stat().st_size != m["bytes"] or sha256(path) != m["sha256"]:
            raise ValueError(f"Model hash or size mismatch: {path}")
    return models


def verify_windows(dataset, windows, ids, x):
    manifest = pd.read_csv(dataset / "manifest.csv")
    report = pd.read_csv(dataset / "window_report.csv")
    if len(manifest) != 144 or manifest.duplicated(["capture_group", "window_start"]).any():
        raise ValueError("Unexpected or overlapping sampled windows")
    if set(manifest.capture_group) != set(LABELS) or set(manifest.split) != set(SPLITS):
        raise ValueError("Unexpected group or split")
    if (manifest.window_start % 5 != 0).any():
        raise ValueError("Unaligned window")
    for group in LABELS:
        times = {}
        for split, count in SPLITS.items():
            times[split] = manifest.loc[(manifest.capture_group == group) &
                                        (manifest.split == split), "window_start"]
            if len(times[split]) != count:
                raise ValueError(f"Unexpected window count: {group}/{split}")
        for left, right in (("train", "validation"), ("validation", "test")):
            if times[right].min() - (times[left].max() + 5) < 120:
                raise ValueError(f"Temporal guard violated: {group}/{left}/{right}")
    fields = KEYS + ["split", "raw_packets"]
    pd.testing.assert_frame_equal(manifest[fields].sort_values(fields).reset_index(drop=True),
                                  report[fields].sort_values(fields).reset_index(drop=True))
    if (report.flows <= 0).any() or (report.parsed_packets + report.skipped_packets != report.raw_packets).any():
        raise ValueError("Unexpected window report counts")
    actual = windows[KEYS].copy()
    actual["flows"] = np.bincount(ids, minlength=len(windows))
    actual["parsed_packets"] = np.bincount(ids, weights=x[:, SETS["C"].index("total_packets")],
                                            minlength=len(windows)).astype(np.int64)
    cols = KEYS + ["flows", "parsed_packets"]
    expected = report.loc[report.split.eq("test"), cols]
    pd.testing.assert_frame_equal(actual[cols].sort_values(KEYS).reset_index(drop=True),
                                  expected.sort_values(KEYS).reset_index(drop=True), check_dtype=False)


def window_details(y, pred, ids, windows, family, name):
    n = len(windows)
    count = np.bincount(ids, minlength=n)
    correct = np.bincount(ids, weights=y == pred, minlength=n).astype(int)
    result = windows.copy()
    result["model"] = family
    result["feature_set"] = name
    result["flows"] = count
    result["correct"] = correct
    result["errors"] = count - correct
    result["correct_rate"] = correct / count
    return result


def evaluate(root, manifest_path, output):
    if output.exists():
        raise FileExistsError(output)
    dataset = root / "data/processed/ciciot2023/v2_dataset"
    manifest = json.loads(manifest_path.read_text())
    models = verify_models(root, manifest)
    print("Frozen model and report hashes: PASS (12 models, 2 reports)", flush=True)
    schema = json.loads((dataset / "report.json").read_text())
    if (schema["feature_sets"] != SETS or schema["metadata_columns"] != META
            or schema["window_seconds"] != 5):
        raise ValueError("Dataset schema mismatch")
    x, y, ids, windows = load_split(dataset, "test")
    verify_windows(dataset, windows, ids, x)
    print(f"Test window and split checks: PASS ({len(y)} flows, {len(windows)} windows)", flush=True)
    results, details = [], []

    def record(family, name, pred, elapsed=None, model_hash=None):
        if pred.shape != y.shape or not np.isin(pred, [0, 1]).all():
            raise ValueError("Invalid model predictions")
        pred = pred.astype(np.int8, copy=False)
        r = {"model": family, "feature_set": name, "prediction_seconds": elapsed,
             "model_sha256": model_hash, **metrics(y, pred, ids, windows)}
        # Per-scenario confusion counts, including classes absent in a scenario.
        for group in LABELS:
            mask = windows.capture_group.eq(group).to_numpy()[ids]
            tn, fp, fn, tp = np.bincount(2*y[mask] + pred[mask], minlength=4).tolist()
            r["by_scenario"][group].update(tn=tn, fp=fp, fn=fn, tp=tp)
        results.append(r)
        details.append(window_details(y, pred, ids, windows, family, name))
        print(json.dumps(r), flush=True)

    record("always_attack", None, np.ones_like(y))
    for m in models:
        family, name = m["model"], m["feature_set"]
        path = root / m["path"]
        if sha256(path) != m["sha256"]:
            raise ValueError("Model changed after initial verification")
        bundle = joblib.load(path)
        if bundle["features"] != m["features"] or bundle["protocol_encoding"] != ENCODING:
            raise ValueError("Saved bundle schema mismatch")
        model = bundle["model"]
        if list(model.classes_) != [0, 1] or model.n_features_in_ != len(m["features"]):
            raise ValueError("Estimator schema mismatch")
        indices = [SETS["C"].index(f) for f in m["features"]]
        a = np.ascontiguousarray(x[:, indices])
        if family == "lightgbm":
            a = pd.DataFrame(a, columns=m["features"])
        print(f"Evaluating {family} / {name}", flush=True)
        with threadpool_limits(limits=2):
            start = perf_counter()
            pred = model.predict(a)
            elapsed = perf_counter() - start
        record(family, name, pred, elapsed, m["sha256"])
        del a, pred, model, bundle
    report = {
        "scope": "Frozen models; CICIoT2023 temporal test; scenario-level labels",
        "primary_feature_set": "B", "secondary_feature_sets": ["A", "D"],
        "manifest_sha256": sha256(manifest_path),
        "dataset_sha256": {f: sha256(dataset / f) for f in
                           ("test.csv", "manifest.csv", "window_report.csv", "report.json")},
        "versions": {"sklearn": sklearn.__version__, "lightgbm": lightgbm.__version__,
                     "numpy": np.__version__, "pandas": pd.__version__, "joblib": joblib.__version__},
        "test_rows": len(y), "test_windows": len(windows), "results": results,
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    flat = pd.DataFrame([{k: v for k, v in r.items() if k != "by_scenario"} for r in results])
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        stage = Path(tmp) / "result"
        stage.mkdir()
        (stage / "report.json").write_text(json.dumps(report, indent=2) + "\n")
        flat.to_csv(stage / "comparison.csv", index=False)
        pd.concat(details, ignore_index=True).to_csv(stage / "window_metrics.csv", index=False)
        stage.rename(output)
    print(flat[["model", "feature_set", "balanced_accuracy", "fpr", "recall",
                "window_balanced_accuracy"]].to_string(index=False))
    print("Output:", output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=Path("docs/experiments/v2_evaluation_manifest.json"))
    parser.add_argument("--output", type=Path, default=Path("data/processed/ciciot2023/v2_internal_test"))
    args = parser.parse_args()
    evaluate(Path.cwd(), args.manifest, args.output)
