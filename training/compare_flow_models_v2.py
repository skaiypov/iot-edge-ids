"""Compare flow-only classifiers using fixed settings and validation only."""
import argparse
import json
import tempfile
import warnings
from pathlib import Path
from time import perf_counter

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.exceptions import ConvergenceWarning
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import Pipeline
from sklearn.tree import DecisionTreeClassifier
from threadpoolctl import threadpool_limits

from training.compare_trees_v2 import (
    BASE, EXTRA, SETS, META, KEYS, LABELS, PARAMS,
    load_split, weights, metrics,
)

SIZE_FEATURES = {
    "total_bytes", "forward_bytes", "backward_bytes",
    "mean_packet_size", "min_packet_size", "max_packet_size",
    "flow_bytes_per_window_second", "packet_size_std",
}
FEATURE_SETS = {
    "A": BASE,
    "B": BASE + EXTRA,
    "D": [f for f in BASE + EXTRA if f not in SIZE_FEATURES],
}
RF_PARAMS = dict(n_estimators=32, max_depth=8, min_samples_leaf=20,
                 max_samples=300_000, bootstrap=True, n_jobs=2,
                 random_state=42)
LR_PARAMS = dict(C=1.0, solver="lbfgs", max_iter=200,
                 random_state=42)


def make_models(n):
    return {
        "decision_tree": DecisionTreeClassifier(**PARAMS),
        "logistic_regression": Pipeline([
            ("scale", StandardScaler()),
            ("classifier", LogisticRegression(**LR_PARAMS)),
        ]),
        "random_forest": RandomForestClassifier(
            **{**RF_PARAMS, "max_samples": min(n, RF_PARAMS["max_samples"])}
        ),
    }


def compare(root, output):
    if output.exists():
        raise FileExistsError(output)
    schema = json.loads((root / "report.json").read_text())
    if (schema["feature_sets"] != SETS
        or schema["metadata_columns"] != META
        or schema["window_seconds"] != 5):
        raise ValueError("Unexpected dataset schema")
    x, y, ids, windows = load_split(root, "train")
    xv, yv, iv, wv = load_split(root, "validation")
    if set(map(tuple, windows[KEYS].to_numpy())) & set(map(tuple, wv[KEYS].to_numpy())):
        raise ValueError("Overlapping windows")
    for group in LABELS:
        t = windows.loc[windows.capture_group == group, "window_start"]
        v = wv.loc[wv.capture_group == group, "window_start"]
        if t.empty or v.empty or t.max() >= v.min():
            raise ValueError(f"Invalid temporal split: {group}")
    w = weights(y, ids, windows)["class_balanced"]
    all_features = SETS["C"]
    results = [{"model": "always_attack", "feature_set": None,
                **metrics(yv, np.ones_like(yv), iv, wv)}]
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        stage = Path(tmp) / "result"
        stage.mkdir()
        models = stage / "models"
        models.mkdir()
        for name, cols in FEATURE_SETS.items():
            indices = [all_features.index(f) for f in cols]
            a = np.ascontiguousarray(x[:, indices])
            b = np.ascontiguousarray(xv[:, indices])
            for family, model in make_models(len(y)).items():
                print(f"Training {family} / {name}", flush=True)
                with warnings.catch_warnings(record=True) as caught, threadpool_limits(limits=2):
                    warnings.simplefilter("always", ConvergenceWarning)
                    start = perf_counter()
                    if family == "logistic_regression":
                        model.fit(a, y, scale__sample_weight=w,
                                  classifier__sample_weight=w)
                    else:
                        model.fit(a, y, sample_weight=w)
                    fit_time = perf_counter() - start
                    start = perf_counter()
                    pred = model.predict(b)
                    pred_time = perf_counter() - start
                convergence = not any(issubclass(q.category, ConvergenceWarning) for q in caught)
                filename = f"{family}_{name}.joblib"
                path = models / filename
                joblib.dump({"model": model, "features": cols,
                             "protocol_encoding": {"TCP": 6, "UDP": 17}},
                            path, compress=0)
                result = {
                    "model": family, "feature_set": name,
                    "feature_count": len(cols), "weighting": "class_balanced",
                    "fit_seconds": fit_time,
                    "validation_prediction_seconds": pred_time,
                    "model_bytes": path.stat().st_size,
                    "converged_without_warning": convergence,
                    "warnings": [str(q.message) for q in caught],
                    "model_path": f"models/{filename}",
                    **metrics(yv, pred, iv, wv),
                }
                if family == "decision_tree":
                    result["nodes"] = model.tree_.node_count
                    result["depth"] = model.get_depth()
                elif family == "random_forest":
                    result["nodes"] = sum(t.tree_.node_count for t in model.estimators_)
                    result["trees"] = len(model.estimators_)
                    result["bootstrap_rows_per_tree"] = min(len(y), RF_PARAMS["max_samples"])
                else:
                    result["iterations"] = model.named_steps["classifier"].n_iter_.tolist()
                results.append(result)
                print(json.dumps(result), flush=True)
            del a, b
        report = {
            "scope": "Train and validation only; scenario labels; no final selection",
            "feature_sets": FEATURE_SETS,
            "training_rows": len(y), "validation_rows": len(yv),
            "training_windows": len(windows), "validation_windows": len(wv),
            "parameters": {"decision_tree": PARAMS, "random_forest": RF_PARAMS,
                           "logistic_regression": LR_PARAMS,
                           "scaler": "weighted StandardScaler"},
            "results": results,
        }
        (stage / "report.json").write_text(json.dumps(report, indent=2) + "\n")
        flat = pd.DataFrame([{k: v for k, v in r.items()
                             if not isinstance(v, (dict, list))} for r in results])
        flat.to_csv(stage / "comparison.csv", index=False)
        stage.rename(output)
    print(flat[["model", "feature_set", "balanced_accuracy", "fpr", "recall",
                "window_balanced_accuracy", "model_bytes"]].to_string(index=False))
    print("Output:", output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, default=Path("data/processed/ciciot2023/v2_dataset"))
    parser.add_argument("--output", type=Path, default=Path("data/processed/ciciot2023/v2_flow_comparison"))
    args = parser.parse_args()
    compare(args.dataset, args.output)
