"""Compare fixed LightGBM configurations on train and validation only."""
import argparse
import json
import tempfile
from pathlib import Path
from time import perf_counter

import joblib
import lightgbm
import numpy as np
import pandas as pd
from lightgbm import LGBMClassifier
from threadpoolctl import threadpool_limits

from training.compare_trees_v2 import (
    SETS, META, KEYS, LABELS, load_split, weights, metrics,
)
from training.compare_flow_models_v2 import FEATURE_SETS

PARAMS = dict(objective="binary", n_estimators=64, learning_rate=0.1,
              max_depth=8, num_leaves=31, min_child_samples=20,
              n_jobs=2, random_state=42, deterministic=True,
              force_col_wise=True, verbosity=-1)


def compare(root, output):
    if output.exists():
        raise FileExistsError(output)
    schema = json.loads((root / "report.json").read_text())
    if (schema["feature_sets"] != SETS or schema["metadata_columns"] != META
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
    results = []
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        stage = Path(tmp) / "result"
        models = stage / "models"
        models.mkdir(parents=True)
        for name, cols in FEATURE_SETS.items():
            indices = [SETS["C"].index(f) for f in cols]
            a = pd.DataFrame(np.ascontiguousarray(x[:, indices]), columns=cols)
            b = pd.DataFrame(np.ascontiguousarray(xv[:, indices]), columns=cols)
            model = LGBMClassifier(**PARAMS)
            print(f"Training lightgbm / {name}", flush=True)
            with threadpool_limits(limits=2):
                start = perf_counter()
                model.fit(a, y, sample_weight=w)
                fit_seconds = perf_counter() - start
                start = perf_counter()
                pred = model.predict(b)
                prediction_seconds = perf_counter() - start
            if not np.isin(pred, [0, 1]).all():
                raise ValueError("Unexpected predictions")
            path = models / f"lightgbm_{name}.joblib"
            joblib.dump({"model": model, "features": cols,
                         "protocol_encoding": {"TCP": 6, "UDP": 17}},
                        path, compress=0)
            # Native format may be useful for later edge deployment.
            native = path.with_suffix(".txt")
            model.booster_.save_model(str(native))
            trees = model.booster_.dump_model()["tree_info"]
            result = {
                "model": "lightgbm", "feature_set": name,
                "feature_count": len(cols), "weighting": "class_balanced",
                "fit_seconds": fit_seconds,
                "validation_prediction_seconds": prediction_seconds,
                "model_bytes": path.stat().st_size,
                "native_model_bytes": native.stat().st_size,
                "model_path": f"models/{path.name}",
                "native_model_path": f"models/{native.name}",
                "trees": len(trees),
                "nodes": sum(2 * tree["num_leaves"] - 1 for tree in trees),
                **metrics(yv, pred, iv, wv),
            }
            results.append(result)
            print(json.dumps(result), flush=True)
            del a, b, model
        report = {
            "scope": "Train and validation only; scenario labels; fixed settings",
            "lightgbm_version": lightgbm.__version__,
            "feature_sets": FEATURE_SETS,
            "training_rows": len(y), "validation_rows": len(yv),
            "training_windows": len(windows), "validation_windows": len(wv),
            "parameters": PARAMS,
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
    parser.add_argument("--dataset", type=Path,
                        default=Path("data/processed/ciciot2023/v2_dataset"))
    parser.add_argument("--output", type=Path,
                        default=Path("data/processed/ciciot2023/v2_lightgbm_comparison"))
    args = parser.parse_args()
    compare(args.dataset, args.output)
