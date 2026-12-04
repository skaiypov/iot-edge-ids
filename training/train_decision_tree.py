"""Train and evaluate the pilot Decision Tree IDS."""

import csv
import json
import time
from collections import Counter
from pathlib import Path

import joblib
import numpy as np
import sklearn

from sklearn.tree import DecisionTreeClassifier
from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
)

from src.features.schema import (
    FEATURES,
    SCHEMA_VERSION,
    encode_row,
)


DATASET = Path(
    "data/processed/ciciot2023/pilot/dataset.csv"
)

MODEL_PATH = Path(
    "models/pilot_decision_tree.joblib"
)

REPORT_PATH = Path(
    "data/processed/ciciot2023/pilot/tree_report.json"
)


TRAIN_CAPTURES = {
    "benign/BenignTraffic.pcap",
    "benign/BenignTraffic1.pcap",
    "attacks/dos_tcp/DoS-TCP_Flood.pcap",
    "attacks/dos_udp/DoS-UDP_Flood.pcap",
}

TEST_CAPTURES = {
    "benign/BenignTraffic2.pcap",
    "benign/BenignTraffic3.pcap",
    "attacks/dos_tcp/DoS-TCP_Flood1.pcap",
    "attacks/dos_udp/DoS-UDP_Flood1.pcap",
}

RESERVED_CAPTURES = {
    "attacks/recon_portscan/Recon-PortScan.pcap",
}


def load_dataset():
    x_train, y_train = [], []
    x_test, y_test = [], []
    test_sources = []
    source_counts = Counter()
    reserved = 0

    with DATASET.open(newline="") as file:
        for row in csv.DictReader(file):
            source = row["source_capture"]
            source_counts[source] += 1

            if source in RESERVED_CAPTURES:
                reserved += 1
                continue

            vector = encode_row(row)
            label = int(row["label"])

            if source in TRAIN_CAPTURES:
                x_train.append(vector)
                y_train.append(label)

            elif source in TEST_CAPTURES:
                x_test.append(vector)
                y_test.append(label)
                test_sources.append(source)

            else:
                raise ValueError(f"Unknown capture: {source}")

    expected = (
        TRAIN_CAPTURES
        | TEST_CAPTURES
        | RESERVED_CAPTURES
    )

    if set(source_counts) != expected:
        raise ValueError("Capture manifest mismatch")

    return (
        np.asarray(x_train, dtype=np.float32),
        np.asarray(y_train, dtype=np.int32),
        np.asarray(x_test, dtype=np.float32),
        np.asarray(y_test, dtype=np.int32),
        np.asarray(test_sources),
        reserved,
    )


def evaluate(y_true, y_pred):
    tn, fp, fn, tp = confusion_matrix(
        y_true, y_pred, labels=[0, 1]
    ).ravel()

    return {
        "accuracy": float(
            accuracy_score(y_true, y_pred)
        ),
        "balanced_accuracy": float(
            balanced_accuracy_score(y_true, y_pred)
        ),
        "precision": float(
            precision_score(
                y_true, y_pred, zero_division=0
            )
        ),
        "recall": float(
            recall_score(
                y_true, y_pred, zero_division=0
            )
        ),
        "f1_score": float(
            f1_score(
                y_true, y_pred, zero_division=0
            )
        ),
        "false_positive_rate": (
            float(fp / (fp + tn))
            if fp + tn else None
        ),
        "confusion_matrix": {
            "TN": int(tn),
            "FP": int(fp),
            "FN": int(fn),
            "TP": int(tp),
        },
    }


def main():
    (
        x_train,
        y_train,
        x_test,
        y_test,
        test_sources,
        reserved,
    ) = load_dataset()

    print("=== DATASET SPLIT ===")
    print("Train:", x_train.shape)
    print("Pilot test:", x_test.shape)
    print("Reserved:", reserved)

    model = DecisionTreeClassifier(
        max_depth=8,
        min_samples_leaf=20,
        class_weight="balanced",
        criterion="gini",
        random_state=42,
    )

    start = time.perf_counter()
    model.fit(x_train, y_train)
    training_time = time.perf_counter() - start

    start = time.perf_counter()
    predictions = model.predict(x_test)
    inference_time = time.perf_counter() - start

    metrics = evaluate(y_test, predictions)

    majority_label = Counter(
        y_train.tolist()
    ).most_common(1)[0][0]

    baseline = evaluate(
        y_test,
        np.full_like(y_test, majority_label),
    )

    per_capture = {}

    for source in sorted(TEST_CAPTURES):
        mask = test_sources == source
        actual = y_test[mask]
        predicted = predictions[mask]

        per_capture[source] = {
            "records": int(mask.sum()),
            "correct": int(
                (actual == predicted).sum()
            ),
            "accuracy": float(
                (actual == predicted).mean()
            ),
            "predicted_attack_rate": float(
                predicted.mean()
            ),
        }

    MODEL_PATH.parent.mkdir(
        parents=True, exist_ok=True
    )

    joblib.dump({
        "model": model,
        "features": FEATURES,
        "schema_version": SCHEMA_VERSION,
        "sklearn_version": sklearn.__version__,
        "window_seconds": 5,
    }, MODEL_PATH)

    report = {
        "experiment": "pilot_decision_tree",
        "evaluation_scope": "capture_file_holdout",
        "train_captures": sorted(TRAIN_CAPTURES),
        "test_captures": sorted(TEST_CAPTURES),
        "reserved_captures": sorted(RESERVED_CAPTURES),
        "train_records": len(y_train),
        "test_records": len(y_test),
        "reserved_records": reserved,
        "feature_count": len(FEATURES),
        "model_parameters": model.get_params(),
        "training_seconds": training_time,
        "batch_inference_seconds": inference_time,
        "model_size_bytes": MODEL_PATH.stat().st_size,
        "tree_depth": int(model.get_depth()),
        "tree_nodes": int(model.tree_.node_count),
        "tree_leaves": int(model.get_n_leaves()),
        "metrics": metrics,
        "majority_baseline": baseline,
        "per_capture": per_capture,
        "feature_importance": dict(
            zip(
                FEATURES,
                model.feature_importances_.tolist(),
            )
        ),
        "versions": {
            "numpy": np.__version__,
            "scikit_learn": sklearn.__version__,
            "joblib": joblib.__version__,
        },
    }

    report_json = json.dumps(
        report, indent=4, allow_nan=False
    )

    temporary_report = REPORT_PATH.with_suffix(".json.tmp")
    temporary_report.write_text(report_json)
    temporary_report.replace(REPORT_PATH)

    print("\n=== TRAINING REPORT ===")
    print(json.dumps(report, indent=4))
    print(f"\nModel saved: {MODEL_PATH}")
    print(f"Report saved: {REPORT_PATH}")


if __name__ == "__main__":
    main()
