"""Export a trained Decision Tree to a lightweight JSON format."""

import csv
import json
from pathlib import Path

import joblib
import numpy as np

from src.features.schema import (
    FEATURES,
    SCHEMA_VERSION,
    encode_row,
)

from training.train_decision_tree import TEST_CAPTURES


MODEL_PATH = Path("models/pilot_decision_tree.joblib")
OUTPUT_PATH = Path("models/pilot_decision_tree.json")

DATASET_PATH = Path(
    "data/processed/ciciot2023/pilot/dataset.csv"
)

VERIFICATION_PATH = Path(
    "data/processed/ciciot2023/pilot/verification.csv"
)


def main():
    bundle = joblib.load(MODEL_PATH)
    model = bundle["model"]

    if bundle["features"] != FEATURES:
        raise ValueError("Feature schema mismatch")

    if bundle["schema_version"] != SCHEMA_VERSION:
        raise ValueError("Schema version mismatch")

    tree = model.tree_
    nodes = []

    for index in range(tree.node_count):
        left = int(tree.children_left[index])
        right = int(tree.children_right[index])

        if left == -1 and right == -1:
            class_index = int(
                np.argmax(tree.value[index][0])
            )

            nodes.append({
                "prediction": int(
                    model.classes_[class_index]
                )
            })

        else:
            nodes.append({
                "feature": int(tree.feature[index]),
                "threshold": float(tree.threshold[index]),
                "left": left,
                "right": right,
            })

    exported = {
        "format_version": 1,
        "model_type": "decision_tree",
        "schema_version": SCHEMA_VERSION,
        "features": FEATURES,
        "window_seconds": bundle["window_seconds"],
        "node_count": len(nodes),
        "nodes": nodes,
    }

    OUTPUT_PATH.write_text(
        json.dumps(
            exported,
            separators=(",", ":"),
            allow_nan=False,
        )
    )

    rows = []

    with DATASET_PATH.open(newline="") as file:
        for row in csv.DictReader(file):
            if row["source_capture"] in TEST_CAPTURES:
                rows.append(row)

    vectors = np.asarray(
        [encode_row(row) for row in rows],
        dtype=np.float32,
    )

    predictions = model.predict(vectors)

    with VERIFICATION_PATH.open("w", newline="") as file:
        writer = csv.DictWriter(
            file,
            fieldnames=FEATURES + [
                "label",
                "expected_prediction",
            ],
        )

        writer.writeheader()

        for row, prediction in zip(rows, predictions):
            result = {
                name: row[name]
                for name in FEATURES
            }

            result["label"] = row["label"]
            result["expected_prediction"] = int(prediction)

            writer.writerow(result)

    print("=== MODEL EXPORT ===")
    print("Exported nodes:", len(nodes))
    print("JSON size:", OUTPUT_PATH.stat().st_size, "bytes")
    print("Joblib size:", MODEL_PATH.stat().st_size, "bytes")
    print("Verification records:", len(rows))
    print("Export completed successfully.")


if __name__ == "__main__":
    main()
