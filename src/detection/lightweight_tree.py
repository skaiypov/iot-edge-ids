"""Lightweight Decision Tree inference without ML libraries."""

import argparse
import csv
import json
import math
import struct
import time
from pathlib import Path

from src.features.schema import (
    FEATURES,
    SCHEMA_VERSION,
    encode_row,
)


FLOAT32 = struct.Struct("=f")


def to_float32(value):
    return FLOAT32.unpack(FLOAT32.pack(value))[0]


class LightweightTree:
    """Execute predictions using an exported decision tree."""

    def __init__(self, model_path):
        with open(model_path) as file:
            model = json.load(file)

        if model["format_version"] != 1:
            raise ValueError("Unsupported model format")

        if model["model_type"] != "decision_tree":
            raise ValueError("Unsupported model type")

        if model["schema_version"] != SCHEMA_VERSION:
            raise ValueError("Schema version mismatch")

        if model["features"] != FEATURES:
            raise ValueError("Feature schema mismatch")

        self.window_seconds = model["window_seconds"]
        self.nodes = model["nodes"]

        if len(self.nodes) != model["node_count"]:
            raise ValueError("Invalid node count")

    def predict(self, vector):
        if len(vector) != len(FEATURES):
            raise ValueError("Invalid feature count")

        if not all(math.isfinite(v) for v in vector):
            raise ValueError("Non-finite feature value")

        vector = [
            to_float32(value)
            for value in vector
        ]

        index = 0

        for _ in range(len(self.nodes)):
            node = self.nodes[index]

            if "prediction" in node:
                return node["prediction"]

            value = vector[node["feature"]]

            if value <= node["threshold"]:
                index = node["left"]
            else:
                index = node["right"]

        raise ValueError("Invalid tree structure")


def verify(model_path, input_path):
    start = time.perf_counter()

    model = LightweightTree(model_path)

    load_seconds = time.perf_counter() - start

    total = 0
    mismatches = 0
    inference_seconds = 0.0

    tn = fp = fn = tp = 0

    start = time.perf_counter()

    with open(input_path, newline="") as file:
        for row in csv.DictReader(file):
            vector = encode_row(row)

            expected = int(row["expected_prediction"])
            actual = int(row["label"])

            inference_start = time.perf_counter()

            prediction = model.predict(vector)

            inference_seconds += (
                time.perf_counter() - inference_start
            )

            total += 1
            mismatches += int(prediction != expected)

            if actual == 0:
                if prediction == 0:
                    tn += 1
                else:
                    fp += 1
            else:
                if prediction == 1:
                    tp += 1
                else:
                    fn += 1

    elapsed = time.perf_counter() - start

    if total == 0:
        raise ValueError("Empty verification dataset")

    print("=== LIGHTWEIGHT INFERENCE ===")
    print("Model nodes:", len(model.nodes))
    print("Model size:", Path(model_path).stat().st_size, "bytes")
    print("Records:", total)
    print("Prediction mismatches:", mismatches)
    print(f"Agreement: {(total-mismatches)/total:.6%}")
    print(f"Accuracy: {(tn+tp)/total:.6%}")

    print("\n=== CONFUSION MATRIX ===")
    print("TN:", tn)
    print("FP:", fp)
    print("FN:", fn)
    print("TP:", tp)

    print("\n=== PERFORMANCE ===")
    print(f"Model loading: {load_seconds:.6f} s")
    print(f"Total processing: {elapsed:.6f} s")
    print(f"Inference time: {inference_seconds:.6f} s")
    print(
        f"Mean inference: "
        f"{inference_seconds/total*1e6:.3f} us"
    )
    print(
        f"Processing throughput: "
        f"{total/elapsed:.2f} records/s"
    )

    if mismatches:
        raise SystemExit("Prediction equivalence test failed")

    print("\nPrediction equivalence test passed.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()

    parser.add_argument("model")
    parser.add_argument("input")

    args = parser.parse_args()

    verify(args.model, args.input)
