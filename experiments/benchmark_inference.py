"""Compare standard and lightweight Decision Tree inference."""

import argparse
import csv
import time
from itertools import islice
from pathlib import Path

from src.features.schema import (
    FEATURES,
    SCHEMA_VERSION,
    encode_row,
)


def benchmark(backend, model_path, input_path, batch_size):
    if batch_size <= 0:
        raise ValueError("Batch size must be positive")

    start = time.perf_counter()

    if backend == "standard":
        import joblib

        bundle = joblib.load(model_path)

        if bundle["features"] != FEATURES:
            raise ValueError("Feature schema mismatch")

        if bundle["schema_version"] != SCHEMA_VERSION:
            raise ValueError("Schema version mismatch")

        model = bundle["model"]

        def predict(vectors):
            return model.predict(vectors).tolist()

    else:
        from src.detection.lightweight_tree import LightweightTree

        model = LightweightTree(model_path)

        def predict(vectors):
            return [
                model.predict(vector)
                for vector in vectors
            ]

    initialization_time = time.perf_counter() - start

    total = 0
    correct = 0
    mismatches = 0
    inference_time = 0.0

    start = time.perf_counter()

    with open(input_path, newline="") as file:
        reader = csv.DictReader(file)

        while True:
            rows = list(islice(reader, batch_size))

            if not rows:
                break

            vectors = [
                encode_row(row)
                for row in rows
            ]

            inference_start = time.perf_counter()

            predictions = predict(vectors)

            inference_time += (
                time.perf_counter() - inference_start
            )

            for row, prediction in zip(rows, predictions):
                total += 1

                correct += int(
                    prediction == int(row["label"])
                )

                mismatches += int(
                    prediction != int(
                        row["expected_prediction"]
                    )
                )

    elapsed = time.perf_counter() - start

    if total == 0:
        raise ValueError("Empty verification dataset")

    print("=== INFERENCE BENCHMARK ===")
    print("Backend:", backend)
    print("Batch size:", batch_size)
    print("Records:", total)
    print("Model size:", Path(model_path).stat().st_size, "bytes")
    print("Prediction mismatches:", mismatches)

    print(f"Accuracy: {correct / total:.6%}")
    print(f"Initialization: {initialization_time:.6f} s")
    print(f"Inference time: {inference_time:.6f} s")
    print(f"Total processing: {elapsed:.6f} s")

    print(
        f"Mean inference per record: "
        f"{inference_time / total * 1e6:.3f} us"
    )

    print(
        f"Processing throughput: "
        f"{total / elapsed:.2f} records/s"
    )

    if mismatches:
        raise SystemExit("Prediction verification failed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--backend",
        choices=["standard", "lightweight"],
        required=True,
    )

    parser.add_argument("--model", required=True)
    parser.add_argument("--input", required=True)
    parser.add_argument("--batch", type=int, default=1)

    args = parser.parse_args()

    benchmark(
        args.backend,
        args.model,
        args.input,
        args.batch,
    )
