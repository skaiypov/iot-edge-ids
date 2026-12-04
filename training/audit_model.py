"""Audit feature overlap and shortcut learning in the pilot model."""

from collections import defaultdict

import joblib
import numpy as np

from sklearn.base import clone
from sklearn.tree import export_text
from sklearn.metrics import confusion_matrix

from src.features.schema import FEATURES

from training.train_decision_tree import (
    load_dataset,
    evaluate,
    MODEL_PATH,
)


def print_metrics(name, actual, predicted):
    if len(actual) == 0:
        print(f"\n{name}: No records")
        return

    tn, fp, fn, tp = confusion_matrix(
        actual, predicted, labels=[0, 1]
    ).ravel()

    print(f"\n{name}")
    print("Records:", len(actual))
    print("Benign:", int((actual == 0).sum()))
    print("Attack:", int((actual == 1).sum()))
    print(f"Accuracy: {(tn + tp) / len(actual):.4%}")

    if fp + tn:
        print(f"FPR: {fp / (fp + tn):.4%}")

    if tp + fn:
        print(f"Recall: {tp / (tp + fn):.4%}")

    if len(np.unique(actual)) == 2:
        metrics = evaluate(actual, predicted)

        print(
            f"Balanced accuracy: "
            f"{metrics['balanced_accuracy']:.4%}"
        )
        print(f"F1-score: {metrics['f1_score']:.4%}")


def main():
    (
        x_train,
        y_train,
        x_test,
        y_test,
        test_sources,
        reserved,
    ) = load_dataset()

    bundle = joblib.load(MODEL_PATH)
    model = bundle["model"]

    if bundle["features"] != FEATURES:
        raise ValueError("Feature schema mismatch")

    print("=== FEATURE LEAKAGE AUDIT ===")

    for index, feature in enumerate(FEATURES):
        print(index, feature)

    print("\n=== TRAIN/TEST OVERLAP ===")

    # Match the actual float32 inputs used by the model.
    train_signatures = defaultdict(set)

    for vector, label in zip(x_train, y_train):
        train_signatures[vector.tobytes()].add(int(label))

    seen = np.asarray([
        vector.tobytes() in train_signatures
        for vector in x_test
    ], dtype=bool)

    unseen = ~seen

    print("Unique train vectors:", len(train_signatures))

    print(
        "Unique test vectors:",
        len({v.tobytes() for v in x_test}),
    )

    print("Seen test records:", int(seen.sum()))
    print("Unseen test records:", int(unseen.sum()))
    print(f"Overlap rate: {seen.mean():.4%}")

    same_label = 0
    opposite_label = 0

    for vector, label in zip(x_test, y_test):
        labels = train_signatures.get(vector.tobytes(), set())

        same_label += int(int(label) in labels)
        opposite_label += int((1 - int(label)) in labels)

    print("Seen with same label:", same_label)
    print("Seen with opposite label:", opposite_label)

    predictions = model.predict(x_test)

    print("\n=== PERFORMANCE BY FEATURE NOVELTY ===")

    print_metrics(
        "Previously seen feature vectors",
        y_test[seen],
        predictions[seen],
    )

    print_metrics(
        "Previously unseen feature vectors",
        y_test[unseen],
        predictions[unseen],
    )

    print("\n=== OVERLAP BY CAPTURE ===")

    for source in sorted(set(test_sources)):
        mask = test_sources == source

        print(source)
        print(f"  Overlap: {seen[mask].mean():.4%}")
        print(f"  Unseen records: {unseen[mask].sum()}")

    print("\n=== DECISION RULES ===")

    print(export_text(
        model,
        feature_names=FEATURES,
        max_depth=3,
    ))

    print("\n=== FEATURE ABLATION ===")

    size_features = {
        "max_packet_size",
        "min_packet_size",
        "mean_packet_size",
        "total_bytes",
        "forward_bytes",
        "backward_bytes",
    }

    experiments = {
        "All features": FEATURES,

        "Maximum packet size only": [
            "max_packet_size"
        ],

        "Protocol only": [
            "protocol"
        ],

        "Without maximum packet size": [
            name for name in FEATURES
            if name != "max_packet_size"
        ],

        "Without all packet size and byte features": [
            name for name in FEATURES
            if name not in size_features
        ],
    }

    for name, features in experiments.items():
        indices = [
            FEATURES.index(feature)
            for feature in features
        ]

        candidate = clone(model)

        candidate.fit(
            x_train[:, indices],
            y_train,
        )

        predicted = candidate.predict(
            x_test[:, indices]
        )

        print_metrics(name, y_test, predicted)

    print("\nAudit completed.")
    print("Original model was not modified.")
    print("Reserved attack records were not evaluated.")


if __name__ == "__main__":
    main()
