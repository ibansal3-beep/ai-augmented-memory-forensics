import argparse
import hashlib
import json
from pathlib import Path

import joblib
import pandas as pd

from ml_v2.train_models import numeric_features
from ml_v2.optimize_threshold import threshold_metrics


def sha256(path):
    return hashlib.sha256(
        Path(path).read_bytes()
    ).hexdigest()


def evaluate_test(split_dir, model_dir):

    split_dir = Path(split_dir)
    model_dir = Path(model_dir)

    optimization = json.loads(
        (model_dir / "threshold_optimization.json").read_text()
    )

    training = json.loads(
        (model_dir / "validation_results.json").read_text()
    )

    split_summary = json.loads(
        (split_dir / "split_summary.json").read_text()
    )

    if not split_summary["partition_overlap_checks_passed"]:
        raise ValueError("Partition validation failed")

    name = optimization["selected_model"]
    threshold = optimization["selected_threshold"]

    model_path = model_dir / f"{name}.joblib"

    expected_hash = optimization["models"][name][
        "model_sha256"
    ]

    if sha256(model_path) != expected_hash:
        raise ValueError("Model integrity check failed")

    if sha256(split_dir / "train.csv") != training[
        "training_sha256"
    ]:
        raise ValueError("Training dataset changed")

    if sha256(split_dir / "validation.csv") != training[
        "validation_sha256"
    ]:
        raise ValueError("Validation dataset changed")

    artifact = joblib.load(model_path)

    model = artifact["model"]
    features = artifact["features"]

    if features != training["selected_features"]:
        raise ValueError("Feature schema mismatch")

    test_path = split_dir / "test.csv"

    test = pd.read_csv(test_path)

    if len(test) != split_summary["partitions"]["test"]["rows"]:
        raise ValueError("Test row count mismatch")

    if test["binary_label"].nunique() != 2:
        raise ValueError("Both test classes are required")

    X = numeric_features(test, features)
    y = test["binary_label"]

    scores = model.predict_proba(X)[:, 1]

    metrics = threshold_metrics(
        y, scores, threshold
    )

    default_metrics = threshold_metrics(
        y, scores, 0.5
    )

    baseline_metrics = threshold_metrics(
        y, [1.0] * len(y), 0.5
    ) if False else None

    predictions = test[[
        "source_file",
        "source_sha256",
        "source_row",
        "candidate_group",
        "category_label",
        "binary_label"
    ]].copy()

    predictions["model_score"] = scores

    predictions["predicted_label"] = (
        scores >= threshold
    ).astype(int)

    predictions["correct"] = (
        predictions["predicted_label"] ==
        predictions["binary_label"]
    )

    category_results = {}

    for category, rows in predictions.groupby(
        "category_label"
    ):

        category_results[category] = {
            "records": len(rows),
            "correct": int(rows["correct"].sum()),
            "incorrect": int(
                (~rows["correct"]).sum()
            ),
            "correct_classification_rate": float(
                rows["correct"].mean()
            )
        }

    result = {
        "selected_model": name,
        "selected_threshold": threshold,
        "model_sha256": sha256(model_path),
        "test_sha256": sha256(test_path),
        "test_rows": len(test),
        "feature_count": len(features),

        "test_class_distribution": {
            str(k): int(v)
            for k, v in y.value_counts().items()
        },

        "validation_performance":
            optimization["models"][name]["optimized"],

        "test_performance": metrics,

        "default_threshold_test_performance":
            default_metrics,

        "majority_class_test_accuracy": float(
            (y == 1).mean()
        ),

        "majority_class_balanced_accuracy": 0.5,

        "category_results": category_results,

        "model_retrained": False,
        "threshold_changed": False,
        "probability_calibration_performed": False,
        "candidate_group_identity_verified": False,
        "independent_ground_truth_verified": False
    }

    predictions.to_csv(
        model_dir / "test_predictions.csv",
        index=False
    )

    output = model_dir / "test_results.json"

    output.write_text(
        json.dumps(result, indent=2),
        encoding="utf-8"
    )

    print(json.dumps(result, indent=2))
    print("\n===== FINAL TEST EVALUATION COMPLETE =====")
    print("Report:", output)

    return result


if __name__ == "__main__":

    parser = argparse.ArgumentParser()

    parser.add_argument("--split-dir", required=True)
    parser.add_argument("--model-dir", required=True)

    args = parser.parse_args()

    evaluate_test(
        args.split_dir,
        args.model_dir
    )
