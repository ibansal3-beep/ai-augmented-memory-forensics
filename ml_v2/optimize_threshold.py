import argparse
import hashlib
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from sklearn.metrics import (
    balanced_accuracy_score,
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    roc_auc_score,
    average_precision_score,
    roc_curve
)

from ml_v2.train_models import numeric_features


def threshold_metrics(y, scores, threshold):

    predictions = (scores >= threshold).astype(int)

    tn, fp, fn, tp = confusion_matrix(
        y, predictions, labels=[0, 1]
    ).ravel()

    return {
        "threshold": float(threshold),

        "accuracy": float(
            accuracy_score(y, predictions)
        ),

        "balanced_accuracy": float(
            balanced_accuracy_score(y, predictions)
        ),

        "precision": float(
            precision_score(
                y, predictions, zero_division=0
            )
        ),

        "recall": float(
            recall_score(
                y, predictions, zero_division=0
            )
        ),

        "f1": float(
            f1_score(
                y, predictions, zero_division=0
            )
        ),

        "specificity": float(tn / (tn + fp)),

        "false_positive_rate": float(
            fp / (tn + fp)
        ),

        "roc_auc": float(
            roc_auc_score(y, scores)
        ),

        "average_precision": float(
            average_precision_score(y, scores)
        ),

        "confusion_matrix": {
            "TN": int(tn),
            "FP": int(fp),
            "FN": int(fn),
            "TP": int(tp)
        }
    }


def optimize(split_dir, model_dir):

    split_dir = Path(split_dir)
    model_dir = Path(model_dir)

    validation_path = split_dir / "validation.csv"

    training_report = json.loads(
        (model_dir / "validation_results.json").read_text()
    )

    validation_hash = hashlib.sha256(
        validation_path.read_bytes()
    ).hexdigest()

    if validation_hash != training_report["validation_sha256"]:
        raise ValueError("Validation dataset hash mismatch")

    validation = pd.read_csv(validation_path)
    y = validation["binary_label"]

    result = {
        "validation_rows": len(validation),
        "validation_sha256": validation_hash,
        "test_dataset_used": False,
        "models_retrained": False,
        "selection_metric": "validation_balanced_accuracy",
        "probability_calibration_performed": False,
        "models": {}
    }

    for name in [
        "logistic_regression",
        "random_forest"
    ]:

        path = model_dir / f"{name}.joblib"

        artifact = joblib.load(path)

        model = artifact["model"]
        features = artifact["features"]

        X = numeric_features(validation, features)

        scores = model.predict_proba(X)[:, 1]

        fpr, tpr, thresholds = roc_curve(
            y, scores, drop_intermediate=False
        )

        valid = (
            np.isfinite(thresholds)
            & (thresholds >= 0)
            & (thresholds <= 1)
        )

        thresholds = thresholds[valid]

        balanced = (
            tpr[valid] + 1 - fpr[valid]
        ) / 2

        maximum = balanced.max()

        tied = thresholds[
            np.isclose(
                balanced, maximum,
                rtol=0, atol=1e-12
            )
        ]

        # Resolve ties using the threshold
        # closest to the default of 0.5.
        best_threshold = min(
            tied,
            key=lambda t: (abs(t - 0.5), t)
        )

        default = threshold_metrics(
            y, scores, 0.5
        )

        optimized = threshold_metrics(
            y, scores, best_threshold
        )

        result["models"][name] = {
            "default": default,
            "optimized": optimized,
            "model_sha256": hashlib.sha256(
                path.read_bytes()
            ).hexdigest()
        }

        print("\nMODEL:", name)
        print("Default balanced accuracy:",
              default["balanced_accuracy"])

        print("\nOPTIMIZED PERFORMANCE:")
        print(json.dumps(optimized, indent=2))

    best = max(
        result["models"],
        key=lambda name: (
            result["models"][name]["optimized"][
                "balanced_accuracy"
            ],
            result["models"][name]["optimized"][
                "average_precision"
            ]
        )
    )

    result["selected_model"] = best

    result["selected_threshold"] = (
        result["models"][best]["optimized"]["threshold"]
    )

    output = model_dir / "threshold_optimization.json"

    output.write_text(
        json.dumps(result, indent=2),
        encoding="utf-8"
    )

    print("\n===== OPTIMIZATION COMPLETE =====")
    print("Selected model:", best)
    print("Selected threshold:",
          result["selected_threshold"])
    print("Test dataset used: False")
    print("Report:", output)

    return result


if __name__ == "__main__":

    parser = argparse.ArgumentParser()

    parser.add_argument("--split-dir", required=True)
    parser.add_argument("--model-dir", required=True)

    args = parser.parse_args()

    optimize(args.split_dir, args.model_dir)
