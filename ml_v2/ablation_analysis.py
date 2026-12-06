import json
import hashlib
from pathlib import Path

import numpy as np
import pandas as pd
import joblib

from sklearn.base import clone
from sklearn.metrics import roc_curve

from ml_v2.train_models import numeric_features
from ml_v2.optimize_threshold import threshold_metrics


base = Path("reports/ml_v2")
model_dir = base / "models"
output = base / "ablation"

output.mkdir(parents=True, exist_ok=True)

training = json.loads(
    (model_dir / "validation_results.json").read_text()
)

optimization = json.loads(
    (model_dir / "threshold_optimization.json").read_text()
)

model_path = model_dir / "random_forest.joblib"


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


original_hash = sha256(model_path)

if original_hash != optimization["models"][
    "random_forest"
]["model_sha256"]:
    raise ValueError("Original model integrity check failed")


artifact = joblib.load(model_path)

original_model = artifact["model"]
features = artifact["features"]

train_path = base / "splits" / "train.csv"
validation_path = base / "splits" / "validation.csv"

if sha256(train_path) != training["training_sha256"]:
    raise ValueError("Training dataset changed")

if sha256(validation_path) != training["validation_sha256"]:
    raise ValueError("Validation dataset changed")

train = pd.read_csv(train_path)
validation = pd.read_csv(validation_path)

y_train = train["binary_label"]
y_validation = validation["binary_label"]

dominant = "pslist.nprocs64bit"

experiments = {
    "without_dominant_feature": [
        f for f in features if f != dominant
    ],

    "dominant_feature_only": [
        dominant
    ],

    "without_pslist_family": [
        f for f in features
        if not f.startswith("pslist.")
    ]
}

result = {
    "training_rows": len(train),
    "validation_rows": len(validation),
    "test_dataset_accessed": False,
    "original_model_modified": False,
    "exploratory_analysis": True,
    "experiments": {}
}

result["experiments"]["original_baseline"] = {
    "feature_count": len(features),
    "metrics": optimization["models"][
        "random_forest"
    ]["optimized"]
}

for name, selected in experiments.items():

    print("\n===== EXPERIMENT:", name, "=====")

    X_train = numeric_features(train, selected)
    X_validation = numeric_features(
        validation, selected
    )

    model = clone(original_model)

    model.fit(X_train, y_train)

    scores = model.predict_proba(X_validation)[:, 1]

    fpr, tpr, thresholds = roc_curve(
        y_validation,
        scores,
        drop_intermediate=False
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

    best = balanced.max()

    tied = thresholds[
        np.isclose(
            balanced, best,
            rtol=0, atol=1e-12
        )
    ]

    threshold = min(
        tied,
        key=lambda t: (abs(t - 0.5), t)
    )

    metrics = threshold_metrics(
        y_validation,
        scores,
        threshold
    )

    result["experiments"][name] = {
        "feature_count": len(selected),
        "features": selected,
        "metrics": metrics
    }

    joblib.dump({
        "model": model,
        "features": selected,
        "threshold": float(threshold),
        "exploratory_only": True
    }, output / f"{name}.joblib")

    print("Features:", len(selected))
    print(json.dumps(metrics, indent=2))


if sha256(model_path) != original_hash:
    raise ValueError("Original model was modified")

report = output / "ablation_results.json"

report.write_text(
    json.dumps(result, indent=2),
    encoding="utf-8"
)

rows = []

for name, experiment in result["experiments"].items():

    metrics = experiment["metrics"]

    rows.append({
        "experiment": name,
        "features": experiment["feature_count"],
        "threshold": metrics["threshold"],
        "balanced_accuracy": metrics["balanced_accuracy"],
        "recall": metrics["recall"],
        "specificity": metrics["specificity"],
        "roc_auc": metrics["roc_auc"],
        "average_precision": metrics["average_precision"]
    })

comparison = pd.DataFrame(rows)

comparison.to_csv(
    output / "ablation_comparison.csv",
    index=False
)

print("\n===== ABLATION COMPARISON =====")
print(comparison.round(4).to_string(index=False))

print("\nOriginal model modified: False")
print("Test dataset accessed: False")
print("Report saved:", report)
