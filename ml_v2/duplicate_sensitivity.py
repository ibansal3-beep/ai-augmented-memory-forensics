import hashlib
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from sklearn.base import clone
from sklearn.metrics import roc_curve

from ml_v2.train_models import numeric_features
from ml_v2.optimize_threshold import threshold_metrics


base = Path("reports/ml_v2")
model_dir = base / "models"
output = base / "duplicate_sensitivity"

output.mkdir(parents=True, exist_ok=True)


def sha256(path):
    return hashlib.sha256(
        path.read_bytes()
    ).hexdigest()


training = json.loads(
    (model_dir / "validation_results.json").read_text()
)

optimization = json.loads(
    (model_dir / "threshold_optimization.json").read_text()
)

model_path = model_dir / "random_forest.joblib"
original_hash = sha256(model_path)

expected_hash = optimization["models"][
    "random_forest"
]["model_sha256"]

if original_hash != expected_hash:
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

X_train = numeric_features(train, features)
X_validation = numeric_features(validation, features)

y_validation = validation["binary_label"]

# Deduplicate identical model inputs within the
# same candidate group and binary class.

duplicate_keys = X_train.copy()

duplicate_keys["candidate_group"] = (
    train["candidate_group"]
)

duplicate_keys["binary_label"] = (
    train["binary_label"]
)

keep = ~duplicate_keys.duplicated(keep="first")

deduplicated = train.loc[keep].copy()

removed = train.loc[~keep].copy()

print("Original training records:", len(train))
print("Deduplicated training records:", len(deduplicated))
print("Removed duplicate records:", len(removed))

print("\nOriginal class distribution:")
print(train["binary_label"].value_counts())

print("\nDeduplicated class distribution:")
print(deduplicated["binary_label"].value_counts())

X_deduplicated = numeric_features(
    deduplicated, features
)

y_deduplicated = deduplicated["binary_label"]

if y_deduplicated.nunique() != 2:
    raise ValueError("Both classes are required")

# Train a separate experimental model.

model = clone(original_model)

model.fit(
    X_deduplicated,
    y_deduplicated
)

scores = model.predict_proba(X_validation)[:, 1]

original_threshold = optimization["models"][
    "random_forest"
]["optimized"]["threshold"]

# Compare at the same frozen threshold first.

fixed_metrics = threshold_metrics(
    y_validation,
    scores,
    original_threshold
)

# Independently optimize the exploratory model
# on validation data.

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

maximum = balanced.max()

tied = thresholds[
    np.isclose(
        balanced, maximum,
        rtol=0, atol=1e-12
    )
]

new_threshold = min(
    tied,
    key=lambda t: (abs(t - 0.5), t)
)

optimized_metrics = threshold_metrics(
    y_validation,
    scores,
    new_threshold
)

baseline = optimization["models"][
    "random_forest"
]["optimized"]

result = {
    "original_training_rows": len(train),

    "deduplicated_training_rows": len(deduplicated),

    "removed_duplicate_rows": len(removed),

    "removed_percentage": float(
        len(removed) / len(train) * 100
    ),

    "feature_count": len(features),

    "validation_rows": len(validation),

    "original_model_sha256": original_hash,

    "original_baseline": baseline,

    "deduplicated_fixed_threshold": fixed_metrics,

    "deduplicated_optimized_threshold": optimized_metrics,

    "deduplicated_class_distribution": {
        str(k): int(v)
        for k, v in y_deduplicated.value_counts().items()
    },

    "test_dataset_accessed": False,

    "original_model_modified": False,

    "exploratory_only": True
}

if sha256(model_path) != original_hash:
    raise ValueError("Original model changed")

joblib.dump({
    "model": model,
    "features": features,
    "threshold": float(new_threshold),
    "exploratory_only": True
}, output / "deduplicated_random_forest.joblib")

removed[[
    "source_file",
    "source_sha256",
    "source_row",
    "candidate_group",
    "category_label",
    "binary_label"
]].to_csv(
    output / "removed_duplicate_records.csv",
    index=False
)

report_path = output / "duplicate_sensitivity_results.json"

report_path.write_text(
    json.dumps(result, indent=2),
    encoding="utf-8"
)

comparison = pd.DataFrame({
    "original_baseline": baseline,
    "deduplicated_fixed_threshold": fixed_metrics,
    "deduplicated_optimized_threshold": optimized_metrics
}).T

columns = [
    "threshold",
    "accuracy",
    "balanced_accuracy",
    "precision",
    "recall",
    "specificity",
    "f1",
    "roc_auc",
    "average_precision"
]

comparison = comparison[columns].astype(float)

comparison.to_csv(
    output / "duplicate_sensitivity_comparison.csv"
)

print("\n===== DUPLICATE SENSITIVITY COMPARISON =====")
print(comparison.round(4).to_string())

print("\nOriginal model modified: False")
print("Test dataset accessed: False")
print("Report saved:", report_path)
