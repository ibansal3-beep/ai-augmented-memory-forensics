import hashlib
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from ml_v2.optimize_threshold import threshold_metrics


base = Path("reports/ml_v2")

output = base / "external_validation/transfer_model"

external_path = Path(
    "datasets/CIC-MalMem-2022/mirror/MalMem2022.csv"
)

model_path = output / "transfer_random_forest.joblib"

training_path = output / "transfer_training_results.json"

audit_path = (
    base / "external_validation/harmonization_audit.json"
)

original_path = base / "models/random_forest.joblib"


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


training = json.loads(training_path.read_text())


# 1. Verify model and dataset integrity.

checks = {
    "external_dataset": (
        sha256(external_path)
        == training["expected_external_sha256"]
    ),

    "transfer_model": (
        sha256(model_path)
        == training["model_sha256"]
    ),

    "original_model": (
        sha256(original_path)
        == training["original_model_sha256"]
    ),

    "harmonization_audit": (
        sha256(audit_path)
        == training["harmonization_audit_sha256"]
    ),

    "primary_training_dataset": (
        sha256(base / "splits/train.csv")
        == training["training_sha256"]
    ),

    "primary_validation_dataset": (
        sha256(base / "splits/validation.csv")
        == training["validation_sha256"]
    )
}

if not all(checks.values()):
    raise ValueError(
        f"Integrity verification failed: {checks}"
    )


# 2. Load the frozen transfer model.

artifact = joblib.load(model_path)

model = artifact["model"]
features = artifact["features"]
mapping = artifact["external_feature_mapping"]
threshold = artifact["threshold"]

if features != training["features"]:
    raise ValueError("Feature schema changed")

if mapping != training["external_feature_mapping"]:
    raise ValueError("Feature mapping changed")

if threshold != training["selected_threshold"]:
    raise ValueError("Classification threshold changed")


# 3. Load the external dataset.

external = pd.read_csv(external_path)

if len(external) != 58596:
    raise ValueError("Unexpected external dataset size")

labels = (
    external["Class"]
    .astype(str)
    .str.strip()
    .str.lower()
)

if set(labels.unique()) != {"benign", "malware"}:
    raise ValueError(
        f"Unexpected labels: {labels.unique()}"
    )

y = labels.map({
    "benign": 0,
    "malware": 1
}).astype(int)

if y.value_counts().to_dict() != {0: 29298, 1: 29298}:
    raise ValueError("Unexpected class distribution")


# 4. Apply the frozen feature mapping.

X = pd.DataFrame({
    primary: pd.to_numeric(
        external[target],
        errors="coerce"
    )
    for primary, target in mapping.items()
})

X = X[features]

X = X.replace([np.inf, -np.inf], np.nan)

if X.isna().any().any():
    raise ValueError("Missing harmonized feature values")


# 5. Perform inference without retraining.

positive_column = list(model.classes_).index(1)

scores = model.predict_proba(X)[:, positive_column]

predictions = (scores >= threshold).astype(int)

metrics = threshold_metrics(
    y, scores, threshold
)

default_metrics = threshold_metrics(
    y, scores, 0.5
)


# 6. Preserve record-level predictions.

records = pd.DataFrame({
    "source_row": np.arange(1, len(external) + 1),
    "source_sha256": training["expected_external_sha256"],
    "category": external["Category"],
    "class_label": external["Class"],
    "binary_label": y,
    "model_score": scores,
    "predicted_label": predictions
})

if "Filename" in external.columns:
    records["filename"] = external["Filename"]

records["correct"] = (
    records["binary_label"]
    == records["predicted_label"]
)

records.to_csv(
    output / "external_predictions.csv",
    index=False
)


# 7. Category-level evaluation.

category_results = {}

for category, rows in records.groupby("category"):

    category_results[str(category)] = {
        "records": len(rows),
        "correct": int(rows["correct"].sum()),
        "incorrect": int((~rows["correct"]).sum()),
        "correct_classification_rate": float(
            rows["correct"].mean()
        )
    }


# 8. Measure performance changes.

validation_metrics = training[
    "optimized_validation_performance"
]

metric_names = [
    "accuracy",
    "balanced_accuracy",
    "precision",
    "recall",
    "specificity",
    "f1",
    "roc_auc",
    "average_precision"
]

comparison = pd.DataFrame({
    "primary_validation": {
        k: validation_metrics[k]
        for k in metric_names
    },
    "external_evaluation": {
        k: metrics[k]
        for k in metric_names
    }
})

comparison["difference"] = (
    comparison["external_evaluation"]
    - comparison["primary_validation"]
)

comparison.to_csv(
    output / "cross_dataset_comparison.csv"
)


# 9. Verify that the models remain unchanged.

if sha256(model_path) != training["model_sha256"]:
    raise ValueError("Transfer model changed")

if sha256(original_path) != training["original_model_sha256"]:
    raise ValueError("Original model changed")


# 10. Generate the final evaluation report.

report = {
    "evaluation_type":
        "exploratory_cross_dataset_transfer",

    "training_dataset": "BCCC-Mal-NetMemLog-2026",
    "external_dataset": "CIC-MalMem-2022",

    "external_rows": len(external),
    "feature_count": len(features),
    "features": features,
    "feature_mapping": mapping,

    "external_sha256": sha256(external_path),
    "transfer_model_sha256": sha256(model_path),

    "integrity_checks": checks,

    "selected_threshold": threshold,

    "external_class_distribution": {
        str(k): int(v)
        for k, v in y.value_counts().items()
    },

    "primary_validation_performance":
        validation_metrics,

    "external_performance": metrics,

    "default_threshold_external_performance":
        default_metrics,

    "majority_class_accuracy": 0.5,
    "majority_class_balanced_accuracy": 0.5,

    "category_results": category_results,

    "model_retrained": False,
    "threshold_changed": False,
    "external_fine_tuning_performed": False,
    "original_model_modified": False,
    "primary_test_partition_accessed": False,

    "probability_calibration_performed": False,
    "dataset_semantic_equivalence_verified": False,
    "publisher_equivalence_verified": False,
    "cross_dataset_sample_independence_verified": False,
    "independent_ground_truth_verified": False,

    "exploratory_only": True
}

report_path = output / "external_evaluation_results.json"

report_path.write_text(
    json.dumps(report, indent=2),
    encoding="utf-8"
)

print("\n===== EXTERNAL EVALUATION RESULTS =====")
print(json.dumps(report, indent=2))

print("\n===== CROSS-DATASET COMPARISON =====")
print(comparison.round(4).to_string())

print("\n===== EXTERNAL EVALUATION COMPLETE =====")
print("Model retrained: False")
print("Threshold changed: False")
print("Report saved:", report_path)
