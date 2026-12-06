import hashlib
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import sklearn

from sklearn.base import clone
from sklearn.metrics import roc_curve

from ml_v2.train_models import numeric_features
from ml_v2.optimize_threshold import threshold_metrics


base = Path("reports/ml_v2")
model_dir = base / "models"

output = base / "external_validation/transfer_model"
output.mkdir(parents=True, exist_ok=True)


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


training = json.loads(
    (model_dir / "validation_results.json").read_text()
)

optimization = json.loads(
    (model_dir / "threshold_optimization.json").read_text()
)

audit_path = (
    base / "external_validation/harmonization_audit.json"
)

audit = json.loads(audit_path.read_text())


# Verify the source datasets.

train_path = base / "splits/train.csv"
validation_path = base / "splits/validation.csv"

if sha256(train_path) != training["training_sha256"]:
    raise ValueError("Primary training dataset changed")

if sha256(validation_path) != training["validation_sha256"]:
    raise ValueError("Primary validation dataset changed")


# Verify the frozen model.

original_path = model_dir / "random_forest.joblib"

original_hash = sha256(original_path)

if original_hash != optimization["models"][
    "random_forest"
]["model_sha256"]:
    raise ValueError("Original model integrity check failed")


# Freeze the conservative feature mapping.

mapping = {
    "dlllist.avg_dllPerProc":
        "dlllist.avg_dlls_per_proc",

    "malfind.ninjections":
        "malfind.ninjections",

    "malfind.avgInjec_per_proc":
        "malfind.uniqueInjections"
}

features = list(mapping)

train = pd.read_csv(train_path)
validation = pd.read_csv(validation_path)

X_train = numeric_features(train, features)
X_validation = numeric_features(validation, features)

y_train = train["binary_label"]
y_validation = validation["binary_label"]

if X_train.isna().any().any():
    raise ValueError("Unexpected missing training features")

if X_validation.isna().any().any():
    raise ValueError("Unexpected missing validation features")

if y_train.nunique() != 2 or y_validation.nunique() != 2:
    raise ValueError("Both binary classes are required")


# Clone the model configuration without modifying
# or reusing its fitted parameters.

artifact = joblib.load(original_path)

model = clone(artifact["model"])

model.fit(X_train, y_train)

scores = model.predict_proba(X_validation)[:, 1]


# Optimize threshold using primary validation data only.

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
        balanced,
        maximum,
        rtol=0,
        atol=1e-12
    )
]

threshold = float(
    min(
        tied,
        key=lambda t: (abs(t - 0.5), t)
    )
)

default_metrics = threshold_metrics(
    y_validation, scores, 0.5
)

optimized_metrics = threshold_metrics(
    y_validation, scores, threshold
)


# Save the independent experimental model.

model_path = output / "transfer_random_forest.joblib"

joblib.dump({
    "model": model,
    "features": features,
    "external_feature_mapping": mapping,
    "threshold": threshold,
    "exploratory_only": True
}, model_path)


# Confirm that the original model remains unchanged.

if sha256(original_path) != original_hash:
    raise ValueError("Original model was modified")


report = {
    "model": "random_forest",
    "feature_count": len(features),
    "features": features,
    "external_feature_mapping": mapping,

    "excluded_features": {
        "pslist.nprocs64bit":
            "Constant external values",

        "malfind.protection":
            "Incompatible extraction formulas",

        "malfind.commitCharge":
            "Measurement units not independently verified",

        "malfind.uniqueInjections":
            "External distinct PID reconstruction incomplete"
    },

    "training_rows": len(train),
    "validation_rows": len(validation),

    "training_sha256": sha256(train_path),
    "validation_sha256": sha256(validation_path),

    "expected_external_sha256":
        audit["external_sha256"],

    "harmonization_audit_sha256": sha256(audit_path),

    "model_sha256": sha256(model_path),
    "original_model_sha256": original_hash,

    "selected_threshold": threshold,
    "selection_metric": "validation_balanced_accuracy",

    "default_validation_performance": default_metrics,
    "optimized_validation_performance": optimized_metrics,

    "external_dataset_read_during_training": False,
    "external_labels_used_during_training": False,
    "external_schema_used_for_feature_selection": True,
    "primary_test_partition_accessed": False,

    "original_model_modified": False,
    "dataset_semantic_equivalence_verified": False,
    "probability_calibration_performed": False,
    "exploratory_only": True,

    "sklearn_version": sklearn.__version__
}

report_path = output / "transfer_training_results.json"

report_path.write_text(
    json.dumps(report, indent=2),
    encoding="utf-8"
)

print("\n===== TRANSFER MODEL TRAINING COMPLETE =====")

print(json.dumps(report, indent=2))

print("\nModel saved:", model_path)
print("Report saved:", report_path)
