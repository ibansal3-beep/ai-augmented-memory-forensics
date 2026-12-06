import json
import hashlib
from pathlib import Path

import joblib
import pandas as pd
import matplotlib

matplotlib.use("Agg")

import matplotlib.pyplot as plt

from sklearn.inspection import permutation_importance
from sklearn.metrics import balanced_accuracy_score

from ml_v2.train_models import numeric_features


base = Path("reports/ml_v2")
model_dir = base / "models"
output = base / "figures"

output.mkdir(parents=True, exist_ok=True)

report = json.loads(
    (model_dir / "test_results.json").read_text()
)

training = json.loads(
    (model_dir / "validation_results.json").read_text()
)

model_path = model_dir / (
    report["selected_model"] + ".joblib"
)

digest = hashlib.sha256(
    model_path.read_bytes()
).hexdigest()

if digest != report["model_sha256"]:
    raise ValueError("Model integrity check failed")

validation_path = base / "splits" / "validation.csv"

validation_hash = hashlib.sha256(
    validation_path.read_bytes()
).hexdigest()

if validation_hash != training["validation_sha256"]:
    raise ValueError("Validation dataset hash mismatch")

artifact = joblib.load(model_path)

model = artifact["model"]
features = artifact["features"]

threshold = report["selected_threshold"]

validation = pd.read_csv(validation_path)

X = numeric_features(validation, features)
y = validation["binary_label"]


def frozen_threshold_score(estimator, X, y):

    scores = estimator.predict_proba(X)[:, 1]

    predictions = (
        scores >= threshold
    ).astype(int)

    return balanced_accuracy_score(
        y, predictions
    )


baseline = frozen_threshold_score(model, X, y)

print("Baseline balanced accuracy:", baseline)
print("Calculating permutation importance...")


result = permutation_importance(
    model,
    X,
    y,
    scoring=frozen_threshold_score,
    n_repeats=10,
    random_state=42,
    n_jobs=1
)

importance = pd.DataFrame({
    "feature": features,
    "importance_mean": result.importances_mean,
    "importance_std": result.importances_std
}).sort_values(
    "importance_mean",
    ascending=False
)

importance.to_csv(
    output / "permutation_importance.csv",
    index=False
)

top = importance.head(15).sort_values(
    "importance_mean"
)

fig, ax = plt.subplots(figsize=(10, 7))

ax.barh(
    top["feature"],
    top["importance_mean"],
    xerr=top["importance_std"]
)

ax.axvline(0, linestyle="--", linewidth=1)

ax.set(
    xlabel="Decrease in balanced accuracy",
    title="Validation Permutation Feature Importance"
)

fig.tight_layout()

fig.savefig(
    output / "permutation_importance.png",
    dpi=300
)

plt.close(fig)

print("\n===== TOP 15 PERMUTATION FEATURES =====")
print(importance.head(15).to_string(index=False))

print("\nBaseline balanced accuracy:", baseline)
print("Permutation repetitions: 10")
print("Model retrained: False")
print("Threshold changed: False")
print("Test dataset accessed: False")

print("\nAnalysis complete.")
