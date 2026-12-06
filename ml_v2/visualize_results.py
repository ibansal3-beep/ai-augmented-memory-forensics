import json
import hashlib
from pathlib import Path

import joblib
import pandas as pd
import matplotlib

matplotlib.use("Agg")

import matplotlib.pyplot as plt

from sklearn.metrics import (
    roc_curve,
    precision_recall_curve,
    ConfusionMatrixDisplay
)

from ml_v2.train_models import numeric_features


base = Path("reports/ml_v2")
model_dir = base / "models"
output = base / "figures"

output.mkdir(parents=True, exist_ok=True)

report = json.loads(
    (model_dir / "test_results.json").read_text()
)

predictions_path = model_dir / "test_predictions.csv"
predictions = pd.read_csv(predictions_path)

y = predictions["binary_label"]
scores = predictions["model_score"]
predicted = predictions["predicted_label"]

metrics = report["test_performance"]

# 1. ROC curve

fpr, tpr, _ = roc_curve(y, scores)

fig, ax = plt.subplots(figsize=(7, 6))

ax.plot(
    fpr, tpr,
    label=f"Random forest (AUC = {metrics['roc_auc']:.4f})"
)

ax.plot([0, 1], [0, 1], "--", label="Random baseline")

ax.set(
    xlabel="False positive rate",
    ylabel="True positive rate",
    title="Held-out Test ROC Curve"
)

ax.legend()
ax.grid(alpha=0.25)

fig.tight_layout()
fig.savefig(output / "roc_curve.png", dpi=300)
plt.close(fig)

# 2. Precision-recall curve

precision, recall, _ = precision_recall_curve(
    y, scores
)

fig, ax = plt.subplots(figsize=(7, 6))

ax.plot(
    recall, precision,
    label=f"AP = {metrics['average_precision']:.4f}"
)

ax.axhline(
    y.mean(),
    linestyle="--",
    label="Class prevalence baseline"
)

ax.set(
    xlabel="Recall",
    ylabel="Precision",
    title="Held-out Test Precision-Recall Curve"
)

ax.legend()
ax.grid(alpha=0.25)

fig.tight_layout()
fig.savefig(
    output / "precision_recall_curve.png",
    dpi=300
)
plt.close(fig)

# 3. Confusion matrix

fig, ax = plt.subplots(figsize=(7, 6))

ConfusionMatrixDisplay.from_predictions(
    y,
    predicted,
    labels=[0, 1],
    display_labels=["Benign", "Malware"],
    cmap="Blues",
    ax=ax
)

ax.set_title("Held-out Test Confusion Matrix")

fig.tight_layout()
fig.savefig(output / "confusion_matrix.png", dpi=300)
plt.close(fig)

# 4. Category-level classification performance

category = predictions.groupby(
    "category_label"
)["correct"].mean().sort_values()

fig, ax = plt.subplots(figsize=(9, 6))

category.mul(100).plot.barh(ax=ax)

ax.set(
    xlabel="Correct binary classifications (%)",
    ylabel="Dataset category",
    title="Classification Performance by Category",
    xlim=(0, 100)
)

ax.grid(axis="x", alpha=0.25)

fig.tight_layout()
fig.savefig(
    output / "category_performance.png",
    dpi=300
)
plt.close(fig)

# 5. Frozen model feature importance

model_path = model_dir / (
    report["selected_model"] + ".joblib"
)

digest = hashlib.sha256(
    model_path.read_bytes()
).hexdigest()

if digest != report["model_sha256"]:
    raise ValueError("Model integrity check failed")

artifact = joblib.load(model_path)

classifier = artifact["model"].named_steps[
    "classifier"
]

importance = pd.DataFrame({
    "feature": artifact["features"],
    "importance": classifier.feature_importances_
}).sort_values(
    "importance", ascending=False
)

importance.to_csv(
    output / "feature_importance.csv",
    index=False
)

top = importance.head(15).sort_values(
    "importance"
)

fig, ax = plt.subplots(figsize=(10, 7))

ax.barh(top["feature"], top["importance"])

ax.set(
    xlabel="Impurity-based feature importance",
    title="Top 15 Random Forest Features"
)

fig.tight_layout()
fig.savefig(
    output / "feature_importance.png",
    dpi=300
)
plt.close(fig)

print("\n===== TOP 15 FEATURES =====")
print(importance.head(15).to_string(index=False))

print("\n===== GENERATED FILES =====")

for file in sorted(output.iterdir()):
    print(file)

print("\nVisualization complete.")
print("Model retrained: False")
print("Threshold changed: False")
