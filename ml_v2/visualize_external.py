import json
from pathlib import Path

import numpy as np
import pandas as pd
import matplotlib

matplotlib.use("Agg")

import matplotlib.pyplot as plt

from sklearn.metrics import (
    roc_curve,
    precision_recall_curve,
    ConfusionMatrixDisplay,
    confusion_matrix
)


base = Path(
    "reports/ml_v2/external_validation/transfer_model"
)

output = base / "figures"
output.mkdir(parents=True, exist_ok=True)

report = json.loads(
    (base / "external_evaluation_results.json").read_text()
)

data = pd.read_csv(
    base / "external_predictions.csv"
)

comparison = pd.read_csv(
    base / "cross_dataset_comparison.csv",
    index_col=0
)

y = data["binary_label"].to_numpy()

scores = data["model_score"].to_numpy()

predictions = data["predicted_label"].to_numpy()

threshold = report["selected_threshold"]

metrics = report["external_performance"]


# Validate the saved predictions.

if len(data) != report["external_rows"]:
    raise ValueError("External prediction count mismatch")

if not np.array_equal(
    predictions,
    (scores >= threshold).astype(int)
):
    raise ValueError("Frozen threshold mismatch")

tn, fp, fn, tp = confusion_matrix(
    y, predictions, labels=[0, 1]
).ravel()

expected = metrics["confusion_matrix"]

if {
    "TN": int(tn),
    "FP": int(fp),
    "FN": int(fn),
    "TP": int(tp)
} != expected:
    raise ValueError("Confusion matrix mismatch")


# 1. External ROC curve.

fpr, tpr, _ = roc_curve(y, scores)

fig, ax = plt.subplots(figsize=(7, 6))

ax.plot(
    fpr, tpr,
    label=f"Transfer RF (AUC = {metrics['roc_auc']:.4f})"
)

ax.plot(
    [0, 1], [0, 1],
    "--", label="Random baseline"
)

ax.scatter(
    metrics["false_positive_rate"],
    metrics["recall"],
    label="Frozen threshold",
    zorder=5
)

ax.set(
    xlabel="False positive rate",
    ylabel="True positive rate",
    title="External Dataset ROC Curve",
    xlim=(0, 1),
    ylim=(0, 1)
)

ax.legend()
ax.grid(alpha=0.25)

fig.tight_layout()
fig.savefig(output / "external_roc_curve.png", dpi=300)
plt.close(fig)


# 2. External precision-recall curve.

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

ax.scatter(
    metrics["recall"],
    metrics["precision"],
    label="Frozen threshold",
    zorder=5
)

ax.set(
    xlabel="Recall",
    ylabel="Precision",
    title="External Dataset Precision-Recall Curve",
    xlim=(0, 1),
    ylim=(0, 1.02)
)

ax.legend()
ax.grid(alpha=0.25)

fig.tight_layout()
fig.savefig(
    output / "external_precision_recall.png",
    dpi=300
)
plt.close(fig)


# 3. External confusion matrix.

fig, ax = plt.subplots(figsize=(7, 6))

ConfusionMatrixDisplay.from_predictions(
    y,
    predictions,
    labels=[0, 1],
    display_labels=["Benign", "Malware"],
    cmap="Blues",
    values_format=",d",
    ax=ax
)

ax.set_title("External Dataset Confusion Matrix")

fig.tight_layout()
fig.savefig(
    output / "external_confusion_matrix.png",
    dpi=300
)
plt.close(fig)


# 4. Cross-dataset comparison.

selected = [
    "balanced_accuracy",
    "recall",
    "specificity",
    "roc_auc"
]

plot_data = comparison.loc[
    selected,
    ["primary_validation", "external_evaluation"]
].copy()

plot_data.index = [
    "Balanced accuracy",
    "Recall",
    "Specificity",
    "ROC-AUC"
]

plot_data.columns = [
    "BCCC validation",
    "CIC external"
]

fig, ax = plt.subplots(figsize=(9, 6))

plot_data.plot.bar(ax=ax)

ax.set(
    ylabel="Performance score",
    title="Cross-Dataset Transfer Performance",
    ylim=(0, 1)
)

ax.tick_params(axis="x", rotation=15)
ax.grid(axis="y", alpha=0.25)

fig.tight_layout()
fig.savefig(
    output / "cross_dataset_performance.png",
    dpi=300
)
plt.close(fig)


# 5. Malware family detection rates.

data["correct"] = (
    data["binary_label"]
    == data["predicted_label"]
)

malware = data.loc[data["binary_label"] == 1]

family = malware.groupby("category").agg(
    records=("correct", "size"),
    correctly_detected=("correct", "sum"),
    detection_rate=("correct", "mean")
)

family = family.sort_values("detection_rate")

family.to_csv(output / "external_family_performance.csv")

fig, ax = plt.subplots(figsize=(10, 8))

family["detection_rate"].mul(100).plot.barh(ax=ax)

ax.set(
    xlabel="Malware detection rate (%)",
    ylabel="Dataset malware family",
    title="External Malware Detection by Family",
    xlim=(0, 100)
)

ax.grid(axis="x", alpha=0.25)

fig.tight_layout()
fig.savefig(
    output / "external_family_performance.png",
    dpi=300
)
plt.close(fig)


# 6. Aggregate malware categories.

malware = malware.copy()

malware["major_category"] = (
    malware["category"]
    .str.split("-")
    .str[0]
)

aggregate = malware.groupby("major_category").agg(
    records=("correct", "size"),
    correctly_detected=("correct", "sum"),
    detection_rate=("correct", "mean")
)

aggregate.to_csv(
    output / "external_category_summary.csv"
)

print("\n===== AGGREGATE MALWARE PERFORMANCE =====")
print(aggregate.round(4).to_string())

print("\n===== GENERATED EXTERNAL FIGURES =====")

for file in sorted(output.iterdir()):
    print(file)

print("\nSaved predictions verified: True")
print("Model retrained: False")
print("Threshold changed: False")
print("Visualization complete.")
