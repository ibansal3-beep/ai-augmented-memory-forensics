import json
from pathlib import Path

import numpy as np
import pandas as pd

from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
    average_precision_score
)


base = Path("reports/ml_v2/models")

data = pd.read_csv(
    base / "test_predictions.csv"
)

report = json.loads(
    (base / "test_results.json").read_text()
)

threshold = report["selected_threshold"]

if data["candidate_group"].isna().any():
    raise ValueError("Unresolved candidate groups")

y = data["binary_label"].to_numpy()
scores = data["model_score"].to_numpy()
predicted = (scores >= threshold).astype(int)

if not np.array_equal(
    predicted,
    data["predicted_label"].to_numpy()
):
    raise ValueError("Saved predictions do not match threshold")

groups = data.groupby(
    "candidate_group", sort=True
).indices

group_names = list(groups)

rng = np.random.default_rng(42)

repetitions = 2000


def calculate(indices):

    actual = y[indices]
    prediction = predicted[indices]
    score = scores[indices]

    if len(np.unique(actual)) != 2:
        return None

    return {
        "accuracy": accuracy_score(
            actual, prediction
        ),

        "balanced_accuracy": balanced_accuracy_score(
            actual, prediction
        ),

        "precision": precision_score(
            actual, prediction, zero_division=0
        ),

        "recall": recall_score(
            actual, prediction, zero_division=0
        ),

        "specificity": recall_score(
            actual, prediction,
            pos_label=0, zero_division=0
        ),

        "f1": f1_score(
            actual, prediction, zero_division=0
        ),

        "roc_auc": roc_auc_score(
            actual, score
        ),

        "average_precision": average_precision_score(
            actual, score
        )
    }


observed = calculate(np.arange(len(data)))

samples = {
    metric: [] for metric in observed
}

skipped = 0

for iteration in range(repetitions):

    sampled_groups = rng.choice(
        group_names,
        size=len(group_names),
        replace=True
    )

    indices = np.concatenate([
        groups[group] for group in sampled_groups
    ])

    metrics = calculate(indices)

    if metrics is None:
        skipped += 1
        continue

    for metric, value in metrics.items():
        samples[metric].append(value)

    if (iteration + 1) % 500 == 0:
        print("Completed:", iteration + 1)


intervals = {}

for metric, values in samples.items():

    low, high = np.percentile(
        values, [2.5, 97.5]
    )

    intervals[metric] = {
        "point_estimate": float(observed[metric]),
        "lower_95": float(low),
        "upper_95": float(high),
        "bootstrap_mean": float(np.mean(values)),
        "bootstrap_std": float(np.std(values, ddof=1))
    }


result = {
    "method": "candidate_group_percentile_bootstrap",
    "confidence_level": 0.95,
    "requested_repetitions": repetitions,
    "valid_repetitions": repetitions - skipped,
    "skipped_repetitions": skipped,
    "test_rows": len(data),
    "candidate_groups": len(groups),
    "random_state": 42,
    "frozen_threshold": threshold,
    "candidate_group_identity_verified": False,
    "model_retrained": False,
    "threshold_changed": False,
    "confidence_intervals": intervals
}

output = base / "bootstrap_confidence_intervals.json"

output.write_text(
    json.dumps(result, indent=2),
    encoding="utf-8"
)

table = pd.DataFrame(intervals).T

table.to_csv(
    base / "bootstrap_confidence_intervals.csv"
)

print("\n===== 95% CONFIDENCE INTERVALS =====")
print(table.round(4).to_string())

print("\nCandidate groups:", len(groups))
print("Valid repetitions:", repetitions - skipped)
print("Skipped repetitions:", skipped)
print("Model retrained: False")
print("Threshold changed: False")
print("Report saved:", output)
