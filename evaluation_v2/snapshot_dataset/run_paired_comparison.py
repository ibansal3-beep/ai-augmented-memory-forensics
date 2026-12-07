import json
import hashlib
import itertools
from pathlib import Path
from io import BytesIO

import numpy as np
import pandas as pd

from sklearn.metrics import (
    roc_auc_score,
    balanced_accuracy_score,
    recall_score,
    f1_score,
    average_precision_score
)

ROOT = Path(__file__).resolve().parent

SOURCE = ROOT / "heldout_test"
OUTPUT = ROOT / "paired_statistical_comparison"

if OUTPUT.exists():
    raise FileExistsError(
        "Preserve existing comparison results."
    )

REPLICATES = 5000
SEED = 42

MODELS = [
    "majority_baseline",
    "logistic_regression",
    "isolation_forest",
    "random_forest"
]

METRICS = [
    "roc_auc",
    "balanced_accuracy",
    "recall",
    "specificity",
    "f1",
    "average_precision"
]

def sha256(data):
    return hashlib.sha256(data).hexdigest()

prediction_path = SOURCE / "test_predictions.csv"
summary_path = SOURCE / "test_summary.json"
partition_path = ROOT / "partitions/test.csv"

prediction_bytes = prediction_path.read_bytes()
summary_bytes = summary_path.read_bytes()
partition_bytes = partition_path.read_bytes()

summary = json.loads(summary_bytes)

assert sha256(partition_bytes) == summary["test_sha256"]

assert summary["retrained_on_test"] is False
assert summary["threshold_adjusted_on_test"] is False

data = pd.read_csv(BytesIO(prediction_bytes))
partition = pd.read_csv(BytesIO(partition_bytes))

assert len(data) == 1580
assert data["source_file"].is_unique

assert data["candidate_group"].nunique() == 316
assert data["split_group"].nunique() == 215

assert set(data["label"]) == {0, 1}

assert data["label"].value_counts().to_dict() == {
    1: 1365,
    0: 215
}

identity = [
    "source_file",
    "candidate_group",
    "split_group",
    "snapshot_index",
    "category",
    "label"
]

assert not data[identity].isna().any().any()

pd.testing.assert_frame_equal(
    data[identity]
    .sort_values("source_file")
    .reset_index(drop=True),

    partition[identity]
    .sort_values("source_file")
    .reset_index(drop=True),

    check_dtype=False
)

print("Frozen test partition integrity: PASS")
print("Prediction population verification: PASS")
print("Group structure verification: PASS")

y = data["label"].to_numpy()

scores = {}
predictions = {}

for model in MODELS:

    scores[model] = data[
        model + "_score"
    ].to_numpy(dtype=float)

    predictions[model] = data[
        model + "_prediction"
    ].to_numpy()

    assert np.isfinite(scores[model]).all()

    assert set(
        np.unique(predictions[model])
    ).issubset({0, 1})

    threshold = summary["models"][model]["threshold"]

    np.testing.assert_array_equal(
        predictions[model],
        (scores[model] >= threshold).astype(int)
    )

def metrics(y, score, prediction):

    return np.array([
        roc_auc_score(y, score),

        balanced_accuracy_score(
            y, prediction
        ),

        recall_score(
            y, prediction,
            zero_division=0
        ),

        recall_score(
            y, prediction,
            pos_label=0,
            zero_division=0
        ),

        f1_score(
            y, prediction,
            zero_division=0
        ),

        average_precision_score(
            y, score
        )
    ])

observed = {}

for model in MODELS:

    observed[model] = metrics(
        y,
        scores[model],
        predictions[model]
    )

    for index, metric in enumerate(METRICS):

        np.testing.assert_allclose(
            observed[model][index],
            summary["models"][model][metric],
            atol=1e-10,
            rtol=0
        )

print("Frozen prediction thresholds: PASS")
print("Original test metrics reproduced: PASS")

groups = data["split_group"].to_numpy()

unique_groups = np.unique(groups)

group_rows = [
    np.flatnonzero(groups == group)
    for group in unique_groups
]

rng = np.random.default_rng(SEED)

boot = np.empty(
    (REPLICATES, len(MODELS), len(METRICS))
)

valid = 0
attempts = 0

print("\nStarting paired group bootstrap...", flush=True)

while valid < REPLICATES:

    attempts += 1

    sampled = rng.integers(
        0,
        len(unique_groups),
        size=len(unique_groups)
    )

    indices = np.concatenate([
        group_rows[index]
        for index in sampled
    ])

    sampled_y = y[indices]

    if np.unique(sampled_y).size != 2:
        continue

    for model_index, model in enumerate(MODELS):

        boot[valid, model_index, :] = metrics(
            sampled_y,
            scores[model][indices],
            predictions[model][indices]
        )

    valid += 1

    if valid % 500 == 0:
        print(
            f"Completed {valid}/{REPLICATES}",
            flush=True
        )

comparisons = [
    ("random_forest", "logistic_regression"),
    ("random_forest", "isolation_forest"),
    ("random_forest", "majority_baseline"),
    ("logistic_regression", "isolation_forest"),
    ("logistic_regression", "majority_baseline"),
    ("isolation_forest", "majority_baseline")
]

rows = []

# Three primary comparisons:
# Random Forest versus each alternative, ROC-AUC only.
primary_count = 3
adjusted_alpha = 0.05 / primary_count

for model_a, model_b in comparisons:

    a = MODELS.index(model_a)
    b = MODELS.index(model_b)

    for index, metric in enumerate(METRICS):

        differences = (
            boot[:, a, index] -
            boot[:, b, index]
        )

        estimate = (
            observed[model_a][index] -
            observed[model_b][index]
        )

        lower, upper = np.quantile(
            differences,
            [0.025, 0.975]
        )

        primary = (
            model_a == "random_forest"
            and metric == "roc_auc"
        )

        adjusted_lower = None
        adjusted_upper = None

        if primary:

            adjusted_lower, adjusted_upper = np.quantile(
                differences,
                [
                    adjusted_alpha / 2,
                    1 - adjusted_alpha / 2
                ]
            )

        decision_lower = (
            adjusted_lower if primary else lower
        )

        decision_upper = (
            adjusted_upper if primary else upper
        )

        if decision_lower > 0:
            interpretation = "MODEL_A_HIGHER"
        elif decision_upper < 0:
            interpretation = "MODEL_B_HIGHER"
        else:
            interpretation = "INCONCLUSIVE"

        rows.append({
            "model_a": model_a,
            "model_b": model_b,
            "metric": metric,
            "observed_difference": float(estimate),
            "ci95_lower": float(lower),
            "ci95_upper": float(upper),
            "primary_comparison": primary,
            "adjusted_ci_lower": adjusted_lower,
            "adjusted_ci_upper": adjusted_upper,
            "interpretation": interpretation
        })

table = pd.DataFrame(rows)

assert len(table) == 36
assert table["primary_comparison"].sum() == 3

assert np.isfinite(boot).all()

assert sha256(
    prediction_path.read_bytes()
) == sha256(prediction_bytes)

assert sha256(
    summary_path.read_bytes()
) == sha256(summary_bytes)

assert sha256(
    partition_path.read_bytes()
) == sha256(partition_bytes)

primary_results = table.loc[
    table["primary_comparison"]
].to_dict("records")

report = {
    "experiment": "paired_group_bootstrap_v2",
    "evaluation_type": "retrospective_heldout_internal",
    "snapshots": len(data),
    "candidate_groups": int(
        data["candidate_group"].nunique()
    ),
    "conservative_split_groups": len(unique_groups),
    "group_status": "PROVISIONAL",
    "resampling_unit": "conservative_split_group",
    "bootstrap_replicates": valid,
    "bootstrap_seed": SEED,
    "rejected_single_class_draws": attempts - valid,
    "paired_comparisons": len(comparisons),
    "metrics_per_comparison": len(METRICS),
    "total_metric_comparisons": len(table),
    "confidence_interval_method": "percentile",
    "primary_comparisons": primary_count,
    "primary_interval_method": "Bonferroni",
    "primary_individual_confidence_level":
        1 - adjusted_alpha,
    "primary_familywise_target_confidence": 0.95,
    "primary_results": primary_results,
    "model_retrained": False,
    "threshold_changed": False,
    "original_metrics_reproduced": True,
    "original_inputs_unchanged": True,
    "prediction_sha256": sha256(prediction_bytes),
    "test_summary_sha256": sha256(summary_bytes),
    "test_partition_sha256": sha256(partition_bytes),
    "limitations": [
        "Retrospective analysis of existing test results",
        "Provisional execution grouping",
        "Internal held-out evaluation only",
        "Group independence assumed, not independently verified",
        "Secondary metric comparisons are exploratory and unadjusted",
        "Intervals quantify test sampling variability, not model training variability",
        "Snapshot labels do not establish process-level malware ground truth"
    ]
}

OUTPUT.mkdir()

table.to_csv(
    OUTPUT / "paired_metric_differences.csv",
    index=False
)

np.savez_compressed(
    OUTPUT / "bootstrap_replicates.npz",
    metrics=np.array(METRICS),
    models=np.array(MODELS),
    values=boot
)

(OUTPUT / "comparison_summary.json").write_text(
    json.dumps(report, indent=2)
)

print("\nPRIMARY ROC-AUC COMPARISONS")
print("=" * 70)

print(
    table.loc[
        table["primary_comparison"],
        [
            "model_a",
            "model_b",
            "observed_difference",
            "ci95_lower",
            "ci95_upper",
            "adjusted_ci_lower",
            "adjusted_ci_upper",
            "interpretation"
        ]
    ].round(6).to_string(index=False)
)

print("\nRANDOM FOREST VS LOGISTIC REGRESSION")
print("=" * 70)

print(
    table.loc[
        table["model_a"].eq("random_forest") &
        table["model_b"].eq("logistic_regression"),
        [
            "metric",
            "observed_difference",
            "ci95_lower",
            "ci95_upper",
            "interpretation"
        ]
    ].round(6).to_string(index=False)
)

print("\nBootstrap replicates:", valid)
print("Metric comparisons:", len(table))
print("Original metrics reproduced: PASS")
print("Original inputs unchanged: PASS")
print("Model retrained: NO")
print("Threshold changed: NO")
print("Saved results:", OUTPUT)
print("PAIRED STATISTICAL COMPARISON COMPLETE")
