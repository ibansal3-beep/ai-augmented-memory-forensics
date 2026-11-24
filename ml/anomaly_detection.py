"""
Team KIRB — Frozen Model Anomaly Detection

Loads an existing Isolation Forest trained on one
memory dataset and scores processes from another
dataset WITHOUT retraining.

Example:
    python -m ml.anomaly_detection \
        --train-dataset redline \
        --dataset unverified

Important:
- Anomaly scores are not malware probabilities.
- Results are exploratory and require forensic review.
- Dataset provenance and model generalization
  must be evaluated separately.
"""

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

import joblib
import pandas as pd


def score_dataset(train_dataset, dataset):

    # --------------------------------------------
    # INPUT PATHS
    # --------------------------------------------

    model_path = (
        Path("models")
        / f"{train_dataset}_isolation_forest.joblib"
    )

    features_path = (
        Path("reports")
        / "ml"
        / f"{dataset}_process_features.csv"
    )

    if not model_path.is_file():
        raise FileNotFoundError(
            f"Trained model not found: {model_path}"
        )

    if not features_path.is_file():
        raise FileNotFoundError(
            f"Feature dataset not found: {features_path}"
        )

    # --------------------------------------------
    # LOAD FROZEN MODEL
    # --------------------------------------------

    # Only load models created by this project.
    # joblib files must not come from untrusted sources.
    saved = joblib.load(model_path)

    if not isinstance(saved, dict):
        raise ValueError(
            "Unexpected saved model format."
        )

    if (
        "pipeline" not in saved
        or "features" not in saved
    ):
        raise ValueError(
            "Saved model missing pipeline or features."
        )

    pipeline = saved["pipeline"]
    model_features = saved["features"]

    if not model_features:
        raise ValueError(
            "Saved model has no input features."
        )

    # --------------------------------------------
    # LOAD PROCESS FEATURES
    # --------------------------------------------

    df = pd.read_csv(features_path)

    if df.empty:
        raise ValueError(
            "Target dataset contains no processes."
        )

    identifiers = [
        "pid",
        "process_name",
        "process_offset",
    ]

    required = identifiers + list(model_features)

    missing = [
        column
        for column in required
        if column not in df.columns
    ]

    if missing:
        raise ValueError(
            "Missing required columns: "
            f"{missing}"
        )

    if df.duplicated(subset=identifiers).any():
        raise ValueError(
            "Duplicate process identifiers found."
        )

    # Preserve exact training feature order.
    X = df[list(model_features)].apply(
        pd.to_numeric,
        errors="coerce",
    )

    # Report missing inputs rather than silently
    # treating unavailable measurements as zero.
    missing_values = {
        column: int(X[column].isna().sum())
        for column in model_features
        if X[column].isna().any()
    }

    # --------------------------------------------
    # SCORE WITHOUT REFITTING
    # --------------------------------------------

    # No fit() or fit_transform() call here.
    # The stored imputer and Isolation Forest
    # are reused unchanged.
    scores = -pipeline.score_samples(X)

    # Higher scores indicate greater anomaly.
    # They are NOT probabilities.

    results = df[identifiers].copy()

    results["anomaly_score"] = scores

    results = results.sort_values(
        "anomaly_score",
        ascending=False,
        kind="mergesort",
    ).reset_index(drop=True)

    results["anomaly_rank"] = (
        results.index + 1
    )

    # --------------------------------------------
    # SAVE REPORTS
    # --------------------------------------------

    output_dir = Path("reports") / "ml"
    output_dir.mkdir(
        parents=True,
        exist_ok=True,
    )

    scores_path = (
        output_dir
        / f"{dataset}_frozen_model_scores.csv"
    )

    metadata_path = (
        output_dir
        / f"{dataset}_frozen_model_metadata.json"
    )

    results.to_csv(
        scores_path,
        index=False,
    )

    metadata = {
        "training_dataset": train_dataset,
        "scored_dataset": dataset,
        "scored_at_utc": datetime.now(
            timezone.utc
        ).isoformat(),
        "algorithm": "IsolationForest",
        "model_retrained": False,
        "processes_scored": len(results),
        "model_features": list(model_features),
        "feature_count": len(model_features),
        "missing_input_counts": missing_values,
        "score_direction": "higher_is_more_anomalous",
        "evaluation_type": "cross_snapshot_transfer",
        "limitations": [
            "The target dataset provenance "
            "has not been independently verified.",
            "Anomaly scores are not malware probabilities.",
            "The source and target snapshots may "
            "have different normal process distributions.",
            "No verified process-level ground-truth "
            "labels are available.",
            "The model has not been retrained "
            "on the target dataset.",
        ],
    }

    with metadata_path.open(
        "w",
        encoding="utf-8",
    ) as file:
        json.dump(
            metadata,
            file,
            indent=2,
        )

    # --------------------------------------------
    # TERMINAL OUTPUT
    # --------------------------------------------

    print(
        "\nTEAM KIRB — FROZEN MODEL INFERENCE"
    )

    print("-" * 55)

    print(
        f"Training dataset: {train_dataset}"
    )

    print(
        f"Scored dataset: {dataset}"
    )

    print(
        f"Processes scored: {len(results)}"
    )

    print(
        f"Model features used: {len(model_features)}"
    )

    print("Model retrained: NO")

    print(
        f"Missing input values: {missing_values}"
    )

    print("\nTOP 10 ANOMALOUS PROCESSES")
    print("-" * 55)

    print(
        results[
            [
                "anomaly_rank",
                "pid",
                "process_name",
                "anomaly_score",
            ]
        ].head(10).to_string(index=False)
    )

    print("\nSaved reports:")
    print(scores_path)
    print(metadata_path)

    print(
        "\nNote: These are exploratory anomaly scores, "
        "not verified malware detections."
    )


def main():

    parser = argparse.ArgumentParser(
        description=(
            "Score forensic process features "
            "using a previously trained model."
        )
    )

    parser.add_argument(
        "--train-dataset",
        default="redline",
        help="Dataset used to train the saved model.",
    )

    parser.add_argument(
        "--dataset",
        required=True,
        help="Dataset to score without retraining.",
    )

    args = parser.parse_args()

    score_dataset(
        args.train_dataset,
        args.dataset,
    )


if __name__ == "__main__":
    main()
