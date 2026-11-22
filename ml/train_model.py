
"""
Team KIRB — ML Anomaly Detection Training

Trains an exploratory Isolation Forest model on
Volatility 3 process-level forensic features.

Usage:
    python -m ml.train_model --dataset redline

Important:
    Anomaly scores are not malware probabilities.
    Training and scoring on the same dataset is
    exploratory, not independent model evaluation.
"""

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

import joblib
import pandas as pd

from sklearn.ensemble import IsolationForest
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline

from ml.feature_extraction import ML_FEATURE_COLUMNS


# Exclude the existing R4 temporary-path indicator
# from this first experiment to reduce direct
# duplication of the heuristic detector.
EXCLUDED_FEATURES = {"temp_path"}


def train_model(dataset):
    input_path = (
        Path("reports")
        / "ml"
        / f"{dataset}_process_features.csv"
    )

    if not input_path.is_file():
        raise FileNotFoundError(
            f"Missing feature dataset: {input_path}"
        )

    df = pd.read_csv(input_path)

    if df.empty:
        raise ValueError("Feature dataset is empty.")

    # Use only explicitly approved numerical features.
    selected = [
        column
        for column in ML_FEATURE_COLUMNS
        if column not in EXCLUDED_FEATURES
    ]

    missing = [
        column
        for column in selected
        if column not in df.columns
    ]

    if missing:
        raise ValueError(
            f"Missing required columns: {missing}"
        )

    X = df[selected].apply(
        pd.to_numeric,
        errors="coerce",
    )

    # Discard columns containing no usable measurements
    # or no variation in the current training dataset.
    active_features = [
        column
        for column in X.columns
        if X[column].nunique(dropna=True) > 1
    ]

    if not active_features:
        raise ValueError(
            "No variable numerical features available."
        )

    X = X[active_features]

    # Reproducible anomaly detection pipeline.
    model = Pipeline([
        (
            "imputer",
            SimpleImputer(strategy="median"),
        ),
        (
            "isolation_forest",
            IsolationForest(
                n_estimators=200,
                contamination="auto",
                random_state=42,
                n_jobs=-1,
            ),
        ),
    ])

    print("Training Isolation Forest...")
    model.fit(X)

    # Higher score = more anomalous.
    # This is NOT a malware probability.
    anomaly_scores = -model.score_samples(X)

    results = df[
        ["pid", "process_name", "process_offset"]
    ].copy()

    results["anomaly_score"] = anomaly_scores

    results = results.sort_values(
        "anomaly_score",
        ascending=False,
    ).reset_index(drop=True)

    results["anomaly_rank"] = (
        results.index + 1
    )

    output_dir = Path("reports") / "ml"
    output_dir.mkdir(
        parents=True,
        exist_ok=True,
    )

    model_dir = Path("models")
    model_dir.mkdir(
        parents=True,
        exist_ok=True,
    )

    results_path = (
        output_dir
        / f"{dataset}_anomaly_scores.csv"
    )

    model_path = (
        model_dir
        / f"{dataset}_isolation_forest.joblib"
    )

    metadata_path = (
        output_dir
        / f"{dataset}_training_metadata.json"
    )

    results.to_csv(
        results_path,
        index=False,
    )

    joblib.dump(
        {
            "pipeline": model,
            "features": active_features,
        },
        model_path,
    )

    metadata = {
        "dataset": dataset,
        "algorithm": "IsolationForest",
        "trained_at_utc": datetime.now(
            timezone.utc
        ).isoformat(),
        "training_process_count": len(df),
        "active_features": active_features,
        "excluded_features": sorted(
            EXCLUDED_FEATURES
        ),
        "n_estimators": 200,
        "contamination": "auto",
        "random_state": 42,
        "evaluation_type": "exploratory_in_sample",
        "score_direction": "higher_is_more_anomalous",
        "note": (
            "Scores are anomaly measures, not "
            "malware probabilities or verified accuracy."
        ),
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

    print("\nTraining completed.")
    print("-" * 45)
    print(f"Dataset: {dataset}")
    print(f"Processes: {len(df)}")
    print(f"Active ML features: {len(active_features)}")
    print(f"Model saved: {model_path}")
    print(f"Scores saved: {results_path}")

    print("\nTop 10 anomalous processes:")
    print(
        results[
            [
                "pid",
                "process_name",
                "anomaly_score",
                "anomaly_rank",
            ]
        ].head(10).to_string(index=False)
    )

    print("\nRedLine candidate rankings:")

    candidates = results[
        results["pid"].isin([5480, 5896])
    ]

    if candidates.empty:
        print("No matching candidate PIDs.")
    else:
        print(
            candidates[
                [
                    "pid",
                    "process_name",
                    "anomaly_score",
                    "anomaly_rank",
                ]
            ].to_string(index=False)
        )

    print(
        "\nNote: These are in-sample anomaly rankings, "
        "not validated malware classifications."
    )


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--dataset",
        default="redline",
    )

    args = parser.parse_args()

    train_model(args.dataset)


if __name__ == "__main__":
    main()

