
"""
Team KIRB — ML Feature Sensitivity Experiment

Compares Isolation Forest anomaly rankings across
different groups of forensic features.

Usage:
    python -m ml.feature_sensitivity --dataset redline

This is an exploratory, in-sample experiment.
It does not measure malware detection accuracy.
"""

import argparse
from pathlib import Path

import pandas as pd

from sklearn.ensemble import IsolationForest
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline


FEATURE_GROUPS = {
    "baseline": [
        "threads",
        "child_count",
        "command_length",
        "command_missing",
        "path_length",
        "path_missing",
        "network_record_count",
        "network_object_count",
        "foreign_address_count",
        "wow64",
        "network_temporal_inconsistency_count",
        "network_temporal_plausible_count",
    ],

    "structural": [
        "threads",
        "child_count",
        "command_length",
        "command_missing",
        "path_length",
        "path_missing",
        "wow64",
    ],

    "network_aware": [
        "threads",
        "child_count",
        "command_length",
        "command_missing",
        "path_length",
        "path_missing",
        "wow64",
        "network_object_count",
        "foreign_address_count",
        "network_temporal_inconsistency_count",
        "network_temporal_plausible_count",
    ],

    "network_without_temporal_inconsistency": [
        "threads",
        "child_count",
        "command_length",
        "command_missing",
        "path_length",
        "path_missing",
        "wow64",
        "network_object_count",
        "foreign_address_count",
        "network_temporal_plausible_count",
    ],

}


def evaluate_model(df, feature_names):
    X = df[feature_names].apply(
        pd.to_numeric,
        errors="coerce",
    )

    active_features = [
        name
        for name in X.columns
        if X[name].nunique(dropna=True) > 1
    ]

    if not active_features:
        raise ValueError("No variable features available.")

    X = X[active_features]

    pipeline = Pipeline([
        (
            "imputer",
            SimpleImputer(strategy="median"),
        ),
        (
            "model",
            IsolationForest(
                n_estimators=200,
                contamination="auto",
                random_state=42,
                n_jobs=-1,
            ),
        ),
    ])

    pipeline.fit(X)

    scores = -pipeline.score_samples(X)

    result = df[
        ["pid", "process_name", "process_offset"]
    ].copy()

    result["anomaly_score"] = scores

    result = result.sort_values(
        "anomaly_score",
        ascending=False,
    ).reset_index(drop=True)

    result["rank"] = result.index + 1

    return result, active_features


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--dataset",
        default="redline",
    )

    args = parser.parse_args()

    path = (
        Path("reports")
        / "ml"
        / f"{args.dataset}_process_features.csv"
    )

    df = pd.read_csv(path)

    all_results = {}

    for experiment, features in FEATURE_GROUPS.items():
        results, active = evaluate_model(
            df,
            features,
        )

        all_results[experiment] = results

        print(f"\nEXPERIMENT: {experiment}")
        print("-" * 45)

        print("Active features:", len(active))

        print("\nTop 10:")
        print(
            results[
                [
                    "rank",
                    "pid",
                    "process_name",
                    "anomaly_score",
                ]
            ].head(10).to_string(index=False)
        )

        print("\nRedLine candidate rankings:")

        candidates = results[
            results["pid"].isin([5480, 5896])
        ]

        print(
            candidates[
                [
                    "pid",
                    "process_name",
                    "rank",
                    "anomaly_score",
                ]
            ].to_string(index=False)
        )

    output = (
        Path("reports")
        / "ml"
        / f"{args.dataset}_feature_sensitivity.csv"
    )

    combined = df[
        ["pid", "process_name", "process_offset"]
    ].copy()

    for experiment, results in all_results.items():
        subset = results[
            [
                "pid",
                "process_name",
                "process_offset",
                "rank",
                "anomaly_score",
            ]
        ].rename(columns={
            "rank": f"{experiment}_rank",
            "anomaly_score": f"{experiment}_score",
        })

        combined = combined.merge(
            subset,
            on=[
                "pid",
                "process_name",
                "process_offset",
            ],
            validate="one_to_one",
        )

    combined.to_csv(
        output,
        index=False,
    )

    print(f"\nComparison saved: {output}")


if __name__ == "__main__":
    main()

