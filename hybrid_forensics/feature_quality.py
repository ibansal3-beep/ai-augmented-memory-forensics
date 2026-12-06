"""Quality assessment for process-level ML features."""

import argparse
import json
from pathlib import Path

import numpy as np
import pandas as pd

from hybrid_forensics.process_features import FEATURE_COLUMNS

from forensic_correlation.temporal_alignment import sha256_file


IDENTIFIERS = [
    "pid",
    "process_name",
    "process_offset"
]

BINARY_FEATURES = [
    "wow64",
    "command_missing",
    "path_missing"
]

RATIO_FEATURES = [
    "private_vad_ratio",
    "executable_vad_ratio"
]


def audit_features(feature_file, metadata_file):

    feature_file = Path(feature_file)
    metadata_file = Path(metadata_file)

    hashes = {
        "feature_csv": sha256_file(feature_file),
        "metadata_json": sha256_file(metadata_file)
    }

    frame = pd.read_csv(
        feature_file,
        dtype={
            "process_offset": "string",
            "process_name": "string"
        }
    )

    with metadata_file.open() as f:
        metadata = json.load(f)

    expected_columns = IDENTIFIERS + FEATURE_COLUMNS

    if list(frame.columns) != expected_columns:
        raise ValueError("Unexpected feature schema")

    if metadata["feature_columns"] != FEATURE_COLUMNS:
        raise ValueError("Feature metadata mismatch")

    if len(frame) != metadata["process_count"]:
        raise ValueError("Process count mismatch")

    if metadata["source_integrity_verified"] is not True:
        raise ValueError("Source integrity not verified")

    if frame.empty:
        raise ValueError("Empty feature dataset")

    if frame[IDENTIFIERS].isna().any().any():
        raise ValueError("Missing process identifier")

    if frame["pid"].duplicated().any():
        raise ValueError("Duplicate process PID")

    pids = pd.to_numeric(
        frame["pid"], errors="raise"
    )

    if (
        not np.isfinite(pids).all()
        or (pids < 0).any()
        or (pids % 1 != 0).any()
    ):
        raise ValueError("Invalid process PID")

    numeric = frame[FEATURE_COLUMNS].apply(
        pd.to_numeric,
        errors="raise"
    )

    if np.isinf(numeric.to_numpy()).any():
        raise ValueError("Infinite feature value")

    if (numeric < 0).any().any():
        raise ValueError("Negative feature value")

    for column in BINARY_FEATURES:

        if not numeric[column].dropna().isin([0, 1]).all():
            raise ValueError(
                f"Invalid binary feature: {column}"
            )

    for column in RATIO_FEATURES:

        values = numeric[column].dropna()

        if not values.between(0, 1).all():
            raise ValueError(
                f"Invalid ratio: {column}"
            )

    for column in FEATURE_COLUMNS:

        if column in RATIO_FEATURES:
            continue

        values = numeric[column].dropna()

        if (values % 1 != 0).any():
            raise ValueError(
                f"Non-integer count: {column}"
            )

    for length, flag in [
        ("command_length", "command_missing"),
        ("path_length", "path_missing")
    ]:

        expected = numeric[length].isna().astype(int)

        if not numeric[flag].eq(expected).all():
            raise ValueError(
                f"Inconsistent missingness flag: {flag}"
            )

    for column in [
        "process_handle_count",
        "thread_handle_count"
    ]:

        if not numeric[column].isna().equals(
            numeric["observed_handle_count"].isna()
        ):
            raise ValueError(
                f"Inconsistent handle availability: {column}"
            )

    handle_total = (
        numeric["process_handle_count"]
        + numeric["thread_handle_count"]
    )

    if (
        handle_total > numeric["observed_handle_count"]
    ).any():
        raise ValueError(
            "Handle subtype count exceeds observed total"
        )

    missing = {
        column: int(numeric[column].isna().sum())
        for column in FEATURE_COLUMNS
    }

    if missing != metadata["missing_values"]:
        raise ValueError("Missing-value accounting mismatch")

    constants = [
        column for column in FEATURE_COLUMNS
        if numeric[column].nunique(dropna=True) <= 1
    ]

    duplicates = int(
        numeric.duplicated().sum()
    )

    identical_features = []
    correlations = []

    for index, first in enumerate(FEATURE_COLUMNS):

        for second in FEATURE_COLUMNS[index + 1:]:

            if numeric[first].equals(numeric[second]):

                identical_features.append([
                    first, second
                ])

            paired = numeric[[first, second]].dropna()

            if len(paired) < 3:
                continue

            if (
                paired[first].nunique() <= 1
                or paired[second].nunique() <= 1
            ):
                continue

            correlation = paired[first].corr(
                paired[second],
                method="spearman"
            )

            if (
                pd.notna(correlation)
                and abs(correlation) >= 0.90
            ):

                correlations.append({
                    "first": first,
                    "second": second,
                    "spearman_correlation":
                        float(correlation),
                    "paired_records": len(paired)
                })

    correlations.sort(
        key=lambda row: abs(
            row["spearman_correlation"]
        ),
        reverse=True
    )

    rare_binary_features = []

    for column in BINARY_FEATURES:

        counts = numeric[column].value_counts()

        if len(counts) == 2:

            minority_fraction = (
                counts.min() / counts.sum()
            )

            if minority_fraction < 0.05:

                rare_binary_features.append({
                    "feature": column,
                    "minority_count": int(counts.min()),
                    "minority_fraction":
                        float(minority_fraction)
                })

    total_cells = numeric.size
    missing_cells = sum(missing.values())

    if hashes["feature_csv"] != sha256_file(feature_file):
        raise RuntimeError("Feature CSV changed")

    if hashes["metadata_json"] != sha256_file(metadata_file):
        raise RuntimeError("Metadata changed")

    return {
        "input_sha256": hashes,
        "process_count": len(frame),
        "feature_count": len(FEATURE_COLUMNS),
        "total_feature_cells": total_cells,
        "missing_feature_cells": missing_cells,
        "completeness_percent":
            100 * (total_cells - missing_cells)
            / total_cells,
        "missing_values": missing,
        "constant_features": constants,
        "duplicate_feature_rows": duplicates,
        "identical_feature_pairs": identical_features,
        "highly_correlated_feature_pairs": correlations,
        "rare_binary_features": rare_binary_features,
        "quality_checks_passed": True,
        "input_files_unchanged": True,
        "feature_selection_performed": False,
        "model_trained": False,
        "independent_ground_truth_verified": False
    }


def main():

    parser = argparse.ArgumentParser()

    parser.add_argument("--features", required=True)
    parser.add_argument("--metadata", required=True)
    parser.add_argument("--output", required=True)

    args = parser.parse_args()

    output = Path(args.output)

    if output.exists():
        raise FileExistsError(output)

    report = audit_features(
        args.features,
        args.metadata
    )

    output.parent.mkdir(
        parents=True, exist_ok=True
    )

    with output.open("x") as f:
        json.dump(report, f, indent=2)

    print(json.dumps(report, indent=2))
    print("\nSaved:", output)


if __name__ == "__main__":
    main()
