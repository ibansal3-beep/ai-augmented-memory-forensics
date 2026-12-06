import argparse
import json
from pathlib import Path

import numpy as np
import pandas as pd


def audit(input_file):

    input_file = Path(input_file)
    df = pd.read_csv(input_file)

    summary = json.loads(
        input_file.with_suffix(".summary.json").read_text()
    )

    features = summary["original_feature_columns"]

    raw = df[features].copy()
    numeric = raw.apply(pd.to_numeric, errors="coerce")

    nonnumeric = (
        raw.notna() & numeric.isna()
    ).sum()

    infinite = numeric.isin([np.inf, -np.inf]).sum()

    numeric = numeric.replace(
        [np.inf, -np.inf], np.nan
    )

    feature_details = {}

    for column in features:

        series = numeric[column]

        feature_details[column] = {
            "missing_count": int(series.isna().sum()),
            "missing_percentage": round(
                series.isna().mean() * 100, 3
            ),
            "nonnumeric_count": int(nonnumeric[column]),
            "infinite_count": int(infinite[column]),
            "unique_numeric_values": int(series.nunique()),
            "zero_count": int(series.eq(0).sum())
        }

    all_missing = [
        c for c in features
        if numeric[c].isna().all()
    ]

    constant = [
        c for c in features
        if numeric[c].nunique() == 1
    ]

    all_zero = [
        c for c in constant
        if numeric[c].dropna().eq(0).all()
    ]

    high_missing = [
        c for c in features
        if numeric[c].isna().mean() >= 0.5
    ]

    variable = [
        c for c in features
        if numeric[c].nunique() > 1
    ]

    fingerprint = pd.util.hash_pandas_object(
        numeric, index=False
    ).astype(str)

    duplicate_audit = pd.DataFrame({
        "fingerprint": fingerprint,
        "binary_label": df["binary_label"],
        "category_label": df["category_label"],
        "candidate_group": df["candidate_group"]
    })

    groups = duplicate_audit.groupby("fingerprint")
    sizes = groups.size()

    conflicting_binary = (
        groups["binary_label"].nunique() > 1
    )

    cross_category = (
        groups["category_label"].nunique() > 1
    )

    cross_group = (
        groups["candidate_group"].nunique() > 1
    )

    cross_binary_groups = (
        df.groupby("candidate_group")[
            "binary_label"
        ].nunique() > 1
    )

    return {
        "total_rows": len(df),
        "original_feature_count": len(features),

        "all_missing_features": all_missing,
        "constant_features": constant,
        "all_zero_features": all_zero,
        "high_missing_features": high_missing,

        "nonnumeric_features": [
            c for c in features if nonnumeric[c] > 0
        ],

        "potential_variable_numeric_features": variable,

        "duplicate_feature_rows_beyond_first": int(
            numeric.duplicated().sum()
        ),

        "rows_in_duplicate_sets": int(
            numeric.duplicated(keep=False).sum()
        ),

        "duplicate_fingerprint_sets": int(
            (sizes > 1).sum()
        ),

        "conflicting_binary_fingerprint_sets": int(
            conflicting_binary.sum()
        ),

        "rows_in_conflicting_binary_sets": int(
            sizes[conflicting_binary].sum()
        ),

        "cross_category_fingerprint_sets": int(
            cross_category.sum()
        ),

        "cross_group_fingerprint_sets": int(
            cross_group.sum()
        ),

        "cross_binary_candidate_groups": int(
            cross_binary_groups.sum()
        ),

        "unresolved_group_rows": int(
            df["candidate_group"].isna().sum()
        ),

        "feature_details": feature_details
    }


if __name__ == "__main__":

    parser = argparse.ArgumentParser()
    parser.add_argument("--input", required=True)
    parser.add_argument("--output", required=True)

    args = parser.parse_args()
    result = audit(args.input)

    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)

    output.write_text(
        json.dumps(result, indent=2),
        encoding="utf-8"
    )

    for key, value in result.items():
        if key != "feature_details":
            print(f"\n{key}:")
            print(value)

    print("\nFull audit saved:", output)
