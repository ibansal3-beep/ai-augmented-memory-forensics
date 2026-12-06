import argparse
import hashlib
import json
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.model_selection import StratifiedGroupKFold


def split_dataset(input_file, output_dir):

    input_file = Path(input_file)
    output_dir = Path(output_dir)

    df = pd.read_csv(input_file)

    summary = json.loads(
        input_file.with_suffix(".summary.json").read_text()
    )

    features = summary["original_feature_columns"]

    quarantine = df[
        df["candidate_group"].isna()
    ].copy()

    usable = df[
        df["candidate_group"].notna()
    ].copy().reset_index(drop=True)

    numeric = usable[features].apply(
        pd.to_numeric, errors="coerce"
    ).replace([np.inf, -np.inf], np.nan)

    fingerprints = numeric.groupby(
        features, dropna=False, sort=False
    ).ngroup()

    duplicate_check = pd.DataFrame({
        "fingerprint": fingerprints,
        "group": usable["candidate_group"]
    })

    cross_group = (
        duplicate_check.groupby("fingerprint")[
            "group"
        ].nunique() > 1
    )

    if cross_group.any():
        raise ValueError(
            "Identical features cross candidate groups."
        )

    splitter = StratifiedGroupKFold(
        n_splits=5,
        shuffle=True,
        random_state=42
    )

    folds = [
        indices
        for _, indices in splitter.split(
            numeric,
            usable["binary_label"],
            groups=usable["candidate_group"]
        )
    ]

    partitions = {
        "train": np.concatenate(folds[:3]),
        "validation": folds[3],
        "test": folds[4]
    }

    groups = {}
    fingerprint_sets = {}
    source_hashes = {}
    datasets = {}

    result = {
        "input_sha256": hashlib.sha256(
            input_file.read_bytes()
        ).hexdigest(),
        "original_rows": len(df),
        "eligible_rows": len(usable),
        "quarantined_rows": len(quarantine),
        "random_state": 42,
        "candidate_group_identity_verified": False,
        "independent_ground_truth_verified": False,
        "partitions": {}
    }

    for name, indices in partitions.items():

        part = usable.iloc[indices].copy()

        groups[name] = set(part["candidate_group"])

        fingerprint_sets[name] = set(
            fingerprints.iloc[indices]
        )

        source_hashes[name] = set(part["source_sha256"])

        datasets[name] = part

        if part["binary_label"].nunique() != 2:
            raise ValueError(
                f"{name} does not contain both classes"
            )

        result["partitions"][name] = {
            "rows": len(part),
            "percentage": round(
                len(part) / len(usable) * 100, 3
            ),
            "groups": len(groups[name]),
            "binary_distribution": {
                str(k): int(v)
                for k, v in part[
                    "binary_label"
                ].value_counts().items()
            },
            "category_distribution": {
                str(k): int(v)
                for k, v in part[
                    "category_label"
                ].value_counts().items()
            }
        }

    pairs = [
        ("train", "validation"),
        ("train", "test"),
        ("validation", "test")
    ]

    result["overlap_checks"] = {}

    for a, b in pairs:

        group_overlap = len(groups[a] & groups[b])

        feature_overlap = len(
            fingerprint_sets[a] & fingerprint_sets[b]
        )

        source_overlap = len(
            source_hashes[a] & source_hashes[b]
        )

        result["overlap_checks"][f"{a}_vs_{b}"] = {
            "candidate_group_overlap": group_overlap,
            "identical_feature_overlap": feature_overlap,
            "source_hash_overlap": source_overlap
        }

        if group_overlap or feature_overlap or source_overlap:
            raise ValueError(
                f"Data overlap detected: {a} vs {b}"
            )

    combined = np.concatenate(
        list(partitions.values())
    )

    assert len(combined) == len(usable)
    assert len(set(combined)) == len(usable)

    result["row_accounting_valid"] = (
        sum(len(p) for p in datasets.values())
        + len(quarantine) == len(df)
    )

    result["partition_overlap_checks_passed"] = True

    output_dir.mkdir(parents=True, exist_ok=True)

    for name, part in datasets.items():
        part.to_csv(
            output_dir / f"{name}.csv",
            index=False
        )

    quarantine.to_csv(
        output_dir / "quarantined.csv",
        index=False
    )

    (output_dir / "split_summary.json").write_text(
        json.dumps(result, indent=2),
        encoding="utf-8"
    )

    return result


if __name__ == "__main__":

    parser = argparse.ArgumentParser()
    parser.add_argument("--input", required=True)
    parser.add_argument("--output-dir", required=True)

    args = parser.parse_args()

    result = split_dataset(
        args.input,
        args.output_dir
    )

    print(json.dumps(result, indent=2))
