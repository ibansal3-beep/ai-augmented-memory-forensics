import argparse
import hashlib
import json
import re

import pandas as pd

from pathlib import Path
from collections import Counter


CATEGORIES = {
    "Benign", "Backdoor", "Exploit",
    "HackTool", "Hoax", "Rootkit",
    "Trojan", "Virus", "Worm"
}


def identify_group(filename):

    stem = Path(filename).stem

    numeric = re.fullmatch(r"(\d+)_(\d+)", stem)

    if numeric:
        return "numeric:" + numeric.group(1), "numeric"

    hashed = re.match(
        r"^([a-fA-F0-9]{64})(?:_|$)",
        stem
    )

    if hashed:
        return "hash:" + hashed.group(1).lower(), "hash"

    return None, "unresolved"


def prepare(root):

    root = Path(root)

    frames = []
    errors = []
    file_counts = Counter()
    grouping_counts = Counter()

    expected_columns = None

    reserved = {
        "source_file",
        "source_sha256",
        "source_row",
        "category_label",
        "binary_label",
        "candidate_group",
        "group_type"
    }

    for category in sorted(CATEGORIES):

        folder = root / category

        if not folder.is_dir():
            raise FileNotFoundError(folder)

        for file in sorted(folder.rglob("*.csv")):

            try:
                df = pd.read_csv(file)

                if df.empty:
                    raise ValueError("Empty CSV")

                columns = list(df.columns)

                if reserved.intersection(columns):
                    raise ValueError(
                        "Metadata column collision"
                    )

                if expected_columns is None:
                    expected_columns = columns

                if columns != expected_columns:
                    raise ValueError("Schema mismatch")

                group, group_type = identify_group(
                    file.name
                )

                relative = file.relative_to(root)

                df["source_file"] = str(relative)

                df["source_sha256"] = hashlib.sha256(
                    file.read_bytes()
                ).hexdigest()

                df["source_row"] = range(1, len(df) + 1)

                df["category_label"] = category

                df["binary_label"] = (
                    0 if category == "Benign" else 1
                )

                df["candidate_group"] = group
                df["group_type"] = group_type

                frames.append(df)

                file_counts[category] += 1
                grouping_counts[group_type] += 1

            except Exception as exc:

                errors.append({
                    "file": str(file),
                    "error": str(exc)
                })

    if not frames:
        raise ValueError("No usable records")

    dataset = pd.concat(
        frames,
        ignore_index=True
    )

    summary = {
        "source_files": sum(file_counts.values()),

        "total_rows": len(dataset),

        "original_feature_columns": expected_columns,

        "original_column_count": len(expected_columns),

        "files_per_category": dict(file_counts),

        "rows_per_category": {
            str(k): int(v)
            for k, v in dataset[
                "category_label"
            ].value_counts().items()
        },

        "binary_distribution": {
            str(k): int(v)
            for k, v in dataset[
                "binary_label"
            ].value_counts().items()
        },

        "grouping_types_by_file": dict(grouping_counts),

        "candidate_group_count": int(
            dataset["candidate_group"].nunique()
        ),

        "unresolved_group_rows": int(
            dataset["candidate_group"].isna().sum()
        ),

        "failed_files": len(errors),

        "errors": errors,

        "group_identity_verified": False,

        "independent_ground_truth_verified": False
    }

    return dataset, summary


if __name__ == "__main__":

    parser = argparse.ArgumentParser()

    parser.add_argument("--input", required=True)
    parser.add_argument("--output", required=True)

    args = parser.parse_args()

    dataset, summary = prepare(args.input)

    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)

    dataset.to_csv(output, index=False)

    summary_path = output.with_suffix(".summary.json")

    summary_path.write_text(
        json.dumps(summary, indent=2),
        encoding="utf-8"
    )

    print(json.dumps(summary, indent=2))

    print("\nDataset saved:", output)
    print("Summary saved:", summary_path)
