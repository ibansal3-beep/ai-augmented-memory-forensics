"""Explainable hybrid forensic review prioritization."""

import argparse
import json
from collections import Counter
from pathlib import Path

import numpy as np
import pandas as pd

from forensic_correlation.temporal_alignment import (
    sha256_file
)

from hybrid_forensics.anomaly_inference import (
    FROZEN_MODEL_SHA256,
    FROZEN_THRESHOLD,
    EXPECTED_POPULATIONS
)


def assign_priority(rule_flag, ml_flag, log_eligible):

    if rule_flag and ml_flag:
        return "P1", "dual_signal_review"

    if rule_flag:
        return "P2", "forensic_indicator_review"

    if ml_flag:
        return "P3", "statistical_anomaly_review"

    if not log_eligible:
        return "P4", "evidence_coverage_review"

    return "P5", "routine_review"


def build_hybrid(dataset, root):

    root = Path(root)

    if dataset not in EXPECTED_POPULATIONS:
        raise ValueError("Unexpected dataset")

    paths = {
        "rules": root / f"{dataset}_rules_baseline.json",
        "ml_scores": (
            root / "ml_only" / dataset
            / "anomaly_scores.csv"
        ),
        "ml_summary": (
            root / "ml_only" / dataset
            / "inference_summary.json"
        ),
        "features": (
            root / f"{dataset}_process_features.csv"
        ),
        "model": (
            root / "frozen_model"
            / "isolation_forest.joblib"
        )
    }

    hashes = {
        key: sha256_file(path)
        for key, path in paths.items()
    }

    rules = json.loads(paths["rules"].read_text())

    ml_summary = json.loads(
        paths["ml_summary"].read_text()
    )

    if hashes["model"] != FROZEN_MODEL_SHA256:
        raise ValueError("Frozen model changed")

    if ml_summary["dataset"] != dataset:
        raise ValueError("Dataset mismatch")

    if ml_summary["input_sha256"]["frozen_model"] != (
        FROZEN_MODEL_SHA256
    ):
        raise ValueError("ML provenance mismatch")

    if ml_summary["input_sha256"]["features"] != (
        hashes["features"]
    ):
        raise ValueError("Feature provenance mismatch")

    if ml_summary["output_scores_sha256"] != (
        hashes["ml_scores"]
    ):
        raise ValueError("ML score hash mismatch")

    if ml_summary["anomaly_threshold"] != (
        FROZEN_THRESHOLD
    ):
        raise ValueError("Threshold changed")

    if ml_summary["model_retrained"]:
        raise ValueError("Unexpected retraining")

    if ml_summary["threshold_changed"]:
        raise ValueError("Unexpected threshold change")

    source = Path(rules["source_report"])

    if sha256_file(source) != rules["source_sha256"]:
        raise ValueError("Rules source changed")

    hashes["integrated_evidence"] = sha256_file(source)
    paths["integrated_evidence"] = source

    rule_frame = pd.DataFrame(rules["processes"])

    ml = pd.read_csv(
        paths["ml_scores"],
        dtype={"process_offset": str}
    )

    features = pd.read_csv(
        paths["features"],
        dtype={"process_offset": str}
    )

    expected = EXPECTED_POPULATIONS[dataset]

    for frame in [rule_frame, ml, features]:

        if len(frame) != expected:
            raise ValueError("Population mismatch")

        if frame["pid"].duplicated().any():
            raise ValueError("Duplicate process PID")

    if not ml["dataset"].eq(dataset).all():
        raise ValueError("Mixed evaluation captures")

    identifiers = [
        "pid", "process_name", "process_offset"
    ]

    identity_check = ml[identifiers].merge(
        features[identifiers],
        on=identifiers,
        how="outer",
        validate="one_to_one",
        indicator=True
    )

    if not identity_check["_merge"].eq("both").all():
        raise ValueError("Feature identity mismatch")

    if not np.isfinite(ml["anomaly_score"]).all():
        raise ValueError("Invalid anomaly score")

    if not ml["anomaly_flag"].isin([True, False]).all():
        raise ValueError("Invalid ML flag")

    if not rule_frame["rule_flag"].isin(
        [True, False]
    ).all():
        raise ValueError("Invalid rule flag")

    if not rule_frame["log_association_eligible"].isin(
        [True, False]
    ).all():
        raise ValueError("Invalid coverage flag")

    recomputed_flags = (
        ml["anomaly_score"] >= FROZEN_THRESHOLD
    )

    if not recomputed_flags.eq(
        ml["anomaly_flag"]
    ).all():
        raise ValueError("ML flag mismatch")

    if int(recomputed_flags.sum()) != (
        ml_summary["flagged_processes"]
    ):
        raise ValueError("ML count mismatch")

    if int(rule_frame["rule_flag"].sum()) != (
        rules["flagged_processes"]
    ):
        raise ValueError("Rule count mismatch")

    joined = rule_frame.merge(
        ml[[
            "pid",
            "process_name",
            "process_offset",
            "anomaly_score",
            "anomaly_flag",
            "anomaly_rank",
            "missing_selected_features"
        ]],
        on=["pid", "process_name"],
        how="outer",
        validate="one_to_one",
        indicator=True
    )

    if not joined["_merge"].eq("both").all():
        raise ValueError("Unmatched process identity")

    if len(joined) != expected:
        raise ValueError("Joined population mismatch")

    records = []

    for row in joined.to_dict("records"):

        rule_flag = bool(row["rule_flag"])
        ml_flag = bool(row["anomaly_flag"])

        eligible = bool(
            row["log_association_eligible"]
        )

        priority, reason = assign_priority(
            rule_flag,
            ml_flag,
            eligible
        )

        records.append({
            "dataset": dataset,
            "pid": int(row["pid"]),
            "process_name": row["process_name"],
            "process_offset": row["process_offset"],
            "creation_time": row["creation_time"],
            "identity_status": row["identity_status"],
            "priority": priority,
            "priority_reason": reason,
            "rule_flag": rule_flag,
            "triggered_rules": row["triggered_rules"],
            "rule_findings": row["findings"],
            "memory_indicator_count":
                row["memory_indicator_count"],
            "anomaly_flag": ml_flag,
            "anomaly_score": float(
                row["anomaly_score"]
            ),
            "anomaly_rank": int(
                row["anomaly_rank"]
            ),
            "missing_selected_features": int(
                row["missing_selected_features"]
            ),
            "log_association_eligible": eligible,
            "hybrid_flag": rule_flag or ml_flag,
            "ground_truth_label": None,
            "malware_confirmed": False
        })

    records.sort(
        key=lambda row: (
            row["priority"],
            -row["anomaly_score"],
            row["pid"]
        )
    )

    for rank, row in enumerate(records, 1):
        row["hybrid_rank"] = rank

    tiers = Counter(
        row["priority"] for row in records
    )

    hybrid_count = sum(
        row["hybrid_flag"] for row in records
    )

    assert sum(tiers.values()) == expected

    assert hybrid_count == (
        tiers["P1"] + tiers["P2"] + tiers["P3"]
    )

    for key, path in paths.items():

        if sha256_file(path) != hashes[key]:
            raise RuntimeError(
                f"Input changed: {key}"
            )

    return {
        "method": "evidence_aware_hybrid",
        "dataset": dataset,
        "evaluation_unit": "process_within_capture",
        "total_processes": expected,
        "rules_flagged": sum(
            row["rule_flag"] for row in records
        ),
        "ml_flagged": sum(
            row["anomaly_flag"] for row in records
        ),
        "hybrid_flagged": hybrid_count,
        "hybrid_flagged_percent":
            100 * hybrid_count / expected,
        "priority_distribution": {
            f"P{i}": tiers[f"P{i}"]
            for i in range(1, 6)
        },
        "anomaly_threshold": FROZEN_THRESHOLD,
        "input_sha256": hashes,
        "model_retrained": False,
        "threshold_changed": False,
        "priority_policy_posthoc": True,
        "input_files_unchanged": True,
        "independent_ground_truth_verified": False,
        "classification_accuracy_calculated": False,
        "limitations": [
            "Priority tiers are review recommendations.",
            "Dual signals are not independent evidence.",
            "Missing telemetry does not establish benignness.",
            "Capture-level labels are not process labels.",
            "Unassociated log findings require separate review.",
            "Priority policy was defined after observing baseline results."
        ],
        "processes": records
    }


def main():

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--dataset",
        required=True,
        choices=["benign", "trojan"]
    )

    parser.add_argument(
        "--root",
        default="reports/hybrid_v1"
    )

    parser.add_argument("--output", required=True)

    args = parser.parse_args()

    output = Path(args.output)

    if output.exists():
        raise FileExistsError(output)

    report = build_hybrid(
        args.dataset,
        args.root
    )

    output.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    with output.open("x") as f:
        json.dump(report, f, indent=2)

    print(json.dumps({
        key: value
        for key, value in report.items()
        if key != "processes"
    }, indent=2))

    print("\n===== PRIORITIZED REVIEW QUEUE =====")

    for row in report["processes"]:

        if row["hybrid_flag"]:

            print(
                row["hybrid_rank"],
                row["priority"],
                row["pid"],
                row["process_name"],
                round(row["anomaly_score"], 6),
                row["triggered_rules"]
            )

    print("\nSaved:", output)


if __name__ == "__main__":
    main()
