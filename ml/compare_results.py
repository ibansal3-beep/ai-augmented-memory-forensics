
"""
Team KIRB — Rule-Based vs ML Anomaly Comparison

Compares existing heuristic detection findings with
Isolation Forest anomaly rankings.

Usage:
    python -m ml.compare_results --dataset redline

Outputs:
    reports/ml/redline_comparison.csv
    reports/ml/redline_comparison.json

Note:
    Agreement between rules and ML does not establish
    malware detection accuracy.
"""

import argparse
import csv
import json
from collections import defaultdict
from pathlib import Path


def normalize_pid(value):
    try:
        return int(str(value).strip())
    except (ValueError, TypeError):
        return None


def load_detection_report(path):
    with path.open(encoding="utf-8") as f:
        data = json.load(f)

    if not isinstance(data, dict):
        raise ValueError("Detection report must be a JSON object.")

    findings = data.get("findings", [])

    if not isinstance(findings, list):
        raise ValueError("'findings' must be a list.")

    grouped = defaultdict(list)

    for finding in findings:
        if not isinstance(finding, dict):
            continue

        pid = normalize_pid(finding.get("pid"))

        if pid is not None:
            grouped[pid].append(finding)

    return grouped


def load_ml_scores(path):
    with path.open(
        newline="", encoding="utf-8-sig"
    ) as f:
        rows = list(csv.DictReader(f))

    required = {
        "pid",
        "process_name",
        "process_offset",
        "anomaly_score",
        "anomaly_rank",
    }

    if rows and not required.issubset(rows[0]):
        raise ValueError(
            f"Missing ML columns: {required - set(rows[0])}"
        )

    return rows


def format_rule(rule):
    if isinstance(rule, (dict, list)):
        return json.dumps(rule, sort_keys=True)

    return str(rule) if rule is not None else ""


def compare(dataset, top_k):
    detection_path = (
        Path("reports")
        / dataset
        / "detection_report.json"
    )

    ml_path = (
        Path("reports")
        / "ml"
        / f"{dataset}_anomaly_scores.csv"
    )

    if not detection_path.is_file():
        raise FileNotFoundError(detection_path)

    if not ml_path.is_file():
        raise FileNotFoundError(ml_path)

    findings_by_pid = load_detection_report(
        detection_path
    )

    ml_rows = load_ml_scores(ml_path)

    comparison = []
    matched_pids = set()

    for item in ml_rows:
        pid = normalize_pid(item.get("pid"))

        if pid is None:
            continue

        process_name = item["process_name"]
        matches = findings_by_pid.get(pid, [])

        # Check names where available. The original
        # detector report does not contain process offsets,
        # so matching remains PID-based and provisional.
        compatible_matches = [
            finding
            for finding in matches
            if (
                not finding.get("process")
                or str(finding["process"]).lower()
                   == str(process_name).lower()
            )
        ]

        flagged = bool(compatible_matches)

        if flagged:
            matched_pids.add(pid)

        rule_names = sorted({
            format_rule(finding.get("rule"))
            for finding in compatible_matches
            if finding.get("rule") is not None
        })

        severities = sorted({
            str(finding.get("severity"))
            for finding in compatible_matches
            if finding.get("severity") is not None
        })

        comparison.append({
            "pid": pid,
            "process_name": process_name,
            "process_offset": item["process_offset"],
            "anomaly_score": float(
                item["anomaly_score"]
            ),
            "anomaly_rank": int(
                item["anomaly_rank"]
            ),
            "heuristic_flagged": flagged,
            "triggered_rules": rule_names,
            "severities": severities,
            "match_basis": (
                "pid_and_process_name"
                if flagged else "no_rule_match"
            ),
        })

    comparison.sort(
        key=lambda row: row["anomaly_rank"]
    )

    top_candidates = comparison[:top_k]

    additional_candidates = [
        row
        for row in top_candidates
        if not row["heuristic_flagged"]
    ]

    unmatched_rule_pids = sorted(
        set(findings_by_pid) - matched_pids
    )

    summary = {
        "dataset": dataset,
        "processes_compared": len(comparison),
        "rule_flagged_processes": len(matched_pids),
        "rule_findings_without_ml_match": (
            unmatched_rule_pids
        ),
        "top_k": top_k,
        "rule_flagged_in_top_k": sum(
            row["heuristic_flagged"]
            for row in top_candidates
        ),
        "additional_ml_candidates_in_top_k": (
            len(additional_candidates)
        ),
        "evaluation_type": "exploratory_in_sample",
        "limitations": [
            "ML was trained and scored on the same dataset.",
            "Anomaly scores are not malware probabilities.",
            "No independently verified process-level labels.",
            "Detector joins are PID/name-based; offsets "
            "cannot be verified from this detector report.",
            "Additional ML candidates require analyst review.",
        ],
    }

    output_dir = Path("reports") / "ml"
    output_dir.mkdir(
        parents=True, exist_ok=True
    )

    csv_path = (
        output_dir
        / f"{dataset}_comparison.csv"
    )

    json_path = (
        output_dir
        / f"{dataset}_comparison.json"
    )

    csv_columns = [
        "pid",
        "process_name",
        "process_offset",
        "anomaly_score",
        "anomaly_rank",
        "heuristic_flagged",
        "triggered_rules",
        "severities",
        "match_basis",
    ]

    with csv_path.open(
        "w", newline="", encoding="utf-8"
    ) as f:
        writer = csv.DictWriter(
            f, fieldnames=csv_columns
        )
        writer.writeheader()

        for row in comparison:
            csv_row = dict(row)
            csv_row["triggered_rules"] = (
                "; ".join(row["triggered_rules"])
            )
            csv_row["severities"] = (
                "; ".join(row["severities"])
            )
            writer.writerow(csv_row)

    with json_path.open(
        "w", encoding="utf-8"
    ) as f:
        json.dump(
            {
                "summary": summary,
                "top_candidates": top_candidates,
                "additional_ml_candidates": (
                    additional_candidates
                ),
                "comparison": comparison,
            },
            f,
            indent=2,
        )

    print("\nTEAM KIRB — ML COMPARISON")
    print("-" * 50)

    for key, value in summary.items():
        if key != "limitations":
            print(f"{key}: {value}")

    print("\nTOP ANOMALY RANKINGS")
    print("-" * 50)

    for row in top_candidates:
        status = (
            "RULE + ML"
            if row["heuristic_flagged"]
            else "ML ONLY"
        )

        print(
            f"Rank {row['anomaly_rank']:>2} | "
            f"PID {row['pid']:>5} | "
            f"{row['process_name']:<20} | "
            f"{status}"
        )

    print("\nSaved reports:")
    print(csv_path)
    print(json_path)


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--dataset",
        default="redline",
    )

    parser.add_argument(
        "--top-k",
        type=int,
        default=10,
    )

    args = parser.parse_args()

    if args.top_k < 1:
        parser.error("--top-k must be at least 1")

    compare(args.dataset, args.top_k)


if __name__ == "__main__":
    main()

