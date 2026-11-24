
"""
Team KIRB — Integrated Forensic Investigation Report

Combines:
1. Rule-based suspicious process findings
2. Supporting forensic evidence
3. Isolation Forest anomaly rankings

Usage:
    python final_report.py --dataset redline

The generated reports do not claim that anomaly scores
are malware probabilities or confirmed malware labels.
"""

import argparse
import csv
import json
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path


def load_json(path):
    with path.open("r", encoding="utf-8") as file:
        return json.load(file)


def load_csv(path):
    with path.open(
        "r", newline="", encoding="utf-8-sig"
    ) as file:
        return list(csv.DictReader(file))


def normalize_pid(value):
    try:
        return int(str(value).strip())
    except (ValueError, TypeError):
        return None


def safe_text(value):
    if value is None:
        return ""
    return str(value).replace("|", "\\|").replace(
        "\n", " "
    )


def build_report(dataset, top_k=10):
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

    output_dir = Path("reports") / "final"
    output_dir.mkdir(parents=True, exist_ok=True)

    if not detection_path.is_file():
        raise FileNotFoundError(
            f"Detection report missing: {detection_path}"
        )

    if not ml_path.is_file():
        raise FileNotFoundError(
            f"ML scores missing: {ml_path}"
        )

    detection = load_json(detection_path)
    scores = load_csv(ml_path)

    findings = detection.get("findings", [])

    if not isinstance(findings, list):
        raise ValueError(
            "Detection report findings must be a list."
        )

    required = {
        "pid",
        "process_name",
        "process_offset",
        "anomaly_rank",
        "anomaly_score",
    }

    if scores and not required.issubset(scores[0]):
        raise ValueError(
            "Missing ML score columns: "
            f"{required - set(scores[0])}"
        )

    # Group detector findings by PID.
    findings_by_pid = defaultdict(list)

    for finding in findings:
        if not isinstance(finding, dict):
            continue

        pid = normalize_pid(finding.get("pid"))

        if pid is not None:
            findings_by_pid[pid].append(finding)

    integrated = []
    matched_findings = set()

    for row in scores:
        pid = normalize_pid(row.get("pid"))

        if pid is None:
            raise ValueError(
                f"Invalid ML process PID: {row.get('pid')}"
            )

        process_name = str(
            row.get("process_name", "")
        )

        # PID and process-name matching is provisional.
        # The heuristic report does not expose a
        # verified process-offset join.
        matches = []

        for finding in findings_by_pid.get(pid, []):
            finding_name = finding.get("process")

            if (
                not finding_name
                or str(finding_name).casefold()
                == process_name.casefold()
            ):
                matches.append(finding)
                matched_findings.add(id(finding))

        rules = sorted({
            str(f.get("rule"))
            for f in matches
            if f.get("rule") is not None
        })

        severities = sorted({
            str(f.get("severity"))
            for f in matches
            if f.get("severity") is not None
        })

        integrated.append({
            "pid": pid,
            "process_name": process_name,
            "process_offset": row.get(
                "process_offset", ""
            ),
            "anomaly_rank": int(
                row["anomaly_rank"]
            ),
            "anomaly_score": float(
                row["anomaly_score"]
            ),
            "heuristic_flagged": bool(matches),
            "triggered_rules": rules,
            "severities": severities,
            "supporting_findings": matches,
            "match_basis": (
                "pid_and_process_name_provisional"
                if matches else "no_matching_rule_finding"
            ),
        })

    integrated.sort(
        key=lambda item: item["anomaly_rank"]
    )

    if len({
        (
            row["pid"],
            row["process_name"],
            row["process_offset"],
        )
        for row in integrated
    }) != len(integrated):
        raise ValueError(
            "Duplicate ML process identities detected."
        )

    top_processes = integrated[:top_k]

    rule_flagged = [
        row for row in integrated
        if row["heuristic_flagged"]
    ]

    ml_only_top = [
        row for row in top_processes
        if not row["heuristic_flagged"]
    ]

    unmatched_findings = [
        finding
        for finding in findings
        if isinstance(finding, dict)
        and id(finding) not in matched_findings
    ]

    summary = {
        "dataset": dataset,
        "generated_at_utc": datetime.now(
            timezone.utc
        ).isoformat(),
        "processes_scored": len(integrated),
        "heuristic_findings_reported": len(findings),
        "heuristic_matched_processes": len(
            rule_flagged
        ),
        "unmatched_heuristic_findings": len(
            unmatched_findings
        ),
        "top_k": top_k,
        "heuristic_matched_in_top_k": sum(
            row["heuristic_flagged"]
            for row in top_processes
        ),
        "ml_only_in_top_k": len(ml_only_top),
        "model_evaluation": "exploratory_in_sample",
    }

    report = {
        "project": (
            "Suspicious Process Detection and "
            "Evidence Reconstruction Using "
            "Memory Forensics"
        ),
        "summary": summary,
        "rule_flagged_processes": rule_flagged,
        "top_anomalous_processes": top_processes,
        "ml_only_top_candidates": ml_only_top,
        "unmatched_heuristic_findings": (
            unmatched_findings
        ),
        "all_processes": integrated,
        "limitations": [
            "ML was fitted and scored on RedLine.",
            "Anomaly scores are not malware probabilities.",
            "No verified process-level labels are available.",
            "PID/name joins are provisional because the "
            "heuristic report lacks process offsets.",
            "Temporal inconsistency does not prove "
            "network ownership or malicious activity.",
            "ML-only candidates require manual review.",
            "This report does not establish cross-OS "
            "generalization or detection accuracy.",
        ],
    }

    # ---------------------------------------------
    # JSON OUTPUT
    # ---------------------------------------------

    json_path = (
        output_dir
        / f"{dataset}_integrated_report.json"
    )

    with json_path.open(
        "w", encoding="utf-8"
    ) as file:
        json.dump(
            report,
            file,
            indent=2,
            default=str,
        )

    # ---------------------------------------------
    # CSV OUTPUT
    # ---------------------------------------------

    csv_path = (
        output_dir
        / f"{dataset}_integrated_processes.csv"
    )

    columns = [
        "pid",
        "process_name",
        "process_offset",
        "anomaly_rank",
        "anomaly_score",
        "heuristic_flagged",
        "triggered_rules",
        "severities",
        "match_basis",
    ]

    with csv_path.open(
        "w", newline="", encoding="utf-8"
    ) as file:
        writer = csv.DictWriter(
            file, fieldnames=columns
        )
        writer.writeheader()

        for row in integrated:
            output_row = {
                key: row[key]
                for key in columns
            }

            output_row["triggered_rules"] = (
                "; ".join(row["triggered_rules"])
            )

            output_row["severities"] = (
                "; ".join(row["severities"])
            )

            writer.writerow(output_row)

    # ---------------------------------------------
    # MARKDOWN OUTPUT
    # ---------------------------------------------

    lines = [
        "# Team KIRB — Integrated Forensic Report",
        "",
        f"**Dataset:** {dataset}",
        "",
        "## 1. Investigation Summary",
        "",
        f"- Processes analyzed: {len(integrated)}",
        f"- Heuristic findings: {len(findings)}",
        (
            "- Processes with matched heuristic findings: "
            f"{len(rule_flagged)}"
        ),
        (
            "- Rule-matched processes in ML top "
            f"{top_k}: "
            f"{summary['heuristic_matched_in_top_k']}"
        ),
        (
            "- ML-only candidates in top "
            f"{top_k}: {len(ml_only_top)}"
        ),
        (
            "- Unmatched heuristic findings: "
            f"{len(unmatched_findings)}"
        ),
        "",
        "## 2. Top Anomaly Rankings",
        "",
        "| Rank | PID | Process | Score | Rules |",
        "|---:|---:|---|---:|---|",
    ]

    for row in top_processes:
        rules = ", ".join(
            row["triggered_rules"]
        ) or "None"

        lines.append(
            f"| {row['anomaly_rank']} "
            f"| {row['pid']} "
            f"| {safe_text(row['process_name'])} "
            f"| {row['anomaly_score']:.6f} "
            f"| {safe_text(rules)} |"
        )

    lines.extend([
        "",
        "## 3. Rule-Supported Investigation Candidates",
        "",
    ])

    if not rule_flagged:
        lines.append(
            "No matched heuristic findings."
        )

    for row in sorted(
        rule_flagged,
        key=lambda item: item["anomaly_rank"],
    ):
        lines.extend([
            (
                f"### PID {row['pid']} — "
                f"{safe_text(row['process_name'])}"
            ),
            "",
            (
                f"- Anomaly rank: "
                f"{row['anomaly_rank']}"
            ),
            (
                f"- Anomaly score: "
                f"{row['anomaly_score']:.6f}"
            ),
            (
                "- Triggered rules: "
                + ", ".join(row["triggered_rules"])
            ),
            (
                "- Severities: "
                + ", ".join(row["severities"])
            ),
            (
                "- Matching: provisional PID/process-name "
                "association; offset not verified"
            ),
            "",
            "**Supporting rule evidence:**",
            "",
        ])

        for finding in row["supporting_findings"]:
            evidence = finding.get(
                "evidence", None
            )

            serialized = json.dumps(
                evidence,
                indent=2,
                ensure_ascii=False,
                default=str,
            )

            lines.append(
                f"- Rule: {safe_text(finding.get('rule'))}"
            )

            # Indented code preserves evidence formatting.
            for evidence_line in serialized.splitlines():
                lines.append("    " + evidence_line)

            lines.append("")

    lines.extend([
        "## 4. Additional ML-Only Candidates",
        "",
        (
            "These processes were ranked in the ML top "
            f"{top_k} but had no matching rule finding. "
            "They are not confirmed malicious."
        ),
        "",
        "| Rank | PID | Process | Score |",
        "|---:|---:|---|---:|",
    ])

    for row in ml_only_top:
        lines.append(
            f"| {row['anomaly_rank']} "
            f"| {row['pid']} "
            f"| {safe_text(row['process_name'])} "
            f"| {row['anomaly_score']:.6f} |"
        )

    lines.extend([
        "",
        "## 5. Methodological Limitations",
        "",
    ])

    for limitation in report["limitations"]:
        lines.append(f"- {limitation}")

    if unmatched_findings:
        lines.extend([
            "",
            "## 6. Unmatched Heuristic Findings",
            "",
            (
                "Some detector findings could not be "
                "associated with an ML process using "
                "the available identifiers."
            ),
            "",
        ])

        for finding in unmatched_findings:
            lines.append(
                "- " + json.dumps(
                    finding,
                    ensure_ascii=False,
                    default=str,
                )
            )

    lines.extend([
        "",
        "## Conclusion",
        "",
        (
            "This report integrates rule-based findings "
            "with exploratory ML anomaly rankings. "
            "Forensic evidence and analyst review remain "
            "necessary before reaching conclusions "
            "about malicious behavior."
        ),
        "",
    ])

    md_path = (
        output_dir
        / f"{dataset}_integrated_report.md"
    )

    md_path.write_text(
        "\n".join(lines),
        encoding="utf-8",
    )

    # ---------------------------------------------
    # TERMINAL SUMMARY
    # ---------------------------------------------

    print("\nTEAM KIRB — FINAL REPORT GENERATED")
    print("-" * 50)

    for key, value in summary.items():
        print(f"{key}: {value}")

    print("\nGenerated files:")
    print(md_path)
    print(json_path)
    print(csv_path)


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

    build_report(
        args.dataset,
        args.top_k,
    )


if __name__ == "__main__":
    main()

