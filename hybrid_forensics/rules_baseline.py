"""Evidence-based process review baseline."""

import argparse
import json
from pathlib import Path
from collections import Counter

from forensic_correlation.temporal_alignment import (
    sha256_file
)

from forensic_correlation.integrated_report import (
    validate_report
)


RULES = {
    "M1": "Malfind region observed",
    "M2": "Additional private RWX region",
    "L1": "Remote thread creation",
    "L2": "Process tampering"
}


def evaluate_process(process):

    findings = []

    malfind = process["malfind_regions"]
    additional = process["additional_rwx_regions"]

    eligible = process["event_association_eligible"]

    if malfind:

        findings.append({
            "rule_id": "M1",
            "description": RULES["M1"],
            "source": "memory",
            "evidence_count": len(malfind),
            "supporting_evidence": malfind
        })

    if additional:

        findings.append({
            "rule_id": "M2",
            "description": RULES["M2"],
            "source": "memory",
            "evidence_count": len(additional),
            "supporting_evidence": additional
        })

    if eligible:

        for rule, event_id in [
            ("L1", 8),
            ("L2", 25)
        ]:

            events = [
                event
                for event in process["event_references"]
                if event["event_id"] == event_id
            ]

            if events:

                findings.append({
                    "rule_id": rule,
                    "description": RULES[rule],
                    "source": "sysmon",
                    "evidence_count": len(events),
                    "supporting_evidence": events
                })

    if findings:

        status = "indicator_observed"

    elif not eligible:

        status = "insufficient_cross_source_evidence"

    else:

        status = "no_selected_indicator_observed"

    return {
        "pid": process["memory_pid"],
        "process_name": process["memory_image"],
        "creation_time": process["memory_creation_time"],
        "identity_status": process["identity_status"],
        "log_association_eligible": eligible,
        "memory_indicator_count": (
            len(malfind) + len(additional)
        ),
        "rule_trigger_count": len(findings),
        "triggered_rules": [
            finding["rule_id"]
            for finding in findings
        ],
        "findings": findings,
        "review_status": status,
        "rule_flag": bool(findings),
        "monitoring_completeness_verified": False,
        "malware_confirmed": False,
        "ground_truth_label": None
    }


def evaluate_baseline(input_file):

    input_file = Path(input_file)

    digest = sha256_file(input_file)

    with input_file.open() as f:
        report = json.load(f)

    validate_report(report)

    results = [
        evaluate_process(process)
        for process in report["processes"]
    ]

    statuses = Counter(
        row["review_status"] for row in results
    )

    rule_counts = Counter(
        rule
        for row in results
        for rule in row["triggered_rules"]
    )

    flagged = [
        row for row in results
        if row["rule_flag"]
    ]

    assert len(results) == report["memory_processes"]
    assert sum(statuses.values()) == len(results)

    if sha256_file(input_file) != digest:
        raise RuntimeError(
            "Integrated evidence changed during evaluation"
        )

    return {
        "method": "selected_rules_only",
        "rules": RULES,
        "source_report": str(input_file),
        "source_sha256": digest,
        "memory_capture_utc": report["memory_capture_utc"],
        "evaluation_unit": "process_within_capture",
        "total_processes": len(results),
        "flagged_processes": len(flagged),
        "flagged_process_percent": (
            100 * len(flagged) / len(results)
            if results else None
        ),
        "status_distribution": dict(statuses),
        "rule_distribution": {
            rule: rule_counts[rule]
            for rule in RULES
        },
        "log_eligible_processes": sum(
            row["log_association_eligible"]
            for row in results
        ),
        "source_integrity_verified": True,
        "independent_ground_truth_verified": False,
        "classification_accuracy_calculated": False,
        "limitations": [
            "Selected indicators are not exhaustive.",
            "Missing telemetry is not negative evidence.",
            "Event 8 association covers the source role.",
            "Unassociated log findings are outside this baseline.",
            "Rule flags do not establish maliciousness."
        ],
        "processes": results
    }


def main():

    parser = argparse.ArgumentParser(
        description="Selected forensic rules baseline"
    )

    parser.add_argument("--input", required=True)
    parser.add_argument("--output", required=True)

    args = parser.parse_args()

    output = Path(args.output)

    if output.exists():
        raise FileExistsError(output)

    report = evaluate_baseline(args.input)

    output.parent.mkdir(
        parents=True, exist_ok=True
    )

    with output.open("x") as f:
        json.dump(report, f, indent=2)

    print(json.dumps({
        key: value
        for key, value in report.items()
        if key != "processes"
    }, indent=2))

    print("\n===== FLAGGED PROCESSES =====")

    for row in report["processes"]:

        if row["rule_flag"]:

            print(
                row["pid"],
                row["process_name"],
                row["triggered_rules"]
            )

    print("\nSaved:", output)


if __name__ == "__main__":
    main()
