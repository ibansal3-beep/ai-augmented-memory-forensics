"""Generate comparative cross-source forensic reports."""

import argparse
import json
from pathlib import Path
from collections import Counter

from forensic_correlation.temporal_alignment import (
    sha256_file
)


METRICS = [
    "memory_processes",
    "eligible_processes",
    "associated_event_count",
    "memory_indicator_regions",
    "priority_processes",
    "priority_processes_associated",
    "priority_associated_events",
    "priority_associated_memory_regions"
]


def percentage(numerator, denominator):

    return (
        round(numerator / denominator * 100, 4)
        if denominator else None
    )


def validate_report(report):

    rows = report["processes"]

    if len(rows) != report["memory_processes"]:
        raise ValueError("Process accounting mismatch")

    pids = [row["memory_pid"] for row in rows]

    if len(pids) != len(set(pids)):
        raise ValueError("Duplicate memory PID")

    eligible = [
        row for row in rows
        if row["event_association_eligible"]
    ]

    priority = [
        row for row in rows
        if row["memory_indicator_count"] > 0
    ]

    associated_priority = [
        row for row in priority
        if row["event_association_eligible"]
    ]

    for row in rows:

        region_count = (
            len(row["malfind_regions"])
            + len(row["additional_rwx_regions"])
        )

        if region_count != row["memory_indicator_count"]:
            raise ValueError("Region accounting mismatch")

        if row["event_association_eligible"]:

            if row["associated_event_count"] != len(
                row["event_references"]
            ):
                raise ValueError("Event accounting mismatch")

            distribution = dict(Counter(
                str(e["event_id"])
                for e in row["event_references"]
            ))

            if distribution != row["event_distribution"]:
                raise ValueError("Event distribution mismatch")

        elif (
            row["associated_event_count"] is not None
            or row["event_references"]
        ):
            raise ValueError(
                "Ineligible process has associated events"
            )

        if row["malware_confirmed"]:
            raise ValueError(
                "Unsupported malware confirmation"
            )

    calculated = {
        "memory_processes": len(rows),
        "eligible_processes": len(eligible),
        "associated_event_count": sum(
            r["associated_event_count"] or 0
            for r in rows
        ),
        "memory_indicator_regions": sum(
            r["memory_indicator_count"]
            for r in rows
        ),
        "priority_processes": len(priority),
        "priority_processes_associated":
            len(associated_priority),
        "priority_associated_events": sum(
            r["associated_event_count"] or 0
            for r in associated_priority
        ),
        "priority_associated_memory_regions": sum(
            r["memory_indicator_count"]
            for r in associated_priority
        )
    }

    for metric, value in calculated.items():

        if report[metric] != value:
            raise ValueError(
                f"Report accounting mismatch: {metric}"
            )

    for field in [
        "same_execution_verified",
        "independent_ground_truth_verified",
        "monitoring_completeness_verified",
        "malware_confirmed"
    ]:

        if report[field] is not False:
            raise ValueError(
                f"Unsupported evidence claim: {field}"
            )

    if report["source_integrity_verified"] is not True:
        raise ValueError(
            "Upstream integrity verification missing"
        )

    return calculated


def build_report(inputs):

    datasets = {}

    hashes = {
        name: sha256_file(path)
        for name, path in inputs.items()
    }

    for name, path in inputs.items():

        with Path(path).open() as f:
            report = json.load(f)

        metrics = validate_report(report)

        priority = []

        for row in report["processes"]:

            if row["memory_indicator_count"] == 0:
                continue

            priority.append({
                "pid": row["memory_pid"],
                "image": row["memory_image"],
                "identity_status":
                    row["identity_status"],
                "malfind_regions":
                    len(row["malfind_regions"]),
                "additional_rwx_regions":
                    len(row["additional_rwx_regions"]),
                "memory_indicator_count":
                    row["memory_indicator_count"],
                "event_association_eligible":
                    row["event_association_eligible"],
                "associated_event_count":
                    row["associated_event_count"],
                "event_distribution":
                    row["event_distribution"],
                "assessment": row["assessment"],
                "malware_confirmed": False
            })

        datasets[name] = {
            "source_report": str(path),
            "source_sha256": hashes[name],
            "memory_capture_utc":
                report["memory_capture_utc"],
            "metrics": metrics,
            "priority_findings": priority
        }

    combined = {
        metric: sum(
            dataset["metrics"][metric]
            for dataset in datasets.values()
        )
        for metric in METRICS
    }

    coverage = {
        "eligible_process_coverage_percent":
            percentage(
                combined["eligible_processes"],
                combined["memory_processes"]
            ),
        "priority_process_coverage_percent":
            percentage(
                combined["priority_processes_associated"],
                combined["priority_processes"]
            ),
        "memory_region_context_coverage_percent":
            percentage(
                combined["priority_associated_memory_regions"],
                combined["memory_indicator_regions"]
            )
    }

    for name, path in inputs.items():

        if sha256_file(path) != hashes[name]:
            raise RuntimeError(
                f"Input report changed: {name}"
            )

    return {
        "report_type":
            "comparative_cross_source_forensic_report",
        "datasets": datasets,
        "combined_metrics": combined,
        "coverage": coverage,
        "report_accounting_verified": True,
        "input_reports_unchanged": True,
        "same_execution_verified": False,
        "independent_ground_truth_verified": False,
        "monitoring_completeness_verified": False,
        "malware_confirmed": False,
        "limitations": [
            "Dataset categories are publisher-provided.",
            "Process associations do not prove common execution.",
            "Memory indicators do not independently prove malware.",
            "Event associations provide process-level context.",
            "Missing events do not establish absence of activity.",
            "Selected memory indicators are not exhaustive.",
            "Supervised ML evaluation remains separate."
        ]
    }


def render_markdown(report):

    lines = [
        "# Integrated Memory-Sysmon Forensic Report",
        "",
        "## Comparative results",
        "",
        "| Metric | Benign | Trojan | Combined |",
        "|---|---:|---:|---:|"
    ]

    for metric in METRICS:

        benign = report["datasets"]["benign"]["metrics"][metric]

        trojan = report["datasets"]["trojan"]["metrics"][metric]

        combined = report["combined_metrics"][metric]

        label = metric.replace("_", " ").title()

        lines.append(
            f"| {label} | {benign:,} | "
            f"{trojan:,} | {combined:,} |"
        )

    lines.extend(["", "## Correlation coverage", ""])

    for key, value in report["coverage"].items():

        label = key.replace("_", " ").title()

        lines.append(f"- {label}: {value}%")

    for name, dataset in report["datasets"].items():

        lines.extend([
            "",
            f"## {name.title()} priority findings",
            "",
            "| PID | Process | Regions | Events | Assessment |",
            "|---:|---|---:|---:|---|"
        ])

        for row in dataset["priority_findings"]:

            count = row["associated_event_count"]

            count = (
                f"{count:,}"
                if count is not None
                else "Unavailable"
            )

            lines.append(
                f"| {row['pid']} | {row['image']} | "
                f"{row['memory_indicator_count']} | "
                f"{count} | {row['assessment']} |"
            )

    lines.extend(["", "## Evidence provenance", ""])

    for name, dataset in report["datasets"].items():

        lines.append(
            f"- {name}: `{dataset['source_report']}`"
        )

        lines.append(
            f"  - SHA-256: `{dataset['source_sha256']}`"
        )

    lines.extend(["", "## Limitations", ""])

    for limitation in report["limitations"]:
        lines.append(f"- {limitation}")

    lines.extend([
        "",
        "## Conclusion",
        "",
        "The reconstructed evidence provides contextual "
        "support for forensic review. Correlation coverage "
        "must not be interpreted as malware detection accuracy.",
        ""
    ])

    return "\n".join(lines)


def main():

    parser = argparse.ArgumentParser()

    parser.add_argument("--benign", required=True)
    parser.add_argument("--trojan", required=True)
    parser.add_argument("--json-output", required=True)
    parser.add_argument("--markdown-output", required=True)

    args = parser.parse_args()

    outputs = [
        Path(args.json_output),
        Path(args.markdown_output)
    ]

    if outputs[0].resolve() == outputs[1].resolve():
        raise ValueError("Output paths must differ")

    for path in outputs:

        if path.exists():
            raise FileExistsError(path)

    report = build_report({
        "benign": args.benign,
        "trojan": args.trojan
    })

    markdown = render_markdown(report)

    for path in outputs:
        path.parent.mkdir(parents=True, exist_ok=True)

    with outputs[0].open("x") as f:
        json.dump(report, f, indent=2)

    with outputs[1].open("x") as f:
        f.write(markdown)

    print(json.dumps({
        "combined_metrics": report["combined_metrics"],
        "coverage": report["coverage"],
        "report_accounting_verified": True
    }, indent=2))

    for path in outputs:
        print("Saved:", path)


if __name__ == "__main__":
    main()
