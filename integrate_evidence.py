
"""
Team KIRB — Evidence Reconstruction Integration

Combines:
- Heuristic detection findings
- Isolation Forest anomaly rankings
- Process-centered forensic evidence reconstruction

Usage:
    python final_report.py --dataset redline
    python integrate_evidence.py --dataset redline

Original reports are preserved.
"""

import argparse
import copy
import json
from datetime import datetime, timezone
from pathlib import Path


def load_json(path):
    if not path.is_file():
        raise FileNotFoundError(path)

    with path.open(encoding="utf-8") as file:
        return json.load(file)


def process_key(pid, name):
    if pid is None or not name:
        raise ValueError(
            "Missing process PID or name."
        )

    return (
        int(pid),
        str(name).strip().casefold(),
    )


def integrate(dataset):
    final_dir = Path("reports") / "final"

    base_json = (
        final_dir
        / f"{dataset}_integrated_report.json"
    )

    base_markdown = (
        final_dir
        / f"{dataset}_integrated_report.md"
    )

    reconstruction_path = (
        Path("reports")
        / dataset
        / "evidence_reconstruction_v3.json"
    )

    report = copy.deepcopy(load_json(base_json))
    reconstruction = load_json(
        reconstruction_path
    )

    if not base_markdown.is_file():
        raise FileNotFoundError(base_markdown)

    if not isinstance(report.get("all_processes"), list):
        raise ValueError(
            "Integrated report has no process list."
        )

    reconstructions = reconstruction.get(
        "reconstructions", []
    )

    if not isinstance(reconstructions, list):
        raise ValueError(
            "Reconstructions must be a list."
        )

    # Index forensic reconstructions by PID and name.
    reconstruction_index = {}

    for item in reconstructions:
        if not isinstance(item, dict):
            raise ValueError(
                "Invalid reconstruction entry."
            )

        process = item.get("process") or {}

        key = process_key(
            process.get("pid"),
            process.get("name"),
        )

        if key in reconstruction_index:
            raise ValueError(
                f"Duplicate reconstruction: {key}"
            )

        reconstruction_index[key] = item

    # Match reconstructed evidence to ML processes.
    matched = set()
    enhanced = []

    for item in report["all_processes"]:
        row = copy.deepcopy(item)

        key = process_key(
            row["pid"],
            row["process_name"],
        )

        evidence = reconstruction_index.get(key)

        if evidence is not None:
            # Only attach reconstruction to a
            # process already identified by the
            # original heuristic detector.
            if not row.get("heuristic_flagged"):
                raise ValueError(
                    "Reconstruction matched an ML "
                    "process with no heuristic finding: "
                    f"{key}"
                )

            if key in matched:
                raise ValueError(
                    f"Ambiguous process match: {key}"
                )

            row["reconstructed_evidence"] = (
                copy.deepcopy(evidence)
            )

            row["evidence_match"] = (
                "pid_and_process_name_provisional"
            )

            matched.add(key)

        else:
            row["reconstructed_evidence"] = None
            row["evidence_match"] = (
                "no_reconstruction"
            )

        enhanced.append(row)

    unmatched = (
        set(reconstruction_index) - matched
    )

    if unmatched:
        raise ValueError(
            "Unmatched evidence reconstructions: "
            f"{sorted(unmatched)}"
        )

    # Update the process-level report consistently.
    report["all_processes"] = enhanced

    def update_group(group_name):
        original = report.get(group_name, [])

        if not isinstance(original, list):
            return

        lookup = {
            process_key(
                row["pid"],
                row["process_name"],
            ): row
            for row in enhanced
        }

        report[group_name] = [
            copy.deepcopy(
                lookup[
                    process_key(
                        row["pid"],
                        row["process_name"],
                    )
                ]
            )
            for row in original
        ]

    for group in [
        "rule_flagged_processes",
        "top_anomalous_processes",
        "ml_only_top_candidates",
    ]:
        update_group(group)

    report["evidence_integration"] = {
        "source": str(reconstruction_path),
        "source_dataset": reconstruction.get(
            "dataset"
        ),
        "generated_at_utc": datetime.now(
            timezone.utc
        ).isoformat(),
        "reconstructions_available": len(
            reconstructions
        ),
        "reconstructions_matched": len(
            matched
        ),
        "matching_method": (
            "PID and case-insensitive process name"
        ),
        "matching_limitation": (
            "Historical process identity cannot "
            "be verified by PID/name alone. "
            "The reconstruction lacks a verified "
            "process-offset join."
        ),
    }

    report.setdefault("limitations", []).extend([
        "Reconstructed network objects are recovered "
        "artifacts, not independently proven process "
        "communications.",
        "Network timestamps preceding process creation "
        "may reflect stale objects, PID reuse, or "
        "uncertain attribution.",
    ])

    final_dir.mkdir(
        parents=True,
        exist_ok=True,
    )

    json_output = (
        final_dir
        / f"{dataset}_integrated_evidence_report.json"
    )

    json_output.write_text(
        json.dumps(
            report,
            indent=2,
            ensure_ascii=False,
            default=str,
        ),
        encoding="utf-8",
    )

    # Preserve the existing Markdown report and
    # append the reconstructed evidence section.
    sections = [
        base_markdown.read_text(
            encoding="utf-8"
        ),
        "",
        "---",
        "",
        "## Reconstructed Forensic Evidence",
        "",
        (
            "Evidence is associated using PID and "
            "process name. Historical identity and "
            "network ownership are not independently "
            "verified by this matching method."
        ),
        "",
    ]

    for row in enhanced:
        evidence = row["reconstructed_evidence"]

        if evidence is None:
            continue

        pid = row["pid"]
        name = row["process_name"]

        sections.extend([
            f"### PID {pid} — {name}",
            "",
            f"**ML rank:** {row['anomaly_rank']}",
            "",
            (
                "**Triggered rules:** "
                + ", ".join(row["triggered_rules"])
            ),
            "",
            "#### Process and executable evidence",
            "",
        ])

        for field in [
            "process",
            "parent",
            "children",
            "executable",
            "command_line",
        ]:
            value = evidence.get(field)

            sections.extend([
                f"**{field.replace('_', ' ').title()}**",
                "",
                "```json",
                json.dumps(
                    value,
                    indent=2,
                    ensure_ascii=False,
                    default=str,
                ),
                "```",
                "",
            ])

        sections.extend([
            "#### Recovered network evidence",
            "",
            "```json",
            json.dumps(
                evidence.get("network_summary", {}),
                indent=2,
                ensure_ascii=False,
                default=str,
            ),
            "```",
            "",
            (
                "**Detailed network objects:** "
                "See the corresponding process entry "
                "in the integrated JSON report."
            ),
            "",
        ])

        summary = evidence.get(
            "network_summary", {}
        )

        inconsistent = summary.get(
            "temporally_inconsistent_records"
        )

        try:
            inconsistent_count = int(
                inconsistent
            )
        except (TypeError, ValueError):
            inconsistent_count = None

        if (
            inconsistent_count is not None
            and inconsistent_count > 0
        ):
            sections.extend([
                "**Temporal warning:** "
                f"{inconsistent_count} recovered network "
                "record(s) are marked temporally "
                "inconsistent. Their historical "
                "association with this process "
                "must not be assumed.",
                "",
            ])

    sections.extend([
        "## Integrated Interpretation",
        "",
        (
            "Rule findings provide explainable "
            "investigative indicators. Reconstructed "
            "artifacts provide additional context. "
            "Isolation Forest scores prioritize "
            "unusual observations but are not "
            "malware probabilities."
        ),
        "",
        (
            "The ML rankings are exploratory and "
            "do not establish detection accuracy "
            "or confirmed malicious behavior."
        ),
        "",
    ])

    markdown_output = (
        final_dir
        / f"{dataset}_integrated_evidence_report.md"
    )

    markdown_output.write_text(
        "\n".join(sections),
        encoding="utf-8",
    )

    print("\nTEAM KIRB — EVIDENCE INTEGRATION")
    print("-" * 50)
    print(f"Dataset: {dataset}")
    print(
        f"Reconstructions available: "
        f"{len(reconstructions)}"
    )
    print(
        f"Reconstructions matched: {len(matched)}"
    )
    print(
        f"Processes in integrated report: "
        f"{len(enhanced)}"
    )
    print("\nGenerated:")
    print(json_output)
    print(markdown_output)


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--dataset",
        default="redline",
    )

    args = parser.parse_args()
    integrate(args.dataset)


if __name__ == "__main__":
    main()

