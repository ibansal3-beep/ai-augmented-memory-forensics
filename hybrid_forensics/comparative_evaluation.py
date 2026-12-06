"""Generate the final comparative hybrid evaluation."""

import json
from pathlib import Path
from collections import Counter

import pandas as pd

from forensic_correlation.temporal_alignment import (
    sha256_file
)

from hybrid_forensics.hybrid_priority import (
    build_hybrid,
    assign_priority
)


def generate_report(root):

    root = Path(root)
    output = root / "comparative_evaluation"

    if output.exists():
        raise FileExistsError(output)

    method_rows = []
    priority_rows = []
    all_records = []
    source_hashes = {}

    totals = Counter()
    priorities = Counter()

    for dataset in ["benign", "trojan"]:

        source = (
            root / "hybrid"
            / f"{dataset}_hybrid.json"
        )

        digest = sha256_file(source)

        report = json.loads(source.read_text())

        regenerated = build_hybrid(dataset, root)

        if report != regenerated:
            raise ValueError(
                f"Hybrid report reproduction failed: {dataset}"
            )

        records = report["processes"]

        n = len(records)

        if n != report["total_processes"]:
            raise ValueError("Population mismatch")

        observed = Counter()

        for row in records:

            r = row["rule_flag"]
            m = row["anomaly_flag"]

            tier, reason = assign_priority(
                r,
                m,
                row["log_association_eligible"]
            )

            assert row["priority"] == tier
            assert row["priority_reason"] == reason
            assert row["hybrid_flag"] == (r or m)
            assert row["ground_truth_label"] is None
            assert not row["malware_confirmed"]

            observed["rules_flagged"] += int(r)
            observed["ml_flagged"] += int(m)
            observed["hybrid_flagged"] += int(r or m)

            observed["both"] += int(r and m)
            observed["rules_exclusive"] += int(
                r and not m
            )
            observed["ml_exclusive"] += int(
                m and not r
            )
            observed["neither"] += int(
                not r and not m
            )

            observed["log_eligible"] += int(
                row["log_association_eligible"]
            )

        observed["processes"] = n

        for method in [
            "rules", "ml", "hybrid"
        ]:

            key = f"{method}_flagged"

            assert observed[key] == report[key]

            method_rows.append({
                "dataset": dataset,
                "method": method,
                "processes": n,
                "flagged": observed[key],
                "flagged_percent":
                    100 * observed[key] / n
            })

        tier_counts = Counter(
            row["priority"] for row in records
        )

        for tier in ["P1", "P2", "P3", "P4", "P5"]:

            count = tier_counts[tier]

            assert count == (
                report["priority_distribution"][tier]
            )

            priority_rows.append({
                "dataset": dataset,
                "priority": tier,
                "processes": count,
                "percent": 100 * count / n
            })

        totals.update(observed)
        priorities.update(tier_counts)

        all_records.extend(records)

        assert sha256_file(source) == digest

        source_hashes[dataset] = digest

        print(dataset.upper(), "report reproduced: PASSED")

    n = totals["processes"]

    assert n == 271
    assert totals["rules_flagged"] == 5
    assert totals["ml_flagged"] == 13
    assert totals["hybrid_flagged"] == 15
    assert totals["both"] == 3

    assert sum(priorities.values()) == n

    for method in ["rules", "ml", "hybrid"]:

        count = totals[f"{method}_flagged"]

        method_rows.append({
            "dataset": "combined",
            "method": method,
            "processes": n,
            "flagged": count,
            "flagged_percent": 100 * count / n
        })

    for tier, count in sorted(priorities.items()):

        priority_rows.append({
            "dataset": "combined",
            "priority": tier,
            "processes": count,
            "percent": 100 * count / n
        })

    methods = pd.DataFrame(method_rows)

    tier_frame = pd.DataFrame(priority_rows)

    queue = pd.DataFrame([
        row for row in all_records
        if row["hybrid_flag"]
    ])

    queue = queue[[
        "dataset",
        "pid",
        "process_name",
        "process_offset",
        "priority",
        "priority_reason",
        "rule_flag",
        "triggered_rules",
        "anomaly_flag",
        "anomaly_score",
        "anomaly_rank",
        "log_association_eligible",
        "missing_selected_features"
    ]]

    queue = queue.sort_values(
        ["priority", "anomaly_score", "dataset", "pid"],
        ascending=[True, False, True, True]
    )

    rules_count = totals["rules_flagged"]
    ml_count = totals["ml_flagged"]
    hybrid_count = totals["hybrid_flagged"]

    summary = {
        "experiment": "capture_separated_hybrid_v1",
        "evaluation_unit": "process_within_capture",
        "training_processes": 139,
        "evaluation_captures": 2,
        "evaluation_processes": n,
        "counts": dict(totals),
        "priority_distribution": dict(priorities),
        "rules_flagged_percent":
            100 * rules_count / n,
        "ml_flagged_percent":
            100 * ml_count / n,
        "hybrid_flagged_percent":
            100 * hybrid_count / n,
        "hybrid_to_rules_alert_ratio":
            hybrid_count / rules_count,
        "additional_candidates_over_rules":
            hybrid_count - rules_count,
        "additional_candidates_over_ml":
            hybrid_count - ml_count,
        "rule_alert_retention_percent":
            100.0,
        "ml_alert_retention_percent":
            100.0,
        "alert_jaccard_similarity":
            totals["both"] / hybrid_count,
        "log_association_percent":
            100 * totals["log_eligible"] / n,
        "source_sha256": source_hashes,
        "hybrid_reports_reproduced": True,
        "independent_ground_truth_verified": False,
        "classification_accuracy_calculated": False,
        "priority_policy_posthoc": True,
        "limitations": [
            "Single reference training capture.",
            "Evaluation captures previously inspected.",
            "Capture independence not established.",
            "Process-level ground truth unavailable.",
            "Selected rule coverage is not exhaustive.",
            "Hybrid union increases alert coverage by design.",
            "Alert coverage does not establish detection benefit.",
            "Unassociated log findings require separate review.",
            "No blinded analyst comparison performed."
        ]
    }

    lines = [
        "# Comparative Hybrid Forensic Evaluation",
        "",
        "## Experimental design",
        "",
        "The Isolation Forest was trained on 139 processes "
        "from a separate publisher-labelled Benign capture.",
        "",
        "Evaluation covered 271 processes across two "
        "additional memory captures.",
        "",
        "## Comparative results",
        "",
        "| Method | Flagged | Flagged workload |",
        "|---|---:|---:|",
        f"| Rules-only | {rules_count} | "
        f"{100 * rules_count / n:.4f}% |",
        f"| ML-only | {ml_count} | "
        f"{100 * ml_count / n:.4f}% |",
        f"| Hybrid | {hybrid_count} | "
        f"{100 * hybrid_count / n:.4f}% |",
        "",
        "## Alert overlap",
        "",
        f"- Rules exclusive: {totals['rules_exclusive']}",
        f"- ML exclusive: {totals['ml_exclusive']}",
        f"- Both: {totals['both']}",
        f"- Neither: {totals['neither']}",
        "",
        "## Priority distribution",
        "",
        "| Priority | Processes | Percentage |",
        "|---|---:|---:|"
    ]

    for tier, count in sorted(priorities.items()):

        lines.append(
            f"| {tier} | {count} | "
            f"{100 * count / n:.4f}% |"
        )

    lines.extend([
        "",
        "## Interpretation",
        "",
        "The hybrid method preserves all selected rule "
        "and ML alerts. Its larger review population "
        "demonstrates complementary alert coverage, "
        "not validated malware detection improvement.",
        "",
        "## Limitations",
        ""
    ])

    lines.extend(
        "- " + limitation
        for limitation in summary["limitations"]
    )

    output.mkdir(parents=True, exist_ok=False)

    with (
        output / "comparative_evaluation.json"
    ).open("x") as f:

        json.dump(summary, f, indent=2)

    with (
        output / "comparative_evaluation.md"
    ).open("x") as f:

        f.write("\n".join(lines) + "\n")

    methods.to_csv(
        output / "method_comparison.csv",
        index=False,
        mode="x"
    )

    tier_frame.to_csv(
        output / "priority_distribution.csv",
        index=False,
        mode="x"
    )

    queue.to_csv(
        output / "prioritized_review_queue.csv",
        index=False,
        mode="x"
    )

    print(json.dumps(summary, indent=2))

    print("\n===== METHOD COMPARISON =====")
    print(methods.to_string(index=False))

    print("\n===== PRIORITIZED REVIEW QUEUE =====")
    print(queue.to_string(index=False))

    print("\nComparative evaluation: COMPLETE")
    print("Saved:", output)


if __name__ == "__main__":

    generate_report(
        Path("reports/hybrid_v1")
    )
