import argparse
import json
from pathlib import Path
from collections import Counter

SYSTEM_LEVEL_EVENTS = {"4", "6", "255"}


def assess(input_file):

    total = 0
    associated = 0
    system_level = 0
    unresolved = 0

    missing_guids = Counter()
    monitoring_errors = Counter()
    event_counts = Counter()

    with Path(input_file).open(encoding="utf-8") as f:

        for line in f:

            event = json.loads(line)
            event_id = event["event_id"]
            total += 1
            event_counts[event_id] += 1

            data = {
                item["name"]: item["value"]
                for item in event["event_data"]
            }

            guid = (
                data.get("SourceProcessGuid")
                if event_id == "8"
                else data.get("ProcessGuid")
            )

            if guid and guid != "-":
                associated += 1

            else:
                missing_guids[event_id] += 1

                if event_id in SYSTEM_LEVEL_EVENTS:
                    system_level += 1
                else:
                    unresolved += 1

            if event_id == "255":
                description = (
                    data.get("Description") or "Unknown"
                )

                monitoring_errors[description] += 1

    eligible = total - system_level

    return {
        "total_events": total,
        "associated_events": associated,
        "system_level_unassociated_events": system_level,
        "unresolved_process_events": unresolved,

        "raw_association_percentage": round(
            associated / total * 100, 3
        ) if total else None,

        "adjusted_association_percentage": round(
            associated / eligible * 100, 3
        ) if eligible else None,

        "missing_guid_distribution": dict(missing_guids),

        "monitoring_error_count": event_counts["255"],

        "monitoring_error_descriptions":
            dict(monitoring_errors),

        "monitoring_warning": event_counts["255"] > 0,

        "event_accounting_valid": (
            total == associated + system_level + unresolved
        ),

        "monitoring_completeness_verified": False,
        "ground_truth_verified": False
    }


if __name__ == "__main__":

    parser = argparse.ArgumentParser()

    parser.add_argument("--input", required=True)
    parser.add_argument("--output", required=True)

    args = parser.parse_args()
    result = assess(args.input)

    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)

    output.write_text(
        json.dumps(result, indent=2),
        encoding="utf-8"
    )

    print(json.dumps(result, indent=2))
    print("\nReport saved:", output)
