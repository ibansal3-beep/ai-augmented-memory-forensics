"""Parent identity and process lifecycle corroboration."""

import argparse
import json
from pathlib import Path
from collections import defaultdict, Counter

import pandas as pd

from forensic_correlation.normalization import (
    normalize_pid,
    normalize_image,
    normalize_guid,
    normalize_sha256,
    normalize_record_id,
    normalize_timestamp,
    normalize_integer,
    timestamp_difference
)

from forensic_correlation.temporal_alignment import (
    sha256_file
)


def compare_values(first, second):

    if first is None or second is None:
        return "unavailable"

    return (
        "agreement"
        if first == second
        else "conflict"
    )


def validate_lifecycle(
    memory_file,
    sysmon_file,
    identity_file
):

    paths = {
        "memory_csv": Path(memory_file),
        "sysmon_jsonl": Path(sysmon_file),
        "identity_report": Path(identity_file)
    }

    hashes = {
        name: sha256_file(path)
        for name, path in paths.items()
    }

    with paths["identity_report"].open() as f:
        identity = json.load(f)

    for name in ["memory_csv", "sysmon_jsonl"]:

        if identity["input_sha256"][name] != hashes[name]:
            raise ValueError(
                f"Identity report input mismatch: {name}"
            )

    capture = normalize_timestamp(
        identity["memory_capture_utc"]
    )

    tolerance = float(
        identity["timestamp_tolerance_seconds"]
    )

    if capture is None:
        raise ValueError("Invalid capture timestamp")

    memory = pd.read_csv(
        memory_file,
        dtype={
            "PID": "string",
            "PPID": "string",
            "CreateTime": "string",
            "ExitTime": "string"
        }
    )

    process_index = {}

    for row in memory.to_dict("records"):

        pid = normalize_pid(row["PID"])

        if pid is None or pid in process_index:
            raise ValueError("Invalid or duplicate PID")

        process_index[pid] = row

    matched = [
        row for row in identity["processes"]
        if row["status"] == "unique_identity_candidate"
    ]

    matched_index = {
        row["memory_pid"]: row
        for row in matched
    }

    if len(matched_index) != len(matched):
        raise ValueError("Duplicate identity candidates")

    if len(matched) != identity["unique_identity_candidates"]:
        raise ValueError("Candidate accounting mismatch")

    keys = {
        (
            normalize_sha256(row["sysmon_source_sha256"]),
            normalize_guid(row["sysmon_guid"])
        )
        for row in matched
    }

    if len(keys) != len(matched):
        raise ValueError("Shared source identity")

    if any(None in key for key in keys):
        raise ValueError("Invalid source identity")

    events = defaultdict(list)

    with Path(sysmon_file).open(encoding="utf-8") as f:

        for line in f:

            if not line.strip():
                continue

            event = json.loads(line)

            event_id = normalize_integer(
                event.get("event_id")
            )

            if event_id not in (1, 5):
                continue

            data = {
                item["name"]: item.get("value")
                for item in event.get("event_data", [])
                if "name" in item
            }

            key = (
                normalize_sha256(
                    event.get("source_sha256")
                ),
                normalize_guid(
                    data.get("ProcessGuid")
                )
            )

            if key in keys:
                events[key].append(
                    (event_id, event, data)
                )

    results = []

    for candidate in matched:

        pid = candidate["memory_pid"]

        process = process_index[pid]

        key = (
            normalize_sha256(
                candidate["sysmon_source_sha256"]
            ),
            normalize_guid(candidate["sysmon_guid"])
        )

        associated = events.get(key, [])

        expected_record = normalize_record_id(
            candidate["sysmon_event_record_id"]
        )

        creations = [
            (event, data)
            for eid, event, data in associated
            if eid == 1
            and normalize_record_id(
                event.get("event_record_id")
            ) == expected_record
        ]

        if expected_record is None or len(creations) != 1:
            raise ValueError(
                f"Creation record conflict: PID {pid}"
            )

        event, data = creations[0]

        created = normalize_timestamp(
            data.get("UtcTime")
        )

        memory_created = normalize_timestamp(
            process.get("CreateTime")
        )

        recorded = normalize_timestamp(
            event.get("timestamp")
        )

        difference = timestamp_difference(
            created,
            memory_created
        )

        valid_creation = (
            normalize_pid(data.get("ProcessId")) == pid
            and normalize_image(data.get("Image"))
                == normalize_image(
                    process.get("ImageFileName")
                )
            and created is not None
            and memory_created is not None
            and recorded is not None
            and created <= capture
            and memory_created <= capture
            and recorded <= capture
            and difference is not None
            and difference <= tolerance
        )

        if not valid_creation:
            raise ValueError(
                f"Creation identity mismatch: PID {pid}"
            )

        memory_ppid = normalize_pid(
            process.get("PPID")
        )

        sysmon_ppid = normalize_pid(
            data.get("ParentProcessId")
        )

        parent = process_index.get(memory_ppid)

        memory_parent_image = (
            normalize_image(
                parent.get("ImageFileName")
            )
            if parent is not None
            else None
        )

        sysmon_parent_image = normalize_image(
            data.get("ParentImage")
        )

        parent_pid_status = compare_values(
            memory_ppid, sysmon_ppid
        )

        parent_image_status = compare_values(
            memory_parent_image,
            sysmon_parent_image
        )

        parent_match = matched_index.get(memory_ppid)

        parent_guid_status = "unavailable"

        if (
            parent_match is not None
            and normalize_sha256(
                parent_match["sysmon_source_sha256"]
            ) == key[0]
        ):

            parent_guid_status = compare_values(
                normalize_guid(
                    parent_match["sysmon_guid"]
                ),
                normalize_guid(
                    data.get("ParentProcessGuid")
                )
            )

        conflicts = []

        if parent is not None:

            parent_created = normalize_timestamp(
                parent.get("CreateTime")
            )

            if (
                parent_created is not None
                and parent_created > memory_created
            ):
                conflicts.append(
                    "memory_parent_created_after_child"
                )

        termination_events = [
            (event, data)
            for eid, event, data in associated
            if eid == 5
        ]

        valid_terminations = []

        for term_event, term_data in termination_events:

            terminated = normalize_timestamp(
                term_data.get("UtcTime")
            )

            if terminated is None:

                conflicts.append(
                    "invalid_termination_time"
                )
                continue

            if (
                normalize_pid(
                    term_data.get("ProcessId")
                ) != pid
                or normalize_image(
                    term_data.get("Image")
                ) != normalize_image(data.get("Image"))
            ):

                conflicts.append(
                    "termination_identity_conflict"
                )
                continue

            if terminated < created:

                conflicts.append(
                    "termination_before_creation"
                )
                continue

            valid_terminations.append(terminated)

        before_capture = [
            value for value in valid_terminations
            if value <= capture
        ]

        memory_exit = normalize_timestamp(
            process.get("ExitTime")
        )

        if memory_exit is not None:

            lifecycle_status = "memory_exit_observed"

        elif conflicts:

            lifecycle_status = "lifecycle_conflict"

        elif before_capture:

            lifecycle_status = (
                "termination_before_capture"
            )

        else:

            lifecycle_status = (
                "no_observed_pre_capture_termination"
            )

        review = (
            "conflict" in [
                parent_pid_status,
                parent_image_status,
                parent_guid_status
            ]
            or lifecycle_status !=
                "no_observed_pre_capture_termination"
        )

        if review:

            status = "requires_conflict_review"

        elif (
            parent_pid_status == "agreement"
            and parent_image_status == "agreement"
        ):

            status = "parent_corroborated_candidate"

        else:

            status = "partial_corroboration"

        results.append({
            "memory_pid": pid,
            "memory_image": normalize_image(
                process.get("ImageFileName")
            ),
            "sysmon_guid": key[1],
            "sysmon_source_sha256": key[0],
            "sysmon_event_record_id": expected_record,
            "creation_record_verified": True,
            "timestamp_difference_seconds": difference,
            "memory_parent_pid": memory_ppid,
            "sysmon_parent_pid": sysmon_ppid,
            "memory_parent_image": memory_parent_image,
            "sysmon_parent_image": sysmon_parent_image,
            "parent_pid_status": parent_pid_status,
            "parent_image_status": parent_image_status,
            "parent_guid_status": parent_guid_status,
            "termination_event_count":
                len(termination_events),
            "pre_capture_termination_count":
                len(before_capture),
            "memory_exit_time": (
                memory_exit.isoformat()
                if memory_exit is not None
                else None
            ),
            "lifecycle_status": lifecycle_status,
            "lifecycle_conflicts": conflicts,
            "status": status,
            "requires_analyst_review": True,
            "malware_confirmed": False,
            "independent_ground_truth_verified": False
        })

    for name, path in paths.items():

        if sha256_file(path) != hashes[name]:
            raise RuntimeError(
                f"Input changed during analysis: {name}"
            )

    assert len(results) == len(matched)

    distributions = {}

    for field in [
        "parent_pid_status",
        "parent_image_status",
        "parent_guid_status",
        "lifecycle_status",
        "status"
    ]:

        distributions[field] = dict(
            Counter(
                row[field] for row in results
            )
        )

    return {
        "input_sha256": hashes,
        "memory_capture_utc": capture.isoformat(),
        "identity_candidates": len(matched),
        "creation_records_verified": len(results),
        "distributions": distributions,
        "source_integrity_verified": True,
        "same_execution_verified": False,
        "independent_ground_truth_verified": False,
        "processes": results
    }


def main():

    parser = argparse.ArgumentParser(
        description="Cross-source lifecycle validation"
    )

    parser.add_argument("--memory", required=True)
    parser.add_argument("--sysmon", required=True)
    parser.add_argument("--identity", required=True)
    parser.add_argument("--output", required=True)

    args = parser.parse_args()

    output = Path(args.output)

    if output.exists():
        raise FileExistsError(output)

    report = validate_lifecycle(
        args.memory,
        args.sysmon,
        args.identity
    )

    output.parent.mkdir(
        parents=True, exist_ok=True
    )

    with output.open("x", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    print(json.dumps({
        key: value
        for key, value in report.items()
        if key != "processes"
    }, indent=2))

    print("\nSaved:", output)


if __name__ == "__main__":
    main()
