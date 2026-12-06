"""Cross-source memory and Sysmon process identity matching."""

import argparse
import json
import math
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


def read_creation_events(path, capture):

    index = defaultdict(list)
    counts = Counter()

    with Path(path).open(encoding="utf-8") as f:

        for line_number, line in enumerate(f, 1):

            if not line.strip():
                continue

            event = json.loads(line)

            if not isinstance(event, dict):
                raise ValueError(
                    f"Invalid event at line {line_number}"
                )

            if normalize_integer(
                event.get("event_id")
            ) != 1:
                continue

            counts["total"] += 1

            data = {
                item["name"]: item.get("value")
                for item in event.get("event_data", [])
                if "name" in item
            }

            pid = normalize_pid(
                data.get("ProcessId")
            )

            image = normalize_image(
                data.get("Image")
            )

            guid = normalize_guid(
                data.get("ProcessGuid")
            )

            created = normalize_timestamp(
                data.get("UtcTime")
            )

            recorded = normalize_timestamp(
                event.get("timestamp")
            )

            source_hash = normalize_sha256(
                event.get("source_sha256")
            )

            record_id = normalize_record_id(
                event.get("event_record_id")
            )

            if any(value is None for value in [
                pid, image, guid, created,
                recorded, source_hash, record_id
            ]):

                counts["invalid"] += 1
                continue

            if created > capture or recorded > capture:

                counts["future"] += 1
                continue

            counts["eligible"] += 1

            index[pid].append({
                "pid": pid,
                "image": image,
                "image_path": data.get("Image"),
                "creation_time": created,
                "process_guid": guid,
                "event_record_id": record_id,
                "source_sha256": source_hash,
                "record_index": event.get("record_index")
            })

    assert counts["total"] == (
        counts["eligible"]
        + counts["invalid"]
        + counts["future"]
    )

    return index, counts


def match_identities(
    memory_file,
    sysmon_file,
    capture_time,
    tolerance=1.0
):

    """Return identity candidates without confirming malware."""

    capture = normalize_timestamp(capture_time)

    if capture is None:
        raise ValueError("Invalid capture timestamp")

    if not math.isfinite(tolerance) or tolerance < 0:
        raise ValueError("Invalid timestamp tolerance")

    memory_file = Path(memory_file)
    sysmon_file = Path(sysmon_file)

    hashes = {
        "memory_csv": sha256_file(memory_file),
        "sysmon_jsonl": sha256_file(sysmon_file)
    }

    memory = pd.read_csv(
        memory_file,
        dtype={
            "PID": "string",
            "ImageFileName": "string",
            "CreateTime": "string"
        }
    )

    required = {
        "PID", "ImageFileName", "CreateTime"
    }

    if not required.issubset(memory.columns):
        raise ValueError("Missing memory columns")

    normalized_pids = memory["PID"].apply(
        normalize_pid
    )

    if normalized_pids.isna().any():
        raise ValueError("Invalid memory PID")

    if normalized_pids.duplicated().any():
        raise ValueError("Duplicate memory PID")

    index, creation_counts = read_creation_events(
        sysmon_file, capture
    )

    results = []

    for _, process in memory.iterrows():

        pid = normalize_pid(process["PID"])

        image = normalize_image(
            process["ImageFileName"]
        )

        created = normalize_timestamp(
            process["CreateTime"]
        )

        pid_candidates = index.get(pid, [])

        name_candidates = [
            event for event in pid_candidates
            if image is not None
            and event["image"] == image
        ]

        candidates = []

        if created is not None and created <= capture:

            for event in name_candidates:

                difference = timestamp_difference(
                    created,
                    event["creation_time"]
                )

                if difference <= tolerance:
                    candidates.append(
                        (event, difference)
                    )

        result = {
            "memory_pid": pid,
            "memory_image": image,
            "memory_creation_time": (
                created.isoformat()
                if created is not None else None
            ),
            "pid_candidates": len(pid_candidates),
            "pid_name_candidates": len(name_candidates),
            "strict_candidates": len(candidates),
            "sysmon_guid": None,
            "sysmon_image_path": None,
            "sysmon_creation_time": None,
            "sysmon_event_record_id": None,
            "sysmon_source_sha256": None,
            "sysmon_record_index": None,
            "timestamp_difference_seconds": None,
            "candidate_references": [],
            "independent_ground_truth_verified": False,
            "malware_confirmed": False
        }

        for event, difference in candidates:

            result["candidate_references"].append({
                "guid": event["process_guid"],
                "source_sha256": event["source_sha256"],
                "event_record_id": event["event_record_id"],
                "record_index": event["record_index"],
                "timestamp_difference_seconds": difference
            })

        if created is None:

            status = "missing_creation_time"

        elif created > capture:

            status = "invalid_memory_time"

        elif image is None:

            status = "missing_image_name"

        elif len(candidates) == 1:

            status = "unique_identity_candidate"

            event, difference = candidates[0]

            result.update({
                "sysmon_guid": event["process_guid"],
                "sysmon_image_path": event["image_path"],
                "sysmon_creation_time":
                    event["creation_time"].isoformat(),
                "sysmon_event_record_id":
                    event["event_record_id"],
                "sysmon_source_sha256":
                    event["source_sha256"],
                "sysmon_record_index":
                    event["record_index"],
                "timestamp_difference_seconds":
                    difference
            })

        elif len(candidates) > 1:

            status = "ambiguous_identity"

        elif name_candidates:

            status = "creation_time_mismatch"

        elif pid_candidates:

            status = "image_name_mismatch"

        else:

            status = "no_pid_candidate"

        result["status"] = status

        results.append(result)

    # Prevent the same source identity from silently
    # being assigned to multiple memory processes.

    assignments = Counter(
        (
            row["sysmon_source_sha256"],
            row["sysmon_guid"]
        )
        for row in results
        if row["status"] == "unique_identity_candidate"
    )

    for row in results:

        key = (
            row["sysmon_source_sha256"],
            row["sysmon_guid"]
        )

        if (
            row["status"] == "unique_identity_candidate"
            and assignments[key] > 1
        ):
            row["status"] = "shared_identity_conflict"

    distribution = Counter(
        row["status"] for row in results
    )

    matched = distribution["unique_identity_candidate"]

    assert len(results) == len(memory)
    assert sum(distribution.values()) == len(memory)

    if hashes["memory_csv"] != sha256_file(memory_file):
        raise RuntimeError("Memory CSV changed")

    if hashes["sysmon_jsonl"] != sha256_file(sysmon_file):
        raise RuntimeError("Sysmon JSONL changed")

    return {
        "memory_file": str(memory_file),
        "sysmon_file": str(sysmon_file),
        "input_sha256": hashes,
        "memory_capture_utc": capture.isoformat(),
        "timestamp_tolerance_seconds": tolerance,
        "memory_processes": len(memory),
        "total_creation_events": creation_counts["total"],
        "eligible_creation_events":
            creation_counts["eligible"],
        "invalid_creation_events":
            creation_counts["invalid"],
        "excluded_future_events":
            creation_counts["future"],
        "unique_identity_candidates": matched,
        "candidate_coverage_percent": (
            matched / len(memory) * 100
            if len(memory) else None
        ),
        "status_distribution": dict(distribution),
        "source_integrity_verified": True,
        "same_execution_verified": False,
        "independent_ground_truth_verified": False,
        "processes": results
    }


def main():

    parser = argparse.ArgumentParser(
        description="Memory-Sysmon process identity matching"
    )

    parser.add_argument("--memory", required=True)
    parser.add_argument("--sysmon", required=True)
    parser.add_argument("--capture", required=True)
    parser.add_argument("--tolerance", type=float, default=1.0)
    parser.add_argument("--output", required=True)

    args = parser.parse_args()

    output = Path(args.output)

    if output.exists():
        raise FileExistsError(output)

    for source in [args.memory, args.sysmon]:

        if output.resolve() == Path(source).resolve():
            raise ValueError("Cannot overwrite evidence")

    report = match_identities(
        args.memory,
        args.sysmon,
        args.capture,
        args.tolerance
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
