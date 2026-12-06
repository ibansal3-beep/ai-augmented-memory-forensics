"""Integrate memory indicators with corroborated Sysmon identities."""

import argparse
import csv
import json
from pathlib import Path
from collections import Counter, defaultdict

from forensic_correlation.normalization import (
    normalize_pid,
    normalize_guid,
    normalize_sha256,
    normalize_record_id,
    normalize_timestamp,
    normalize_integer
)

from forensic_correlation.temporal_alignment import (
    sha256_file
)


def read_csv(path):

    with Path(path).open(
        encoding="utf-8", newline=""
    ) as f:

        return list(csv.DictReader(f))


def load_json(path):

    with Path(path).open(encoding="utf-8") as f:
        return json.load(f)


def verify_memory_artifacts(base):

    manifest = base / "artifact_integrity_manifest.csv"

    rows = read_csv(manifest)

    entries = {}

    for row in rows:

        if "filename" in row:
            reference = row["filename"]

            if not reference:
                raise ValueError("Empty manifest filename")

            if Path(reference).name != reference:
                raise ValueError("Invalid manifest filename")

            name = reference

        elif "file" in row:
            reference = row["file"]

            if not reference:
                raise ValueError("Empty manifest path")

            reference_path = Path(reference)
            name = reference_path.name

            if reference_path.resolve() != (base / name).resolve():
                raise ValueError(
                    f"Manifest path mismatch: {reference}"
                )

        else:
            raise ValueError("Unsupported manifest schema")

        if name in entries:
            raise ValueError("Duplicate manifest entries")

        entries[name] = row

    hashes = {}

    for name in [
        "pslist.csv",
        "malfind.csv",
        "additional_rwx_regions.csv"
    ]:

        path = base / name
        entry = entries.get(name)

        if entry is None:
            raise ValueError(
                f"Missing manifest entry: {name}"
            )

        digest = sha256_file(path)

        if (
            digest != entry["sha256"]
            or path.stat().st_size
                != int(entry["size_bytes"])
        ):

            raise ValueError(
                f"Memory artifact integrity failure: {name}"
            )

        hashes[name] = digest

    return hashes


def region_index(path, known_pids):

    index = defaultdict(list)
    keys = set()

    for row in read_csv(path):

        pid = normalize_pid(row.get("PID"))

        if pid is None or pid not in known_pids:
            raise ValueError("Unmatched region PID")

        start = str(row["Start VPN"]).strip().lower()
        end = str(row["End VPN"]).strip().lower()

        key = (pid, start, end)

        if key in keys:
            raise ValueError("Duplicate memory region")

        keys.add(key)
        index[pid].append(row)

    return index, keys


def integrate_evidence(
    memory_dir,
    sysmon_file,
    identity_file,
    lifecycle_file
):

    base = Path(memory_dir)

    paths = {
        "sysmon_jsonl": Path(sysmon_file),
        "identity_report": Path(identity_file),
        "lifecycle_report": Path(lifecycle_file),
        "memory_manifest":
            base / "artifact_integrity_manifest.csv"
    }

    hashes = {
        name: sha256_file(path)
        for name, path in paths.items()
    }

    memory_hashes = verify_memory_artifacts(base)

    identity = load_json(identity_file)
    lifecycle = load_json(lifecycle_file)

    for report in [identity, lifecycle]:

        if report["input_sha256"]["memory_csv"] != \
                memory_hashes["pslist.csv"]:

            raise ValueError("Memory source mismatch")

        if report["input_sha256"]["sysmon_jsonl"] != \
                hashes["sysmon_jsonl"]:

            raise ValueError("Sysmon source mismatch")

    if lifecycle["input_sha256"]["identity_report"] != \
            hashes["identity_report"]:

        raise ValueError("Identity report mismatch")

    capture = normalize_timestamp(
        identity["memory_capture_utc"]
    )

    if capture is None:
        raise ValueError("Invalid capture timestamp")

    if capture != normalize_timestamp(
        lifecycle["memory_capture_utc"]
    ):
        raise ValueError("Capture timestamp mismatch")

    memory_rows = read_csv(base / "pslist.csv")

    memory_pids = {
        normalize_pid(row["PID"])
        for row in memory_rows
    }

    if None in memory_pids:
        raise ValueError("Invalid memory PID")

    if len(memory_pids) != len(memory_rows):
        raise ValueError("Duplicate memory PID")

    identity_rows = identity["processes"]

    identity_pids = {
        row["memory_pid"]
        for row in identity_rows
    }

    if (
        identity_pids != memory_pids
        or len(identity_rows) != len(memory_pids)
    ):
        raise ValueError("Process inventory mismatch")

    validation = {
        row["memory_pid"]: row
        for row in lifecycle["processes"]
    }

    expected_candidates = {
        row["memory_pid"]
        for row in identity_rows
        if row["status"] == "unique_identity_candidate"
    }

    if (
        set(validation) != expected_candidates
        or len(validation) != len(lifecycle["processes"])
    ):
        raise ValueError("Lifecycle accounting mismatch")

    malfind, malfind_keys = region_index(
        base / "malfind.csv", memory_pids
    )

    additional, additional_keys = region_index(
        base / "additional_rwx_regions.csv",
        memory_pids
    )

    if malfind_keys & additional_keys:
        raise ValueError("Overlapping indicator records")

    results = []
    event_index = {}

    for candidate in identity_rows:

        pid = candidate["memory_pid"]
        checked = validation.get(pid)

        if checked is not None:

            for field in [
                "sysmon_guid",
                "sysmon_source_sha256",
                "sysmon_event_record_id"
            ]:

                if checked[field] != candidate[field]:
                    raise ValueError(
                        f"Identity reference mismatch: {pid}"
                    )

            if not checked["creation_record_verified"]:
                raise ValueError(
                    f"Unverified creation record: {pid}"
                )

        eligible = (
            checked is not None
            and checked["status"]
                == "parent_corroborated_candidate"
        )

        record = {
            "memory_pid": pid,
            "memory_image": candidate["memory_image"],
            "memory_creation_time":
                candidate["memory_creation_time"],
            "identity_status": candidate["status"],
            "lifecycle_validation": checked,
            "event_association_eligible": eligible,
            "malfind_regions": malfind.get(pid, []),
            "additional_rwx_regions":
                additional.get(pid, []),
            "associated_event_count":
                0 if eligible else None,
            "event_references": [],
            "event_distribution": {},
            "excluded_events": {},
            "requires_analyst_review": True,
            "malware_confirmed": False,
            "independent_ground_truth_verified": False
        }

        if eligible:

            key = (
                normalize_sha256(
                    candidate["sysmon_source_sha256"]
                ),
                normalize_guid(
                    candidate["sysmon_guid"]
                )
            )

            if None in key or key in event_index:
                raise ValueError(
                    "Invalid or shared source identity"
                )

            created = normalize_timestamp(
                candidate["sysmon_creation_time"]
            )

            if created is None or created > capture:
                raise ValueError(
                    "Invalid process creation timestamp"
                )

            record["sysmon_guid"] = key[1]
            record["sysmon_source_sha256"] = key[0]

            event_index[key] = (record, created)

        results.append(record)

    with Path(sysmon_file).open(
        encoding="utf-8"
    ) as f:

        for line in f:

            if not line.strip():
                continue

            event = json.loads(line)

            event_id = normalize_integer(
                event.get("event_id")
            )

            data = {
                item["name"]: item.get("value")
                for item in event.get("event_data", [])
                if "name" in item
            }

            # Preserve the exploratory association policy.
            # Event 8 is associated by source process.

            guid_field = (
                "SourceProcessGuid"
                if event_id == 8
                else "ProcessGuid"
            )

            key = (
                normalize_sha256(
                    event.get("source_sha256")
                ),
                normalize_guid(data.get(guid_field))
            )

            if key not in event_index:
                continue

            record, created = event_index[key]

            activity_time = normalize_timestamp(
                data.get("UtcTime")
                or event.get("timestamp")
            )

            recorded_time = normalize_timestamp(
                event.get("timestamp")
            )

            record_id = normalize_record_id(
                event.get("event_record_id")
            )

            reason = None

            if activity_time is None or recorded_time is None:
                reason = "invalid_timestamp"

            elif activity_time > capture or recorded_time > capture:
                reason = "after_capture"

            elif activity_time < created:
                reason = "before_creation"

            elif record_id is None or event_id is None:
                reason = "invalid_event_reference"

            if reason is not None:

                exclusions = record["excluded_events"]

                exclusions[reason] = (
                    exclusions.get(reason, 0) + 1
                )

                continue

            record["event_references"].append({
                "event_id": event_id,
                "event_record_id": record_id,
                "record_index": event.get("record_index"),
                "source_sha256": key[0],
                "process_guid": key[1],
                "association_role": guid_field,
                "activity_time": activity_time.isoformat(),
                "recorded_time": recorded_time.isoformat()
            })

    for record in results:

        if record["event_association_eligible"]:

            references = record["event_references"]

            record["associated_event_count"] = len(
                references
            )

            record["event_distribution"] = dict(
                Counter(
                    str(event["event_id"])
                    for event in references
                )
            )

        indicators = (
            len(record["malfind_regions"])
            + len(record["additional_rwx_regions"])
        )

        record["memory_indicator_count"] = indicators

        if indicators and record["event_association_eligible"]:

            record["assessment"] = (
                "memory_indicators_with_log_context"
            )

        elif indicators:

            record["assessment"] = (
                "memory_indicators_without_log_context"
            )

        else:

            record["assessment"] = (
                "no_selected_memory_indicator_observed"
            )

    for name, path in paths.items():

        if sha256_file(path) != hashes[name]:
            raise RuntimeError(
                f"Input changed during analysis: {name}"
            )

    if verify_memory_artifacts(base) != memory_hashes:
        raise RuntimeError("Memory artifacts changed")

    priority = [
        row for row in results
        if row["memory_indicator_count"] > 0
    ]

    priority_associated = [
        row for row in priority
        if row["event_association_eligible"]
    ]

    return {
        "memory_capture_utc": capture.isoformat(),
        "input_sha256": hashes,
        "memory_artifact_sha256": memory_hashes,
        "memory_processes": len(results),
        "eligible_processes": len(event_index),
        "associated_event_count": sum(
            row["associated_event_count"] or 0
            for row in results
        ),
        "memory_indicator_regions": (
            len(malfind_keys) + len(additional_keys)
        ),
        "priority_processes": len(priority),
        "priority_processes_associated":
            len(priority_associated),
        "priority_associated_events": sum(
            row["associated_event_count"] or 0
            for row in priority_associated
        ),
        "priority_associated_memory_regions": sum(
            row["memory_indicator_count"]
            for row in priority_associated
        ),
        "assessment_distribution": dict(
            Counter(row["assessment"] for row in results)
        ),
        "source_integrity_verified": True,
        "same_execution_verified": False,
        "monitoring_completeness_verified": False,
        "independent_ground_truth_verified": False,
        "malware_confirmed": False,
        "processes": results
    }


def main():

    parser = argparse.ArgumentParser(
        description="Integrated memory-Sysmon evidence"
    )

    parser.add_argument("--memory-dir", required=True)
    parser.add_argument("--sysmon", required=True)
    parser.add_argument("--identity", required=True)
    parser.add_argument("--lifecycle", required=True)
    parser.add_argument("--output", required=True)

    args = parser.parse_args()

    output = Path(args.output)

    if output.exists():
        raise FileExistsError(output)

    report = integrate_evidence(
        args.memory_dir,
        args.sysmon,
        args.identity,
        args.lifecycle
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
