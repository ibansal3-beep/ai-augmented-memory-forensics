
"""
Team KIRB — AI-Augmented Memory Forensics

Module: feature_extraction.py

Purpose:
    Extract process-level numerical features from Volatility 3
    CSV artifacts for machine learning-based anomaly detection.

Inputs:
    results/<dataset>/pslist.csv
    results/<dataset>/pstree.csv
    results/<dataset>/cmdline.csv
    results/<dataset>/psscan.csv
    results/<dataset>/netscan.csv

Output:
    reports/ml/<dataset>_process_features.csv

Usage:
    python -m ml.feature_extraction --dataset redline

Notes:
    - This module does not classify malware.
    - Missing values are explicitly identified.
    - Network observations are not treated as verified activity.
    - Original forensic artifacts are never modified.
"""

import argparse
import csv
import ntpath

from collections import defaultdict
from datetime import datetime
from pathlib import Path


# ---------------------------------------------------------
# Configuration
# ---------------------------------------------------------

MISSING_VALUES = {
    "",
    "-",
    "n/a",
    "none",
    "null",
}

ML_FEATURE_COLUMNS = [
    "threads",
    "handles",
    "handles_missing",
    "child_count",
    "command_length",
    "command_missing",
    "path_length",
    "path_missing",
    "temp_path",
    "network_record_count",
    "network_object_count",
    "foreign_address_count",
    "present_in_psscan",
    "wow64",
    "network_temporal_inconsistency_count",
    "network_temporal_plausible_count",
    "network_timestamp_missing_count",
]


# ---------------------------------------------------------
# General utility functions
# ---------------------------------------------------------

def clean_value(value):
    """
    Convert missing Volatility values into empty strings.
    """
    text = str(value if value is not None else "").strip()

    if text.lower() in MISSING_VALUES:
        return ""

    return text


def to_int(value, default=0):
    """
    Safely convert values to integers.
    """
    value = clean_value(value)

    if not value:
        return default

    try:
        return int(value)
    except (ValueError, TypeError):
        return default


def normalize_name(value):
    """
    Normalize process names for comparison.
    """
    return clean_value(value).lower()


def get_pid(row):
    """
    Extract a valid process ID.
    """
    pid = to_int(row.get("PID"), -1)

    if pid < 0:
        return None

    return pid


def parse_timestamp(value):
    """
    Parse Volatility UTC timestamps.

    Example:
        2023-05-21 22:30:56.000000 UTC
    """
    value = clean_value(value)

    if not value:
        return None

    for timestamp_format in (
        "%Y-%m-%d %H:%M:%S.%f UTC",
        "%Y-%m-%d %H:%M:%S UTC",
    ):
        try:
            return datetime.strptime(
                value,
                timestamp_format,
            )
        except ValueError:
            continue

    return None


# ---------------------------------------------------------
# CSV loading
# ---------------------------------------------------------

def read_csv(path):
    """
    Read a Volatility 3 CSV artifact.
    """
    path = Path(path)

    if not path.is_file():
        raise FileNotFoundError(
            f"Required forensic artifact not found: {path}"
        )

    with path.open(
        "r",
        encoding="utf-8-sig",
        newline="",
    ) as file:

        reader = csv.DictReader(file)

        return list(reader)


def group_by_pid(rows):
    """
    Group forensic records by process ID.
    """
    grouped = defaultdict(list)

    for row in rows:

        pid = get_pid(row)

        if pid is not None:
            grouped[pid].append(row)

    return grouped


def process_matches(primary, candidate):
    """
    Avoid joining records with conflicting process names.
    """
    primary_name = normalize_name(
        primary.get("ImageFileName")
    )

    candidate_name = normalize_name(
        candidate.get("ImageFileName")
        or candidate.get("Process")
        or candidate.get("Owner")
    )

    return (
        not primary_name
        or not candidate_name
        or primary_name == candidate_name
    )


# ---------------------------------------------------------
# Executable path analysis
# ---------------------------------------------------------

def extract_path(tree_row):
    """
    Extract an executable path.

    Prefer the Path field. If unavailable, use Audit.
    """
    path = clean_value(
        tree_row.get("Path")
    )

    if not path:
        path = clean_value(
            tree_row.get("Audit")
        )

    return path


def is_temp_path(path):
    """
    Detect execution from common Windows temporary
    directory locations using normalized path components.
    """
    path = clean_value(path)

    if not path:
        return 0

    normalized = ntpath.normpath(
        path.replace("/", "\\")
    ).lower()

    parts = [
        component
        for component in normalized.split("\\")
        if component and component != "."
    ]

    # Windows\Temp
    for index in range(len(parts) - 1):

        if parts[index:index + 2] == [
            "windows",
            "temp",
        ]:
            return 1

    # AppData\Local\Temp
    for index in range(len(parts) - 2):

        if parts[index:index + 3] == [
            "appdata",
            "local",
            "temp",
        ]:
            return 1

    return 0


# ---------------------------------------------------------
# Network artifact analysis
# ---------------------------------------------------------

def analyze_network_records(
    network_records,
    process_creation_time,
):
    """
    Extract network-related numerical features.

    Network timestamps are compared with process creation
    timestamps to identify chronological inconsistencies.

    Repeated kernel offsets are grouped to avoid counting
    duplicate representations as independent objects.

    This does not establish confirmed network ownership.
    """

    raw_count = len(network_records)

    distinct_offsets = set()
    foreign_addresses = set()

    unique_records = {}

    for index, record in enumerate(network_records):

        offset = clean_value(
            record.get("Offset")
        ).lower()

        if offset:
            distinct_offsets.add(offset)

            # Keep the first observation for each kernel offset.
            unique_records.setdefault(
                offset,
                record,
            )

        else:
            # Preserve records without known offsets.
            unique_records[
                f"unknown_offset_{index}"
            ] = record

        foreign_address = clean_value(
            record.get("ForeignAddr")
        )

        if foreign_address not in {
            "",
            "*",
            "0.0.0.0",
            "::",
            "::0",
        }:
            foreign_addresses.add(
                foreign_address
            )

    temporal_inconsistent = 0
    temporal_plausible = 0
    temporal_unknown = 0

    for record in unique_records.values():

        network_time = parse_timestamp(
            record.get("Created")
        )

        if (
            process_creation_time is None
            or network_time is None
        ):
            temporal_unknown += 1

        elif network_time < process_creation_time:
            temporal_inconsistent += 1

        else:
            temporal_plausible += 1

    return {
        "network_record_count": raw_count,
        "network_object_count": len(distinct_offsets),
        "foreign_address_count": len(
            foreign_addresses
        ),
        "network_temporal_inconsistency_count":
            temporal_inconsistent,
        "network_temporal_plausible_count":
            temporal_plausible,
        "network_timestamp_missing_count":
            temporal_unknown,
    }


# ---------------------------------------------------------
# Feature extraction
# ---------------------------------------------------------

def extract_features(folder):
    """
    Convert Volatility 3 forensic artifacts into
    process-level numerical ML features.
    """

    folder = Path(folder)

    print(f"\nLoading forensic artifacts from: {folder}")

    pslist_rows = read_csv(
        folder / "pslist.csv"
    )

    pstree_rows = read_csv(
        folder / "pstree.csv"
    )

    cmdline_rows = read_csv(
        folder / "cmdline.csv"
    )

    psscan_rows = read_csv(
        folder / "psscan.csv"
    )

    netscan_rows = read_csv(
        folder / "netscan.csv"
    )

    pstree = group_by_pid(
        pstree_rows
    )

    cmdline = group_by_pid(
        cmdline_rows
    )

    psscan = group_by_pid(
        psscan_rows
    )

    netscan = group_by_pid(
        netscan_rows
    )

    # Use pslist as the primary inventory.
    processes = {
        (
            get_pid(row),
            clean_value(row.get("Offset(V)")),
        ): row

        for row in pslist_rows

        if get_pid(row) is not None
    }

    # -----------------------------------------------------
    # Parent-child relationships
    # -----------------------------------------------------

    children = defaultdict(set)

    for process in processes.values():

        pid = get_pid(process)

        parent_pid = to_int(
            process.get("PPID"),
            -1,
        )

        if parent_pid >= 0 and parent_pid != pid:
            children[parent_pid].add(pid)

    # -----------------------------------------------------
    # Extract features for each process
    # -----------------------------------------------------

    feature_rows = []

    for (pid, process_offset), process in processes.items():

        # Match tree records.
        matching_trees = [
            row

            for row in pstree.get(pid, [])

            if process_matches(
                process,
                row,
            )
        ]

        # Prefer a matching process-object offset.
        tree = next(
            (
                row for row in matching_trees

                if clean_value(
                    row.get("Offset(V)")
                ) == process_offset
            ),
            matching_trees[0]
            if matching_trees
            else {},
        )

        # Match command-line records.
        matching_commands = [
            row

            for row in cmdline.get(pid, [])

            if process_matches(
                process,
                row,
            )
        ]

        command = ""

        if matching_commands:

            command = max(
                (
                    clean_value(
                        row.get("Args")
                    )
                    for row in matching_commands
                ),
                key=len,
            )

        # Extract executable path.
        path = extract_path(tree)

        # Match scanned processes.
        matching_scans = [
            row

            for row in psscan.get(pid, [])

            if process_matches(
                process,
                row,
            )
        ]

        # Prefer matching offsets for psscan.
        matching_offset_scans = [
            row

            for row in matching_scans

            if clean_value(
                row.get("Offset(V)")
            ) == process_offset
        ]

        # Network association by PID and compatible owner.
        matching_network = [
            record

            for record in netscan.get(pid, [])

            if process_matches(
                process,
                record,
            )
        ]

        creation_time = parse_timestamp(
            process.get("CreateTime")
        )

        network_features = analyze_network_records(
            matching_network,
            creation_time,
        )

        handles_raw = clean_value(
            process.get("Handles")
        )

        threads_raw = clean_value(
            process.get("Threads")
        )

        row = {

            # ---------------------------------------------
            # Identifiers (not ML input features)
            # ---------------------------------------------

            "pid": pid,

            "process_name": clean_value(
                process.get("ImageFileName")
            ),

            "process_offset": process_offset,

            # ---------------------------------------------
            # Numerical ML features
            # ---------------------------------------------

            "threads": to_int(
                threads_raw
            ),

            "handles": to_int(
                handles_raw
            ),

            "handles_missing": int(
                not bool(handles_raw)
            ),

            "child_count": len(
                children.get(pid, set())
            ),

            "command_length": len(
                command
            ),

            "command_missing": int(
                not bool(command)
            ),

            "path_length": len(
                path
            ),

            "path_missing": int(
                not bool(path)
            ),

            "temp_path": is_temp_path(
                path
            ),

            "present_in_psscan": int(
                bool(matching_offset_scans)
            ),

            "wow64": int(
                clean_value(
                    process.get("Wow64")
                ).lower() in {
                    "true",
                    "1",
                    "yes",
                }
            ),
        }

        row.update(
            network_features
        )

        feature_rows.append(
            row
        )

    # Consistent output ordering.
    feature_rows.sort(
        key=lambda row: (
            row["pid"],
            str(row["process_offset"]),
        )
    )

    return feature_rows


# ---------------------------------------------------------
# Write output
# ---------------------------------------------------------

def save_features(rows, output_path):
    """
    Save extracted features as a CSV file.
    """
    output_path = Path(output_path)

    output_path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    columns = [
        "pid",
        "process_name",
        "process_offset",
        *ML_FEATURE_COLUMNS,
    ]

    with output_path.open(
        "w",
        encoding="utf-8",
        newline="",
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=columns,
        )

        writer.writeheader()
        writer.writerows(rows)


# ---------------------------------------------------------
# Main
# ---------------------------------------------------------

def main():

    parser = argparse.ArgumentParser(
        description=(
            "Extract numerical ML features from "
            "Volatility 3 forensic artifacts."
        )
    )

    parser.add_argument(
        "--dataset",
        default="redline",
        help="Dataset directory under results/",
    )

    args = parser.parse_args()

    input_dir = (
        Path("results")
        / args.dataset
    )

    output_dir = (
        Path("reports")
        / "ml"
    )

    output_file = (
        output_dir
        / f"{args.dataset}_process_features.csv"
    )

    rows = extract_features(
        input_dir
    )

    if not rows:
        raise RuntimeError(
            "No process records were extracted."
        )

    save_features(
        rows,
        output_file,
    )

    print("\nFeature extraction completed successfully.")
    print("-" * 45)
    print(f"Dataset: {args.dataset}")
    print(f"Processes extracted: {len(rows)}")
    print(f"ML features per process: {len(ML_FEATURE_COLUMNS)}")
    print(f"Total output columns: {len(ML_FEATURE_COLUMNS) + 3}")
    print(f"Output: {output_file}")


if __name__ == "__main__":
    main()

