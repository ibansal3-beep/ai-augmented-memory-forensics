"""Temporal alignment of memory captures and Sysmon evidence."""

import argparse
import hashlib
import json
from pathlib import Path

from forensic_correlation.normalization import (
    normalize_timestamp,
    normalize_integer
)


def sha256_file(path):
    digest = hashlib.sha256()

    with Path(path).open("rb") as f:
        for chunk in iter(
            lambda: f.read(1024 * 1024), b""
        ):
            digest.update(chunk)

    return digest.hexdigest()


def iso(value):
    return value.isoformat() if value is not None else None


def assess_temporal_alignment(input_file, capture_time):
    """Assess timestamp coverage without assuming common execution."""

    input_file = Path(input_file)
    capture = normalize_timestamp(capture_time)

    if capture is None:
        raise ValueError("Invalid memory capture timestamp")

    original_hash = sha256_file(input_file)

    total = 0
    valid = 0
    invalid = 0
    before = 0
    after = 0

    creation_total = 0
    creation_before = 0
    creation_after = 0
    creation_invalid = 0

    earliest = None
    latest = None
    latest_before = None
    earliest_after = None

    with input_file.open(encoding="utf-8") as f:

        for line_number, line in enumerate(f, start=1):

            if not line.strip():
                continue

            try:
                event = json.loads(line)
            except json.JSONDecodeError as error:
                raise ValueError(
                    f"Invalid JSON at line {line_number}"
                ) from error

            if not isinstance(event, dict):
                raise ValueError(
                    f"Invalid event at line {line_number}"
                )

            total += 1

            event_id = normalize_integer(
                event.get("event_id")
            )

            is_creation = event_id == 1

            if is_creation:
                creation_total += 1

            timestamp = normalize_timestamp(
                event.get("timestamp")
            )

            if timestamp is None:

                invalid += 1

                if is_creation:
                    creation_invalid += 1

                continue

            valid += 1

            if earliest is None or timestamp < earliest:
                earliest = timestamp

            if latest is None or timestamp > latest:
                latest = timestamp

            if timestamp <= capture:

                before += 1

                if is_creation:
                    creation_before += 1

                if (
                    latest_before is None
                    or timestamp > latest_before
                ):
                    latest_before = timestamp

            else:

                after += 1

                if is_creation:
                    creation_after += 1

                if (
                    earliest_after is None
                    or timestamp < earliest_after
                ):
                    earliest_after = timestamp

    final_hash = sha256_file(input_file)

    if original_hash != final_hash:
        raise RuntimeError(
            "Input evidence changed during analysis"
        )

    assert valid + invalid == total
    assert before + after == valid

    assert (
        creation_before
        + creation_after
        + creation_invalid
        == creation_total
    )

    within_range = (
        earliest is not None
        and latest is not None
        and earliest <= capture <= latest
    )

    gap = (
        (capture - latest_before).total_seconds()
        if latest_before is not None
        else None
    )

    return {
        "source_file": str(input_file),
        "source_sha256": original_hash,
        "memory_capture_utc": iso(capture),
        "total_events": total,
        "valid_timestamps": valid,
        "invalid_timestamps": invalid,
        "earliest_event": iso(earliest),
        "latest_event": iso(latest),
        "events_at_or_before_capture": before,
        "events_after_capture": after,
        "latest_preceding_event": iso(latest_before),
        "earliest_following_event": iso(earliest_after),
        "capture_within_log_range": within_range,
        "preceding_event_gap_seconds": gap,
        "process_creation_events": creation_total,
        "process_creation_events_at_or_before_capture":
            creation_before,
        "process_creation_events_after_capture":
            creation_after,
        "process_creation_events_invalid_time":
            creation_invalid,
        "event_accounting_valid": True,
        "source_integrity_verified": True,
        "same_execution_verified": False,
        "monitoring_completeness_verified": False,
        "independent_ground_truth_verified": False
    }


def main():

    parser = argparse.ArgumentParser(
        description="Memory-Sysmon temporal alignment"
    )

    parser.add_argument("--input", required=True)
    parser.add_argument("--capture", required=True)
    parser.add_argument("--output", required=True)

    args = parser.parse_args()

    source = Path(args.input)
    output = Path(args.output)

    if source.resolve() == output.resolve():
        raise ValueError(
            "Output must not overwrite source evidence"
        )

    if output.exists():
        raise FileExistsError(output)

    report = assess_temporal_alignment(
        source,
        args.capture
    )

    output.parent.mkdir(
        parents=True, exist_ok=True
    )

    with output.open("x", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    print(json.dumps(report, indent=2))
    print("\nSaved:", output)


if __name__ == "__main__":
    main()
