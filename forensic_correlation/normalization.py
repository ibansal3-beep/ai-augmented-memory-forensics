"""Normalization utilities for cross-source forensic evidence."""

import ntpath
import re
from decimal import Decimal, InvalidOperation

import pandas as pd


MISSING_VALUES = {
    "", "-", "none", "nan", "nat",
    "n/a", "<na>", "null"
}


def normalize_text(value):
    """Normalize missing values without inventing evidence."""

    if value is None or pd.isna(value):
        return None

    text = str(value).strip()

    if text.lower() in MISSING_VALUES:
        return None

    return text


def normalize_integer(value):
    """Convert exact integer representations without rounding."""

    text = normalize_text(value)

    if text is None:
        return None

    try:
        number = Decimal(text)

        if not number.is_finite():
            return None

        if number != number.to_integral_value():
            return None

        if number < 0:
            return None

        return int(number)

    except (InvalidOperation, ValueError, TypeError):
        return None


def normalize_pid(value):
    """Return a normalized process identifier."""

    return normalize_integer(value)


def normalize_record_id(value):
    """Preserve exact event record identifiers."""

    number = normalize_integer(value)

    if number is None:
        return None

    return str(number)


def normalize_image(value):
    """Normalize an executable basename."""

    text = normalize_text(value)

    if text is None:
        return None

    text = text.strip('"')

    basename = ntpath.basename(text).lower()

    return basename or None


def normalize_path(value):
    """Normalize Windows path syntax for comparison only."""

    text = normalize_text(value)

    if text is None:
        return None

    text = text.strip('"')

    if not text:
        return None

    return ntpath.normcase(
        ntpath.normpath(text)
    )


def normalize_guid(value):
    """Validate and normalize a process GUID."""

    text = normalize_text(value)

    if text is None:
        return None

    text = text.lower()

    pattern = (
        r"[0-9a-f]{8}-"
        r"[0-9a-f]{4}-"
        r"[0-9a-f]{4}-"
        r"[0-9a-f]{4}-"
        r"[0-9a-f]{12}"
    )

    if text.startswith("{") and text.endswith("}"):
        text = text[1:-1]

    if not re.fullmatch(pattern, text):
        return None

    if text == "00000000-0000-0000-0000-000000000000":
        return None

    return "{" + text + "}"


def normalize_sha256(value):
    """Validate a SHA-256 fingerprint."""

    text = normalize_text(value)

    if text is None:
        return None

    text = text.lower()

    if not re.fullmatch(r"[0-9a-f]{64}", text):
        return None

    return text


def normalize_timestamp(value):
    """Parse timestamps into UTC, preserving missing values."""

    text = normalize_text(value)

    if text is None:
        return None

    timestamp = pd.to_datetime(
        text,
        utc=True,
        errors="coerce"
    )

    if pd.isna(timestamp):
        return None

    return timestamp


def timestamp_difference(first, second):
    """Return absolute timestamp difference in seconds."""

    first = normalize_timestamp(first)
    second = normalize_timestamp(second)

    if first is None or second is None:
        return None

    return abs(
        (first - second).total_seconds()
    )


def normalize_mapping_category(value):
    """Harmonize known loader classification schemas."""

    text = normalize_text(value)

    if text is None:
        return None

    aliases = {
        "executable_image_candidate":
            "executable_candidate"
    }

    text = aliases.get(text.lower(), text.lower())

    allowed = {
        "language_resource",
        "font_resource",
        "executable_candidate",
        "other_mapping"
    }

    if text not in allowed:
        return None

    return text
