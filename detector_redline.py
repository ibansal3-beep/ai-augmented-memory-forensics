
"""
Forensic Computing Project
RedLine Suspicious Process Detector

Inputs:
    results/redline/pslist.csv
    results/redline/pstree.csv
    results/redline/cmdline.csv

Output:
    reports/redline/detection_report.json

Rules:
    R1: Office application launching a scripting tool
    R2: Encoded PowerShell command
    R3: Sensitive Windows process outside expected System32 path
    R4: Executable running from a temporary directory

Path handling:
    - Windows-style normalization on macOS
    - Case-insensitive comparisons
    - Relative path component resolution
    - Device-style Windows path recognition
    - Temp-directory component matching
"""

import csv
import json
import ntpath
import re
from pathlib import Path


# ============================================================
# CONFIGURATION
# ============================================================

RESULTS = Path("results/redline")
REPORTS = Path("reports/redline")

DATASET_NAME = "CyberDefenders RedLine / MemoryDump.mem"

OFFICE_PARENTS = {
    "winword.exe",
    "excel.exe",
    "powerpnt.exe",
    "outlook.exe",
}

SUSPICIOUS_CHILDREN = {
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
}

SYSTEM_PROCESSES = {
    "lsass.exe",
    "services.exe",
    "wininit.exe",
}


# ============================================================
# CSV LOADING
# ============================================================

def load_csv(filename):
    path = RESULTS / filename

    with path.open(
        newline="",
        encoding="utf-8-sig"
    ) as file:
        return list(csv.DictReader(file))


# ============================================================
# WINDOWS PATH NORMALIZATION
# ============================================================

def normalize_windows_path(path):
    """
    Normalize Windows paths independently of the host OS.

    Handles:
      - Forward/backward slashes
      - Mixed capitalization
      - Repeated separators
      - '.' and '..' components

    Does not resolve:
      - Symbolic links
      - Junctions
      - Volume mappings
      - Filesystem aliases
    """

    if path is None:
        return ""

    path = str(path).strip()

    if not path or path.upper() in {"-", "N/A"}:
        return ""

    path = path.replace("/", "\\")

    return ntpath.normpath(path).lower()


def is_expected_system_path(path, process_name):
    """
    Recognize a system executable under Windows System32.

    Supports:
      C:\\Windows\\System32\\lsass.exe

      \\Device\\HarddiskVolume3\\Windows\\System32\\lsass.exe

    Device-style recognition is a syntactic heuristic.
    It does not prove that the volume is the Windows
    system volume.
    """

    normalized = normalize_windows_path(path)
    name = str(process_name).lower()

    if not normalized:
        return False

    expected_drive_path = (
        "c:\\windows\\system32\\" + name
    )

    if normalized == expected_drive_path:
        return True

    device_pattern = (
        r"\\device\\harddiskvolume\d+"
        r"\\windows\\system32\\"
        + re.escape(name)
    )

    return bool(
        re.fullmatch(
            device_pattern,
            normalized,
            flags=re.IGNORECASE,
        )
    )


def is_temp_execution_path(path):
    """
    Identify executable paths within recognized
    Windows temporary directories.

    Uses normalized path components instead of
    matching the original unnormalized string.
    """

    normalized = normalize_windows_path(path)

    if not normalized:
        return False

    components = normalized.split("\\")

    for index in range(len(components)):

        # AppData\\Local\\Temp\\<executable>
        if components[index:index + 3] == [
            "appdata",
            "local",
            "temp",
        ]:
            if index + 3 < len(components):
                return True

        # Windows\\Temp\\<executable>
        if components[index:index + 2] == [
            "windows",
            "temp",
        ]:
            if index + 2 < len(components):
                return True

    return False


# ============================================================
# FINDINGS
# ============================================================

findings = []


def flag(pid, process, severity, rule, evidence):
    findings.append({
        "pid": str(pid),
        "process": str(process),
        "severity": severity,
        "rule": rule,
        "evidence": evidence,
    })


# ============================================================
# DETECTION RULES
# ============================================================

def run_detection(pslist, pstree, cmdline):

    findings.clear()

    tree_by_pid = {
        row["PID"]: row
        for row in pstree
    }

    cmd_by_pid = {
        row["PID"]: row
        for row in cmdline
    }

    process_by_pid = {
        row["PID"]: row
        for row in pslist
    }

    # --------------------------------------------------------
    # RULES 1, 2, AND 3
    # --------------------------------------------------------

    for row in pslist:

        pid = row["PID"]

        name = row.get(
            "ImageFileName", ""
        ).lower()

        ppid = row.get("PPID", "")

        tree = tree_by_pid.get(pid, {})

        command = cmd_by_pid.get(
            pid, {}
        ).get("Args", "")

        parent = process_by_pid.get(
            ppid, {}
        )

        parent_name = parent.get(
            "ImageFileName", ""
        ).lower()

        # RULE 1:
        # Office application launching scripting tool

        if (
            parent_name in OFFICE_PARENTS
            and name in SUSPICIOUS_CHILDREN
        ):
            flag(
                pid,
                name,
                "HIGH",
                "Suspicious parent-child relationship",
                f"Parent: {parent_name} (PID {ppid})",
            )

        # RULE 2:
        # Encoded PowerShell command

        if name in {
            "powershell.exe",
            "pwsh.exe",
        }:

            encoded_pattern = (
                r"(?i)(?:^|\s)"
                r"-(?:enc|encodedcommand)\b"
            )

            if re.search(
                encoded_pattern,
                command,
            ):
                flag(
                    pid,
                    name,
                    "HIGH",
                    "Encoded PowerShell command",
                    command,
                )

        # RULE 3:
        # Sensitive system process outside System32

        if name in SYSTEM_PROCESSES:

            path = tree.get("Path", "")

            if normalize_windows_path(path):

                if not is_expected_system_path(
                    path,
                    name,
                ):
                    flag(
                        pid,
                        name,
                        "MEDIUM",
                        "Unusual system process path",
                        f"Observed path: {path}",
                    )

    # --------------------------------------------------------
    # RULE 4:
    # Execution from temporary directory
    # --------------------------------------------------------

    for row in pslist:

        pid = row["PID"]

        name = row.get(
            "ImageFileName", ""
        ).lower()

        tree = tree_by_pid.get(
            pid, {}
        )

        path = tree.get("Path", "")

        audit = tree.get("Audit", "")

        # Prefer Path when available.
        # Fall back to Audit otherwise.

        if normalize_windows_path(path):
            observed_path = path
        else:
            observed_path = audit

        if is_temp_execution_path(
            observed_path
        ):
            flag(
                pid,
                name,
                "MEDIUM",
                "Execution from temporary directory",
                (
                    "Observed executable path: "
                    f"{observed_path}"
                ),
            )

    return findings


# ============================================================
# REPORT GENERATION
# ============================================================

def generate_report(pslist, detected_findings):

    REPORTS.mkdir(
        parents=True,
        exist_ok=True,
    )

    report = {
        "dataset": DATASET_NAME,
        "processes_analyzed": len(pslist),
        "rules_enabled": 4,
        "findings_count": len(detected_findings),
        "findings": detected_findings,
    }

    output = (
        REPORTS / "detection_report.json"
    )

    with output.open(
        "w",
        encoding="utf-8",
    ) as file:

        json.dump(
            report,
            file,
            indent=2,
        )

    return output


# ============================================================
# MAIN
# ============================================================

def main():

    pslist = load_csv("pslist.csv")
    pstree = load_csv("pstree.csv")
    cmdline = load_csv("cmdline.csv")

    detected_findings = run_detection(
        pslist,
        pstree,
        cmdline,
    )

    output = generate_report(
        pslist,
        detected_findings,
    )

    print(
        "===== FORENSIC DETECTION REPORT ====="
    )

    print(
        "Processes analyzed:",
        len(pslist),
    )

    print(
        "Detection rules:",
        4,
    )

    print(
        "Findings:",
        len(detected_findings),
    )

    for finding in detected_findings:

        print(
            f"[{finding['severity']}] "
            f"PID {finding['pid']} "
            f"{finding['process']} — "
            f"{finding['rule']}"
        )

    print(
        "Report saved to:",
        output,
    )


if __name__ == "__main__":
    main()

