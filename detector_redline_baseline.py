import csv
import json
import re
from pathlib import Path

RESULTS = Path("results/redline")
REPORTS = Path("reports/redline")

def load_csv(filename):
    with (RESULTS / filename).open(
        newline="", encoding="utf-8-sig"
    ) as file:
        return list(csv.DictReader(file))

pslist = load_csv("pslist.csv")
pstree = load_csv("pstree.csv")
cmdline = load_csv("cmdline.csv")

tree_by_pid = {row["PID"]: row for row in pstree}
cmd_by_pid = {row["PID"]: row for row in cmdline}
process_by_pid = {row["PID"]: row for row in pslist}

findings = []

def flag(pid, process, severity, rule, evidence):
    findings.append({
        "pid": pid,
        "process": process,
        "severity": severity,
        "rule": rule,
        "evidence": evidence
    })

office_parents = {
    "winword.exe", "excel.exe",
    "powerpnt.exe", "outlook.exe"
}

suspicious_children = {
    "powershell.exe", "pwsh.exe", "cmd.exe",
    "wscript.exe", "cscript.exe", "mshta.exe"
}

system_paths = {
    "lsass.exe": r"c:\windows\system32",
    "services.exe": r"c:\windows\system32",
    "wininit.exe": r"c:\windows\system32",
}

for row in pslist:
    pid = row["PID"]
    name = row["ImageFileName"].lower()

    tree = tree_by_pid.get(pid, {})
    command = cmd_by_pid.get(pid, {}).get("Args", "")
    ppid = row.get("PPID", "")

    parent = process_by_pid.get(ppid, {})
    parent_name = parent.get("ImageFileName", "").lower()

    # Rule 1: Office applications launching scripting tools
    if (
        parent_name in office_parents
        and name in suspicious_children
    ):
        flag(
            pid, name, "HIGH",
            "Suspicious parent-child relationship",
            f"Parent: {parent_name} (PID {ppid})"
        )

    # Rule 2: Encoded PowerShell commands
    if name in {"powershell.exe", "pwsh.exe"} and re.search(
        r"(?i)(?:^|\s)-(?:enc|encodedcommand)\b",
        command
    ):
        flag(
            pid, name, "HIGH",
            "Encoded PowerShell command",
            command
        )

    # Rule 3: Suspicious execution paths
    if name in system_paths:
        path = tree.get("Path", "")
        if path and path not in {"-", "N/A"}:
            normalized = re.sub(r"\\+", lambda m: "\\", path.lower().replace("/", "\\"))
            expected = system_paths[name] + "\\" + name

            if normalized != expected:
                flag(
                    pid, name, "MEDIUM",
                    "Unusual system process path",
                    f"Observed path: {path}"
                )


# Rule 4: Executable located in a temporary directory
for row in pslist:
    pid = row["PID"]
    name = row["ImageFileName"].lower()

    tree = tree_by_pid.get(pid, {})
    audit = tree.get("Audit", "")
    path = tree.get("Path", "")

    # Prefer the Audit field when Path is unavailable.
    observed_path = path if path not in {"", "-", "N/A"} else audit

    normalized = re.sub(
        r"\\+",
        lambda match: "\\",
        observed_path.lower().replace("/", "\\")
    )

    temp_locations = (
        chr(92) + "appdata" + chr(92) + "local" + chr(92) + "temp" + chr(92),
        chr(92) + "windows" + chr(92) + "temp" + chr(92)
    )

    if any(location in normalized for location in temp_locations):
        flag(
            pid,
            name,
            "MEDIUM",
            "Execution from temporary directory",
            f"Observed executable path: {observed_path}"
        )

REPORTS.mkdir(exist_ok=True)

report = {
    "dataset": "CyberDefenders RedLine / MemoryDump.mem",
    "processes_analyzed": len(pslist),
    "rules_enabled": 4,
    "findings_count": len(findings),
    "findings": findings
}

output = REPORTS / "detection_report.json"

with output.open("w", encoding="utf-8") as file:
    json.dump(report, file, indent=2)

print("===== FORENSIC DETECTION REPORT =====")
print("Processes analyzed:", len(pslist))
print("Detection rules:", 4)
print("Findings:", len(findings))

for finding in findings:
    print(
        f"[{finding['severity']}] "
        f"PID {finding['pid']} "
        f"{finding['process']} — "
        f"{finding['rule']}"
    )

print("Report saved to:", output)
