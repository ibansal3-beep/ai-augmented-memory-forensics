import argparse
import json
import ntpath
import re
from pathlib import Path


SCRIPT_INTERPRETERS = {
    "powershell.exe", "pwsh.exe", "cmd.exe",
    "wscript.exe", "cscript.exe", "mshta.exe"
}

OFFICE_APPLICATIONS = {
    "winword.exe", "excel.exe", "powerpnt.exe",
    "outlook.exe", "msaccess.exe"
}


def detect(report):
    findings = []

    def add(rule, description, process, event):

        findings.append({
            "rule_id": rule,
            "description": description,
            "process_guid": process["process_guid"],
            "process_id": process["process_id"],
            "image": process["image"],
            "command_line": process["command_line"],
            "source_sha256": process["source_sha256"],
            "record_index": event["record_index"],
            "event_record_id": event["event_record_id"],
            "timestamp": event["timestamp"],
            "supporting_event": event,
            "verification_status": "requires_review",
            "malware_confirmed": False
        })

    for process in report["processes"]:

        image = (process.get("image") or "").lower()
        parent = (process.get("parent_image") or "").lower()
        command = process.get("command_line") or ""

        name = ntpath.basename(image)
        parent_name = ntpath.basename(parent)

        for event in process["events"]:

            event_id = event["event_id"]

            if event_id == "1":

                if (
                    name == "wevtutil.exe"
                    and re.search(
                        r"\b(cl|clear-log)\b",
                        command,
                        re.IGNORECASE
                    )
                ):
                    add(
                        "R5",
                        "Event log clearing command observed",
                        process, event
                    )

                if (
                    parent_name in OFFICE_APPLICATIONS
                    and name in SCRIPT_INTERPRETERS
                ):
                    add(
                        "R6",
                        "Office application spawned interpreter",
                        process, event
                    )

                if (
                    name in {"powershell.exe", "pwsh.exe"}
                    and re.search(
                        r"(?:^|\s)-(?:enc|encodedcommand|ec|e)\s",
                        command,
                        re.IGNORECASE
                    )
                ):
                    add(
                        "R7",
                        "Encoded PowerShell command",
                        process, event
                    )

                if (
                    "\\appdata\\local\\temp\\" in image
                    or "\\windows\\temp\\" in image
                ):
                    add(
                        "R8",
                        "Execution from temporary directory",
                        process, event
                    )

            if event_id == "8":
                add(
                    "R9",
                    "Remote thread creation observed",
                    process, event
                )

            if event_id == "25":
                add(
                    "R10",
                    "Process tampering event observed",
                    process, event
                )

    return {
        "processes_examined": len(report["processes"]),
        "total_findings": len(findings),
        "findings": findings
    }


if __name__ == "__main__":

    parser = argparse.ArgumentParser()
    parser.add_argument("--input", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()

    report = json.loads(
        Path(args.input).read_text(encoding="utf-8")
    )

    result = detect(report)

    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)

    output.write_text(
        json.dumps(result, indent=2),
        encoding="utf-8"
    )

    print("Processes examined:", result["processes_examined"])
    print("Total findings:", result["total_findings"])

    for finding in result["findings"]:
        print("\nRULE:", finding["rule_id"])
        print("DESCRIPTION:", finding["description"])
        print("PID:", finding["process_id"])
        print("IMAGE:", finding["image"])
        print("COMMAND:", finding["command_line"])
        print("STATUS:", finding["verification_status"])

    print("\nReport saved:", output)
