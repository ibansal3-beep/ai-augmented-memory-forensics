import argparse
import hashlib
import json
import re

from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path


def sha256(path):
    return hashlib.sha256(
        Path(path).read_bytes()
    ).hexdigest()


def event_fields(event):
    return {
        item["name"]: item["value"]
        for item in event.get("event_data", [])
    }


def identity(record):
    return (
        record["source_sha256"],
        record["process_guid"].lower()
    )


def parse_timestamp(value):

    if not value:
        return None

    try:
        timestamp = datetime.fromisoformat(
            value.replace("Z", "+00:00")
        )

        return timestamp if timestamp.tzinfo else None

    except (ValueError, TypeError):
        return None


def event_reference(event):

    return {
        "event_id": event.get("event_id"),
        "event_record_id": event.get("event_record_id"),
        "record_index": event.get("record_index"),
        "timestamp": event.get("timestamp")
    }


def assess_context(findings_report, process_report, quality):

    processes = {}

    for process in process_report["processes"]:

        key = identity(process)

        if key in processes:
            raise ValueError("Duplicate process identity")

        processes[key] = process

    findings = findings_report["findings"]

    if findings_report["total_findings"] != len(findings):
        raise ValueError("Finding count mismatch")

    if findings_report["processes_examined"] != len(processes):
        raise ValueError("Process count mismatch")

    by_process = defaultdict(list)
    by_parent = defaultdict(list)

    for finding in findings:

        key = identity(finding)
        by_process[key].append(finding)

        process = processes.get(key)

        if process and process.get("parent_process_guid"):

            parent_key = (
                key[0],
                process["parent_process_guid"].lower()
            )

            by_parent[parent_key].append(finding)

    assessments = []

    for finding in findings:

        key = identity(finding)

        process = processes.get(key)

        supporting = finding["supporting_event"]

        fields = event_fields(supporting)

        rule = finding["rule_id"]

        limitations = [
            "Independent malware ground truth not established",
            "Monitoring completeness not verified",
            "Executable legitimacy and authorization not verified"
        ]

        explanations = []
        observations = []
        related_parent_activity = []
        related_findings = []
        distribution = {}
        process_context = {}

        matched = False

        if process:

            event_matches = [
                event for event in process["events"]
                if event.get("record_index")
                == finding.get("record_index")
            ]

            matched = (
                len(event_matches) == 1
                and event_matches[0] == supporting
                and supporting.get("event_record_id")
                == finding.get("event_record_id")
                and supporting.get("timestamp")
                == finding.get("timestamp")
            )

            event_guid = (
                fields.get("SourceProcessGuid")
                if supporting.get("event_id") == "8"
                else fields.get("ProcessGuid")
            )

            matched = bool(
                matched
                and event_guid
                and event_guid.lower() == key[1]
            )

            distribution = dict(Counter(
                event["event_id"]
                for event in process["events"]
            ))

            process_context = {
                "process_id": process.get("process_id"),
                "image": process.get("image"),
                "command_line": process.get("command_line"),
                "creation_observed": process.get(
                    "creation_observed", False
                ),
                "creation_time": process.get(
                    "creation_time"
                ),
                "parent_process_guid": process.get(
                    "parent_process_guid"
                ),
                "parent_process_id": process.get(
                    "parent_process_id"
                ),
                "parent_image": process.get(
                    "parent_image"
                ),
                "parent_observed": process.get(
                    "parent_observed", False
                ),
                "hashes": process.get("hashes"),
                "event_count": len(process["events"])
            }

            if not process.get("creation_observed"):

                limitations.append(
                    "Process creation was not observed"
                )

            if not process.get("parent_observed"):

                limitations.append(
                    "Parent process not independently "
                    "reconstructed from this log"
                )

            related_findings = [
                {
                    "rule_id": other["rule_id"],
                    "record_index": other["record_index"],
                    "event_record_id": other["event_record_id"]
                }
                for other in by_process[key]
                if other is not finding
            ]

            parent = process.get("parent_process_guid")

            if parent:

                parent_key = (key[0], parent.lower())

                current_time = parse_timestamp(
                    finding["timestamp"]
                )

                for other in by_parent[parent_key]:

                    if other is finding:
                        continue

                    other_time = parse_timestamp(
                        other["timestamp"]
                    )

                    seconds = None

                    if current_time and other_time:

                        seconds = abs(
                            (other_time - current_time)
                            .total_seconds()
                        )

                    related_parent_activity.append({
                        "rule_id": other["rule_id"],
                        "process_guid": other["process_guid"],
                        "process_id": other["process_id"],
                        "record_index": other["record_index"],
                        "event_record_id": other["event_record_id"],
                        "seconds_apart": seconds
                    })

        else:

            limitations.append(
                "Finding process could not be matched"
            )

        if not matched:

            limitations.append(
                "Supporting event could not be verified "
                "against reconstructed process evidence"
            )

        if quality.get("monitoring_warning"):

            limitations.append(
                "Source log contains monitoring errors"
            )

        if not quality.get("event_accounting_valid"):

            limitations.append(
                "Source event accounting is invalid"
            )

        priority = "manual_review"

        classification = "context_dependent_indicator"

        rule_details = {}

        # Log-clearing command.
        if rule == "R5":

            command = fields.get("CommandLine") or ""

            match = re.match(
                r'^\s*(?:"[^"]*wevtutil\.exe"|'
                r'\S*wevtutil\.exe)\s+'
                r'(?:cl|clear-log)\s+'
                r'(?:"([^"]+)"|(\S+))',
                command,
                re.IGNORECASE
            )

            target = None

            if match:

                target = match.group(1) or match.group(2)

                observations.append(
                    "Log-clearing command syntax observed"
                )

            else:

                limitations.append(
                    "Log-clearing command syntax "
                    "not independently resolved"
                )

            rule_details["target_log"] = target

            rule_details["command_syntax_verified"] = bool(
                match
            )

            explanations.extend([
                "Authorized administrative log maintenance",
                "Automated test-environment preparation",
                "Unauthorized removal of forensic evidence"
            ])

            limitations.append(
                "Process creation does not prove "
                "successful log clearing"
            )

        elif rule == "R6":

            observations.append(
                "Office-to-interpreter relationship flagged"
            )

            explanations.extend([
                "Authorized document automation",
                "Script execution initiated through a document"
            ])

        elif rule == "R7":

            observations.append(
                "Possible encoded PowerShell argument"
            )

            explanations.extend([
                "Legitimate encoded administrative command",
                "Obfuscated script execution"
            ])

            limitations.append(
                "Encoded payload not independently examined"
            )

        elif rule == "R8":

            observations.append(
                "Temporary-directory execution flagged"
            )

            explanations.extend([
                "Legitimate installer or updater activity",
                "Execution of a staged executable"
            ])

        elif rule == "R9":

            classification = "remote_thread_indicator"

            priority = "elevated_review"

            rule_details = {
                "source_process_guid":
                    fields.get("SourceProcessGuid"),
                "source_process_id":
                    fields.get("SourceProcessId"),
                "source_image":
                    fields.get("SourceImage"),
                "target_process_guid":
                    fields.get("TargetProcessGuid"),
                "target_process_id":
                    fields.get("TargetProcessId"),
                "target_image":
                    fields.get("TargetImage")
            }

            explanations.extend([
                "Legitimate cross-process interaction",
                "Unauthorized cross-process execution"
            ])

            limitations.append(
                "Remote thread creation alone does not "
                "establish malicious injection"
            )

        elif rule == "R10":

            classification = "process_tampering_indicator"

            priority = "elevated_review"

            rule_details["tampering_type"] = fields.get(
                "Type"
            )

            observations.append(
                "Sysmon Event 25 reported"
            )

            explanations.extend([
                "Legitimate activity or monitoring condition "
                "requiring investigation",
                "Possible unauthorized process modification"
            ])

            limitations.append(
                "No independent memory corroboration "
                "of process tampering"
            )

        if related_findings:

            observations.append(
                "Additional detector findings associated "
                "with the same process"
            )

        if related_parent_activity:

            observations.append(
                "Other findings share the reconstructed "
                "parent process"
            )

        if not matched:

            classification = "unresolved_evidence"

            priority = "evidence_verification_required"

        assessments.append({
            "original_finding": finding,
            "supporting_event_verified": matched,
            "classification": classification,
            "review_priority": priority,
            "rule_details": rule_details,
            "process_context": process_context,
            "event_distribution": distribution,
            "related_findings": related_findings,
            "related_parent_activity": related_parent_activity,
            "observations": observations,
            "alternative_explanations": explanations,
            "evidence_limitations": limitations,
            "independent_corroboration_verified": False,
            "malware_confirmed": False,
            "requires_analyst_review": True
        })

    return {
        "original_findings": len(findings),
        "assessed_findings": len(assessments),
        "verified_supporting_events": sum(
            a["supporting_event_verified"]
            for a in assessments
        ),
        "unresolved_supporting_events": sum(
            not a["supporting_event_verified"]
            for a in assessments
        ),
        "classification_distribution": dict(Counter(
            a["classification"]
            for a in assessments
        )),
        "priority_distribution": dict(Counter(
            a["review_priority"]
            for a in assessments
        )),
        "monitoring_error_count": quality.get(
            "monitoring_error_count"
        ),
        "findings_suppressed": 0,
        "malware_confirmed_findings": 0,
        "ground_truth_verified": False,
        "assessments": assessments
    }


if __name__ == "__main__":

    parser = argparse.ArgumentParser()

    parser.add_argument("--findings", required=True)
    parser.add_argument("--processes", required=True)
    parser.add_argument("--quality", required=True)
    parser.add_argument("--output", required=True)

    args = parser.parse_args()

    inputs = {
        "findings": Path(args.findings),
        "processes": Path(args.processes),
        "quality": Path(args.quality)
    }

    output = Path(args.output)

    if output.resolve() in {
        p.resolve() for p in inputs.values()
    }:
        raise ValueError("Output would overwrite input evidence")

    hashes = {
        name: sha256(path)
        for name, path in inputs.items()
    }

    data = {
        name: json.loads(path.read_text(encoding="utf-8"))
        for name, path in inputs.items()
    }

    result = assess_context(
        data["findings"],
        data["processes"],
        data["quality"]
    )

    if hashes != {
        name: sha256(path)
        for name, path in inputs.items()
    }:
        raise ValueError("Input evidence changed")

    result["input_sha256"] = hashes

    output.parent.mkdir(parents=True, exist_ok=True)

    output.write_text(
        json.dumps(result, indent=2),
        encoding="utf-8"
    )

    print("\n===== CONTEXT ASSESSMENT =====")

    summary = {
        k: v for k, v in result.items()
        if k != "assessments"
    }

    print(json.dumps(summary, indent=2))

    for item in result["assessments"]:

        finding = item["original_finding"]

        print("\nRULE:", finding["rule_id"])
        print("PID:", finding["process_id"])
        print("IMAGE:", finding["image"])

        print("Classification:",
              item["classification"])

        print("Review priority:",
              item["review_priority"])

        print("Supporting event verified:",
              item["supporting_event_verified"])

        print("Rule details:",
              item["rule_details"])

        print("Related parent findings:",
              len(item["related_parent_activity"]))

        print("Malware confirmed:",
              item["malware_confirmed"])

    print("\nReport saved:", output)
