import argparse
import json
from pathlib import Path
from collections import defaultdict


EVENT_TYPES = {
    "1": "process_creation",
    "3": "network_connection",
    "5": "process_termination",
    "7": "image_loading",
    "11": "file_creation",
    "12": "registry_object_activity",
    "13": "registry_value_modification",
    "18": "named_pipe_connection",
    "22": "dns_query",
    "23": "file_deletion"
}


def reconstruct(input_file):
    processes = {}
    unmatched = 0
    total = 0

    with Path(input_file).open(encoding="utf-8") as f:
        for line in f:
            event = json.loads(line)
            total += 1

            data = {
                item["name"]: item["value"]
                for item in event["event_data"]
            }

            guid = (
                data.get("SourceProcessGuid")
                if event["event_id"] == "8"
                else data.get("ProcessGuid")
            )

            if not guid or guid == "-":
                unmatched += 1
                continue

            key = (
                event["source_sha256"],
                guid.lower()
            )

            if key not in processes:
                processes[key] = {
                    "process_guid": guid,
                    "process_id": data.get("ProcessId"),
                    "image": data.get("Image"),
                    "creation_observed": False,
                    "creation_time": None,
                    "parent_process_guid": None,
                    "parent_process_id": None,
                    "parent_image": None,
                    "command_line": None,
                    "hashes": None,
                    "source_sha256": event["source_sha256"],
                    "events": []
                }

            process = processes[key]
            event_id = event["event_id"]

            if event_id == "1":
                process.update({
                    "creation_observed": True,
                    "process_id": data.get("ProcessId"),
                    "image": data.get("Image"),
                    "creation_time": data.get("UtcTime"),
                    "parent_process_guid":
                        data.get("ParentProcessGuid"),
                    "parent_process_id":
                        data.get("ParentProcessId"),
                    "parent_image":
                        data.get("ParentImage"),
                    "command_line":
                        data.get("CommandLine"),
                    "hashes": data.get("Hashes")
                })

            process["events"].append({
                "event_id": event_id,
                "event_type": EVENT_TYPES.get(
                    event_id, "other"
                ),
                "timestamp": event["timestamp"],
                "record_index": event["record_index"],
                "event_record_id": event["event_record_id"],
                "event_data": event["event_data"]
            })

    results = list(processes.values())

    for process in results:
        process["event_count"] = len(process["events"])

        process["verification_status"] = (
            "creation_observed"
            if process["creation_observed"]
            else "partial_evidence"
        )

        parent = process["parent_process_guid"]

        process["parent_observed"] = bool(
            parent and
            (process["source_sha256"], parent.lower())
            in processes
        )

    return {
        "total_input_events": total,
        "unique_process_guids": len(results),
        "events_without_process_guid": unmatched,
        "associated_events": total - unmatched,
        "observed_process_creations": sum(
            p["creation_observed"] for p in results
        ),
        "partial_process_records": sum(
            not p["creation_observed"] for p in results
        ),
        "processes": results
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()

    result = reconstruct(args.input)

    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)

    output.write_text(
        json.dumps(result, indent=2),
        encoding="utf-8"
    )

    summary = {
        k: v for k, v in result.items()
        if k != "processes"
    }

    print(json.dumps(summary, indent=2))
    print("Report saved:", output)
