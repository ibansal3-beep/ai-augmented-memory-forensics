import csv
import json
from datetime import datetime
from pathlib import Path

BASE = Path("results/redline")
DETECTIONS = Path("reports/redline/detection_report.json")
OUTPUT = Path("reports/redline/evidence_reconstruction_v2.json")

def load(name):
    with (BASE / (name + ".csv")).open(
        newline="", encoding="utf-8-sig"
    ) as f:
        return list(csv.DictReader(f))

def timestamp(value):
    if not value or value.strip() in {"-", "N/A"}:
        return None
    try:
        return datetime.strptime(
            value.strip(), "%Y-%m-%d %H:%M:%S.%f UTC"
        )
    except ValueError:
        return None

pslist = load("pslist")
pstree = load("pstree")
cmdline = load("cmdline")
netscan = load("netscan")

report = json.loads(DETECTIONS.read_text(encoding="utf-8"))

processes = {r["PID"]: r for r in pslist}
trees = {r["PID"]: r for r in pstree}
commands = {r["PID"]: r for r in cmdline}

reconstructions = []

for finding in report["findings"]:
    pid = str(finding["pid"])
    process = processes.get(pid, {})
    tree = trees.get(pid, {})
    parent_pid = process.get("PPID", "")
    parent = processes.get(parent_pid, {})

    process_time = timestamp(process.get("CreateTime", ""))

    children = [
        {
            "pid": r["PID"],
            "name": r["ImageFileName"],
            "created": r.get("CreateTime", ""),
            "source": "windows.pslist"
        }
        for r in pslist
        if r.get("PPID") == pid
    ]

    network = []
    for r in netscan:
        if r.get("PID") != pid:
            continue

        network_time = timestamp(r.get("Created", ""))

        if process_time and network_time:
            if network_time < process_time:
                temporal_status = "INCONSISTENT"
            else:
                temporal_status = "CHRONOLOGICALLY_PLAUSIBLE"
        else:
            temporal_status = "UNKNOWN"

        network.append({
            "offset": r.get("Offset", ""),
            "protocol": r.get("Proto", ""),
            "local": r.get("LocalAddr", "") + ":" + r.get("LocalPort", ""),
            "remote": r.get("ForeignAddr", "") + ":" + r.get("ForeignPort", ""),
            "state": r.get("State", ""),
            "created": r.get("Created", ""),
            "owner": r.get("Owner", ""),
            "temporal_status": temporal_status,
            "source": "windows.netscan"
        })

    reconstructions.append({
        "finding": finding,
        "process": {
            "pid": pid,
            "name": process.get("ImageFileName", ""),
            "ppid": parent_pid,
            "created": process.get("CreateTime", ""),
            "source": "windows.pslist"
        },
        "parent": {
            "pid": parent_pid,
            "name": parent.get("ImageFileName", "Unavailable"),
            "available": bool(parent),
            "source": "windows.pslist"
        },
        "children": children,
        "executable": {
            "audit_path": tree.get("Audit", ""),
            "path": tree.get("Path", ""),
            "source": "windows.pstree"
        },
        "command_line": {
            "value": commands.get(pid, {}).get("Args", ""),
            "source": "windows.cmdline"
        },
        "network": network
    })

OUTPUT.write_text(
    json.dumps({
        "dataset": report["dataset"],
        "findings_reconstructed": len(reconstructions),
        "reconstructions": reconstructions
    }, indent=2),
    encoding="utf-8"
)

print("===== EVIDENCE RECONSTRUCTION V2 =====")
print("Processes reconstructed:", len(reconstructions))

for item in reconstructions:
    print()
    print("PID:", item["process"]["pid"])
    print("Process:", item["process"]["name"])
    print("Parent:", item["parent"]["name"])
    print("Children:", [
        (c["pid"], c["name"]) for c in item["children"]
    ])

    for record in item["network"]:
        print(
            "Network:",
            record["protocol"],
            record["remote"],
            "|",
            record["temporal_status"],
            "| Offset:",
            record["offset"]
        )

print()
print("Saved:", OUTPUT)
