import csv
import json
from pathlib import Path

BASE = Path("results/redline")
REPORT = Path("reports/redline/detection_report.json")
OUTPUT = Path("reports/redline/evidence_reconstruction.json")

def load_csv(name):
    with (BASE / (name + ".csv")).open(newline="", encoding="utf-8-sig") as f:
        return list(csv.DictReader(f))

pslist = load_csv("pslist")
pstree = load_csv("pstree")
cmdline = load_csv("cmdline")
netscan = load_csv("netscan")

detections = json.loads(REPORT.read_text(encoding="utf-8"))

processes = {row["PID"]: row for row in pslist}
trees = {row["PID"]: row for row in pstree}
commands = {row["PID"]: row for row in cmdline}

reconstructed = []

for finding in detections["findings"]:
    pid = str(finding["pid"])
    process = processes.get(pid, {})
    tree = trees.get(pid, {})
    command = commands.get(pid, {})

    ppid = process.get("PPID", "")
    parent = processes.get(ppid, {})

    children = [
        {
            "pid": row["PID"],
            "name": row["ImageFileName"],
            "created": row.get("CreateTime", ""),
            "source": "windows.pslist"
        }
        for row in pslist
        if row.get("PPID") == pid
    ]

    connections = [
        {
            "protocol": row.get("Proto", ""),
            "local_address": row.get("LocalAddr", ""),
            "local_port": row.get("LocalPort", ""),
            "remote_address": row.get("ForeignAddr", ""),
            "remote_port": row.get("ForeignPort", ""),
            "state": row.get("State", ""),
            "source": "windows.netscan"
        }
        for row in netscan
        if row.get("PID") == pid
    ]

    reconstructed.append({
        "finding": finding,
        "process": {
            "pid": pid,
            "name": process.get("ImageFileName", ""),
            "ppid": ppid,
            "created": process.get("CreateTime", ""),
            "exited": process.get("ExitTime", ""),
            "source": "windows.pslist"
        },
        "parent": {
            "pid": ppid,
            "name": parent.get("ImageFileName", "Unavailable"),
            "created": parent.get("CreateTime", ""),
            "source": "windows.pslist",
            "available": bool(parent)
        },
        "children": children,
        "executable": {
            "audit_path": tree.get("Audit", ""),
            "path": tree.get("Path", ""),
            "source": "windows.pstree"
        },
        "command_line": {
            "value": command.get("Args", ""),
            "source": "windows.cmdline"
        },
        "network": connections
    })

OUTPUT.parent.mkdir(parents=True, exist_ok=True)
OUTPUT.write_text(json.dumps({
    "dataset": detections["dataset"],
    "findings_reconstructed": len(reconstructed),
    "reconstructions": reconstructed
}, indent=2), encoding="utf-8")

print("===== EVIDENCE RECONSTRUCTION =====")
print("Dataset:", detections["dataset"])
print("Processes reconstructed:", len(reconstructed))

for item in reconstructed:
    p = item["process"]
    print()
    print("Process:", p["name"], "PID", p["pid"])
    print("Parent:", item["parent"]["name"], "PID", p["ppid"])
    print("Created:", p["created"])
    print("Audit path:", item["executable"]["audit_path"])
    print("Children:", [(c["pid"], c["name"]) for c in item["children"]])
    print("Network records:", len(item["network"]))

print()
print("Report saved to:", OUTPUT)
