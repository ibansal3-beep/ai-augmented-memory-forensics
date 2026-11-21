import csv
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

RESULTS = Path("results")
REPORTS = Path("reports")
REPORTS.mkdir(exist_ok=True)

def load(name):
    with (RESULTS / f"{name}.csv").open(
        newline="", encoding="utf-8-sig"
    ) as f:
        return list(csv.DictReader(f))

def parse_time(value):
    if not value or value in {"-", "N/A"}:
        return None
    try:
        return datetime.strptime(
            value, "%Y-%m-%d %H:%M:%S.%f UTC"
        ).replace(tzinfo=timezone.utc)
    except ValueError:
        return None

pslist = load("pslist")
psscan = load("psscan")
netscan = load("netscan")

reference = datetime(
    2018, 6, 21, 6, 50, 50,
    tzinfo=timezone.utc
)

active_offsets = {
    (r["PID"], r["Offset(V)"].lower())
    for r in pslist
}
active_pids = {r["PID"] for r in pslist}

observations = []
counts = Counter()

for row in psscan:
    identity = (row["PID"], row["Offset(V)"].lower())

    if identity in active_offsets:
        continue

    pid = row["PID"]
    exited = parse_time(row["ExitTime"])

    if exited and exited <= reference:
        category = "exited_before_reference"
    elif exited and exited > reference:
        category = "exited_after_reference"
    elif pid in active_pids:
        category = "same_pid_different_offset"
    else:
        category = "no_exit_time_absent_from_pslist"

    counts[category] += 1

    observations.append({
        "pid": pid,
        "ppid": row["PPID"],
        "name": row["ImageFileName"],
        "offset": row["Offset(V)"],
        "created": row["CreateTime"],
        "exited": row["ExitTime"],
        "category": category,
        "interpretation": "Requires contextual validation"
    })

network_pids = {
    row["PID"] for row in netscan
    if row["PID"].isdigit()
}

report = {
    "dataset": "WinDump.mem",
    "reference_time": reference.isoformat(),
    "reference_time_caveat":
        "Windows.info SystemTime is not independently verified "
        "as the final acquisition timestamp.",
    "pslist_count": len(pslist),
    "psscan_count": len(psscan),
    "netscan_count": len(netscan),
    "psscan_only_count": len(observations),
    "categories": dict(counts),
    "network_unique_pid_count": len(network_pids),
    "network_pids_absent_from_pslist": sorted(
        network_pids - active_pids, key=int
    ),
    "observations": observations
}

output = REPORTS / "crossview_report.json"
output.write_text(
    json.dumps(report, indent=2),
    encoding="utf-8"
)

print("===== CROSS-VIEW EVIDENCE REPORT =====")
print("PsList:", len(pslist))
print("PsScan:", len(psscan))
print("NetScan:", len(netscan))
print("Additional scan records:", len(observations))

print("\nCategories:")
for category, count in sorted(counts.items()):
    print(f"  {category}: {count}")

print("\nNetwork PIDs absent from PsList:",
      len(network_pids - active_pids))

print("\nReport saved to:", output)
print("No process has been classified as malicious.")
