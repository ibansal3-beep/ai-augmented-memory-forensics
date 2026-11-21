
import csv
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DETECTOR = ROOT / "detector_redline.py"

FIELDS = {
    "pslist": ["PID", "PPID", "ImageFileName"],
    "pstree": ["PID", "Path", "Audit"],
    "cmdline": ["PID", "Args"],
}

def process(pid, name, ppid="4", path="", args="", audit=""):
    return {
        "pid": str(pid),
        "name": name,
        "ppid": str(ppid),
        "path": path,
        "args": args,
        "audit": audit,
    }

TESTS = [
    (
        "R1_office_script",
        [
            process(100, "WINWORD.EXE"),
            process(101, "powershell.exe", ppid=100),
        ],
        True,
    ),
    (
        "R1_normal_child",
        [
            process(100, "WINWORD.EXE"),
            process(101, "notepad.exe", ppid=100),
        ],
        False,
    ),
    (
        "R2_encoded",
        [
            process(
                200, "powershell.exe",
                args="powershell.exe -EncodedCommand AAAA"
            ),
        ],
        True,
    ),
    (
        "R2_normal",
        [
            process(
                200, "powershell.exe",
                args="powershell.exe -NoProfile"
            ),
        ],
        False,
    ),
    (
        "R3_wrong_path",
        [
            process(
                300, "lsass.exe",
                path=r"C:\Users\Public\lsass.exe"
            ),
        ],
        True,
    ),
    (
        "R3_correct_path",
        [
            process(
                300, "lsass.exe",
                path=r"C:\Windows\System32\lsass.exe"
            ),
        ],
        False,
    ),
    (
        "R4_temp_execution",
        [
            process(
                400, "example.exe",
                path=r"C:\Users\Test\AppData\Local\Temp\example.exe"
            ),
        ],
        True,
    ),
    (
        "R4_normal_execution",
        [
            process(
                400, "example.exe",
                path=r"C:\Program Files\Example\example.exe"
            ),
        ],
        False,
    ),
    (
        "EDGE_device_system32_path",
        [
            process(
                500, "lsass.exe",
                path=(
                    r"\Device\HarddiskVolume3"
                    r"\Windows\System32\lsass.exe"
                )
            ),
        ],
        False,
    ),
    (
        "EDGE_temp_substring",
        [
            process(
                600, "example.exe",
                path=(
                    r"C:\Archive\AppData\Local\Temp"
                    r"\..\Safe\example.exe"
                )
            ),
        ],
        False,
    ),
    (
        "EDGE_case_insensitive_encoded",
        [
            process(
                700, "POWERSHELL.EXE",
                args="powershell.exe -ENC AAAA"
            ),
        ],
        True,
    ),
    (
        "EDGE_missing_path",
        [
            process(800, "example.exe"),
        ],
        False,
    ),
]

def write_csv(path, fieldnames, rows):
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

def execute_case(name, processes, expected):
    with tempfile.TemporaryDirectory() as tmp:
        workdir = Path(tmp)
        results = workdir / "results" / "redline"
        reports = workdir / "reports" / "redline"

        results.mkdir(parents=True)
        reports.mkdir(parents=True)

        write_csv(
            results / "pslist.csv",
            FIELDS["pslist"],
            [
                {
                    "PID": p["pid"],
                    "PPID": p["ppid"],
                    "ImageFileName": p["name"],
                }
                for p in processes
            ],
        )

        write_csv(
            results / "pstree.csv",
            FIELDS["pstree"],
            [
                {
                    "PID": p["pid"],
                    "Path": p["path"],
                    "Audit": p["audit"],
                }
                for p in processes
            ],
        )

        write_csv(
            results / "cmdline.csv",
            FIELDS["cmdline"],
            [
                {"PID": p["pid"], "Args": p["args"]}
                for p in processes
            ],
        )

        completed = subprocess.run(
            [sys.executable, str(DETECTOR)],
            cwd=workdir,
            capture_output=True,
            text=True,
            timeout=30,
        )

        if completed.returncode != 0:
            raise RuntimeError(
                f"{name} failed:\n{completed.stderr}"
            )

        report_path = reports / "detection_report.json"
        report = json.loads(report_path.read_text())

        # Evaluate only the target process (last fixture row).
        target_pid = processes[-1]["pid"]
        findings = [
            f for f in report["findings"]
            if str(f["pid"]) == target_pid
        ]

        actual = bool(findings)

        return {
            "test": name,
            "expected": expected,
            "actual": actual,
            "passed": actual == expected,
            "rules_triggered": [
                f["rule"] for f in findings
            ],
        }

def main():
    if not DETECTOR.exists():
        raise FileNotFoundError(DETECTOR)

    results = []

    for name, processes, expected in TESTS:
        result = execute_case(name, processes, expected)
        results.append(result)

        status = "PASS" if result["passed"] else "FAIL"
        print(
            f"{status:4} | {name:32} "
            f"| expected={expected} "
            f"| actual={result['actual']}"
        )

    tp = sum(
        r["expected"] and r["actual"] for r in results
    )
    tn = sum(
        not r["expected"] and not r["actual"]
        for r in results
    )
    fp = sum(
        not r["expected"] and r["actual"]
        for r in results
    )
    fn = sum(
        r["expected"] and not r["actual"]
        for r in results
    )

    def ratio(numerator, denominator):
        return (
            numerator / denominator
            if denominator else None
        )

    metrics = {
        "accuracy": ratio(tp + tn, len(results)),
        "precision": ratio(tp, tp + fp),
        "recall": ratio(tp, tp + fn),
        "false_positive_rate": ratio(fp, fp + tn),
    }

    output = {
        "validation_type": "synthetic_rule_condition",
        "tests": results,
        "confusion_matrix": {
            "TP": tp,
            "TN": tn,
            "FP": fp,
            "FN": fn,
        },
        "metrics": metrics,
    }

    output_path = ROOT / "reports" / "independent_rule_validation.json"
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        json.dumps(output, indent=2),
        encoding="utf-8",
    )

    print("\n===== VALIDATION SUMMARY =====")
    print("Tests:", len(results))
    print("Passed:", sum(r["passed"] for r in results))
    print("TP:", tp, "TN:", tn, "FP:", fp, "FN:", fn)

    for metric, value in metrics.items():
        formatted = (
            f"{value * 100:.2f}%"
            if value is not None else "N/A"
        )
        print(f"{metric}: {formatted}")

    print("Report:", output_path)

if __name__ == "__main__":
    main()

