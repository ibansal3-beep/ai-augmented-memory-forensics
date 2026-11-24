
"""
Team KIRB — Evidence Integration Regression Tests

Run:
    python -m unittest discover -s tests \
        -p "test_evidence_integration.py" -v

Tests use synthetic forensic evidence in a
temporary directory.

Real forensic data is never modified.
"""

import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]

INTEGRATION_SCRIPT = (
    PROJECT_ROOT / "integrate_evidence.py"
)


class TestEvidenceIntegration(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

        self.final_dir = self.root / "reports" / "final"
        self.recon_dir = self.root / "reports" / "synthetic"

        self.final_dir.mkdir(parents=True)
        self.recon_dir.mkdir(parents=True)

        self.base_json = (
            self.final_dir
            / "synthetic_integrated_report.json"
        )

        self.base_markdown = (
            self.final_dir
            / "synthetic_integrated_report.md"
        )

        self.recon_path = (
            self.recon_dir
            / "evidence_reconstruction_v3.json"
        )

        self.process = {
            "pid": 5480,
            "process_name": "oneetx.exe",
            "process_offset": "0x2000",
            "anomaly_rank": 8,
            "anomaly_score": 0.58,
            "heuristic_flagged": True,
            "triggered_rules": ["R4"],
            "severities": ["HIGH"],
            "supporting_findings": [],
        }

        self.normal_process = {
            "pid": 1234,
            "process_name": "normal.exe",
            "process_offset": "0x3000",
            "anomaly_rank": 20,
            "anomaly_score": 0.40,
            "heuristic_flagged": False,
            "triggered_rules": [],
            "severities": [],
            "supporting_findings": [],
        }

        self.report = {
            "project": "Team KIRB Synthetic Test",
            "summary": {
                "dataset": "synthetic",
                "processes_scored": 2,
            },
            "all_processes": [
                self.process,
                self.normal_process,
            ],
            "rule_flagged_processes": [
                self.process,
            ],
            "top_anomalous_processes": [
                self.process,
            ],
            "ml_only_top_candidates": [],
            "limitations": [],
        }

        self.reconstruction = {
            "dataset": "Synthetic memory snapshot",
            "findings_reconstructed": 1,
            "reconstructions": [
                {
                    "finding": {
                        "pid": 5480,
                        "process": "oneetx.exe",
                        "rule": "R4",
                    },
                    "process": {
                        "pid": 5480,
                        "name": "oneetx.exe",
                        "ppid": 4,
                        "created": (
                            "2023-05-21 10:01:00 UTC"
                        ),
                        "source": "pslist.csv",
                    },
                    "parent": {
                        "pid": 4,
                        "name": "System",
                        "available": True,
                        "source": "pslist.csv",
                    },
                    "children": [],
                    "executable": {
                        "audit_path": (
                            "C:\\Users\\Test\\AppData\\"
                            "Local\\Temp\\oneetx.exe"
                        ),
                        "path": "-",
                        "source": "pstree.csv",
                    },
                    "command_line": {
                        "value": "-",
                        "source": "cmdline.csv",
                    },
                    "network": [],
                    "network_summary": {
                        "raw_records": 2,
                        "distinct_offsets": 1,
                        "temporally_inconsistent_records": 2,
                        "objects_with_multiple_representations": 1,
                    },
                    "network_objects": [
                        {
                            "offset": "0xabc",
                            "record_count": 2,
                            "protocols": ["UDPv4", "UDPv6"],
                            "temporal_statuses": [
                                "inconsistent"
                            ],
                            "multiple_representations": True,
                            "records": [],
                        }
                    ],
                }
            ],
        }

        self.save_fixtures()

    def tearDown(self):
        self.temp.cleanup()

    def save_fixtures(self):
        self.base_json.write_text(
            json.dumps(self.report, indent=2),
            encoding="utf-8",
        )

        self.base_markdown.write_text(
            "# Synthetic Integrated Report\n",
            encoding="utf-8",
        )

        self.recon_path.write_text(
            json.dumps(
                self.reconstruction,
                indent=2,
            ),
            encoding="utf-8",
        )

    def run_integration(self):
        return subprocess.run(
            [
                sys.executable,
                str(INTEGRATION_SCRIPT),
                "--dataset",
                "synthetic",
            ],
            cwd=self.root,
            text=True,
            capture_output=True,
        )

    def test_01_successful_evidence_match(self):
        result = self.run_integration()

        self.assertEqual(
            result.returncode,
            0,
            msg=result.stderr,
        )

        output = (
            self.final_dir
            / "synthetic_integrated_evidence_report.json"
        )

        self.assertTrue(output.is_file())

        report = json.loads(
            output.read_text(encoding="utf-8")
        )

        self.assertEqual(
            report["evidence_integration"][
                "reconstructions_matched"
            ],
            1,
        )

        processes = report["all_processes"]

        suspicious = next(
            item for item in processes
            if item["pid"] == 5480
        )

        self.assertIsNotNone(
            suspicious["reconstructed_evidence"]
        )

        self.assertEqual(
            suspicious["reconstructed_evidence"][
                "network_summary"
            ]["temporally_inconsistent_records"],
            2,
        )

        normal = next(
            item for item in processes
            if item["pid"] == 1234
        )

        self.assertIsNone(
            normal["reconstructed_evidence"]
        )

        markdown = (
            self.final_dir
            / "synthetic_integrated_evidence_report.md"
        ).read_text(encoding="utf-8")

        self.assertIn(
            "Temporal warning",
            markdown,
        )

    def test_02_mismatched_process_is_rejected(self):
        self.reconstruction[
            "reconstructions"
        ][0]["process"]["pid"] = 9999

        self.save_fixtures()

        result = self.run_integration()

        self.assertNotEqual(
            result.returncode,
            0,
        )

        self.assertIn(
            "Unmatched evidence reconstructions",
            result.stderr,
        )

    def test_03_duplicate_reconstruction_is_rejected(self):
        duplicate = copy.deepcopy(
            self.reconstruction["reconstructions"][0]
        )

        self.reconstruction[
            "reconstructions"
        ].append(duplicate)

        self.save_fixtures()

        result = self.run_integration()

        self.assertNotEqual(
            result.returncode,
            0,
        )

        self.assertIn(
            "Duplicate reconstruction",
            result.stderr,
        )

    def test_04_original_report_is_preserved(self):
        original_json = self.base_json.read_bytes()
        original_md = self.base_markdown.read_bytes()

        result = self.run_integration()

        self.assertEqual(
            result.returncode,
            0,
            msg=result.stderr,
        )

        self.assertEqual(
            self.base_json.read_bytes(),
            original_json,
        )

        self.assertEqual(
            self.base_markdown.read_bytes(),
            original_md,
        )


if __name__ == "__main__":
    unittest.main()

