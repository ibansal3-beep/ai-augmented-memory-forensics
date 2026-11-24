
"""
Team KIRB — Automated ML Pipeline Tests

Run:
    python -m unittest discover -s tests -p "test_ml_pipeline.py" -v

These tests use synthetic process data.
No real memory dumps or private forensic reports are required.
"""

import csv
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from ml.feature_extraction import ML_FEATURE_COLUMNS


PROJECT_ROOT = Path(__file__).resolve().parents[1]


def write_csv(path, rows, columns):
    path.parent.mkdir(parents=True, exist_ok=True)

    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=columns)
        writer.writeheader()
        writer.writerows(rows)


def read_csv(path):
    with path.open(newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def file_hash(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class TestMLPipeline(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.root = Path(cls.temp.name)

        cls.features_dir = cls.root / "reports" / "ml"
        cls.features_dir.mkdir(parents=True, exist_ok=True)

        cls.create_synthetic_features()

        # Train the model once for integration tests.
        cls.run_module(
            "ml.train_model",
            "--dataset",
            "synthetic",
        )

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    @classmethod
    def run_module(cls, module, *arguments, check=True):
        environment = os.environ.copy()

        environment["PYTHONPATH"] = (
            str(PROJECT_ROOT)
            + os.pathsep
            + environment.get("PYTHONPATH", "")
        )

        result = subprocess.run(
            [
                sys.executable,
                "-m",
                module,
                *arguments,
            ],
            cwd=cls.root,
            env=environment,
            text=True,
            capture_output=True,
        )

        if check and result.returncode != 0:
            raise AssertionError(
                f"Command failed: {module}\n"
                f"STDOUT:\n{result.stdout}\n"
                f"STDERR:\n{result.stderr}"
            )

        return result

    @classmethod
    def create_synthetic_features(cls):
        """
        Create 30 synthetic process records, including
        numerical variation and missing-data indicators.
        """

        rows = []

        for index in range(30):
            row = {
                "pid": 1000 + index,
                "process_name": f"testproc{index}.exe",
                "process_offset": hex(0x100000 + index * 4096),
            }

            # Initialize all features recognized by the
            # project's current feature extractor.
            for feature in ML_FEATURE_COLUMNS:
                row[feature] = 0

            row.update({
                "threads": 2 + index % 12,
                "handles": 0,
                "handles_missing": 1,
                "child_count": index % 4,
                "command_length": index * 3,
                "command_missing": int(index % 3 == 0),
                "path_length": 30 + index,
                "path_missing": 0,
                "temp_path": int(index == 29),
                "network_record_count": index % 7,
                "network_object_count": index % 5,
                "foreign_address_count": index % 3,
                "present_in_psscan": 1,
                "wow64": index % 2,
                "network_temporal_inconsistency_count": (
                    int(index == 29)
                ),
                "network_temporal_plausible_count": (
                    index % 4
                ),
                "network_timestamp_missing_count": 0,
            })

            rows.append(row)

        cls.original_rows = rows

        cls.feature_columns = [
            "pid",
            "process_name",
            "process_offset",
        ] + list(ML_FEATURE_COLUMNS)

        write_csv(
            cls.features_dir / "synthetic_process_features.csv",
            rows,
            cls.feature_columns,
        )

        # Same structure, different process identifiers.
        target_rows = []

        for row in rows:
            target = dict(row)
            target["pid"] += 5000
            target_rows.append(target)

        write_csv(
            cls.features_dir / "target_process_features.csv",
            target_rows,
            cls.feature_columns,
        )

    def test_01_training_creates_model(self):
        model_path = (
            self.root
            / "models"
            / "synthetic_isolation_forest.joblib"
        )

        score_path = (
            self.features_dir
            / "synthetic_anomaly_scores.csv"
        )

        metadata_path = (
            self.features_dir
            / "synthetic_training_metadata.json"
        )

        self.assertTrue(model_path.is_file())
        self.assertTrue(score_path.is_file())
        self.assertTrue(metadata_path.is_file())

        scores = read_csv(score_path)

        self.assertEqual(len(scores), 30)

        ranks = sorted(
            int(row["anomaly_rank"])
            for row in scores
        )

        self.assertEqual(ranks, list(range(1, 31)))

        metadata = json.loads(
            metadata_path.read_text()
        )

        self.assertEqual(
            metadata["training_process_count"],
            30,
        )

        self.assertGreater(
            len(metadata["active_features"]),
            0,
        )

    def test_02_training_is_reproducible(self):
        score_path = (
            self.features_dir
            / "synthetic_anomaly_scores.csv"
        )

        before = read_csv(score_path)

        self.run_module(
            "ml.train_model",
            "--dataset",
            "synthetic",
        )

        after = read_csv(score_path)

        self.assertEqual(before, after)

    def test_03_frozen_inference_does_not_retrain(self):
        model_path = (
            self.root
            / "models"
            / "synthetic_isolation_forest.joblib"
        )

        model_hash_before = file_hash(model_path)

        output = self.run_module(
            "ml.anomaly_detection",
            "--train-dataset",
            "synthetic",
            "--dataset",
            "target",
        )

        model_hash_after = file_hash(model_path)

        self.assertEqual(
            model_hash_before,
            model_hash_after,
        )

        self.assertIn(
            "Model retrained: NO",
            output.stdout,
        )

        scores = read_csv(
            self.features_dir
            / "target_frozen_model_scores.csv"
        )

        self.assertEqual(len(scores), 30)

        metadata = json.loads(
            (
                self.features_dir
                / "target_frozen_model_metadata.json"
            ).read_text()
        )

        self.assertFalse(metadata["model_retrained"])
        self.assertEqual(
            metadata["missing_input_counts"],
            {},
        )

    def test_04_missing_feature_is_rejected(self):
        import joblib

        saved = joblib.load(
            self.root
            / "models"
            / "synthetic_isolation_forest.joblib"
        )

        required_feature = saved["features"][0]

        columns = [
            name
            for name in self.feature_columns
            if name != required_feature
        ]

        incomplete = []

        for row in self.original_rows:
            entry = {
                key: value
                for key, value in row.items()
                if key != required_feature
            }
            incomplete.append(entry)

        write_csv(
            self.features_dir
            / "incomplete_process_features.csv",
            incomplete,
            columns,
        )

        result = self.run_module(
            "ml.anomaly_detection",
            "--train-dataset",
            "synthetic",
            "--dataset",
            "incomplete",
            check=False,
        )

        self.assertNotEqual(result.returncode, 0)
        self.assertIn(
            "Missing required columns",
            result.stderr + result.stdout,
        )

    def test_05_integrated_report_generation(self):
        detection_dir = (
            self.root
            / "reports"
            / "synthetic"
        )

        detection_dir.mkdir(
            parents=True,
            exist_ok=True,
        )

        detection = {
            "dataset": "synthetic",
            "processes_analyzed": 30,
            "rules_enabled": 4,
            "findings_count": 1,
            "findings": [
                {
                    "pid": 1029,
                    "process": "testproc29.exe",
                    "severity": "HIGH",
                    "rule": "R4",
                    "evidence": {
                        "reason": "Synthetic test finding"
                    },
                }
            ],
        }

        (
            detection_dir / "detection_report.json"
        ).write_text(
            json.dumps(detection),
            encoding="utf-8",
        )

        environment = os.environ.copy()

        result = subprocess.run(
            [
                sys.executable,
                str(PROJECT_ROOT / "final_report.py"),
                "--dataset",
                "synthetic",
            ],
            cwd=self.root,
            env=environment,
            text=True,
            capture_output=True,
        )

        self.assertEqual(
            result.returncode,
            0,
            msg=result.stderr,
        )

        report_path = (
            self.root
            / "reports"
            / "final"
            / "synthetic_integrated_report.json"
        )

        self.assertTrue(report_path.is_file())

        report = json.loads(
            report_path.read_text()
        )

        summary = report["summary"]

        self.assertEqual(
            summary["processes_scored"],
            30,
        )

        self.assertEqual(
            summary["heuristic_matched_processes"],
            1,
        )

        self.assertEqual(
            summary["unmatched_heuristic_findings"],
            0,
        )

        self.assertEqual(
            len(report["all_processes"]),
            30,
        )

    def test_06_feature_extraction_from_synthetic_artifacts(self):
        """
        Validate the feature extractor with a minimal
        set of Volatility-style CSV artifacts.
        """

        dataset_dir = (
            self.root / "results" / "mini"
        )

        dataset_dir.mkdir(
            parents=True,
            exist_ok=True,
        )

        ps_columns = [
            "TreeDepth", "PID", "PPID", "ImageFileName",
            "Offset(V)", "Threads", "Handles",
            "SessionId", "Wow64", "CreateTime",
            "ExitTime", "File output",
        ]

        ps_rows = [
            {
                "TreeDepth": 0,
                "PID": 4,
                "PPID": 0,
                "ImageFileName": "System",
                "Offset(V)": "0x1000",
                "Threads": 25,
                "Handles": "-",
                "SessionId": "N/A",
                "Wow64": "False",
                "CreateTime": "2023-05-21 10:00:00 UTC",
                "ExitTime": "N/A",
                "File output": "Disabled",
            },
            {
                "TreeDepth": 1,
                "PID": 5480,
                "PPID": 4,
                "ImageFileName": "oneetx.exe",
                "Offset(V)": "0x2000",
                "Threads": 5,
                "Handles": "-",
                "SessionId": 1,
                "Wow64": "True",
                "CreateTime": "2023-05-21 10:01:00 UTC",
                "ExitTime": "N/A",
                "File output": "Disabled",
            },
        ]

        write_csv(
            dataset_dir / "pslist.csv",
            ps_rows,
            ps_columns,
        )

        write_csv(
            dataset_dir / "psscan.csv",
            ps_rows,
            ps_columns,
        )

        tree_columns = [
            "TreeDepth", "PID", "PPID", "ImageFileName",
            "Offset(V)", "Threads", "Handles",
            "SessionId", "Wow64", "CreateTime",
            "ExitTime", "Audit", "Cmd", "Path",
        ]

        tree_rows = []

        for row in ps_rows:
            entry = {
                key: row.get(key, "-")
                for key in tree_columns
            }

            entry["Audit"] = (
                r"C:\Windows\System32\System"
                if row["PID"] == 4
                else r"C:\Users\Test\AppData\Local\Temp\oneetx.exe"
            )

            entry["Cmd"] = "-"
            entry["Path"] = "-"
            tree_rows.append(entry)

        write_csv(
            dataset_dir / "pstree.csv",
            tree_rows,
            tree_columns,
        )

        write_csv(
            dataset_dir / "cmdline.csv",
            [
                {
                    "TreeDepth": 0,
                    "PID": 4,
                    "Process": "System",
                    "Args": "-",
                },
                {
                    "TreeDepth": 1,
                    "PID": 5480,
                    "Process": "oneetx.exe",
                    "Args": "-",
                },
            ],
            ["TreeDepth", "PID", "Process", "Args"],
        )

        network_columns = [
            "TreeDepth", "Offset", "Proto",
            "LocalAddr", "LocalPort",
            "ForeignAddr", "ForeignPort",
            "State", "PID", "Owner", "Created",
        ]

        write_csv(
            dataset_dir / "netscan.csv",
            [],
            network_columns,
        )

        self.run_module(
            "ml.feature_extraction",
            "--dataset",
            "mini",
        )

        extracted_path = (
            self.features_dir
            / "mini_process_features.csv"
        )

        self.assertTrue(extracted_path.is_file())

        extracted = read_csv(extracted_path)

        self.assertEqual(len(extracted), 2)

        for feature in ML_FEATURE_COLUMNS:
            self.assertIn(feature, extracted[0])

        candidates = [
            row for row in extracted
            if int(row["pid"]) == 5480
        ]

        self.assertEqual(len(candidates), 1)

        self.assertEqual(
            int(candidates[0]["handles_missing"]),
            1,
        )

        self.assertEqual(
            int(candidates[0]["command_missing"]),
            1,
        )


if __name__ == "__main__":
    unittest.main()

