import json
import tempfile
import unittest
from pathlib import Path

import pandas as pd

from hybrid_forensics.process_features import (
    FEATURE_COLUMNS
)

from hybrid_forensics.feature_quality import (
    audit_features
)


class TestHybridFeatureQuality(unittest.TestCase):

    def setUp(self):

        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)

        self.features = root / "features.csv"
        self.metadata = root / "metadata.json"

        rows = []

        for i in range(1, 5):

            row = {
                "pid": i,
                "process_name": "example.exe",
                "process_offset": hex(i * 4096)
            }

            row.update({
                feature: i
                for feature in FEATURE_COLUMNS
            })

            row.update({
                "wow64": 0,
                "command_missing": 0,
                "path_missing": 0,
                "private_vad_ratio": 0.2,
                "executable_vad_ratio": 0.4,
                "observed_handle_count": i * 10,
                "process_handle_count": i,
                "thread_handle_count": i
            })

            rows.append(row)

        self.frame = pd.DataFrame(rows)

    def tearDown(self):
        self.temp.cleanup()

    def write_inputs(self):

        self.frame.to_csv(
            self.features,
            index=False
        )

        metadata = {
            "feature_columns": FEATURE_COLUMNS,
            "process_count": len(self.frame),
            "source_integrity_verified": True,
            "missing_values": {
                column: int(
                    self.frame[column].isna().sum()
                )
                for column in FEATURE_COLUMNS
            }
        }

        self.metadata.write_text(
            json.dumps(metadata)
        )

    def run_audit(self):

        self.write_inputs()

        return audit_features(
            self.features,
            self.metadata
        )

    def test_valid_features(self):

        result = self.run_audit()

        self.assertTrue(
            result["quality_checks_passed"]
        )

    def test_process_accounting(self):

        result = self.run_audit()

        self.assertEqual(
            result["process_count"], 4
        )

    def test_duplicate_pid_rejected(self):

        self.frame.loc[1, "pid"] = 1

        with self.assertRaises(ValueError):
            self.run_audit()

    def test_negative_count_rejected(self):

        self.frame.loc[0, "threads"] = -1

        with self.assertRaises(ValueError):
            self.run_audit()

    def test_invalid_binary_rejected(self):

        self.frame.loc[0, "wow64"] = 2

        with self.assertRaises(ValueError):
            self.run_audit()

    def test_invalid_ratio_rejected(self):

        self.frame.loc[0, "private_vad_ratio"] = 1.5

        with self.assertRaises(ValueError):
            self.run_audit()

    def test_invalid_handle_total_rejected(self):

        self.frame.loc[0, "process_handle_count"] = 100

        with self.assertRaises(ValueError):
            self.run_audit()

    def test_inconsistent_missingness_rejected(self):

        self.frame.loc[0, "command_missing"] = 1

        with self.assertRaises(ValueError):
            self.run_audit()

    def test_identical_features_detected(self):

        result = self.run_audit()

        self.assertIn(
            ["command_missing", "path_missing"],
            result["identical_feature_pairs"]
        )

    def test_constant_features_detected(self):

        result = self.run_audit()

        self.assertIn(
            "wow64",
            result["constant_features"]
        )

    def test_missing_values_preserved(self):

        self.frame.loc[0, "command_length"] = None
        self.frame.loc[0, "command_missing"] = 1

        result = self.run_audit()

        self.assertEqual(
            result["missing_feature_cells"], 1
        )

    def test_no_model_training(self):

        result = self.run_audit()

        self.assertFalse(result["model_trained"])
        self.assertFalse(
            result["feature_selection_performed"]
        )

    def test_pairwise_constant_subset(self):

        import warnings

        self.frame["wow64"] = [1, 0, 0, 0]

        self.frame.loc[0, "command_length"] = None
        self.frame.loc[0, "command_missing"] = 1

        with warnings.catch_warnings():

            warnings.filterwarnings(
                "error",
                message="An input array is constant.*"
            )

            result = self.run_audit()

        self.assertTrue(
            result["quality_checks_passed"]
        )


if __name__ == "__main__":
    unittest.main()
