import json
import unittest
from pathlib import Path

import numpy as np
import pandas as pd

from forensic_correlation.temporal_alignment import (
    sha256_file
)

from hybrid_forensics.hybrid_priority import (
    build_hybrid
)

from hybrid_forensics.anomaly_inference import (
    FROZEN_MODEL_SHA256,
    FROZEN_THRESHOLD
)


ROOT = Path("reports/hybrid_v1")


class TestHybridExperiment(unittest.TestCase):

    @classmethod
    def setUpClass(cls):

        required = [
            ROOT / "frozen_model/training_metadata.json",
            ROOT / "frozen_model/isolation_forest.joblib",
            ROOT / "hybrid/benign_hybrid.json",
            ROOT / "hybrid/trojan_hybrid.json",
            ROOT / (
                "comparative_evaluation/"
                "comparative_evaluation.json"
            )
        ]

        if not all(p.is_file() for p in required):
            raise unittest.SkipTest(
                "Local experimental artifacts unavailable"
            )

        cls.training = json.loads(
            required[0].read_text()
        )

        cls.reports = {
            dataset: json.loads(
                (
                    ROOT / "hybrid"
                    / f"{dataset}_hybrid.json"
                ).read_text()
            )
            for dataset in ["benign", "trojan"]
        }

        cls.summary = json.loads(
            required[-1].read_text()
        )

        cls.records = [
            row
            for report in cls.reports.values()
            for row in report["processes"]
        ]

    def test_frozen_model_hash(self):

        self.assertEqual(
            sha256_file(
                ROOT / "frozen_model"
                / "isolation_forest.joblib"
            ),
            FROZEN_MODEL_SHA256
        )

    def test_training_population(self):

        self.assertEqual(
            self.training["training_processes"],
            139
        )

    def test_selected_features(self):

        self.assertEqual(
            self.training["selected_feature_count"],
            14
        )

    def test_frozen_threshold(self):

        self.assertEqual(
            self.training["anomaly_threshold"],
            FROZEN_THRESHOLD
        )

    def test_evaluation_not_used_for_fitting(self):

        self.assertFalse(
            self.training[
                "evaluation_data_used_for_fitting"
            ]
        )

    def test_evaluation_not_used_for_threshold(self):

        self.assertFalse(
            self.training[
                "evaluation_data_used_for_threshold"
            ]
        )

    def test_evaluation_population(self):

        self.assertEqual(len(self.records), 271)

    def test_unique_capture_process_identity(self):

        identities = {
            (row["dataset"], row["pid"])
            for row in self.records
        }

        self.assertEqual(len(identities), 271)

    def test_rule_alert_count(self):

        self.assertEqual(
            sum(r["rule_flag"] for r in self.records),
            5
        )

    def test_ml_alert_count(self):

        self.assertEqual(
            sum(r["anomaly_flag"] for r in self.records),
            13
        )

    def test_hybrid_alert_count(self):

        self.assertEqual(
            sum(r["hybrid_flag"] for r in self.records),
            15
        )

    def test_rule_alert_preservation(self):

        for row in self.records:

            if row["rule_flag"]:
                self.assertTrue(row["hybrid_flag"])

    def test_ml_alert_preservation(self):

        for row in self.records:

            if row["anomaly_flag"]:
                self.assertTrue(row["hybrid_flag"])

    def test_threshold_consistency(self):

        for row in self.records:

            self.assertEqual(
                row["anomaly_flag"],
                row["anomaly_score"] >= FROZEN_THRESHOLD
            )

    def test_finite_scores(self):

        self.assertTrue(
            np.isfinite([
                row["anomaly_score"]
                for row in self.records
            ]).all()
        )

    def test_no_unsupported_malware_confirmation(self):

        for row in self.records:

            self.assertFalse(
                row["malware_confirmed"]
            )

            self.assertIsNone(
                row["ground_truth_label"]
            )

    def test_evidence_coverage_preserved(self):

        for row in self.records:

            if not row["hybrid_flag"]:

                expected = (
                    "P5"
                    if row["log_association_eligible"]
                    else "P4"
                )

                self.assertEqual(
                    row["priority"],
                    expected
                )

    def test_comparative_accounting(self):

        counts = self.summary["counts"]

        self.assertEqual(
            counts["rules_exclusive"]
            + counts["ml_exclusive"]
            + counts["both"]
            + counts["neither"],
            271
        )

    def test_benign_reproduction(self):

        self.assertEqual(
            build_hybrid("benign", ROOT),
            self.reports["benign"]
        )

    def test_trojan_reproduction(self):

        self.assertEqual(
            build_hybrid("trojan", ROOT),
            self.reports["trojan"]
        )


if __name__ == "__main__":
    unittest.main()
