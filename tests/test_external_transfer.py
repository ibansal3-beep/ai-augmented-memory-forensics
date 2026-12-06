import hashlib
import json
import unittest
from pathlib import Path

import numpy as np
import pandas as pd

from ml_v2.optimize_threshold import threshold_metrics


class TestExternalTransfer(unittest.TestCase):

    @classmethod
    def setUpClass(cls):

        cls.base = Path("reports/ml_v2")

        cls.output = (
            cls.base / "external_validation/transfer_model"
        )

        required = [
            cls.output / "transfer_training_results.json",
            cls.output / "external_evaluation_results.json",
            cls.output / "external_predictions.csv",
            cls.output / "transfer_random_forest.joblib",
            cls.base / "models/random_forest.joblib",
            Path("datasets/CIC-MalMem-2022/mirror/MalMem2022.csv")
        ]

        missing = [str(p) for p in required if not p.is_file()]

        if missing:
            raise unittest.SkipTest(
                "Local external transfer artifacts unavailable: "
                + ", ".join(missing)
            )

        cls.training = json.loads(
            (cls.output / "transfer_training_results.json")
            .read_text()
        )

        cls.report = json.loads(
            (cls.output / "external_evaluation_results.json")
            .read_text()
        )

        cls.predictions = pd.read_csv(
            cls.output / "external_predictions.csv",
            float_precision="round_trip"
        )

    @staticmethod
    def sha256(path):

        return hashlib.sha256(
            Path(path).read_bytes()
        ).hexdigest()

    def test_external_dataset_integrity(self):

        path = Path(
            "datasets/CIC-MalMem-2022/mirror/MalMem2022.csv"
        )

        self.assertEqual(
            self.sha256(path),
            self.training["expected_external_sha256"]
        )

    def test_transfer_model_integrity(self):

        self.assertEqual(
            self.sha256(
                self.output / "transfer_random_forest.joblib"
            ),
            self.training["model_sha256"]
        )

    def test_original_model_preserved(self):

        self.assertEqual(
            self.sha256(
                self.base / "models/random_forest.joblib"
            ),
            self.training["original_model_sha256"]
        )

    def test_frozen_feature_mapping(self):

        expected = {
            "dlllist.avg_dllPerProc":
                "dlllist.avg_dlls_per_proc",

            "malfind.ninjections":
                "malfind.ninjections",

            "malfind.avgInjec_per_proc":
                "malfind.uniqueInjections"
        }

        self.assertEqual(
            self.training["external_feature_mapping"],
            expected
        )

        self.assertEqual(
            self.report["feature_mapping"],
            expected
        )

        self.assertEqual(
            self.report["features"],
            list(expected)
        )

    def test_frozen_threshold(self):

        self.assertEqual(
            self.training["selected_threshold"],
            self.report["selected_threshold"]
        )

        scores = self.predictions[
            "model_score"
        ].to_numpy()

        expected = (
            scores >= self.report["selected_threshold"]
        ).astype(int)

        np.testing.assert_array_equal(
            expected,
            self.predictions["predicted_label"].to_numpy()
        )

    def test_external_record_accounting(self):

        self.assertEqual(len(self.predictions), 58596)

        self.assertEqual(
            self.predictions["source_row"].nunique(),
            58596
        )

        np.testing.assert_array_equal(
            self.predictions["source_row"].to_numpy(),
            np.arange(1, 58597)
        )

    def test_external_class_distribution(self):

        self.assertEqual(
            self.predictions[
                "binary_label"
            ].value_counts().to_dict(),

            {0: 29298, 1: 29298}
        )

    def test_valid_model_scores(self):

        scores = self.predictions["model_score"]

        self.assertTrue(
            np.isfinite(scores).all()
        )

        self.assertTrue(
            scores.between(0, 1).all()
        )

    def test_reported_metrics_reproducible(self):

        actual = threshold_metrics(
            self.predictions["binary_label"].to_numpy(),
            self.predictions["model_score"].to_numpy(),
            self.report["selected_threshold"]
        )

        expected = self.report["external_performance"]

        self.assertEqual(
            actual["confusion_matrix"],
            expected["confusion_matrix"]
        )

        for metric in [
            "accuracy",
            "balanced_accuracy",
            "precision",
            "recall",
            "specificity",
            "f1",
            "roc_auc",
            "average_precision"
        ]:

            with self.subTest(metric=metric):

                self.assertAlmostEqual(
                    actual[metric],
                    expected[metric],
                    places=10
                )

    def test_record_level_provenance(self):

        hashes = set(
            self.predictions["source_sha256"]
        )

        self.assertEqual(
            hashes,
            {self.training["expected_external_sha256"]}
        )

        expected_correct = (
            self.predictions["binary_label"]
            == self.predictions["predicted_label"]
        )

        np.testing.assert_array_equal(
            expected_correct.to_numpy(),
            self.predictions["correct"].to_numpy()
        )

        self.assertEqual(
            int(expected_correct.sum()),
            27410
        )


if __name__ == "__main__":
    unittest.main()
