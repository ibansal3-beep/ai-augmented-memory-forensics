import unittest

import numpy as np
import pandas as pd

from sklearn.model_selection import StratifiedGroupKFold

from ml_v2.prepare_dataset import identify_group
from ml_v2.train_models import numeric_features
from ml_v2.optimize_threshold import threshold_metrics


class TestMLV2(unittest.TestCase):

    def test_numeric_group_identification(self):

        group, kind = identify_group("1484_1.csv")

        self.assertEqual(group, "numeric:1484")
        self.assertEqual(kind, "numeric")

    def test_related_snapshot_grouping(self):

        first, _ = identify_group("1484_1.csv")
        second, _ = identify_group("1484_5.csv")

        self.assertEqual(first, second)

    def test_hash_group_identification(self):

        identifier = "a" * 64

        group, kind = identify_group(
            identifier + "_timeout.csv"
        )

        self.assertEqual(
            group, "hash:" + identifier
        )

        self.assertEqual(kind, "hash")

    def test_unresolved_group(self):

        group, kind = identify_group(
            "unknown_sample.csv"
        )

        self.assertIsNone(group)
        self.assertEqual(kind, "unresolved")

    def test_metadata_excluded(self):

        df = pd.DataFrame({
            "feature_a": [1, 2],
            "binary_label": [0, 1],
            "source_file": ["a.csv", "b.csv"],
            "candidate_group": ["A", "B"]
        })

        result = numeric_features(
            df, ["feature_a"]
        )

        self.assertEqual(
            list(result.columns),
            ["feature_a"]
        )

    def test_infinite_values_handled(self):

        df = pd.DataFrame({
            "feature_a": [1, np.inf, -np.inf]
        })

        result = numeric_features(
            df, ["feature_a"]
        )

        self.assertEqual(
            result["feature_a"].isna().sum(), 2
        )

    def test_nonnumeric_values_handled(self):

        df = pd.DataFrame({
            "feature_a": ["10", "invalid"]
        })

        result = numeric_features(
            df, ["feature_a"]
        )

        self.assertEqual(result.iloc[0, 0], 10)
        self.assertTrue(
            pd.isna(result.iloc[1, 0])
        )

    def test_missing_feature_rejected(self):

        df = pd.DataFrame({
            "feature_a": [1, 2]
        })

        with self.assertRaises(KeyError):
            numeric_features(
                df, ["missing_feature"]
            )

    def test_perfect_predictions(self):

        y = np.array([0, 0, 1, 1])
        scores = np.array([0.1, 0.2, 0.8, 0.9])

        result = threshold_metrics(
            y, scores, 0.5
        )

        self.assertEqual(result["accuracy"], 1.0)
        self.assertEqual(
            result["balanced_accuracy"], 1.0
        )

        self.assertEqual(result["roc_auc"], 1.0)

    def test_majority_class_baseline(self):

        y = np.array([0, 0, 1, 1, 1, 1])
        scores = np.ones(len(y))

        result = threshold_metrics(
            y, scores, 0.5
        )

        self.assertEqual(
            result["balanced_accuracy"], 0.5
        )

        self.assertEqual(result["specificity"], 0.0)

    def test_threshold_boundary(self):

        y = np.array([0, 1])
        scores = np.array([0.49, 0.5])

        result = threshold_metrics(
            y, scores, 0.5
        )

        self.assertEqual(
            result["confusion_matrix"]["TP"], 1
        )

        self.assertEqual(
            result["confusion_matrix"]["TN"], 1
        )

    def test_confusion_matrix_accounting(self):

        y = np.array([0, 0, 1, 1])
        scores = np.array([0.1, 0.9, 0.2, 0.8])

        result = threshold_metrics(
            y, scores, 0.5
        )

        self.assertEqual(
            result["confusion_matrix"],
            {"TN": 1, "FP": 1, "FN": 1, "TP": 1}
        )

        self.assertEqual(
            sum(result["confusion_matrix"].values()),
            len(y)
        )

    def test_auc_threshold_independence(self):

        y = np.array([0, 0, 1, 1])
        scores = np.array([0.1, 0.6, 0.4, 0.9])

        first = threshold_metrics(
            y, scores, 0.3
        )

        second = threshold_metrics(
            y, scores, 0.7
        )

        self.assertEqual(
            first["roc_auc"], second["roc_auc"]
        )

        self.assertEqual(
            first["average_precision"],
            second["average_precision"]
        )

    def test_group_isolation(self):

        groups = np.repeat(
            np.arange(10), 4
        )

        y = np.tile([0, 0, 1, 1], 10)
        X = np.arange(40).reshape(-1, 1)

        splitter = StratifiedGroupKFold(
            n_splits=5,
            shuffle=True,
            random_state=42
        )

        seen = []

        for train, test in splitter.split(
            X, y, groups
        ):

            train_groups = set(groups[train])
            test_groups = set(groups[test])

            self.assertFalse(
                train_groups & test_groups
            )

            seen.extend(test.tolist())

        self.assertEqual(
            sorted(seen), list(range(40))
        )

    def test_reproducible_group_split(self):

        groups = np.repeat(
            np.arange(10), 4
        )

        y = np.tile([0, 0, 1, 1], 10)
        X = np.arange(40).reshape(-1, 1)

        def generate():

            splitter = StratifiedGroupKFold(
                n_splits=5,
                shuffle=True,
                random_state=42
            )

            return [
                test.tolist()
                for _, test in splitter.split(
                    X, y, groups
                )
            ]

        self.assertEqual(generate(), generate())


if __name__ == "__main__":
    unittest.main()
