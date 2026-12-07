"""Regression tests for uncertainty-aware process inference."""

import importlib.util
import unittest
from pathlib import Path

import numpy as np
import pandas as pd


MODULE = (
    Path(__file__).resolve().parents[1]
    / "evaluation_v2/process_evaluation"
    / "guarded_process_inference/guarded_inference.py"
)

spec = importlib.util.spec_from_file_location(
    "guarded_inference", MODULE
)

module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

guarded_score = module.guarded_score


class RecordingModel:

    def __init__(self):
        self.calls = 0
        self.rows_seen = []

    def score_samples(self, frame):
        self.calls += 1
        self.rows_seen.extend(frame.index.tolist())

        return np.full(len(frame), -0.7)


class TestGuardedProcessInferenceV2(unittest.TestCase):

    def setUp(self):

        self.features = [
            f"feature_{i}" for i in range(14)
        ]

        self.frame = pd.DataFrame(
            1.0,
            index=range(3),
            columns=self.features
        )

        self.model = RecordingModel()

    def assess(self, frame=None, **kwargs):

        options = {
            "minimum": 12,
            "integrity_verified": True
        }

        options.update(kwargs)

        return guarded_score(
            self.frame if frame is None else frame,
            self.model,
            self.features,
            0.6,
            **options
        )

    def test_complete_evidence_scored(self):

        result = self.assess()

        self.assertTrue(result["ml_eligible"].all())
        self.assertEqual(self.model.calls, 1)
        self.assertEqual(len(self.model.rows_seen), 3)

    def test_threshold_boundary_12_features(self):

        self.frame.iloc[0, :2] = np.nan

        result = self.assess()

        self.assertTrue(result.loc[0, "ml_eligible"])
        self.assertEqual(
            result.loc[0, "available_features"], 12
        )

    def test_11_features_abstain(self):

        self.frame.iloc[0, :3] = np.nan

        result = self.assess()

        self.assertFalse(result.loc[0, "ml_eligible"])

        self.assertEqual(
            result.loc[0, "ml_status"],
            "INSUFFICIENT_EVIDENCE"
        )

    def test_abstained_rows_never_reach_model(self):

        self.frame.iloc[0, :3] = np.nan
        self.frame.iloc[2, :6] = np.nan

        self.assess()

        self.assertEqual(self.model.rows_seen, [1])

    def test_complete_evidence_loss_blocks_model(self):

        self.frame.loc[:, :] = np.nan

        result = self.assess()

        self.assertEqual(self.model.calls, 0)
        self.assertFalse(result["ml_eligible"].any())

    def test_abstention_has_no_score(self):

        self.frame.iloc[0, :3] = np.nan

        result = self.assess()

        self.assertTrue(
            pd.isna(result.loc[0, "guarded_anomaly_score"])
        )

    def test_abstention_has_no_boolean_prediction(self):

        self.frame.iloc[0, :3] = np.nan

        result = self.assess()

        self.assertTrue(
            pd.isna(result.loc[0, "guarded_anomaly_flag"])
        )

    def test_unverified_integrity_rejected(self):

        with self.assertRaises(ValueError):
            self.assess(integrity_verified=False)

        self.assertEqual(self.model.calls, 0)

    def test_missing_feature_column_rejected(self):

        modified = self.frame.drop(
            columns=self.features[0]
        )

        with self.assertRaises(ValueError):
            self.assess(modified)

    def test_infinite_feature_rejected(self):

        self.frame.iloc[0, 0] = np.inf

        with self.assertRaises(ValueError):
            self.assess()

    def test_duplicate_columns_rejected(self):

        modified = pd.concat(
            [self.frame, self.frame.iloc[:, :1]],
            axis=1
        )

        with self.assertRaises(ValueError):
            self.assess(modified)

    def test_invalid_minimum_rejected(self):

        for minimum in [0, 15]:

            with self.subTest(minimum=minimum):

                with self.assertRaises(ValueError):
                    self.assess(minimum=minimum)

    def test_nonnumeric_feature_rejected(self):

        modified = self.frame.astype(object)
        modified.iloc[0, 0] = "invalid"

        with self.assertRaises(ValueError):
            self.assess(modified)

    def test_original_input_unchanged(self):

        self.frame.iloc[0, :3] = np.nan

        original = self.frame.copy(deep=True)

        self.assess()

        pd.testing.assert_frame_equal(
            original, self.frame
        )

    def test_process_population_preserved(self):

        self.frame.iloc[0, :3] = np.nan

        result = self.assess()

        self.assertEqual(len(result), len(self.frame))
        self.assertTrue(
            result.index.equals(self.frame.index)
        )

    def test_frozen_threshold_applied(self):

        result = self.assess()

        self.assertTrue(
            result["guarded_anomaly_flag"].all()
        )

        np.testing.assert_allclose(
            result["guarded_anomaly_score"],
            0.7
        )

    def test_nonfinite_model_output_rejected(self):

        class InvalidModel:

            def score_samples(self, frame):
                return np.full(len(frame), np.nan)

        with self.assertRaises(ValueError):

            guarded_score(
                self.frame,
                InvalidModel(),
                self.features,
                0.6,
                minimum=12,
                integrity_verified=True
            )


if __name__ == "__main__":
    unittest.main()
