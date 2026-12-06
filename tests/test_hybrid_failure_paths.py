"""Negative-path validation using temporary artifact copies."""

import csv
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from hybrid_forensics.process_features import (
    extract_features
)

from hybrid_forensics.train_anomaly_model import (
    train_model
)

from hybrid_forensics.anomaly_inference import (
    infer_anomalies
)

from hybrid_forensics.hybrid_priority import (
    build_hybrid
)


ROOT = Path("reports/hybrid_v1")

MEMORY_ROOT = Path(
    "reports/memory/training_benign"
)


class TestHybridFailurePaths(unittest.TestCase):

    @classmethod
    def setUpClass(cls):

        required = [
            MEMORY_ROOT / "artifact_integrity_manifest.csv",
            ROOT / "frozen_model/isolation_forest.joblib",
            ROOT / "training_benign_process_features.csv",
            ROOT / "training_benign_feature_metadata.json",
            ROOT / "training_benign_feature_quality.json",
            ROOT / "benign_process_features.csv",
            ROOT / "benign_feature_metadata.json",
            ROOT / "benign_feature_quality_v2.json",
            ROOT / "ml_only/benign/anomaly_scores.csv"
        ]

        if not all(p.is_file() for p in required):

            raise unittest.SkipTest(
                "Experimental artifacts unavailable"
            )

    def setUp(self):

        self.temp = tempfile.TemporaryDirectory()

        self.root = Path(self.temp.name)

    def tearDown(self):

        self.temp.cleanup()

    def copy_memory(self):

        destination = self.root / "memory"

        shutil.copytree(
            MEMORY_ROOT,
            destination
        )

        return destination

    def copy_training(self):

        paths = []

        for name in [
            "training_benign_process_features.csv",
            "training_benign_feature_metadata.json",
            "training_benign_feature_quality.json"
        ]:

            destination = self.root / name

            shutil.copy2(
                ROOT / name,
                destination
            )

            paths.append(destination)

        return paths

    def copy_inference(self):

        destination = self.root / "model"

        shutil.copytree(
            ROOT / "frozen_model",
            destination
        )

        paths = []

        for name in [
            "benign_process_features.csv",
            "benign_feature_metadata.json",
            "benign_feature_quality_v2.json"
        ]:

            target = self.root / name

            shutil.copy2(ROOT / name, target)

            paths.append(target)

        return paths, destination

    def copy_hybrid(self):

        destination = self.root / "hybrid"

        destination.mkdir()

        for name in [
            "benign_rules_baseline.json",
            "benign_process_features.csv"
        ]:

            shutil.copy2(
                ROOT / name,
                destination / name
            )

        shutil.copytree(
            ROOT / "frozen_model",
            destination / "frozen_model"
        )

        shutil.copytree(
            ROOT / "ml_only/benign",
            destination / "ml_only/benign"
        )

        return destination

    @staticmethod
    def update_json(path, updates):

        content = json.loads(path.read_text())

        content.update(updates)

        path.write_text(json.dumps(content))

    def test_feature_artifact_tampering(self):

        memory = self.copy_memory()

        with (memory / "pslist.csv").open("a") as f:
            f.write("\nALTERED\n")

        with self.assertRaises(ValueError):
            extract_features(memory)

    def test_duplicate_manifest_entry(self):

        memory = self.copy_memory()

        manifest = (
            memory / "artifact_integrity_manifest.csv"
        )

        with manifest.open() as f:

            reader = csv.DictReader(f)

            fields = reader.fieldnames
            rows = list(reader)

        rows.append(rows[0].copy())

        with manifest.open("w", newline="") as f:

            writer = csv.DictWriter(
                f,
                fieldnames=fields
            )

            writer.writeheader()
            writer.writerows(rows)

        with self.assertRaisesRegex(
            ValueError,
            "Duplicate manifest entry"
        ):

            extract_features(memory)

    def test_invalid_manifest_filename(self):

        memory = self.copy_memory()

        manifest = (
            memory / "artifact_integrity_manifest.csv"
        )

        with manifest.open() as f:

            reader = csv.DictReader(f)

            fields = reader.fieldnames
            rows = list(reader)

        rows[0]["filename"] = "../invalid.csv"

        with manifest.open("w", newline="") as f:

            writer = csv.DictWriter(
                f,
                fieldnames=fields
            )

            writer.writeheader()
            writer.writerows(rows)

        with self.assertRaisesRegex(
            ValueError,
            "Invalid filename"
        ):

            extract_features(memory)

    def test_training_output_overwrite_rejected(self):

        paths = self.copy_training()

        output = self.root / "output"

        output.mkdir()

        with self.assertRaises(FileExistsError):

            train_model(*paths, output)

    def test_incorrect_training_source(self):

        paths = self.copy_training()

        self.update_json(
            paths[1],
            {"source_directory": "incorrect_source"}
        )

        with self.assertRaisesRegex(
            ValueError,
            "Unexpected training source"
        ):

            train_model(
                *paths,
                self.root / "output"
            )

    def test_incorrect_training_population(self):

        paths = self.copy_training()

        self.update_json(
            paths[1],
            {"process_count": 138}
        )

        with self.assertRaisesRegex(
            ValueError,
            "Unexpected training population"
        ):

            train_model(
                *paths,
                self.root / "output"
            )

    def test_training_quality_mismatch(self):

        paths = self.copy_training()

        self.update_json(
            paths[2],
            {"quality_checks_passed": False}
        )

        with self.assertRaisesRegex(
            ValueError,
            "Training quality report mismatch"
        ):

            train_model(
                *paths,
                self.root / "output"
            )

    def test_invalid_inference_dataset(self):

        paths, model = self.copy_inference()

        with self.assertRaisesRegex(
            ValueError,
            "Unexpected evaluation dataset"
        ):

            infer_anomalies(
                "invalid",
                *paths,
                model,
                self.root / "output"
            )

    def test_inference_output_overwrite(self):

        paths, model = self.copy_inference()

        output = self.root / "output"

        output.mkdir()

        with self.assertRaises(FileExistsError):

            infer_anomalies(
                "benign",
                *paths,
                model,
                output
            )

    def test_altered_model_rejected_before_loading(self):

        paths, model = self.copy_inference()

        with (
            model / "isolation_forest.joblib"
        ).open("ab") as f:

            f.write(b"ALTERED")

        with patch(
            "hybrid_forensics.anomaly_inference.joblib.load"
        ) as loader:

            with self.assertRaisesRegex(
                ValueError,
                "Frozen model hash mismatch"
            ):

                infer_anomalies(
                    "benign",
                    *paths,
                    model,
                    self.root / "output"
                )

            loader.assert_not_called()

    def test_changed_inference_threshold(self):

        paths, model = self.copy_inference()

        self.update_json(
            model / "training_metadata.json",
            {"anomaly_threshold": 0.9}
        )

        with self.assertRaisesRegex(
            ValueError,
            "Frozen threshold mismatch"
        ):

            infer_anomalies(
                "benign",
                *paths,
                model,
                self.root / "output"
            )

    def test_unfrozen_model_rejected(self):

        paths, model = self.copy_inference()

        self.update_json(
            model / "training_metadata.json",
            {"model_frozen": False}
        )

        with self.assertRaisesRegex(
            ValueError,
            "Model is not frozen"
        ):

            infer_anomalies(
                "benign",
                *paths,
                model,
                self.root / "output"
            )

    def test_incorrect_evaluation_source(self):

        paths, model = self.copy_inference()

        self.update_json(
            paths[1],
            {"source_directory": "incorrect_source"}
        )

        with self.assertRaisesRegex(
            ValueError,
            "Unexpected evaluation source"
        ):

            infer_anomalies(
                "benign",
                *paths,
                model,
                self.root / "output"
            )

    def test_evaluation_quality_mismatch(self):

        paths, model = self.copy_inference()

        self.update_json(
            paths[2],
            {"quality_checks_passed": False}
        )

        with self.assertRaisesRegex(
            ValueError,
            "Evaluation quality report mismatch"
        ):

            infer_anomalies(
                "benign",
                *paths,
                model,
                self.root / "output"
            )

    def test_invalid_hybrid_dataset(self):

        with self.assertRaisesRegex(
            ValueError,
            "Unexpected dataset"
        ):

            build_hybrid("invalid", self.root)

    def test_altered_hybrid_scores(self):

        root = self.copy_hybrid()

        scores = (
            root / "ml_only/benign/anomaly_scores.csv"
        )

        with scores.open("a") as f:

            f.write("\nALTERED\n")

        with self.assertRaisesRegex(
            ValueError,
            "ML score hash mismatch"
        ):

            build_hybrid("benign", root)

    def test_hybrid_threshold_change(self):

        root = self.copy_hybrid()

        self.update_json(
            root / "ml_only/benign/inference_summary.json",
            {"anomaly_threshold": 0.9}
        )

        with self.assertRaisesRegex(
            ValueError,
            "Threshold changed"
        ):

            build_hybrid("benign", root)

    def test_hybrid_retraining_rejected(self):

        root = self.copy_hybrid()

        self.update_json(
            root / "ml_only/benign/inference_summary.json",
            {"model_retrained": True}
        )

        with self.assertRaisesRegex(
            ValueError,
            "Unexpected retraining"
        ):

            build_hybrid("benign", root)

    def test_hybrid_wrong_dataset(self):

        root = self.copy_hybrid()

        self.update_json(
            root / "ml_only/benign/inference_summary.json",
            {"dataset": "trojan"}
        )

        with self.assertRaisesRegex(
            ValueError,
            "Dataset mismatch"
        ):

            build_hybrid("benign", root)

    def test_hybrid_feature_tampering(self):

        root = self.copy_hybrid()

        with (
            root / "benign_process_features.csv"
        ).open("a") as f:

            f.write("\nALTERED\n")

        with self.assertRaisesRegex(
            ValueError,
            "Feature provenance mismatch"
        ):

            build_hybrid("benign", root)


if __name__ == "__main__":
    unittest.main()
