"""Train and freeze a capture-separated anomaly model."""

import argparse
import json
import platform
import time
from pathlib import Path
from datetime import datetime, timezone

import joblib
import numpy as np
import pandas as pd
import sklearn

from sklearn.ensemble import IsolationForest
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline

from hybrid_forensics.process_features import (
    FEATURE_COLUMNS
)

from hybrid_forensics.feature_quality import (
    audit_features
)

from forensic_correlation.temporal_alignment import (
    sha256_file
)


RANDOM_SEED = 42
N_ESTIMATORS = 200
THRESHOLD_QUANTILE = 0.95

EXCLUDED_FEATURES = {
    "path_missing": (
        "Identical to command_missing in training data"
    ),
    "loader_mapping_count": (
        "Highly redundant with dll_record_count "
        "in training data"
    )
}

SELECTED_FEATURES = [
    feature for feature in FEATURE_COLUMNS
    if feature not in EXCLUDED_FEATURES
]


def train_model(
    feature_file,
    metadata_file,
    quality_file,
    output_dir
):

    feature_file = Path(feature_file)
    metadata_file = Path(metadata_file)
    quality_file = Path(quality_file)
    output_dir = Path(output_dir)

    if output_dir.exists():
        raise FileExistsError(output_dir)

    inputs = {
        "features": feature_file,
        "metadata": metadata_file,
        "quality_report": quality_file
    }

    input_hashes = {
        name: sha256_file(path)
        for name, path in inputs.items()
    }

    with quality_file.open() as f:
        quality = json.load(f)

    with metadata_file.open() as f:
        metadata = json.load(f)

    if metadata["source_directory"] != (
        "reports/memory/training_benign"
    ):
        raise ValueError(
            "Unexpected training source"
        )

    if metadata["process_count"] != 139:
        raise ValueError(
            "Unexpected training population"
        )

    regenerated = audit_features(
        feature_file,
        metadata_file
    )

    if regenerated != quality:
        raise ValueError(
            "Training quality report mismatch"
        )

    if not quality["quality_checks_passed"]:
        raise ValueError(
            "Training quality checks failed"
        )

    if quality["input_sha256"]["feature_csv"] != (
        input_hashes["features"]
    ):
        raise ValueError("Feature hash mismatch")

    if quality["input_sha256"]["metadata_json"] != (
        input_hashes["metadata"]
    ):
        raise ValueError("Metadata hash mismatch")

    frame = pd.read_csv(feature_file)

    X = frame[SELECTED_FEATURES].apply(
        pd.to_numeric,
        errors="raise"
    )

    if len(X) != 139:
        raise ValueError("Unexpected process count")

    if X.isna().all().any():
        raise ValueError(
            "Entirely missing training feature"
        )

    if np.isinf(X.to_numpy()).any():
        raise ValueError(
            "Infinite training feature"
        )

    if not X["command_missing"].equals(
        frame["path_missing"]
    ):
        raise ValueError(
            "Expected missingness redundancy absent"
        )

    paired = frame[
        ["dll_record_count", "loader_mapping_count"]
    ].dropna()

    correlation = paired["dll_record_count"].corr(
        paired["loader_mapping_count"],
        method="spearman"
    )

    if not np.isfinite(correlation) or correlation < 0.99:
        raise ValueError(
            "Expected loader redundancy absent"
        )

    pipeline = Pipeline([
        (
            "imputer",
            SimpleImputer(strategy="median")
        ),
        (
            "model",
            IsolationForest(
                n_estimators=N_ESTIMATORS,
                max_samples="auto",
                contamination="auto",
                random_state=RANDOM_SEED,
                n_jobs=1
            )
        )
    ])

    start = time.perf_counter()

    pipeline.fit(X)

    training_runtime = (
        time.perf_counter() - start
    )

    # Higher score means greater statistical anomaly.
    scores = -pipeline.score_samples(X)

    if not np.isfinite(scores).all():
        raise ValueError(
            "Invalid training anomaly scores"
        )

    threshold = float(
        np.quantile(scores, THRESHOLD_QUANTILE)
    )

    flags = scores >= threshold

    medians = {
        feature: float(value)
        for feature, value in zip(
            SELECTED_FEATURES,
            pipeline.named_steps[
                "imputer"
            ].statistics_
        )
    }

    score_frame = frame[
        ["pid", "process_name", "process_offset"]
    ].copy()

    score_frame["anomaly_score"] = scores
    score_frame["anomaly_flag"] = flags

    score_frame = score_frame.sort_values(
        ["anomaly_score", "pid"],
        ascending=[False, True]
    ).reset_index(drop=True)

    score_frame["anomaly_rank"] = (
        score_frame.index + 1
    )

    for name, path in inputs.items():

        if sha256_file(path) != input_hashes[name]:
            raise RuntimeError(
                f"Training input changed: {name}"
            )

    output_dir.mkdir(
        parents=True,
        exist_ok=False
    )

    model_file = (
        output_dir / "isolation_forest.joblib"
    )

    scores_file = (
        output_dir / "training_anomaly_scores.csv"
    )

    metadata_output = (
        output_dir / "training_metadata.json"
    )

    bundle = {
        "pipeline": pipeline,
        "selected_features": SELECTED_FEATURES,
        "anomaly_threshold": threshold,
        "score_definition": "-score_samples",
        "flag_operator": ">=",
        "training_feature_sha256":
            input_hashes["features"]
    }

    joblib.dump(
        bundle,
        model_file,
        compress=3
    )

    score_frame.to_csv(
        scores_file,
        index=False,
        mode="x"
    )

    loaded = joblib.load(model_file)

    reproduced = -loaded[
        "pipeline"
    ].score_samples(X)

    np.testing.assert_array_equal(
        scores,
        reproduced
    )

    report = {
        "algorithm": "IsolationForest",
        "training_capture": "training_benign",
        "training_processes": len(X),
        "candidate_feature_count":
            len(FEATURE_COLUMNS),
        "selected_feature_count":
            len(SELECTED_FEATURES),
        "selected_features": SELECTED_FEATURES,
        "excluded_features": EXCLUDED_FEATURES,
        "training_input_sha256": input_hashes,
        "training_medians": medians,
        "random_seed": RANDOM_SEED,
        "n_estimators": N_ESTIMATORS,
        "max_samples": "auto",
        "effective_max_samples": int(
            pipeline.named_steps[
                "model"
            ].max_samples_
        ),
        "contamination": "auto",
        "threshold_quantile": THRESHOLD_QUANTILE,
        "anomaly_threshold": threshold,
        "score_definition": "-score_samples",
        "flag_operator": ">=",
        "training_score_min": float(scores.min()),
        "training_score_max": float(scores.max()),
        "training_score_mean": float(scores.mean()),
        "training_flagged_processes": int(flags.sum()),
        "training_flagged_percent":
            float(100 * flags.mean()),
        "training_runtime_seconds":
            training_runtime,
        "model_sha256": sha256_file(model_file),
        "training_scores_sha256":
            sha256_file(scores_file),
        "serialization_reproduction_passed": True,
        "evaluation_data_used_for_fitting": False,
        "evaluation_data_used_for_threshold": False,
        "evaluation_captures_previously_inspected": True,
        "statistical_independence_verified": False,
        "independent_ground_truth_verified": False,
        "classification_accuracy_calculated": False,
        "model_frozen": True,
        "python_version": platform.python_version(),
        "sklearn_version": sklearn.__version__,
        "numpy_version": np.__version__,
        "pandas_version": pd.__version__,
        "joblib_version": joblib.__version__,
        "created_utc": datetime.now(
            timezone.utc
        ).isoformat()
    }

    with metadata_output.open("x") as f:
        json.dump(report, f, indent=2)

    return report, score_frame


def main():

    parser = argparse.ArgumentParser()

    parser.add_argument("--features", required=True)
    parser.add_argument("--metadata", required=True)
    parser.add_argument("--quality", required=True)
    parser.add_argument("--output-dir", required=True)

    args = parser.parse_args()

    report, scores = train_model(
        args.features,
        args.metadata,
        args.quality,
        args.output_dir
    )

    print(json.dumps(report, indent=2))

    print("\n===== TOP 15 TRAINING ANOMALIES =====")

    print(
        scores.head(15).to_string(index=False)
    )

    print("\nModel training: COMPLETE")
    print("Model frozen: YES")
    print("Evaluation inference performed: NO")
    print("Saved:", args.output_dir)


if __name__ == "__main__":
    main()
