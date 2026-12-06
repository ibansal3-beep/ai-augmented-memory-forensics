"""Frozen process-level anomaly inference."""

import argparse
import json
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import sklearn

from hybrid_forensics.feature_quality import audit_features

from forensic_correlation.temporal_alignment import (
    sha256_file
)


FROZEN_MODEL_SHA256 = (
    "4ddbb9750efeb73e92d4181de088d3989"
    "c74bd238cb4e47ace158d9679a5c380"
)

FROZEN_THRESHOLD = 0.5549813452100737

EXPECTED_POPULATIONS = {
    "benign": 138,
    "trojan": 133
}


def infer_anomalies(
    dataset,
    feature_file,
    metadata_file,
    quality_file,
    model_dir,
    output_dir
):

    feature_file = Path(feature_file)
    metadata_file = Path(metadata_file)
    quality_file = Path(quality_file)

    model_dir = Path(model_dir)
    output_dir = Path(output_dir)

    if dataset not in EXPECTED_POPULATIONS:
        raise ValueError("Unexpected evaluation dataset")

    if output_dir.exists():
        raise FileExistsError(output_dir)

    model_file = (
        model_dir / "isolation_forest.joblib"
    )

    training_metadata_file = (
        model_dir / "training_metadata.json"
    )

    inputs = {
        "features": feature_file,
        "feature_metadata": metadata_file,
        "quality_report": quality_file,
        "frozen_model": model_file,
        "training_metadata": training_metadata_file
    }

    hashes = {
        name: sha256_file(path)
        for name, path in inputs.items()
    }

    if hashes["frozen_model"] != FROZEN_MODEL_SHA256:
        raise ValueError("Frozen model hash mismatch")

    training = json.loads(
        training_metadata_file.read_text()
    )

    metadata = json.loads(
        metadata_file.read_text()
    )

    quality = json.loads(
        quality_file.read_text()
    )

    if training["model_sha256"] != FROZEN_MODEL_SHA256:
        raise ValueError("Training model fingerprint mismatch")

    if not training["model_frozen"]:
        raise ValueError("Model is not frozen")

    if training["anomaly_threshold"] != FROZEN_THRESHOLD:
        raise ValueError("Frozen threshold mismatch")

    if training["sklearn_version"] != sklearn.__version__:
        raise ValueError("Scikit-learn version mismatch")

    if metadata["source_directory"] != (
        f"reports/memory/{dataset}"
    ):
        raise ValueError("Unexpected evaluation source")

    if hashes["features"] == (
        training["training_input_sha256"]["features"]
    ):
        raise ValueError("Training data supplied for evaluation")

    regenerated = audit_features(
        feature_file,
        metadata_file
    )

    if regenerated != quality:
        raise ValueError("Evaluation quality report mismatch")

    if not quality["quality_checks_passed"]:
        raise ValueError("Feature quality checks failed")

    # Load only the locally generated, hash-verified model.
    bundle = joblib.load(model_file)

    selected = bundle["selected_features"]

    if selected != training["selected_features"]:
        raise ValueError("Selected feature mismatch")

    if bundle["anomaly_threshold"] != FROZEN_THRESHOLD:
        raise ValueError("Bundle threshold mismatch")

    if bundle["score_definition"] != "-score_samples":
        raise ValueError("Unexpected score definition")

    if bundle["flag_operator"] != ">=":
        raise ValueError("Unexpected threshold operator")

    if bundle["training_feature_sha256"] != (
        training["training_input_sha256"]["features"]
    ):
        raise ValueError("Training provenance mismatch")

    frame = pd.read_csv(
        feature_file,
        dtype={"process_offset": str}
    )

    expected = EXPECTED_POPULATIONS[dataset]

    if len(frame) != expected:
        raise ValueError("Unexpected process population")

    X = frame[selected].apply(
        pd.to_numeric,
        errors="raise"
    )

    if np.isinf(X.to_numpy()).any():
        raise ValueError("Infinite evaluation feature")

    pipeline = bundle["pipeline"]

    start = time.perf_counter()

    scores = -pipeline.score_samples(X)

    inference_runtime = (
        time.perf_counter() - start
    )

    if not np.isfinite(scores).all():
        raise ValueError("Invalid anomaly scores")

    flags = scores >= FROZEN_THRESHOLD

    result = frame[
        ["pid", "process_name", "process_offset"]
    ].copy()

    result.insert(0, "dataset", dataset)

    result["missing_selected_features"] = (
        X.isna().sum(axis=1)
    )

    result["anomaly_score"] = scores
    result["anomaly_flag"] = flags

    result = result.sort_values(
        ["anomaly_score", "pid"],
        ascending=[False, True]
    ).reset_index(drop=True)

    result["anomaly_rank"] = result.index + 1

    result["ground_truth_label"] = None
    result["malware_confirmed"] = False

    for name, path in inputs.items():

        if sha256_file(path) != hashes[name]:
            raise RuntimeError(
                f"Inference input changed: {name}"
            )

    output_dir.mkdir(
        parents=True,
        exist_ok=False
    )

    scores_file = (
        output_dir / "anomaly_scores.csv"
    )

    report_file = (
        output_dir / "inference_summary.json"
    )

    result.to_csv(
        scores_file,
        index=False,
        mode="x"
    )

    summary = {
        "method": "frozen_ml_only",
        "dataset": dataset,
        "evaluation_unit": "process_within_capture",
        "total_processes": len(result),
        "selected_feature_count": len(selected),
        "selected_features": selected,
        "anomaly_threshold": FROZEN_THRESHOLD,
        "score_definition": "-score_samples",
        "flag_operator": ">=",
        "flagged_processes": int(flags.sum()),
        "flagged_process_percent": float(
            100 * flags.mean()
        ),
        "anomaly_score_min": float(scores.min()),
        "anomaly_score_max": float(scores.max()),
        "anomaly_score_mean": float(scores.mean()),
        "anomaly_score_median": float(
            np.median(scores)
        ),
        "missing_selected_feature_cells": int(
            X.isna().sum().sum()
        ),
        "inference_runtime_seconds":
            inference_runtime,
        "input_sha256": hashes,
        "output_scores_sha256":
            sha256_file(scores_file),
        "model_retrained": False,
        "threshold_changed": False,
        "training_data_used_for_evaluation": False,
        "input_files_unchanged": True,
        "statistical_independence_verified": False,
        "independent_ground_truth_verified": False,
        "classification_accuracy_calculated": False
    }

    with report_file.open("x") as f:
        json.dump(summary, f, indent=2)

    return summary, result


def main():

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--dataset",
        required=True,
        choices=["benign", "trojan"]
    )

    parser.add_argument("--features", required=True)
    parser.add_argument("--metadata", required=True)
    parser.add_argument("--quality", required=True)
    parser.add_argument("--model-dir", required=True)
    parser.add_argument("--output-dir", required=True)

    args = parser.parse_args()

    summary, scores = infer_anomalies(
        args.dataset,
        args.features,
        args.metadata,
        args.quality,
        args.model_dir,
        args.output_dir
    )

    print(json.dumps(summary, indent=2))

    print("\n===== TOP 15 EVALUATION ANOMALIES =====")

    print(
        scores.head(15).to_string(index=False)
    )

    print("\n===== FLAGGED PROCESSES =====")

    print(
        scores[scores["anomaly_flag"]]
        .to_string(index=False)
    )

    print("\nFrozen model inference: COMPLETE")
    print("Model retrained: NO")
    print("Threshold changed: NO")


if __name__ == "__main__":
    main()
