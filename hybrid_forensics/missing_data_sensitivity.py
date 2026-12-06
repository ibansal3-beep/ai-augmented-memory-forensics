"""Sensitivity analysis of frozen anomaly scores."""

import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from forensic_correlation.temporal_alignment import (
    sha256_file
)

from hybrid_forensics.anomaly_inference import (
    FROZEN_MODEL_SHA256,
    FROZEN_THRESHOLD
)


ROOT = Path("reports/hybrid_v1")


def main():

    output = ROOT / "missing_data_sensitivity"

    if output.exists():
        raise FileExistsError(output)

    model_file = (
        ROOT / "frozen_model"
        / "isolation_forest.joblib"
    )

    training_file = (
        ROOT / "training_benign_process_features.csv"
    )

    paths = {
        "model": model_file,
        "training_features": training_file
    }

    for dataset in ["benign", "trojan"]:

        paths[f"{dataset}_features"] = (
            ROOT / f"{dataset}_process_features.csv"
        )

        paths[f"{dataset}_scores"] = (
            ROOT / "ml_only" / dataset
            / "anomaly_scores.csv"
        )

    hashes = {
        key: sha256_file(path)
        for key, path in paths.items()
    }

    if hashes["model"] != FROZEN_MODEL_SHA256:
        raise ValueError("Frozen model hash mismatch")

    bundle = joblib.load(model_file)

    if bundle["anomaly_threshold"] != FROZEN_THRESHOLD:
        raise ValueError("Frozen threshold mismatch")

    if hashes["training_features"] != (
        bundle["training_feature_sha256"]
    ):
        raise ValueError("Training feature hash mismatch")

    selected = bundle["selected_features"]

    pipeline = bundle["pipeline"]

    training = pd.read_csv(training_file)[selected]

    q25 = training.quantile(0.25)
    q75 = training.quantile(0.75)

    if q25.isna().any() or q75.isna().any():
        raise ValueError("Unavailable training quantiles")

    summaries = []
    all_records = []

    for dataset in ["benign", "trojan"]:

        frame = pd.read_csv(
            paths[f"{dataset}_features"],
            dtype={"process_offset": str}
        )

        original = pd.read_csv(
            paths[f"{dataset}_scores"],
            dtype={"process_offset": str}
        )

        identifiers = [
            "pid",
            "process_name",
            "process_offset"
        ]

        frame = frame.merge(
            original[
                identifiers
                + ["anomaly_score", "anomaly_flag"]
            ],
            on=identifiers,
            how="outer",
            validate="one_to_one",
            indicator=True
        )

        if not frame["_merge"].eq("both").all():
            raise ValueError("Process identity mismatch")

        X = frame[selected]

        missing = X.isna().sum(axis=1)

        complete = missing.eq(0).to_numpy()

        baseline = -pipeline.score_samples(X)

        np.testing.assert_allclose(
            baseline,
            frame["anomaly_score"].to_numpy(),
            rtol=0,
            atol=1e-12
        )

        baseline_flags = baseline >= FROZEN_THRESHOLD

        np.testing.assert_array_equal(
            baseline_flags,
            frame["anomaly_flag"].to_numpy()
        )

        lower = -pipeline.score_samples(
            X.fillna(q25)
        )

        upper = -pipeline.score_samples(
            X.fillna(q75)
        )

        for scores in [baseline, lower, upper]:

            if not np.isfinite(scores).all():
                raise ValueError("Invalid anomaly score")

        np.testing.assert_allclose(
            baseline[complete],
            lower[complete],
            rtol=0,
            atol=1e-12
        )

        np.testing.assert_allclose(
            baseline[complete],
            upper[complete],
            rtol=0,
            atol=1e-12
        )

        lower_flags = lower >= FROZEN_THRESHOLD
        upper_flags = upper >= FROZEN_THRESHOLD

        changed = (
            (lower_flags != baseline_flags)
            | (upper_flags != baseline_flags)
        )

        result = frame[identifiers].copy()

        result.insert(0, "dataset", dataset)

        result["missing_selected_features"] = missing

        result["median_score"] = baseline
        result["q25_score"] = lower
        result["q75_score"] = upper

        result["median_flag"] = baseline_flags
        result["q25_flag"] = lower_flags
        result["q75_flag"] = upper_flags

        result["flag_changed"] = changed

        result["maximum_absolute_score_change"] = (
            np.maximum(
                np.abs(lower - baseline),
                np.abs(upper - baseline)
            )
        )

        result["median_rank"] = (
            result["median_score"]
            .rank(ascending=False, method="min")
        )

        result["q25_rank"] = (
            result["q25_score"]
            .rank(ascending=False, method="min")
        )

        result["q75_rank"] = (
            result["q75_score"]
            .rank(ascending=False, method="min")
        )

        result["maximum_absolute_rank_change"] = (
            np.maximum(
                abs(
                    result["q25_rank"]
                    - result["median_rank"]
                ),
                abs(
                    result["q75_rank"]
                    - result["median_rank"]
                )
            )
        )

        summary = {
            "dataset": dataset,
            "processes": len(result),
            "complete_feature_processes":
                int(complete.sum()),
            "incomplete_feature_processes":
                int((missing > 0).sum()),
            "median_flagged":
                int(baseline_flags.sum()),
            "q25_flagged":
                int(lower_flags.sum()),
            "q75_flagged":
                int(upper_flags.sum()),
            "flag_changed_processes":
                int(changed.sum()),
            "stable_flags_percent":
                float(100 * (~changed).mean()),
            "mean_absolute_q25_score_change":
                float(np.abs(lower - baseline).mean()),
            "mean_absolute_q75_score_change":
                float(np.abs(upper - baseline).mean()),
            "maximum_absolute_score_change":
                float(
                    result[
                        "maximum_absolute_score_change"
                    ].max()
                ),
            "maximum_absolute_rank_change":
                int(
                    result[
                        "maximum_absolute_rank_change"
                    ].max()
                ),
            "complete_record_scores_unchanged": True,
            "primary_scores_reproduced": True
        }

        summaries.append(summary)
        all_records.append(result)

        print("\n=====", dataset.upper(), "=====")
        print(json.dumps(summary, indent=2))

        print("\nProcesses with changed flags:")

        print(
            result[result["flag_changed"]]
            .to_string(index=False)
        )

        print("\nSystem and Registry sensitivity:")

        print(
            result[
                result["process_name"].isin(
                    ["system", "registry"]
                )
            ].to_string(index=False)
        )

    combined = pd.concat(
        all_records,
        ignore_index=True
    )

    assert len(combined) == 271

    assert int(combined["median_flag"].sum()) == 13

    for key, path in paths.items():

        if sha256_file(path) != hashes[key]:
            raise RuntimeError(
                f"Input changed: {key}"
            )

    report = {
        "analysis": "frozen_model_missing_data_sensitivity",
        "evaluation_processes": len(combined),
        "anomaly_threshold": FROZEN_THRESHOLD,
        "median_flagged":
            int(combined["median_flag"].sum()),
        "q25_flagged":
            int(combined["q25_flag"].sum()),
        "q75_flagged":
            int(combined["q75_flag"].sum()),
        "flag_changed_processes":
            int(combined["flag_changed"].sum()),
        "stable_flags_percent":
            float(
                100 * (~combined["flag_changed"]).mean()
            ),
        "training_q25": q25.to_dict(),
        "training_q75": q75.to_dict(),
        "datasets": summaries,
        "input_sha256": hashes,
        "model_retrained": False,
        "threshold_changed": False,
        "primary_results_modified": False,
        "input_files_unchanged": True,
        "independent_ground_truth_verified": False,
        "classification_accuracy_calculated": False,
        "limitations": [
            "Exploratory sensitivity analysis.",
            "Quartiles are marginal training statistics.",
            "Joint feature relationships may not be preserved.",
            "Alternative imputations are not reconstructed evidence.",
            "Stable scores do not establish correct classification."
        ]
    }

    output.mkdir(parents=True, exist_ok=False)

    combined.to_csv(
        output / "process_sensitivity.csv",
        index=False,
        mode="x"
    )

    with (
        output / "sensitivity_summary.json"
    ).open("x") as f:

        json.dump(report, f, indent=2)

    print("\n===== COMBINED SENSITIVITY =====")
    print(json.dumps(report, indent=2))
    print("\nSensitivity analysis: COMPLETE")
    print("Primary model unchanged: YES")
    print("Saved:", output)


if __name__ == "__main__":
    main()
