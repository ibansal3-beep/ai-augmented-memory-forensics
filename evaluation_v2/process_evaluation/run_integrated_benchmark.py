import os
import json
import hashlib
import time
import statistics
import importlib.util
from pathlib import Path
from io import BytesIO

import joblib
import numpy as np
import pandas as pd

from hybrid_forensics.process_features import extract_features
from hybrid_forensics.rules_baseline import evaluate_baseline
from hybrid_forensics.anomaly_inference import (
    FROZEN_MODEL_SHA256,
    FROZEN_THRESHOLD
)

root = Path.cwd() / "evaluation_v2/process_evaluation"

reports = root / "historical_reproduction/reports"
historical = reports / "hybrid_v1"
os.chdir(root / "historical_reproduction")

guard_path = (
    root / "guarded_process_inference/guarded_inference.py"
)

output = root / "integrated_workflow_benchmark"

if output.exists():
    raise FileExistsError(output)

spec = importlib.util.spec_from_file_location(
    "guarded_inference", guard_path
)

guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)

def digest(data):
    return hashlib.sha256(data).hexdigest()

model_path = (
    historical / "frozen_model/isolation_forest.joblib"
)

model_bytes = model_path.read_bytes()

assert digest(model_bytes) == FROZEN_MODEL_SHA256

bundle = joblib.load(BytesIO(model_bytes))

assert bundle["anomaly_threshold"] == FROZEN_THRESHOLD

pipeline = bundle["pipeline"]
selected = bundle["selected_features"]

assert len(selected) == 14

MINIMUM = 12
REPETITIONS = 10

expected_features = {
    "benign":
        "f4f6e4f668a1be9a560a1360a45e52071de2d75d4ebc18331ec2452faac2c85e",
    "trojan":
        "42002c63c43eb6d36a1e63be07524a17adab6e4f522bdcae0a3904ce7b08b023"
}

keys = ["pid", "process_name", "process_offset"]

references = {}

for dataset in ["benign", "trojan"]:

    feature_path = (
        historical / f"{dataset}_process_features.csv"
    )

    feature_bytes = feature_path.read_bytes()

    assert digest(feature_bytes) == expected_features[dataset]

    previous_rules = json.loads(
        (
            historical / f"{dataset}_rules_baseline.json"
        ).read_text()
    )

    evidence_path = (
        reports / "correlation_v1" /
        f"{dataset}_integrated_evidence.json"
    )

    evidence_hash = previous_rules["source_sha256"]

    assert digest(
        evidence_path.read_bytes()
    ) == evidence_hash

    references[dataset] = {
        "features": pd.read_csv(
            BytesIO(feature_bytes),
            dtype={"process_offset": str}
        ),
        "evidence_hash": evidence_hash,
        "rule_count": previous_rules["flagged_processes"]
    }

print("Reference input verification: PASS")
print("Frozen model verification: PASS")

def workflow(dataset, guarded):

    reference = references[dataset]

    evidence_path = (
        reports / "correlation_v1" /
        f"{dataset}_integrated_evidence.json"
    )

    if digest(
        evidence_path.read_bytes()
    ) != reference["evidence_hash"]:
        raise ValueError("Integrated evidence hash mismatch")

    # Extract fresh process features.
    frame, metadata = extract_features(
        Path("reports/memory") / dataset
    )

    if metadata["source_integrity_verified"] is not True:
        raise ValueError("Artifact verification failed")

    expected = reference["features"]

    # Ensure extracted features reproduce the
    # verified historical feature population.
    pd.testing.assert_frame_equal(
        frame[keys + selected]
        .sort_values(keys)
        .reset_index(drop=True),

        expected[keys + selected]
        .sort_values(keys)
        .reset_index(drop=True),

        check_dtype=False,
        check_exact=False,
        rtol=0,
        atol=1e-12
    )

    if frame["pid"].duplicated().any():
        raise ValueError("Duplicate process PID")

    # Re-evaluate forensic rules.
    rules = evaluate_baseline(evidence_path)

    assert rules["source_sha256"] == (
        reference["evidence_hash"]
    )

    assert rules["flagged_processes"] == (
        reference["rule_count"]
    )

    rule_frame = pd.DataFrame(rules["processes"])

    # Model inference.
    if guarded:

        assessed = guard.guarded_score(
            frame,
            pipeline,
            selected,
            FROZEN_THRESHOLD,
            MINIMUM,
            integrity_verified=True
        )

    else:

        X = frame[selected].apply(
            pd.to_numeric,
            errors="raise"
        )

        if np.isinf(X.to_numpy()).any():
            raise ValueError("Infinite feature")

        scores = -pipeline.score_samples(X)

        assert np.isfinite(scores).all()

        assessed = pd.DataFrame(
            index=frame.index
        )

        assessed["available_features"] = (
            X.notna().sum(axis=1)
        )

        assessed["evidence_completeness"] = (
            assessed["available_features"] /
            len(selected)
        )

        assessed["ml_eligible"] = True

        assessed["guarded_anomaly_score"] = scores

        assessed["guarded_anomaly_flag"] = (
            scores >= FROZEN_THRESHOLD
        )

        assessed["ml_status"] = "SCORED"

    ml = pd.concat(
        [frame[keys], assessed],
        axis=1
    )

    # Match the original capture-scoped identity join.
    joined = ml.merge(
        rule_frame[[
            "pid",
            "process_name",
            "creation_time",
            "identity_status",
            "rule_flag",
            "triggered_rules",
            "findings",
            "log_association_eligible"
        ]],
        on=["pid", "process_name"],
        how="outer",
        validate="one_to_one",
        indicator=True
    )

    assert joined["_merge"].eq("both").all()
    assert len(joined) == len(expected)

    joined = joined.drop(columns="_merge")

    joined.insert(0, "dataset", dataset)

    rule = joined["rule_flag"].astype(bool)

    active_ml = (
        joined["guarded_anomaly_flag"]
        .fillna(False)
        .astype(bool)
    )

    abstain = ~joined["ml_eligible"]

    joined["verification_status"] = (
        "NO_SELECTED_ALERT_NOT_VERIFIED"
    )

    joined.loc[
        abstain, "verification_status"
    ] = "INSUFFICIENT_EVIDENCE"

    joined.loc[
        active_ml & ~rule,
        "verification_status"
    ] = "STATISTICAL_ANOMALY_REVIEW"

    joined.loc[
        rule, "verification_status"
    ] = "FORENSIC_INDICATOR_REVIEW"

    joined.loc[
        rule & active_ml,
        "verification_status"
    ] = "DUAL_SIGNAL_REVIEW"

    joined.loc[
        rule & abstain,
        "verification_status"
    ] = "RULE_REVIEW_ML_LIMITED"

    joined["immediate_review"] = (
        rule | active_ml
    )

    joined["malware_confirmed"] = False

    return joined

results = []
measurements = []
checks = {}
combined = []

for dataset in ["benign", "trojan"]:

    print("\nCAPTURE:", dataset, flush=True)

    # Warm-up and reference assessments.
    original = workflow(dataset, False)
    improved = workflow(dataset, True)

    comparison = original[
        keys + [
            "guarded_anomaly_score",
            "guarded_anomaly_flag",
            "rule_flag",
            "immediate_review"
        ]
    ].merge(
        improved,
        on=keys,
        suffixes=("_original", ""),
        validate="one_to_one"
    )

    assert len(comparison) == len(original)

    eligible = comparison["ml_eligible"]
    abstained = ~eligible

    np.testing.assert_allclose(
        comparison.loc[
            eligible, "guarded_anomaly_score"
        ],
        comparison.loc[
            eligible, "guarded_anomaly_score_original"
        ],
        atol=1e-12,
        rtol=0
    )

    assert comparison.loc[
        abstained, "guarded_anomaly_score"
    ].isna().all()

    assert comparison.loc[
        abstained, "guarded_anomaly_flag"
    ].isna().all()

    assert comparison["rule_flag"].equals(
        comparison["rule_flag_original"]
    )

    recovery = (
        abstained &
        comparison[
            "guarded_anomaly_flag_original"
        ].astype(bool) &
        ~comparison["rule_flag"]
    )

    comparison.loc[
        recovery, "verification_status"
    ] = "EVIDENCE_RECOVERY_REQUIRED"

    retained = (
        comparison["immediate_review"] |
        recovery
    )

    assert (
        ~comparison["immediate_review_original"] |
        retained
    ).all()

    comparison["historical_alert_retained"] = (
        comparison["immediate_review_original"] &
        retained
    )

    checks[dataset + "_eligible_scores_preserved"] = True
    checks[dataset + "_abstentions_have_no_score"] = True
    checks[dataset + "_rule_alerts_preserved"] = True
    checks[dataset + "_historical_alerts_retained"] = True

    results.append({
        "dataset": dataset,
        "processes": len(comparison),
        "original_alerts": int(
            comparison["immediate_review_original"].sum()
        ),
        "guarded_immediate_review": int(
            comparison["immediate_review"].sum()
        ),
        "abstained": int(abstained.sum()),
        "historical_alert_recovery": int(recovery.sum()),
        "rule_alerts": int(
            comparison["rule_flag"].sum()
        )
    })

    combined.append(comparison)

    # Alternate execution order to reduce order bias.
    for repeat in range(REPETITIONS):

        timings = {}

        order = (
            [False, True]
            if repeat % 2 == 0
            else [True, False]
        )

        for guarded in order:

            start = time.perf_counter()

            assessment = workflow(
                dataset, guarded
            )

            timings[guarded] = (
                time.perf_counter() - start
            ) * 1000

        measurements.append({
            "dataset": dataset,
            "repeat": repeat + 1,
            "original_ms": timings[False],
            "guarded_ms": timings[True],
            "difference_ms": (
                timings[True] - timings[False]
            )
        })

        print(
            f"Pair {repeat + 1}/{REPETITIONS}: "
            f"original={timings[False]:.3f} ms, "
            f"guarded={timings[True]:.3f} ms",
            flush=True
        )

table = pd.DataFrame(results)
runtime = pd.DataFrame(measurements)

assessments = pd.concat(
    combined, ignore_index=True
)

assert len(assessments) == 271
assert table["original_alerts"].sum() == 15
assert table["guarded_immediate_review"].sum() == 11
assert table["historical_alert_recovery"].sum() == 4
assert table["abstained"].sum() == 18
assert table["rule_alerts"].sum() == 5

checks["historical_population_reproduced"] = True
checks["historical_alert_count_reproduced"] = True
checks["guarded_results_reproduced"] = True

assert digest(
    model_path.read_bytes()
) == FROZEN_MODEL_SHA256

checks["frozen_model_unchanged"] = True

runtime_summary = []

for dataset, group in runtime.groupby("dataset"):

    original_mean = float(
        group["original_ms"].mean()
    )

    guarded_mean = float(
        group["guarded_ms"].mean()
    )

    runtime_summary.append({
        "dataset": dataset,
        "original_mean_ms": original_mean,
        "guarded_mean_ms": guarded_mean,
        "mean_difference_ms": float(
            group["difference_ms"].mean()
        ),
        "median_difference_ms": float(
            group["difference_ms"].median()
        ),
        "overhead_percent": (
            100 * (guarded_mean - original_mean) /
            original_mean
        )
    })

summary = {
    "experiment": "integrated_artifact_workflow_v2",
    "processes": 271,
    "paired_measurements": len(runtime),
    "individual_runtime_measurements": 2 * len(runtime),
    "original_alerts": 15,
    "guarded_immediate_review": 11,
    "historical_alert_recovery": 4,
    "abstained_processes": 18,
    "rule_alerts_retained": 5,
    "historical_alerts_retained": 15,
    "model_retrained": False,
    "threshold_changed": False,
    "defensive_checks": checks,
    "runtime_summary": runtime_summary,
    "limitations": [
        "Existing extracted artifacts only",
        "Previously inspected captures",
        "Independent process labels unavailable",
        "Model loading excluded from timed operations",
        "Historical comparison and recovery annotation excluded from timed operations",
        "In-memory integration, not original file-based build_hybrid",
        "Raw memory acquisition and Volatility extraction excluded",
        "Analyst time savings not measured"
    ]
}

output.mkdir()

assessments.to_csv(
    output / "integrated_assessments.csv",
    index=False
)

table.to_csv(
    output / "workflow_comparison.csv",
    index=False
)

runtime.to_csv(
    output / "paired_runtime.csv",
    index=False
)

pd.DataFrame(runtime_summary).to_csv(
    output / "runtime_summary.csv",
    index=False
)

(output / "experiment_summary.json").write_text(
    json.dumps(summary, indent=2)
)

print("\nINTEGRATED WORKFLOW SUMMARY")
print(json.dumps(summary, indent=2))

print("\nWORKFLOW COMPARISON")
print(table.to_string(index=False))

print("\nRUNTIME SUMMARY")
print(
    pd.DataFrame(runtime_summary)
    .round(5).to_string(index=False)
)

print("\nChecks passed:", sum(checks.values()))
print("Total checks:", len(checks))
print("INTEGRATED WORKFLOW BENCHMARK COMPLETE")
