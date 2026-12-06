"""Repeated computational performance benchmarking."""

import gc
import json
import platform
import statistics
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import sklearn

from forensic_correlation.temporal_alignment import (
    sha256_file
)

from hybrid_forensics.process_features import (
    extract_features
)

from hybrid_forensics.rules_baseline import (
    evaluate_baseline
)

from hybrid_forensics.hybrid_priority import (
    build_hybrid
)

from hybrid_forensics.anomaly_inference import (
    FROZEN_MODEL_SHA256,
    FROZEN_THRESHOLD
)


ROOT = Path("reports/hybrid_v1")

REPETITIONS = 10
WARMUPS = 1


def benchmark(name, operation):

    print("\nBenchmark:", name, flush=True)

    for _ in range(WARMUPS):
        operation()

    measurements = []

    for index in range(REPETITIONS):

        gc.collect()

        start = time.perf_counter()

        operation()

        elapsed = (
            time.perf_counter() - start
        )

        measurements.append(elapsed)

        print(
            f"Run {index + 1}/{REPETITIONS}: "
            f"{elapsed:.6f} seconds",
            flush=True
        )

    return {
        "operation": name,
        "repetitions": REPETITIONS,
        "warmup_runs": WARMUPS,
        "mean_seconds":
            statistics.mean(measurements),
        "median_seconds":
            statistics.median(measurements),
        "minimum_seconds":
            min(measurements),
        "maximum_seconds":
            max(measurements),
        "std_seconds":
            statistics.stdev(measurements),
        "p95_seconds":
            float(np.quantile(measurements, 0.95)),
        "measurements_seconds": measurements
    }


def main():

    output = ROOT / "performance_benchmark"

    if output.exists():
        raise FileExistsError(output)

    model_file = (
        ROOT / "frozen_model"
        / "isolation_forest.joblib"
    )

    if sha256_file(model_file) != FROZEN_MODEL_SHA256:
        raise ValueError("Frozen model hash mismatch")

    bundle = joblib.load(model_file)

    if bundle["anomaly_threshold"] != FROZEN_THRESHOLD:
        raise ValueError("Frozen threshold mismatch")

    pipeline = bundle["pipeline"]
    selected = bundle["selected_features"]

    results = []

    for dataset in ["benign", "trojan"]:

        memory_dir = (
            Path("reports/memory") / dataset
        )

        evidence_file = (
            Path("reports/correlation_v1")
            / f"{dataset}_integrated_evidence.json"
        )

        feature_file = (
            ROOT / f"{dataset}_process_features.csv"
        )

        X = pd.read_csv(feature_file)[selected]

        expected_scores = -pipeline.score_samples(X)

        def score_model():

            scores = -pipeline.score_samples(X)

            np.testing.assert_array_equal(
                scores,
                expected_scores
            )

            return scores

        results.append(benchmark(
            f"{dataset}_feature_extraction",
            lambda: extract_features(memory_dir)
        ))

        results.append(benchmark(
            f"{dataset}_frozen_model_scoring",
            score_model
        ))

        results.append(benchmark(
            f"{dataset}_rules_evaluation",
            lambda: evaluate_baseline(evidence_file)
        ))

        results.append(benchmark(
            f"{dataset}_hybrid_integration",
            lambda: build_hybrid(dataset, ROOT)
        ))

    def combined_processing():

        return [
            build_hybrid(dataset, ROOT)
            for dataset in ["benign", "trojan"]
        ]

    results.append(benchmark(
        "combined_hybrid_processing",
        combined_processing
    ))

    if sha256_file(model_file) != FROZEN_MODEL_SHA256:
        raise RuntimeError("Frozen model changed")

    report = {
        "benchmark": "hybrid_pipeline_performance",
        "evaluation_processes": 271,
        "repetitions_per_operation": REPETITIONS,
        "warmups_per_operation": WARMUPS,
        "operations_benchmarked": len(results),
        "platform": platform.platform(),
        "machine": platform.machine(),
        "python_version": platform.python_version(),
        "sklearn_version": sklearn.__version__,
        "numpy_version": np.__version__,
        "pandas_version": pd.__version__,
        "model_sha256": FROZEN_MODEL_SHA256,
        "model_retrained": False,
        "threshold_changed": False,
        "results": results,
        "limitations": [
            "Single machine benchmark.",
            "Warm-cache repeated measurements.",
            "Raw memory acquisition is excluded.",
            "Volatility extraction is measured separately.",
            "Model scoring excludes model loading.",
            "Model scoring includes score verification.",
            "Operations have different input boundaries.",
            "Combined processing uses existing ML and rule artifacts.",
            "Peak memory usage is not measured.",
            "P95 is descriptive with only ten repetitions."
        ]
    }

    output.mkdir(parents=True, exist_ok=False)

    with (
        output / "benchmark_summary.json"
    ).open("x") as f:

        json.dump(report, f, indent=2)

    table = pd.DataFrame([
        {
            key: value
            for key, value in row.items()
            if key != "measurements_seconds"
        }
        for row in results
    ])

    table.to_csv(
        output / "benchmark_results.csv",
        index=False,
        mode="x"
    )

    print("\n===== PERFORMANCE SUMMARY =====")

    print(table.to_string(index=False))

    print("\nOperations:", len(results))
    print(
        "Measured repetitions:",
        len(results) * REPETITIONS
    )

    print("Frozen model unchanged: YES")
    print("Benchmark complete.")
    print("Saved:", output)


if __name__ == "__main__":
    main()
