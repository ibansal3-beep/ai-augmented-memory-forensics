# Published Research Results

This directory contains aggregate experimental results
supporting the AI-Augmented Memory Forensics framework.

The files are derived from the completed local experiments.
Raw memory images, event logs, individual process records,
serialized models and detailed forensic evidence are not
included in this public results directory.

## Results inventory

| File | Description |
|---|---|
| method_comparison.csv | Rules-only, ML-only and hybrid alert counts and review workload |
| priority_distribution.csv | Distribution across the five forensic review priority tiers |
| comparative_evaluation.json | Aggregate experimental results, alert overlap and limitations |
| sensitivity_summary.json | Frozen-model robustness under alternative missing-value imputations |
| benchmark_results.csv | Stage-level computational performance across 90 measured repetitions |
| reproducibility_summary.json | Same-machine fresh-environment validation of 257 automated checks |

## Principal findings

- 139 processes were used to train the Isolation Forest.
- 271 processes were evaluated across two separate captures.
- Rules-only analysis flagged 5 processes.
- ML-only analysis flagged 13 processes.
- Hybrid analysis flagged 15 processes.
- The hybrid union retained all rule and ML alerts.
- Anomaly flags remained stable for 270 of 271 processes
  under the three tested imputation scenarios.
- Combined hybrid integration took a mean of 75.839 ms
  using existing rule and ML artifacts.
- All 257 automated checks passed in both the original
  and freshly created Python environments.

## Interpretation

The hybrid framework demonstrates complementary alert
coverage and explainable forensic prioritization.

The increase in alert coverage is a consequence of the
union policy and does not establish improved malware
detection accuracy.

Capture-level dataset categories are not independent
process-level ground truth.

## Reproducibility boundary

These aggregate summaries support inspection of the
reported results but do not replace the underlying
experimental evidence.

Reproducing the full forensic experiment requires the
original datasets, compatible extracted artifacts and
the experimental configuration described in the main
project README.

The fresh-environment validation used existing local
experimental artifacts. Independent cross-machine
reproduction and blinded analyst evaluation were not
performed.
