# Reproducibility Guide

## Environment Specifications

Snapshot evaluation:

- Python 3.12.7
- requirements-snapshot-repro.txt

Historical process evaluation:

- Python 3.9.6
- requirements-repro.txt

Both environments used NumPy 1.26.4, Pandas 2.2.2,
Scikit-learn 1.5.1, Joblib 1.4.2 and SciPy 1.13.1.

The dependency specifications preserve measured versions.
Installation in independent clean environments remains
unverified.

## Available Evaluation Components

- evaluation_v2/run.py
- evaluation_v2/evaluate_run.py
- evaluation_v2/metrics.py
- process_evaluation/guarded_process_inference/guarded_inference.py
- process_evaluation/run_integrated_benchmark.py
- snapshot_dataset/run_paired_comparison.py
- snapshot_dataset/uncertainty_policy/evidence_policy.py

## Historical Script Recovery

Fifteen historical experimental commands were recovered
and reconstructed as Python scripts.

All passed Python syntax validation.

The original history exports contained ambiguous escaped
newline characters. Exact semantic equivalence of the
reconstructed scripts has not been independently verified.

These scripts are historical reproduction candidates.
They are retained locally and excluded from the public
repository pending semantic verification.

Review their logic, path configuration, temporary-file
handling and output destinations before execution.

Do not execute them against the original evidence or
existing experimental results.

## Data Requirements

Snapshot experiments require the locally acquired
BCCC-Mal-NetMemLog-2026 dataset.

Historical external validation tests additionally require
the CIC-MalMem-2022 dataset and historical frozen models.

Process-level historical reproduction requires the
original extracted artifacts and associated reports.

Raw memory images and generated forensic evidence are
excluded from public distribution by default.

## Experimental Sequence

1. Verify source dataset integrity.
2. Inspect dataset structure and execution grouping.
3. Perform conservative preprocessing.
4. Generate frozen grouped partitions.
5. Train models using training observations.
6. Select thresholds using validation observations.
7. Evaluate frozen models on held-out observations.
8. Calculate paired statistical comparisons.
9. Evaluate simulated missing-evidence robustness.
10. Audit calibration and evidence sufficiency.
11. Evaluate controlled integrity failures.
12. Reproduce the historical process-level workflow.
13. Evaluate guarded process inference.
14. Benchmark the integrated artifact workflow.

This sequence documents the experimental design.
The historical reconstruction candidates have not been
rerun end-to-end as a portable automation pipeline.

## Regression Testing

From the repository root, using the appropriate
historical process evaluation environment:

    python -m unittest discover -s tests -v

The recorded full suite passed 279 tests with historical
artifacts installed.

Some artifact-dependent tests may be skipped in a clean
public checkout without those local dependencies.

## Evidence Integrity

Local SHA-256 manifests establish recorded file
fingerprints and permit later modification detection.

Preserve reference manifests or fingerprints separately
in a trusted location.

Never treat a locally generated manifest as independent
proof of evidence acquisition provenance.

## Publication Policy

Public materials should contain reviewed source code,
templates, documentation and aggregate research results.

Individual predictions, extracted evidence, raw command
history and machine-specific environment exports remain
local unless explicitly reviewed and approved.
