# Evaluation v2 — independently labelled process evaluation

This additive extension preserves the historical and hybrid_v1 experiments. It is a software implementation and protocol, not a completed real-data evaluation. The original source ZIP has no raw captures, extracted capture directories, process-level truth, or frozen v1 model. The original research results remain unchanged.

## 1. Register authorized captures

Copy `evaluation_v2/templates/captures.csv` to a private local working directory. Populate one row per capture. Do not commit raw evidence, sensitive metadata, local paths, labels or generated outputs to a public repository. Paths may be absolute or relative to this manifest. Use safe alphanumeric capture identifiers (hyphens and underscores allowed).

- `capture_id`: unique snapshot identifier.
- `execution_id`: actual publisher execution/session identifier (not a generated per-snapshot identifier). Keep all snapshots from one execution together. If provenance indicates shared sessions or related experimental groups, assign those to the same group. Distinct image hashes do not prove independence.
- `split`: train, validation, or test. All three are required. Only publisher-labelled benign reference captures may enter training; this is not independent process-level verification.
- `image_sha256`, `image_path`: expected independently recorded hash and authorized local raw image. The runner checks the bytes against this hash. Record whether the hash was publisher-provided or locally computed; matching a local manifest does not authenticate the source.
- `source_reference`: publisher metadata reference including actual source and execution information.
- `capture_time`: timezone-aware ISO 8601 UTC timestamp.
- `capture_label`: benign, malicious, or unknown; used only to restrict reference training, never copied to process labels.
- `memory_dir`: validated extracted artifacts from the same raw capture (the eight existing hybrid plugins plus `artifact_integrity_manifest.csv`). Use the existing README's extraction procedure.
- `artifact_manifest_sha256`: trusted recorded SHA-256 of the artifact manifest. The existing extractor verifies each required artifact's size and SHA-256.
- `integrated_report`, `integrated_report_sha256`: existing cross-source integrated report and its recorded SHA-256, needed for validation and test. The existing rules baseline validates its accounting and applies unchanged M1/M2/L1/L2 rules. The report must have the same capture timestamp and process inventory as the feature inputs. Training may leave these two fields blank.

Before scoring, independently establish raw-image-to-artifact provenance, log association and report lineage. The runner checks hashes and joins but does not re-extract raw memory or independently authenticate the publisher, prove dataset independence or certify artifact origin. Register all capture/session groups before viewing test outcomes. Use a separate local run directory and retain a trusted copy of the manifest and experiment output hashes. These hashes are not signatures and do not defend against an attacker who can alter both a file and its expected hash.

Existing captures are summarized in `templates/existing_inventory.csv` from the original README. It is informational, not a ready-to-run manifest; it lacks actual execution IDs and local paths. Do not assign fabricated execution IDs or labels. Aim for multiple independent benign/malicious test sessions, with family/session grouping where available. Keep the label reviewers blind to rule flags and anomaly scores. Reviewers should work from independently recorded execution telemetry, not these predictions. A known malware process does not establish all other processes are benign. Unknown labels remain unknown.

## 2. Run a new frozen experiment

In the existing repository root, activate your original pinned environment. First verify the extension:

```bash
python -m unittest discover -s tests -p 'test_evaluation_v2*.py' -v
```

Then, only after the manifest is complete:

```bash
python -m evaluation_v2.run --captures /path/to/captures.csv --output results/evaluation_v2/run_001
```

The runner extracts and audits features using existing hybrid code, trains on the training partition only, saves a new local 200-tree Isolation Forest (seed 42) and training-only median imputer, freezes the training 95th-percentile threshold, and only then opens validation and test features. The same 14 selected features from hybrid_v1 are fixed in advance; no validation tuning is implemented. It computes rule-only, ML-only and union flags without changing the existing detector. Missing or ambiguous creation times are retained in separate unresolved output files; no invented timestamps are used. A conflicting identity rejects the run. An incomplete-run marker prevents evaluation of partial results. The local model is saved but not deserialized from untrusted inputs. The runner is one-shot (no separate reusable inference CLI yet). Outputs must use a new directory; do not overwrite prior runs.

Outputs include `frozen_model_metadata.json`, `local_model.joblib`, per-capture feature quality audits, `validation_predictions.csv`, `test_predictions.csv`, unresolved rows and accounting, label-review templates, and `run_summary.json` containing output hashes. Validation/test predictions are not ground truth. The elapsed runner time is **not** an end-to-end raw-memory extraction or analyst-time benchmark.

## 3. Independent label review and metrics

Give the reviewer a copy of `test_labels_unreviewed.csv` and the independent evidence sources, **not** `test_predictions.csv`. Preserve every joinable process row. Supply `malicious`, `benign` or `unknown`, with a label source, evidence reference and reviewer ID for known labels. The evaluator requires exact capture/PID/name/creation-time identity matching. Do not change the template identity to force a match. Resolve ambiguous cases separately, retain independent adjudication records, and report label coverage.

```bash
python -m evaluation_v2.evaluate_run \
  --run-dir results/evaluation_v2/run_001 \
  --captures /path/to/captures.csv \
  --labels /path/to/test_labels_reviewed.csv \
  --output results/evaluation_v2/run_001_metrics.json
```

Uses the stored threshold and checks the recorded manifest/prediction hashes. Calculates confusion matrices, precision, recall, specificity, FPR, F1, balanced accuracy, ROC-AUC and average precision on known-labelled joinable rows only. Reports unknown labels and unresolved identity coverage relative to scored rows. Both known classes are required; all-unknown or one-class labels do not produce discrimination metrics. If no joinable rows exist for any test capture, evaluation refuses to run. Do not treat known-label subset results as population-wide accuracy. A reviewer ID or evidence-reference field alone does not establish label validity.

## 4. Remaining research work

This extension is the first implementation increment for Phases 1–2. Real evaluation still requires more independent captures, independent process labels, grouped confidence intervals, held-out-family experiments, robustness experiments, and a blind comparison. Preserve existing reported hybrid_v1 results separately. Phase 3 uncertainty, Phase 4 adversarial hardening and Phase 5 practical utility are later increments; some safety checks are present here but those phases are not complete. `templates/analyst_trials.csv` is an empty planning template, not a human study. Do not expand detection rules or platform coverage. No new malware execution is required for this increment: use authorized existing captures and metadata.

## Validation of this increment

17 new synthetic tests passed, including an end-to-end fixture that exercises existing feature extraction, frozen model scoring, existing rules and label-based metrics; test tampering is detected. All inputs in those tests are artificial. The host used Python 3.13, scikit-learn 1.8.0, pandas 2.2.3, numpy 2.3.5, not the original lockfile. A broader test run before the final added synthetic integration test ran 204 entries with 3 skips and 1 import error (missing `Evtx` package); no assertion failures were reported. Artifact-dependent test suites skipped because local inputs were absent. Run the full suite under your original pinned environment with your preserved artifacts. No real malware scores or new 257-check total is claimed.

## Subsequent Evaluation V2 Research

The sections above describe the initial independently
labelled process evaluation implementation.

Subsequent Evaluation V2 experiments completed grouped
snapshot-level classification, paired statistical
comparisons, calibration auditing, evidence-sufficiency
assessment, controlled tampering tests and historical
process workflow benchmarking.

The independently labelled process evaluation remains
uncompleted because suitable independent process labels
and verified capture provenance are unavailable.

The original process evaluation runner and the guarded
inference prototype are separate experimental components.
The guarded policy is evaluated through the integrated
benchmark and is not enabled by default in run.py.

Historical alert retention includes retrospective
evidence-recovery annotations derived from the original
baseline alerts.

See:

- [Experimental results](EXPERIMENTAL_RESULTS.md)
- [Reproducibility guide](REPRODUCIBILITY.md)
- [Research limitations](LIMITATIONS.md)
- [Proposed analyst evaluation](ANALYST_EVALUATION_PROTOCOL.md)

The final local regression suite passed 279 tests with
zero failures, errors or skips.
