# AI-Augmented Memory Forensics

**Explainable Windows forensic investigation using memory artifacts, event logs, machine learning and evidence-aware review prioritization.**

Team KIRB | Forensic Computing Project

## Overview

This project combines Volatility 3 memory analysis, Windows event-log reconstruction, heuristic indicators, statistical anomaly detection and provenance-sensitive evidence correlation. Its purpose is to help investigators prioritize processes and examine supporting evidence, not to autonomously confirm malware.

The repository contains the original RedLine investigation, a separate supervised snapshot-level malware classification experiment, and an expanded process-level hybrid framework. These experiments use different prediction units and must not be interpreted as a single detection-accuracy result.

## Motivation and research objectives

A memory image captures volatile evidence such as running processes, loaded libraries, handles and memory mappings. These artifacts can reveal activity that a disk-only investigation would miss. However, a suspicious memory region or an unusual process is not necessarily malicious: legitimate Windows components can also exhibit these characteristics. Event logs provide behavioral and temporal context, but may not cover every process visible in memory. Manually reconciling these sources is time-consuming, and treating missing observations as negative evidence can lead to unsupported conclusions.

Our research question is: **How can statistical anomaly detection complement deterministic forensic indicators while preserving evidence provenance and uncertainty?** The goal is to prioritize investigation rather than replace analyst judgment.

The project has four objectives:

1. Extract and correlate memory and event-log evidence using reproducible identity, timestamp and integrity checks.
2. Investigate supervised snapshot classification and its limitations under dataset shift separately from process-level anomaly detection.
3. Compare selected forensic rules, a frozen unsupervised model and their hybrid union on the same process population.
4. Assess software reliability, sensitivity to missing features and stage-level computational cost, while identifying what remains scientifically unverified.

### Reading guide

The architecture and dataset sections explain the inputs and evidence flow. The supervised and process-level ML sections describe distinct experiments. The hybrid comparison and worked example explain the final review output. Installation, execution and testing sections describe how to use the implementation and which artifacts must already be available.

## Key results

| Measure | Result |
|---|---:|
| Raw memory captures | 3 |
| Process records across captures | 410 |
| Sysmon events analyzed | 253,576 |
| Events associated through the integrated correlation procedure | 121,870 |
| Isolation Forest training processes | 139 |
| Process-level evaluation population | 271 |
| Selected rules-only review candidates | 5 |
| Frozen ML-only review candidates | 13 |
| Hybrid review candidates | 15 |
| Hybrid flagged workload | 5.5351% |
| Anomaly flag stability across tested imputations | 99.63% |
| Mean combined hybrid integration runtime | 75.839 ms |
| Automated software checks | 257 (245 tests + 12 synthetic cases) |
| Fresh-environment validation | Passed on the same machine |

The hybrid union retains every selected rule and ML alert by design. No independent process-level malware ground truth is available; real-world hybrid detection accuracy is not established.

## Architecture

```text
Windows memory image                    Windows EVTX / Sysmon
        |                                        |
Volatility 3 extraction                  Parse and reconstruct events
        |                                        |
Process inventory and artifacts -------- Temporal and identity matching
        |                                        |
        |                               Lifecycle / parent validation
        |                                        |
        +------------------------------ Integrated forensic evidence
        |                                        |
Numerical process features               Selected forensic rules
        |                                        |
Frozen Isolation Forest                  Explainable indicators
        |                                        |
        +-------------------+--------------------+
                            |
                  Hybrid review priority
                            |
                  Analyst evidence review
```

Source hashes, capture identity, process identifiers, timestamps and explicit evidence-availability states support traceability. A hash establishes consistency with the recorded local baseline, not independent publisher authenticity.

### How the workflow operates

1. **Acquire and preserve:** record source identity, capture time, file size and SHA-256; keep original images read-only.
2. **Extract:** use Volatility to turn memory structures into process and artifact tables; parse EVTX logs into timestamped event records.
3. **Correlate:** match a process within a capture to eligible log records using identity and temporal checks. PID alone is insufficient because identifiers may be reused.
4. **Evaluate forensic rules:** preserve specific memory or log indicators and their supporting records. Unavailable log context remains an explicit state.
5. **Score anomalies:** transform the same process inventory into numerical features; apply a frozen Isolation Forest fitted on a separate reference capture. Higher scores indicate statistical unusualness, not a probability of malware.
6. **Prioritize:** join the rule and ML outputs for each process and assign a review tier. Retain both the indicators and the anomaly score rather than collapse them into an unexplained weighted score.
7. **Review and report:** expose the supporting evidence, evidence availability and provenance to the investigator. The investigator must establish whether an observed indicator is actually malicious.

The supervised snapshot classifier is a separate research branch and is not an input to the process-level priority policy.

![End-to-end research framework](figures/publication/F01_Research_Framework.png)

*Current process-level workflow: memory extraction, Sysmon reconstruction, evidence correlation, selected rules, frozen anomaly scoring and hybrid review.*

## Research datasets

| Dataset | Purpose |
|---|---|
| BCCC-MalMem-SnapLog-2025 | Raw Windows memory and event-log investigation; separate reference training capture |
| BCCC-Mal-NetMemLog-2026 | Supervised classification using aggregate memory features |
| CIC-MalMem-2022 | Exploratory external transfer evaluation using a third-party mirror |
| Historical RedLine and unverified snapshot | Original heuristic, reconstruction and anomaly-ranking experiments |

The raw-memory experiments use two publisher-labelled Benign captures and one publisher-labelled Trojan capture. These labels apply to captures, not individual processes. The external CIC mirror's equivalence to the publisher's original full dataset has not been independently verified.

The datasets serve different research purposes: raw images and corresponding logs support process-level investigation; aggregate memory CSVs support supervised snapshot classification; the external mirror tests whether a small harmonized feature set transfers across datasets. They are not pooled into one training dataset. The additional reference capture was selected deterministically (first alternative Benign identifier, first numbered snapshot), rather than by anomaly-model performance. Only one snapshot from that identifier was acquired; related snapshots were not assumed independent.

### Raw capture inventory

| Role | Capture timestamp (UTC) | Processes | SHA-256 |
|---|---|---:|---|
| Benign training | 2025-02-14 21:19:46 | 139 | `27e2d30d89cd341f65d8339de07a6672c8971f9b7df805105d96b79a57923bba` |
| Benign evaluation | 2025-02-14 21:54:45 | 138 | `81d87020b24928baf903f100b8decd949af442b81f36d7d752518fba86fcd001` |
| Trojan evaluation | 2025-02-07 16:37:47 | 133 | `c6c8db2c187607cdb2d8bfd6c7192c316429c84fcdf77e9011e66ac6c86a870c` |

All three images are 4,412,228,315 bytes and use compatible Windows build 22621, 64-bit kernel symbols. Distinct image hashes support capture separation but do not establish statistical independence or different underlying testbeds.

![Experimental design and dataset separation](figures/publication/F02_Experimental_Design.png)

*Three distinct research tracks; snapshot-level classification and process-level prioritization must not be combined into one accuracy result.*

## Memory and event-log investigation

The evaluation captures were analyzed using process inventory, process hierarchy, command lines, DLL mappings, handles, virtual address descriptors (VADs), loader mappings, services, kernel modules and Malfind evidence. Additional private executable-writable memory regions were identified separately. Process and network scanning (`psscan`, `netscan`) were deferred for the expanded raw-memory pilot; their absence is not negative evidence.

The original detector implements R1–R4 for suspicious Office/script relationships, encoded command lines, unexpected system paths and temporary-directory execution. The expanded event-log detector adds R5–R10 for log clearing, Office-to-interpreter relationships, encoded PowerShell, temporary-path execution, remote-thread creation and process-tampering events. These indicators require interpretation and are not definitive maliciousness labels.

### Cross-source correlation

- Parse EVTX records with source file hashes, event identifiers and timestamps.
- Reconstruct Sysmon activity by source identity and ProcessGuid.
- Match memory inventory to process-creation events using PID, normalized image name and creation-time agreement within one second.
- Validate parent and lifecycle context before associating selected events.
- Preserve ambiguous, unavailable and conflicting evidence rather than forcing a match.
- Associate Event 8 using its source-process role; this does not establish target-process attribution.

| Measure | Benign evaluation | Trojan evaluation | Combined |
|---|---:|---:|---:|
| Memory processes | 138 | 133 | 271 |
| Sysmon events parsed | 98,281 | 155,295 | 253,576 |
| Unique process identity candidates | 89 | 41 | 130 |
| Parent-corroborated, log-eligible processes | 81 | 38 | 119 |
| Associated events | 79,737 | 42,133 | 121,870 |

Log association eligibility covers 43.91% of the evaluation population. Eligibility and association counts are coverage measures, not attribution accuracy or proof of complete monitoring. Unassociated findings, including the Trojan log's WMIADAP Event 25 indicator, require separate examination.

Of 271 processes, 130 (47.97%) had a unique identity candidate, and 119 (43.91%) met the parent/lifecycle eligibility policy. The associated event count represents 48.06% of the parsed event population. The remaining events are not necessarily irrelevant or invalid; they are outside the selected association policy. In particular, an Event 25 observation outside this inventory cannot be silently discarded or counted as a negative process-level result.

![Cross-source evidence correlation](figures/publication/F03_Cross_Source_Correlation.png)

*Identity, temporal and lifecycle checks preserve evidence uncertainty.*

![Evidence association coverage](figures/publication/F04_Evidence_Association.png)

*130 unique identity candidates, 119 eligible processes and 121,870 associated events; coverage is not attribution accuracy.*

## Supervised machine learning: aggregate memory features

The `ml_v2/` experiment operates on snapshot-level aggregate memory features, not individual processes. The consolidated dataset contains 9,631 records. Eight records were quarantined; the remaining records were divided into 5,798 training, 1,948 validation and 1,877 test records using candidate grouping constraints. These constraints reduce observed overlap but do not prove execution independence.

Dummy, logistic regression and Random Forest models were compared. The selected Random Forest uses 300 trees, 47 variable numerical features and training-only preprocessing. Its score threshold was selected on validation data and frozen before test evaluation.

### Internal test results

| Metric | Random Forest |
|---|---:|
| Accuracy | 74.69% |
| Balanced accuracy | 69.63% |
| Precision | 92.97% |
| Recall | 76.55% |
| Specificity | 62.70% |
| False-positive rate | 37.30% |
| F1 | 83.97% |
| ROC-AUC | 0.77584 |
| Average precision | 0.95388 |

Confusion matrix: TN = 158, FP = 94, FN = 381, TP = 1,244. The majority baseline has 86.57% accuracy and 50% balanced accuracy, illustrating the importance of class imbalance. Group-bootstrap intervals for balanced accuracy (approximately 64.88–74.23%) and ROC-AUC (0.7242–0.8232) are conditional on the grouping assumptions.

**How to interpret these metrics:** precision is the fraction of predicted malware snapshots labelled malware; recall is the fraction of labelled malware snapshots flagged; specificity is the fraction of labelled benign snapshots correctly rejected. Balanced accuracy averages recall and specificity, giving both classes equal weight. ROC-AUC measures ranking discrimination across thresholds. The high precision does not imply reliable benign rejection: 94 of 252 benign test records were flagged, and the model missed 381 of 1,625 malware-labelled records. The results concern publisher-labelled snapshots, not individual processes.

Validation permutation and ablation analysis identified heavy dependence on `pslist.nprocs64bit`, creating a potential environment-specific shortcut. Removing that feature reduced validation balanced accuracy from 79.04% to 70.93%. Duplicate sensitivity was also investigated. Model scores are not calibrated malware probabilities.

![Held-out supervised classification](figures/publication/F05_Supervised_ML_Evaluation.png)

*47-feature Random Forest, 1,877 held-out snapshot records; counts and percentages refer to publisher labels.*

![Feature dependence and ablation](figures/publication/F06_Feature_Dependence_and_Ablation.png)

*Validation permutation importance and refitted ablation results reveal potential dataset-specific shortcuts.*

### External transfer experiment

A separate Random Forest was trained using three harmonized memory features compatible with the CIC-MalMem-2022 mirror (58,596 records). The full 47-feature internal model was not externally evaluated.

| Metric | Three-feature external transfer |
|---|---:|
| Balanced accuracy | 46.78% |
| ROC-AUC | 0.52855 |
| Recall | 55.61% |
| Specificity | 37.94% |

The external result is negative: the tested transfer configuration did not outperform the 50% balanced-accuracy baseline at its frozen threshold. Feature-definition differences and dataset shift limit generalization.

![External transfer evaluation](figures/publication/F07_External_Transfer_Evaluation.png)

*Separate three-feature Random Forest, 58,596 external mirror records; weak generalization is a negative result.*

## Process-level Isolation Forest

The expanded hybrid experiment uses a separate publisher-labelled Benign reference image containing 139 processes. Evaluation uses the other two images (271 processes). Evaluation captures were inspected before the model experiment, but their numerical feature data were excluded from fitting and threshold estimation.

The eight common plugins are `pslist`, `pstree`, `cmdline`, `dlllist`, `handles`, `vadinfo`, `ldrmodules` and `svcscan`.

### Why Isolation Forest?

Independent malicious/benign labels for individual processes are unavailable, so supervised process-level classification would require unsupported labels. Isolation Forest instead isolates unusual feature combinations through randomized tree partitions; observations that are easier to isolate receive higher anomaly scores under our score convention. It is appropriate for exploratory prioritization without process-level training labels. A reference capture labelled Benign provides a baseline, not a guarantee that every training process is benign or representative. The 95th-percentile training threshold is a fixed review policy, not a validated operating point for malware detection.

### Model configuration

| Parameter | Value |
|---|---|
| Algorithm | Isolation Forest |
| Estimators | 200 |
| Random seed | 42 |
| Maximum samples | Auto (139 effective) |
| Contamination | Auto |
| Missing-value treatment | Training-only median imputation |
| Candidate / selected features | 16 / 14 |
| Threshold policy | 95th percentile of training anomaly scores |
| Frozen threshold | 0.5549813452100737 |
| Score definition | Negative `score_samples`; higher means more unusual |
| Flag condition | Score greater than or equal to threshold |

Selected features: `threads`, `child_count`, `wow64`, `command_length`, `command_missing`, `path_length`, `dll_record_count`, `observed_handle_count`, `process_handle_count`, `thread_handle_count`, `vad_region_count`, `private_vad_ratio`, `executable_vad_ratio`, `running_service_count`.

| Feature group | Forensic meaning | Interpretation caveat |
|---|---|---|
| Threads, child count, WOW64 | Process activity, observed hierarchy and compatibility mode | System roles differ substantially; rarity is not maliciousness. |
| Command length, command missing, path length | Available execution context | Length alone does not establish suspicious content; missing context may reflect extraction limitations. |
| DLL record count | Observed loaded-library records | Large applications can naturally load many libraries. |
| Observed handle count, process handles, thread handles | Observed object references | High counts may reflect legitimate system activity; counts are not proof of injection. |
| VAD count, private VAD ratio, executable VAD ratio | Observed virtual-memory layout and protection characteristics | Executable or private memory can be legitimate, including runtime-generated code. |
| Running service count | Observed running services associated with the PID | No observed association is not proof that a process never hosted a service. |

VAD means virtual address descriptor; WOW64 identifies 32-bit application compatibility on 64-bit Windows. Missing plugin records are not automatically treated as zero measurements. The training-fitted imputer supplies numerical values solely for scoring; it does not recover evidence.

The training audit found `path_missing` identical to `command_missing` and `loader_mapping_count` highly redundant with `dll_record_count`; those two candidates were excluded. Identifiers are not model inputs. Missing artifact measurements are preserved before imputation. Seven training processes met the frozen threshold; this is not a false-positive-rate estimate.

Frozen model SHA-256: `4ddbb9750efeb73e92d4181de088d3989c74bd238cb4e47ace158d9679a5c380`.

![Frozen Isolation Forest methodology](figures/publication/F08_Frozen_Isolation_Forest.png)

*Separate reference capture (139 processes), training-only preprocessing, 14 selected features and a fixed threshold applied to 271 evaluation processes without refitting.*

## Rules-only, ML-only and hybrid comparison

The selected process-level rules baseline is narrower than the complete historical detector:

| Rule | Indicator |
|---|---|
| M1 | Malfind region observed |
| M2 | Additional private RWX memory region |
| L1 | Eligible Sysmon Event 8 (source role) |
| L2 | Eligible Sysmon Event 25 |

| Method | Benign (138) | Trojan (133) | Total (271) | Flagged workload |
|---|---:|---:|---:|---:|
| Selected rules-only | 3 | 2 | 5 | 1.8450% |
| Frozen ML-only | 7 | 6 | 13 | 4.7970% |
| Hybrid union | 8 | 7 | 15 | 5.5351% |

Overlap: 2 rules-exclusive, 10 ML-exclusive, 3 shared, 256 flagged by neither. Jaccard similarity is 0.20. The hybrid union increases candidate coverage threefold relative to the selected rules baseline by design; it does not demonstrate increased detection accuracy.

![Hybrid alert coverage and overlap](figures/publication/F09_Hybrid_Alert_Coverage.png)

*Five selected rule alerts and thirteen ML alerts overlap in three processes; their union contains fifteen candidates. Coverage is not detection accuracy.*

### Explainable priority policy

| Tier | Condition | Processes |
|---|---|---:|
| P1 | Both rules and ML flag | 3 |
| P2 | Rules flag, ML does not | 2 |
| P3 | ML flags, rules do not | 10 |
| P4 | Neither flags; cross-source association insufficient | 144 |
| P5 | Neither flags; log association eligible | 112 |

The policy was specified after observing the baseline results. P1–P3 constitute the 15 flagged candidates; P4 identifies separate evidence-coverage review needs. P5 is not a benign classification. Rule and ML signals may depend on shared artifacts and are not independent confirmations.

SearchHost was flagged by both methods in both captures. Both PowerShell processes triggered M2 but fell below the anomaly threshold. System and Registry were statistical anomalies in both captures. These observations illustrate complementarity and the potential for ordinary system activity to appear unusual.

![Five evidence-aware priority tiers](figures/publication/F10_Evidence_Aware_Priorities.png)

*The fifteen flagged candidates and 144 additional evidence-coverage review cases are distinguished. P5 does not imply benignness.*

### Worked example: how the final review queue is produced

| Capture / process | PID | Rule | Anomaly score | Priority | Interpretation |
|---|---:|---|---:|---|---|
| Trojan / SearchHost.exe | 3508 | M1 | 0.699738 | P1 | Both signals flag; inspect the memory region and associated log context. |
| Benign / WWAHost.exe | 6656 | M1 | 0.597589 | P1 | Both signals flag, but log association is not eligible. Dual-signal status does not imply full corroboration. |
| Trojan / PowerShell.exe | 5052 | M2 | 0.400824 | P2 | Private RWX indicator retained even though ML is below threshold. |
| Benign / System | 4 | None | 0.737698 | P3 | High statistical score without a selected rule indicator; three selected features are missing. |

RWX denotes readable, writable and executable memory. M1 and M2 are observed forensic indicators, not verified malware labels. The threshold is 0.5549813452100737. For example, PowerShell remains a review candidate because the union policy preserves M2 regardless of its ML score. SearchHost also appears in the Benign capture, so agreement alone is not sufficient to establish maliciousness.

The hybrid queue contains 15 flagged processes (5.5351% of the population), but another 144 processes require evidence-coverage review. The 256 processes flagged by neither component must not be described as confirmed benign. No precision, recall or accuracy can be calculated for this hybrid experiment without independent process labels.

![Process-level forensic case study](figures/publication/F11_Process_Level_Case_Study.png)

*Four observed processes illustrate shared, rule-only and ML-only signals, including missing evidence and a fixed anomaly threshold.*

## Robustness: missing-data sensitivity

With the model and threshold unchanged, missing values were alternatively filled using training marginal Q25, median and Q75 statistics.

| Imputation | ML flags |
|---|---:|
| Median (primary) | 13 |
| Q25 | 14 |
| Q75 | 14 |

270 of 271 flags remained unchanged (99.63%); among 18 incomplete-feature processes, 17 remained unchanged (94.44%). All 253 complete-feature records retained their scores. Only Benign `memcompression` PID 1900 crossed the threshold under the alternatives. The primary results were not modified. These scenarios do not reconstruct evidence or prove classification correctness.

The Memory Compression process had six missing selected features. Its score changed from 0.551571 (median) to 0.557218 (Q25) and 0.560394 (Q75), crossing the fixed threshold. System and Registry remained flagged in both captures under all three scenarios. The incomplete-record stability rate is particularly informative because complete records are unaffected by the imputation substitution by construction.

![Frozen-model missing-data robustness](figures/publication/F12_Missing_Data_Robustness.png)

*270 of 271 flags are stable across the tested training-derived imputations; the only changed flag is the Memory Compression process.*

## Computational performance

Nine operations were benchmarked with one warm-up and ten measured repetitions each (90 measurements), on one machine using warm-cache processing.

| Operation | Benign mean (ms) | Trojan mean (ms) |
|---|---:|---:|
| Feature extraction from existing CSVs | 472.626 | 440.957 |
| Frozen model scoring | 2.470 | 2.635 |
| Selected rules evaluation | 118.432 | 64.060 |
| Hybrid integration | 46.954 | 28.866 |

Combined hybrid integration: mean 75.839 ms, median 74.512 ms, standard deviation 3.777 ms, descriptive P95 81.863 ms. The eight-plugin raw training extraction separately took 145.36 seconds; model fitting took 76.525 ms. Integration uses existing rule and ML artifacts, so it is not raw-memory-to-report latency. Peak memory usage was not measured.

![Stage-level computational performance](figures/publication/F13_Computational_Performance.png)

*Ninety warm-cache measurements characterize individual stages using existing artifacts. Combined integration averages 75.839 ms; this is not end-to-end raw-memory latency.*

## Major contributions and research conclusions

| Contribution | Demonstrated evidence |
|---|---|
| Provenance-aware correlation | 119 eligible process associations and 121,870 associated events, with explicit uncertainty retained. |
| Capture-separated anomaly scoring | 139 reference processes, 14 selected features, frozen threshold and model evaluated on 271 other process records. |
| Explainable hybrid prioritization | Five review tiers; all five selected rule alerts and all thirteen ML alerts retained in a union of fifteen candidates. |
| Robustness and performance characterization | Three imputation scenarios, 90 stage-level runtime measurements and documented boundaries. |
| Reproducible local software behavior | 245 unit/regression tests plus 12 synthetic cases repeated in a fresh same-machine environment. |

The central result is complementarity, not proven malware detection improvement. The supervised model's weak external transfer and the repeated statistical anomalies among Windows system processes show why dataset-specific performance and anomaly rankings should not substitute for forensic interpretation.

## Repository structure

```text
forensic_logs/          EVTX parsing, reconstruction, behavioral analysis
forensic_correlation/   Normalization, alignment, identity, lifecycle, integration
hybrid_forensics/       Process features, quality, training, inference, priorities
ml/                     Historical RedLine anomaly detection
ml_v2/                  Aggregate classification and external transfer experiments
tests/                  Synthetic, regression and artifact-dependent tests
figures/                Research figures (review before publishing)
references/             Reference materials (review redistribution rights)
requirements.txt       Direct dependency constraints
requirements-lock.txt  Historical dependency lock
requirements-lock-v2.txt  Verified 24-package environment lock
```

Root scripts preserve original detector and reconstruction implementations. Raw datasets, generated reports and serialized models are local artifacts excluded from version control by default.

## Installation

The verified local environment uses Python 3.9.6, Volatility 3 2.28.2, pandas 2.2.2, NumPy 1.26.4, scikit-learn 1.5.1, SciPy 1.13.1 and joblib 1.4.2. Use the updated lock file for reproducing the recorded experiment. Python 3.9 is a historical compatibility environment, not a recommendation for a new production deployment.

```bash
python3 --version  # verified experiment used Python 3.9.6
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-lock-v2.txt
python -m pip check
vol --help
```

## Running the expanded experiment

The commands below require the corresponding local artifacts. A source-only clone does not include raw images, generated manifests, the frozen model or historical reports. Obtain authorized dataset copies, verify provenance and use a separate working directory when regenerating outputs. Many modules deliberately refuse to overwrite existing output files.

### Execution prerequisites by stage

| Stage | Inputs required |
|---|---|
| Feature extraction | Eight validated plugin CSVs and their integrity manifest for each capture |
| Correlation and selected rules | Evaluation memory indicators, parsed Sysmon records, identity/lifecycle reports and integrated evidence |
| Frozen model inference | Audited evaluation features and the original trusted model bundle with matching metadata and fingerprint |
| Hybrid and comparative reporting | Both selected rules reports and ML score reports, corresponding features and source evidence |
| Full artifact-dependent regression | Existing experimental artifacts in the recorded local paths |

The commands below cover the expanded hybrid stages, not a one-command reconstruction of all earlier experiments. A reader can understand the research without those artifacts, but reproducing it requires the separately preserved inputs and extraction procedures. A source-only clone cannot recreate the exact frozen model merely by running the training command.

### 1. Inspect a memory image and extract artifacts

```bash
vol -f "$MEMORY_IMAGE" windows.info.Info
vol -q -r csv -f "$MEMORY_IMAGE" windows.pslist.PsList > pslist.csv
```

For the process feature extractor, use these eight plugin identifiers with the same CSV renderer: `windows.pslist.PsList`, `windows.pstree.PsTree`, `windows.cmdline.CmdLine`, `windows.dlllist.DllList`, `windows.handles.Handles`, `windows.vadinfo.VadInfo`, `windows.ldrmodules.LdrModules`, and `windows.svcscan.SvcScan`. Save their outputs as `pslist.csv`, `pstree.csv`, `cmdline.csv`, `dlllist.csv`, `handles.csv`, `vadinfo.csv`, `ldrmodules.csv`, and `svcscan.csv` under the intended capture directory. The training feature pipeline does not require log acquisition; the evaluation rule pipeline additionally requires integrated Malfind, additional RWX and eligible Sysmon evidence. Record tool version, commands, exit status, CSV schemas, row counts, file sizes and SHA-256 fingerprints. The feature extractor expects `artifact_integrity_manifest.csv` with the corresponding file records (`filename`, `size_bytes`, `sha256`). A manifest should describe validated outputs, not be used to bless failed or incomplete extraction. The original extraction runs used separately recorded acquisition and extraction procedures; this README does not claim that the commands shown automate raw acquisition or the entire extraction pipeline.

### 2. Generate and audit process features

For the reference training capture (use equivalent dataset-specific paths for `benign` and `trojan`):

```bash
python -m hybrid_forensics.process_features \
  --memory-dir reports/memory/training_benign \
  --output reports/hybrid_v1/training_benign_process_features.csv \
  --metadata reports/hybrid_v1/training_benign_feature_metadata.json

python -m hybrid_forensics.feature_quality \
  --features reports/hybrid_v1/training_benign_process_features.csv \
  --metadata reports/hybrid_v1/training_benign_feature_metadata.json \
  --output reports/hybrid_v1/training_benign_feature_quality.json
```

### 3. Train the reference model

```bash
python -m hybrid_forensics.train_anomaly_model \
  --features reports/hybrid_v1/training_benign_process_features.csv \
  --metadata reports/hybrid_v1/training_benign_feature_metadata.json \
  --quality reports/hybrid_v1/training_benign_feature_quality.json \
  --output-dir reports/hybrid_v1/frozen_model
```

The v1 training and inference modules enforce experiment-specific populations and model identity. A newly serialized model may have a different fingerprint across environments; do not bypass the frozen-model guard or represent a newly trained model as the original. Load only trusted, verified local joblib files.

### 4. Evaluate the preserved baseline and frozen model

Requires the existing integrated correlation reports and audited feature files. Repeat with `DATASET=trojan` for the second capture.

```bash
DATASET=benign
python -m hybrid_forensics.rules_baseline \
  --input "reports/correlation_v1/${DATASET}_integrated_evidence.json" \
  --output "reports/hybrid_v1/${DATASET}_rules_baseline.json"

python -m hybrid_forensics.anomaly_inference \
  --dataset "$DATASET" \
  --features "reports/hybrid_v1/${DATASET}_process_features.csv" \
  --metadata "reports/hybrid_v1/${DATASET}_feature_metadata.json" \
  --quality "reports/hybrid_v1/${DATASET}_feature_quality_v2.json" \
  --model-dir reports/hybrid_v1/frozen_model \
  --output-dir "reports/hybrid_v1/ml_only/${DATASET}"

python -m hybrid_forensics.hybrid_priority \
  --dataset "$DATASET" \
  --output "reports/hybrid_v1/hybrid/${DATASET}_hybrid.json"
```

The evaluation quality filenames above refer to the corrected v2 quality reports; use those exact filenames when generating the evaluation audits. Existing manifests should be checked before proceeding.

### 5. Generate comparative and robustness reports

After both hybrid reports have been created:

```bash
python -m hybrid_forensics.comparative_evaluation
python -m hybrid_forensics.missing_data_sensitivity
python -m hybrid_forensics.performance_benchmark
```

Primary local outputs include:

- `reports/correlation_v1/final_integrated_report.json`
- `reports/hybrid_v1/comparative_evaluation/comparative_evaluation.json`
- `reports/hybrid_v1/comparative_evaluation/comparative_evaluation.md`
- `reports/hybrid_v1/comparative_evaluation/method_comparison.csv`
- `reports/hybrid_v1/comparative_evaluation/priority_distribution.csv`
- `reports/hybrid_v1/comparative_evaluation/prioritized_review_queue.csv`
- `reports/hybrid_v1/missing_data_sensitivity/sensitivity_summary.json`
- `reports/hybrid_v1/performance_benchmark/benchmark_summary.json`
- `reports/reproducibility/reproducibility_summary.json`

These paths describe locally generated outputs, not files guaranteed to be included in the public repository.

## Testing and reproducibility

```bash
python -m unittest discover -s tests -v
python validate_detector.py
python -m pip check
```

The verified original environment passed 245 unit/regression checks and 12 controlled synthetic detector cases. The separate fresh environment reproduced all 257 checks using the same 24 pinned packages and existing local artifacts. Regression runtimes were 5.537 and 5.649 seconds respectively. Tests that depend on experimental artifacts may skip in a source-only clone; report skips separately and do not claim the complete 257 checks ran if artifacts are missing.

To validate recorded artifacts from the project root:

```bash
shasum -a 256 -c reports/hybrid_v1/frozen_model_sha256.txt
shasum -a 256 -c reports/hybrid_v1/comparative_evaluation_sha256.txt
shasum -a 256 -c reports/hybrid_v1/sensitivity_sha256.txt
shasum -a 256 -c reports/hybrid_v1/performance_sha256.txt
shasum -a 256 -c reports/reproducibility/final_reproducibility_sha256.txt
```

The reproducibility summary records a successful observed run. It is not an independently executed test harness. Raw-data reexecution and cross-machine reproduction have not been established.

![Software validation and reproducibility](figures/publication/F14_Software_Validation_and_Reproducibility.png)

*245 unit and regression tests plus 12 synthetic detector cases passed in both same-machine environments using existing experimental artifacts.*

## Historical experiment

All 14 current research figures are available in [`figures/publication/`](figures/publication/) in high-resolution PNG and vector SVG formats.

The original RedLine experiment used 100 processes, 17 candidate features and 12 active variable features in its baseline Isolation Forest. Two `oneetx.exe` candidates (PIDs 5480 and 5896) ranked eighth and ninth. A second snapshot was scored without retraining, but its provenance was not independently established. Original trained artifacts could not be recovered during the expanded study; this historical result is retained as reported, not claimed as newly reproduced. Legacy code remains under `ml/` and the root detector and reconstruction scripts. The new capture-separated experiment is not a recreation of the original model.

## Limitations and future work

- Independent process-level malware labels and blinded analyst comparisons are unavailable. Real-world hybrid precision, recall, false-positive rate and detection accuracy cannot be established.
- The reference anomaly model uses one training capture; evaluation captures were inspected previously and may share a testbed. Capture-separated inference is not a blinded or statistically independent trial.
- The hybrid priority policy is post-hoc, and its union increases review coverage by design. The 15 flagged candidates do not include all 144 evidence-coverage review cases.
- Process identity and event associations remain conditional on the observed evidence; logs may be incomplete and PID reuse or name truncation may complicate matching.
- The aggregate supervised model exhibits potential dataset shortcuts, class imbalance and limited external transfer. Its metrics cannot be transferred to the process-level hybrid method.
- The tested imputation scenarios use marginal statistics and do not establish robustness to arbitrary missingness.
- Raw acquisition uses local hash baselines; publisher authenticity is not independently established. The external mirror also has provenance limitations.
- The implementation is Windows-focused. End-to-end latency, peak memory, cross-machine reproduction and independent raw-data reexecution remain future work.
- The experiment-specific v1 model and population checks support reproducibility but require deliberate redesign for general-purpose deployment.

## References and repository

- [Volatility 3](https://github.com/volatilityfoundation/volatility3)
- [Microsoft Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [BCCC-MalMem-SnapLog-2025 dataset directory](http://bccc.laps.yorku.ca/BCCC-MalMem-SnapLog-2025/)
- [BCCC-Mal-NetMemLog-2026 dataset directory](http://bccc.laps.yorku.ca/BCCC-Mal-NetMemLog-2026/)
- [CIC-MalMem-2022 publisher](https://www.unb.ca/cic/datasets/malmem-2022.html)
- [CIC-MalMem-2022 mirror used for exploratory transfer](https://huggingface.co/datasets/bvk/CIC-MalMem-2022)
- [Project repository](https://github.com/ibansal3-beep/ai-augmented-memory-forensics)

## Conclusion

Team KIRB demonstrates a functional, traceable framework that combines memory forensics, event-log evidence and machine learning to prioritize Windows process investigation. The hybrid policy retains five selected forensic alerts and thirteen statistical alerts in a fifteen-process union, making both complementary and shared signals visible. The experiments establish reproducible local software behavior, limited imputation robustness and measured stage-level runtime. They do not establish independently validated malware detection superiority. The next scientific step is to evaluate the frozen methodology on independently labelled processes, multiple independent captures and blinded analyst reviews before making claims about detection effectiveness or operational workload reduction.

---

## Published Experimental Results

Machine-readable aggregate results are available in
[`research_results/`](research_results/README.md).

| Research component | Supporting results |
|---|---|
| Rules-only, ML-only and hybrid comparison | [Method comparison](research_results/method_comparison.csv) |
| Evidence-aware prioritization | [Priority distribution](research_results/priority_distribution.csv) |
| Complete hybrid evaluation | [Comparative evaluation](research_results/comparative_evaluation.json) |
| Missing-data robustness | [Sensitivity analysis](research_results/sensitivity_summary.json) |
| Computational performance | [Benchmark results](research_results/benchmark_results.csv) |
| Environment reproducibility | [Reproducibility summary](research_results/reproducibility_summary.json) |

These files provide supporting numerical evidence for
the research findings described above. They are aggregate
summaries, not independently verified malware labels
or a complete raw-evidence reproduction package.

---

## Evaluation V2: Research Extensions

Evaluation V2 extends the original AI-augmented memory
forensics framework in response to peer feedback while
preserving the historical forensic pipeline.

### Research Contributions

| Research objective | Implementation |
|---|---|
| Build a real evaluation set | Integrity-verified snapshot dataset and grouped held-out partitions |
| Evaluate ML properly | Four-model comparison, confidence intervals and paired statistical analysis |
| Model uncertainty | Calibration auditing, evidence sufficiency and pre-inference abstention |
| Harden against attackers | Controlled tampering tests, integrity verification and missing-evidence safeguards |
| Demonstrate practical value | Historical workflow reproduction, investigation prioritization and computational benchmarking |

### Dataset and Evaluation

- 8,632 dataset files integrity-verified.
- 7,835 cleaned snapshot observations.
- 4,700 training observations.
- 1,555 validation observations.
- 1,580 held-out test observations.
- Nine dataset categories.
- Conservative grouped partitioning.
- Frozen models and validation-selected thresholds.

### Held-Out ML Performance

| Model | ROC-AUC | Balanced Accuracy |
|---|---:|---:|
| Majority baseline | 0.50000 | 50.00% |
| Logistic Regression | 0.80882 | 74.16% |
| Isolation Forest | 0.63576 | 60.43% |
| Random Forest | 0.83113 | 76.43% |

Random Forest achieved the highest observed ROC-AUC.

A paired group-bootstrap analysis using 5,000 replicates
supported higher ROC-AUC relative to Isolation Forest
and the majority baseline. Its advantage over Logistic
Regression remained inconclusive.

These results concern snapshot-level classification,
not independently verified process-level malware detection.

### Uncertainty-Aware Forensic Inference

The guarded process inference component assesses evidence
completeness before permitting machine learning inference.

Insufficient evidence produces an explicit abstention
rather than an unsupported anomaly score.

Historical evaluation results:

| Measurement | Result |
|---|---:|
| Process records evaluated | 271 |
| Processes scored | 253 |
| Processes withheld from scoring | 18 |
| Historical alerts retained | 15/15 |
| Immediate investigation alerts | 11 |
| Historical alerts routed to evidence recovery | 4 |

The immediate investigation queue decreased by 26.67%.

This is a prioritization result, not a demonstrated
reduction in total analyst workload or false positives.

### Robustness and Integrity

- 88 snapshot robustness experiments.
- 88 snapshot uncertainty experiments.
- 10/10 controlled integrity and tampering checks passed.
- 14/14 pre-inference defensive checks passed.
- 12/12 integrated workflow checks passed.

The integrity safeguards assume trusted reference
fingerprints and do not independently authenticate
evidence acquisition provenance.

### Software Validation

The final expanded local regression suite completed:

| Measurement | Result |
|---|---:|
| Tests passed | 279/279 |
| Failures | 0 |
| Errors | 0 |
| Skipped | 0 |
| Execution time | 5.992 seconds |

These results were obtained with the required historical
experimental artifacts installed.

Artifact-dependent tests may be skipped in a clean
public checkout without the corresponding local data.

### Research Documentation

- [Evaluation V2 overview](evaluation_v2/README.md)
- [Consolidated experimental results](evaluation_v2/EXPERIMENTAL_RESULTS.md)
- [Reproducibility guide](evaluation_v2/REPRODUCIBILITY.md)
- [Proposed analyst evaluation protocol](evaluation_v2/ANALYST_EVALUATION_PROTOCOL.md)
- [Research limitations](evaluation_v2/LIMITATIONS.md)

### Reproducibility Environments

The snapshot experiments used Python 3.12.7.

The historical process evaluation used Python 3.9.6.

Version-pinned dependency specifications:

- [Snapshot evaluation requirements](requirements-snapshot-repro.txt)
- [Historical process evaluation requirements](requirements-repro.txt)

Run regression tests from the repository root:

```bash
python -m unittest discover -s tests -v
```

Historical script reconstruction candidates require
semantic and execution-path review before use.

Independent clean-environment reproduction remains
unverified.

### Research Scope and Limitations

Independent process-level ground truth, externally
validated generalization of the new models and measured
human analyst time savings remain outstanding.

Execution grouping is provisional, and evidence
completeness thresholds require independent confirmation.

Expanded detection coverage and additional operating
systems were intentionally excluded from Evaluation V2.

Raw memory images, private forensic evidence, generated
prediction records and trained model binaries are
excluded from public distribution by default.
