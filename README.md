# AI-Augmented Memory Forensics

**Explainable Windows forensic investigation using Volatility 3, event-log reconstruction, machine learning, evidence correlation, and uncertainty-aware review prioritization.**

---

## Overview

This project develops an evidence-aware forensic investigation framework that combines Windows memory analysis, event-log reconstruction, deterministic forensic indicators, statistical anomaly detection, and provenance-sensitive evidence correlation.

The framework is designed to assist investigators in identifying potentially suspicious processes, reconstructing supporting evidence, and prioritizing investigative review without automatically treating statistical anomalies or suspicious indicators as confirmed malicious activity.

The project comprises three complementary research stages:

1. **Foundational memory forensics:** Suspicious-process detection, evidence reconstruction, temporal validation, and exploratory anomaly ranking.
2. **Hybrid forensic investigation:** Cross-source memory and Sysmon correlation, capture-separated Isolation Forest inference, and explainable investigative prioritization.
3. **Evaluation V2:** Grouped snapshot-level classification, statistical model comparison, uncertainty assessment, evidence sufficiency, controlled integrity testing, and guarded forensic inference.

Process-level anomaly detection and snapshot-level malware classification are distinct analytical tasks. Their results must not be interpreted as a single malware detection accuracy measurement.

---

## Table of Contents

- [Motivation and Research Objectives](#motivation-and-research-objectives)
- [Key Research Results](#key-research-results)
- [System Architecture](#system-architecture)
- [Research Datasets](#research-datasets)
- [Foundational Memory Forensics](#foundational-memory-forensics)
- [Memory and Event-Log Investigation](#memory-and-event-log-investigation)
- [Process-Level Isolation Forest](#process-level-isolation-forest)
- [Hybrid Forensic Prioritization](#hybrid-forensic-prioritization)
- [Intermediate Snapshot Classification](#intermediate-snapshot-classification)
- [External Transfer Evaluation](#external-transfer-evaluation)
- [Evaluation V2](#evaluation-v2)
- [Uncertainty and Evidence Sufficiency](#uncertainty-and-evidence-sufficiency)
- [Controlled Integrity Evaluation](#controlled-integrity-evaluation)
- [Computational Performance](#computational-performance)
- [Software Validation and Reproducibility](#software-validation-and-reproducibility)
- [Repository Structure](#repository-structure)
- [Installation](#installation)
- [Running the Expanded Experiment](#running-the-expanded-experiment)
- [Published Experimental Results](#published-experimental-results)
- [Major Research Contributions](#major-research-contributions)
- [Limitations and Future Work](#limitations-and-future-work)
- [References](#references)
- [Conclusion](#conclusion)

---

## Motivation and Research Objectives

Memory forensics provides access to volatile evidence that may not be recoverable through conventional disk-based investigation. Such evidence includes running processes, loaded libraries, executable paths, command-line arguments, memory mappings, handles, and recovered network objects.

However, individual memory artifacts do not necessarily establish malicious behavior. Legitimate Windows processes can exhibit unusual resource consumption, private executable memory, or statistically anomalous characteristics.

Windows event logs provide complementary behavioral and temporal context, but their coverage may be incomplete. Process identifier reuse, ambiguous timestamps, missing artifacts, and inconsistent evidence can introduce unsupported associations.

Traditional forensic workflows also require investigators to manually reconcile multiple independent artifact sources.

This project addresses the following research question:

> How can deterministic forensic reasoning and statistical anomaly detection be integrated to support explainable, evidence-aware investigative prioritization while preserving provenance and uncertainty?

### Research Challenges

| Research challenge | Proposed approach |
|---|---|
| Fragmented forensic artifacts | Structured artifact normalization and process-centered evidence reconstruction |
| Process identity ambiguity | PID, process-name, timestamp, parent, and lifecycle validation |
| Limited deterministic detection coverage | Complement rule-based indicators with anomaly detection |
| Missing process-level ground truth | Separate unsupervised process prioritization from supervised snapshot classification |
| Dataset leakage | Conservative grouped train, validation, and test partitions |
| Class imbalance | Balanced accuracy, class-specific metrics, and comparative evaluation |
| Missing forensic evidence | Explicit completeness assessment and guarded inference |
| Modified research artifacts | SHA-256 manifests and integrity verification |
| Uncertain model predictions | Calibration auditing and explicit abstention |
| Practical investigative utility | Review-priority analysis and computational benchmarking |

### Research Objectives

1. Extract and normalize heterogeneous Windows memory artifacts.
2. Implement transparent and explainable suspicious-process detection.
3. Reconstruct process-centered evidence using identity and temporal checks.
4. Correlate memory-derived evidence with available Windows event logs.
5. Evaluate complementary process-level anomaly detection.
6. Compare alternative snapshot-level machine-learning models.
7. Reduce identifiable dataset leakage through grouped evaluation.
8. Quantify statistical uncertainty in model comparisons.
9. Evaluate missing-evidence behavior and integrity safeguards.
10. Assess computational feasibility and preserve reproducible research artifacts.

### Connection to Fossil Research

The assigned research paper, *An OS-agnostic Approach to Memory Forensics*, introduces Fossil, a framework that recovers meaningful memory structures through pointer topology and supports seed-based and seedless investigation.

This project adopts the conceptual importance of structural relationships and investigative prioritization.

However, the two approaches operate at different analytical levels.

| Dimension | Fossil | This project |
|---|---|---|
| Primary purpose | Memory structure recovery | Interpretation and prioritization of recovered evidence |
| Structural reasoning | Pointer topology | Process relationships and cross-source evidence |
| Extraction approach | OS-agnostic structure recovery | Windows-specific Volatility 3 extraction |
| Investigation guidance | Seed-based and seedless analysis | Deterministic rules and anomaly-assisted review |
| Evaluation focus | Structure recovery | Evidence correlation, prioritization, classification, and reliability |

The project does not reproduce Fossil's memory recovery algorithms or claim operating-system-independent forensic extraction.

---

## Key Research Results

### Process-Level Forensic Investigation

| Measurement | Result |
|---|---:|
| Expanded raw memory captures | 3 |
| Process records across expanded captures | 410 |
| Reference training processes | 139 |
| Evaluation processes | 271 |
| Selected process features | 14 |
| Parsed Sysmon records | 253,576 |
| Associated Sysmon events | 121,870 |
| Log-eligible processes | 119 |
| Processes flagged by selected rules | 5 |
| Processes flagged by frozen ML | 13 |
| Shared rule and ML alerts | 3 |
| Rules-exclusive alerts | 2 |
| ML-exclusive alerts | 10 |
| Hybrid review candidates | 15 |
| Hybrid flagged process proportion | 5.5351% |
| Anomaly flag stability across tested imputations | 99.63% |

### Evaluation V2

| Measurement | Result |
|---|---:|
| Integrity-verified dataset files | 8,632 |
| Original snapshot CSV observations | 8,629 |
| Cleaned snapshot observations | 7,835 |
| Training observations | 4,700 |
| Validation observations | 1,555 |
| Held-out test observations | 1,580 |
| Random Forest ROC-AUC | 0.83113 |
| Random Forest balanced accuracy | 76.43% |
| Paired group-bootstrap replicates | 5,000 |
| Guarded process observations scored | 253 |
| Guarded process observations withheld | 18 |
| Immediate guarded review candidates | 11 |
| Historical alerts routed to evidence recovery | 4 |

### Software and Research Integrity

| Measurement | Result |
|---|---:|
| Foundational software checks | 30/30 |
| Historical expanded software checks | 257/257 |
| Final recorded local regression tests | 279/279 |
| Latest independent successful regression entries | 269 |
| Latest independent assertion failures | 2 |
| Latest independent import errors | 1 |
| Latest independent skipped classes | 0 |
| Registered research files independently checked | 334/334 |
| Parsed Sysmon records independently checked | 253,576 |

The hybrid union demonstrates complementary investigative coverage rather than independently validated malware detection superiority.

The snapshot-level results concern publisher-labelled aggregate memory observations and must not be transferred to individual processes.

---

## System Architecture

The framework operates above the forensic artifact extraction layer.

```text
Windows Memory Image                  Windows EVTX / Sysmon
        |                                      |
        v                                      v
Volatility 3 Extraction             Event Parsing and Reconstruction
        |                                      |
        v                                      v
Memory Artifact Normalization       Event Identity and Time Normalization
        |                                      |
        +------------------+-------------------+
                           |
                           v
             Cross-Source Evidence Correlation
                           |
             Identity / Temporal / Lifecycle
                       Validation
                           |
                           v
              Process-Centered Evidence
                           |
          +----------------+----------------+
          |                                 |
          v                                 v
Deterministic Forensic Rules       Numerical Process Features
          |                                 |
          |                       Evidence Sufficiency Check
          |                                 |
          v                                 v
Explainable Rule Indicators        Frozen Isolation Forest
          |                                 |
          |                      Score or Explicit Abstention
          |                                 |
          +----------------+----------------+
                           |
                           v
                Hybrid Review Prioritization
                           |
                           v
              Analyst Investigation and Review
```

The evidence-sufficiency stage represents the experimental guarded extension evaluated in Evaluation V2. It is not enabled by default in every historical execution entry point.

![End-to-end research framework](figures/publication/F01_Research_Framework.png)

*Figure 1. Historical integrated process-level research framework.*

### Workflow

1. **Evidence acquisition and preservation**

   Record source identity, capture time, file size, and SHA-256 fingerprints. Preserve original evidence separately from generated analytical outputs.

2. **Artifact extraction**

   Use Volatility 3 to recover memory artifacts and parse available Windows event logs into structured event records.

3. **Normalization**

   Normalize process identifiers, names, executable paths, timestamps, and recovered object offsets.

4. **Evidence correlation**

   Associate compatible memory and event-log observations using process identity, temporal consistency, parent relationships, and lifecycle validation.

5. **Deterministic forensic analysis**

   Evaluate explicit indicators and retain the underlying evidence responsible for each finding.

6. **Numerical feature extraction**

   Transform process observations into a selected numerical feature representation while retaining missingness information.

7. **Anomaly inference**

   Apply a frozen Isolation Forest model trained on a separate reference capture.

8. **Guarded inference**

   In the experimental guarded workflow, assess evidence completeness before allowing ML scoring.

9. **Hybrid prioritization**

   Combine independent rule findings and eligible anomaly scores into explainable investigative priorities.

10. **Reporting and analyst review**

    Present supporting artifacts, uncertainty, and provenance without automatically declaring an observation malicious.

### Separation of Analytical Tasks

The project maintains two distinct machine-learning branches:

| Analytical branch | Prediction unit | Purpose |
|---|---|---|
| Process-level Isolation Forest | Individual recovered process | Statistical anomaly prioritization |
| Snapshot-level classification | Aggregate memory snapshot | Classification against publisher-provided dataset labels |

The supervised snapshot classifier is not an input to the historical process-priority policy.

---

## Research Datasets

| Dataset | Research purpose |
|---|---|
| CyberDefenders RedLine | Foundational suspicious-process detection and evidence reconstruction |
| Historical WinDump | Exploratory frozen-model transfer |
| BCCC-MalMem-SnapLog-2025 | Raw memory and Windows event-log investigation |
| BCCC-Mal-NetMemLog-2026 | Aggregate memory snapshot classification and Evaluation V2 |
| CIC-MalMem-2022 | Exploratory external transfer using a third-party mirror |

The datasets support different research questions and are not pooled into one training population.

Publisher-provided capture or snapshot labels are not automatically assigned to individual processes.

The equivalence of the CIC-MalMem-2022 third-party mirror to the original publisher dataset has not been independently authenticated.

### Expanded Raw Capture Inventory

| Capture role | Capture timestamp (UTC) | Processes |
|---|---|---:|
| Benign training | 2025-02-14 21:19:46 | 139 |
| Benign evaluation | 2025-02-14 21:54:45 | 138 |
| Trojan evaluation | 2025-02-07 16:37:47 | 133 |

All three expanded images are recorded as 4,412,228,315 bytes and use compatible Windows build 22621, 64-bit kernel symbols.

### Registered Memory Image Fingerprints

**Benign training**

```text
27e2d30d89cd341f65d8339de07a6672c8971f9b7df805105d96b79a57923bba
```

**Benign evaluation**

```text
81d87020b24928baf903f100b8decd949af442b81f36d7d752518fba86fcd001
```

**Trojan evaluation**

```text
c6c8db2c187607cdb2d8bfd6c7192c316429c84fcdf77e9011e66ac6c86a870c
```

Distinct fingerprints establish that the registered files differ. They do not independently establish execution independence, acquisition authenticity, or different underlying experimental environments.

Original memory images are retained locally and are excluded from public distribution because of their size and evidence-handling considerations.

![Experimental design and dataset separation](figures/publication/F02_Experimental_Design.png)

*Figure 2. Historical experimental tracks. Evaluation V2 extends the aggregate snapshot evaluation separately.*

---

## Foundational Memory Forensics

The initial implementation investigates Windows memory using Volatility 3 and transparent Python-based forensic rules.

### Foundational Artifact Collection

| Plugin | RedLine | WinDump |
|---|---:|---:|
| `pslist` | 100 | 139 |
| `pstree` | 100 | 139 |
| `cmdline` | 100 | 139 |
| `psscan` | 103 | 160 |
| `netscan` | 113 | 174 |
| Total artifact records | 516 | 690 |

These are recovered artifact-record counts, not counts of unique processes or verified network connections.

### Explainable Detection Rules

| Rule | Indicator |
|---|---|
| R1 | Suspicious Office-to-scripting process relationship |
| R2 | Encoded PowerShell command-line indicator |
| R3 | Selected sensitive Windows process executing from an unexpected path |
| R4 | Execution from a recognized temporary directory |

The rules identify investigative leads rather than confirmed malicious processes.

### RedLine Investigation

The historical automated and guided manual investigations both identified two `oneetx.exe` process observations:

| Process | PID | Indicator |
|---|---:|---|
| `oneetx.exe` | 5480 | Temporary-directory execution |
| `oneetx.exe` | 5896 | Temporary-directory execution |

The manual comparison was non-blind because the investigator had prior exposure to the automated findings.

Agreement therefore establishes consistency between the examined workflows, not independently verified detection accuracy.

### Evidence Reconstruction

Evidence reconstruction preserves available:

- Process identifiers and names.
- Parent-child relationships.
- Executable paths.
- Command-line arguments.
- Process creation timestamps.
- Recovered network objects.
- Memory-object offsets.
- Temporal inconsistencies.
- Unresolved evidence associations.

A network-object timestamp is compared with the process creation time.

```text
delta_t = network_timestamp - process_creation_timestamp
```

Interpretation:

- `delta_t < 0`: temporally inconsistent.
- `delta_t >= 0`: chronologically plausible.
- Missing timestamps: unresolved.

Temporal plausibility does not independently establish network ownership.

### Kernel-Offset Grouping

Repeated network records sharing a valid recovered kernel offset are grouped while preserving their original observations.

| PID | Network records | Distinct offsets | Temporally inconsistent records |
|---|---:|---:|---:|
| 5896 | 1 | 1 | 0 |
| 5480 | 3 | 2 | 3 |

This prevents repeated representations from being interpreted automatically as independent network connections.

### Synthetic Rule Validation

| Measurement | Original detector | Corrected detector |
|---|---:|---:|
| Passing cases | 10/12 | 12/12 |
| True positives | 5 | 5 |
| True negatives | 5 | 7 |
| False positives | 2 | 0 |
| False negatives | 0 | 0 |
| Accuracy | 83.33% | 100% |

The identified path-handling issues were corrected using Windows-specific normalization and directory-component matching.

The 100% result applies only to the twelve constructed synthetic cases and does not establish real-world malware detection accuracy.

### Historical Anomaly Ranking

The foundational Isolation Forest experiment used:

- 100 RedLine process observations.
- 17 candidate numerical features.
- 12 selected baseline features.
- 200 isolation trees.
- Random seed 42.

The two rule-selected RedLine observations ranked eighth and ninth under the baseline feature configuration.

A separate WinDump collection containing 139 processes was scored without retraining.

This demonstrates recorded frozen-model transfer behavior, not externally validated detection accuracy.

The foundational model is distinct from the later capture-separated hybrid model.

---

## Memory and Event-Log Investigation

The expanded framework analyzes recovered memory structures and available Windows Sysmon events.

### Principal Volatility Plugins

| Plugin | Recovered information |
|---|---|
| `pslist` | Process inventory |
| `pstree` | Process hierarchy and executable context |
| `cmdline` | Command-line arguments |
| `dlllist` | Loaded library records |
| `handles` | Recovered object references |
| `vadinfo` | Virtual address descriptors |
| `ldrmodules` | Loader mapping information |
| `svcscan` | Service records |
| `malfind` | Potentially suspicious memory regions |
| `modules` | Kernel module records |

The expanded pilot deferred `psscan` and `netscan`. Missing plugin coverage is not interpreted as negative evidence.

### Expanded Behavioral Indicators

The Windows event-log analysis extends the foundational detector with selected indicators involving:

- Event-log clearing.
- Office-to-interpreter relationships.
- Encoded PowerShell.
- Temporary-path execution.
- Remote-thread creation.
- Process-tampering events.

These remain contextual forensic indicators, not independently verified maliciousness labels.

### Cross-Source Correlation

The correlation procedure:

1. Parses event records with source hashes and timestamps.
2. Reconstructs activity using source identity and ProcessGuid.
3. Matches memory observations using PID, normalized process name, and creation-time agreement within one second.
4. Evaluates parent and lifecycle context.
5. Preserves unresolved or conflicting associations.
6. Evaluates Sysmon Event 8 using its source-process role.

PID matching alone is insufficient because identifiers may be reused.

![Cross-source evidence correlation](figures/publication/F03_Cross_Source_Correlation.png)

*Figure 3. Identity, temporal, and lifecycle validation.*

### Correlation Results

| Measurement | Benign | Trojan | Combined |
|---|---:|---:|---:|
| Memory processes | 138 | 133 | 271 |
| Sysmon records parsed | 98,281 | 155,295 | 253,576 |
| Unique identity candidates | 89 | 41 | 130 |
| Parent-corroborated eligible processes | 81 | 38 | 119 |
| Associated events | 79,737 | 42,133 | 121,870 |

The correlation procedure obtained:

- Unique identity candidate coverage: 47.97%.
- Log association eligibility: 43.91%.
- Associated event coverage: 48.06%.

These are evidence-coverage measurements rather than independently verified attribution accuracy.

The remaining events must not automatically be classified as irrelevant or invalid.

![Evidence association coverage](figures/publication/F04_Evidence_Association.png)

*Figure 4. Cross-source evidence coverage and unresolved association boundaries.*

---

## Process-Level Isolation Forest

Independent process-level malware labels are unavailable.

Isolation Forest provides an unsupervised approach for identifying statistically unusual process observations without requiring unsupported malicious or benign labels.

The capture-separated experiment uses one publisher-labelled Benign reference capture and two separate evaluation captures.

### Experimental Population

| Partition | Processes |
|---|---:|
| Reference training | 139 |
| Benign evaluation | 138 |
| Trojan evaluation | 133 |
| Total evaluation | 271 |

Evaluation captures were inspected before the experiment but excluded from numerical model fitting and threshold estimation.

### Model Configuration

| Parameter | Value |
|---|---|
| Algorithm | Isolation Forest |
| Estimators | 200 |
| Random seed | 42 |
| Maximum samples | Auto; 139 effective |
| Contamination | Auto |
| Missing-value treatment | Training-only median imputation |
| Candidate features | 16 |
| Selected features | 14 |
| Threshold policy | Training anomaly-score 95th percentile |
| Frozen threshold | 0.5549813452100737 |
| Score convention | Negative `score_samples` |
| Flag condition | Anomaly score greater than or equal to threshold |

A higher score indicates greater statistical unusualness under the fitted reference model.

It is not a calibrated probability of malware presence.

### Selected Features

```text
threads
child_count
wow64
command_length
command_missing
path_length
dll_record_count
observed_handle_count
process_handle_count
thread_handle_count
vad_region_count
private_vad_ratio
executable_vad_ratio
running_service_count
```

### Feature Interpretation

| Feature group | Investigative meaning | Limitation |
|---|---|---|
| Threads and child count | Process activity and hierarchy | Legitimate system roles vary |
| WOW64 | Compatibility context | Not a malware indicator by itself |
| Command and path features | Available execution context | Missing or long commands may be legitimate |
| DLL records | Module-loading characteristics | Large applications may load many DLLs |
| Handle counts | Observed resource and object references | Counts alone do not prove injection |
| VAD characteristics | Virtual-memory layout and permissions | Private or executable memory can be legitimate |
| Service count | Observed process-service associations | Missing association is not proof of absence |

The training audit excluded:

- `path_missing`, which duplicated `command_missing`.
- `loader_mapping_count`, which was highly redundant with `dll_record_count`.

Process identifiers are retained for evidence correlation rather than used as direct model features.

Seven reference training processes met the threshold. This is not an independently validated false-positive-rate estimate.

### Frozen Model Fingerprint

```text
4ddbb9750efeb73e92d4181de088d3989c74bd238cb4e47ace158d9679a5c380
```

The selected feature schema, preprocessing component, trained estimator, and threshold remain frozen during evaluation.

![Frozen Isolation Forest methodology](figures/publication/F08_Frozen_Isolation_Forest.png)

*Figure 5. Capture-separated anomaly training and frozen inference.*

---

## Hybrid Forensic Prioritization

The hybrid framework combines selected deterministic forensic indicators and statistical anomaly flags.

### Selected Hybrid Rule Baseline

| Rule | Indicator |
|---|---|
| M1 | Associated Malfind memory region observed |
| M2 | Additional private readable, writable, and executable memory region |
| L1 | Eligible Sysmon Event 8, source-process role |
| L2 | Eligible Sysmon Event 25 |

This selected baseline is narrower than the complete historical detector.

### Hybrid Decision Policy

Let:

- `R` represent the selected forensic rule flag.
- `M` represent the statistical anomaly flag.
- `E` represent log-association eligibility.

The hybrid union is:

```text
U = R OR M
```

The shared-signal condition is:

```text
D = R AND M
```

The union retains every candidate selected by either component.

Shared signals are not necessarily statistically independent confirmations.

### Comparative Evaluation

| Method | Benign (138) | Trojan (133) | Combined (271) | Flagged proportion |
|---|---:|---:|---:|---:|
| Selected forensic rules | 3 | 2 | 5 | 1.8450% |
| Frozen Isolation Forest | 7 | 6 | 13 | 4.7970% |
| Hybrid union | 8 | 7 | 15 | 5.5351% |

The rule and ML counts include shared alerts.

### Alert Overlap

| Category | Processes |
|---|---:|
| Rules-exclusive | 2 |
| ML-exclusive | 10 |
| Shared rule and ML alerts | 3 |
| Hybrid union | 15 |
| Neither component flags | 256 |

The union is calculated as:

```text
5 + 13 - 3 = 15
```

Jaccard similarity:

```text
3 / 15 = 0.20
```

The hybrid union produces three times as many review candidates as the selected rules baseline by construction.

This does not demonstrate increased malware recall or detection accuracy.

![Hybrid alert coverage](figures/publication/F09_Hybrid_Alert_Coverage.png)

*Figure 6. Inclusive and exclusive investigative signals.*

### Evidence-Aware Priority Policy

| Priority | Condition | Interpretation | Processes |
|---|---|---|---:|
| P1 | R=1, M=1 | Shared-signal review | 3 |
| P2 | R=1, M=0 | Rule-exclusive review | 2 |
| P3 | R=0, M=1 | ML-exclusive review | 10 |
| P4 | R=0, M=0, E=0 | Evidence-coverage review | 144 |
| P5 | R=0, M=0, E=1 | Routine review | 112 |

The historical policy was specified after observing baseline results.

P1-P3 contain fifteen flagged candidates.

P4 identifies 144 additional evidence-coverage review cases.

P5 does not establish that a process is benign.

![Evidence-aware priorities](figures/publication/F10_Evidence_Aware_Priorities.png)

*Figure 7. Historical five-tier investigation policy.*

### Worked Forensic Examples

| Capture / Process | PID | Rule | Anomaly score | Priority |
|---|---:|---|---:|---|
| Trojan / SearchHost.exe | 3508 | M1 | 0.699738 | P1 |
| Benign / WWAHost.exe | 6656 | M1 | 0.597589 | P1 |
| Trojan / PowerShell.exe | 5052 | M2 | 0.400824 | P2 |
| Benign / System | 4 | None | 0.737698 | P3 |

#### SearchHost.exe

Both components flag the process. The corresponding memory-region evidence requires further investigation.

#### WWAHost.exe

Both components flag the process, but cross-source log association is not eligible.

Agreement does not establish complete corroboration.

#### PowerShell.exe

The process satisfies the M2 forensic condition despite receiving an anomaly score below the frozen threshold.

The rule finding is preserved.

#### System

The process receives a high statistical anomaly score despite having no selected deterministic indicator.

Three selected features are missing, illustrating why evidence sufficiency should be evaluated before scoring.

![Process-level forensic case study](figures/publication/F11_Process_Level_Case_Study.png)

*Figure 8. Complementary investigative signals and evidence limitations.*

---

## Intermediate Snapshot Classification

The historical `ml_v2/` experiment operates on aggregate memory snapshot features rather than individual processes.

### Dataset Partitioning

| Measurement | Records |
|---|---:|
| Original consolidated observations | 9,631 |
| Quarantined observations | 8 |
| Training | 5,798 |
| Validation | 1,948 |
| Test | 1,877 |

Candidate grouping constraints reduce observed overlap but do not prove execution independence.

The selected Random Forest configuration used:

- 300 trees.
- 47 selected numerical features.
- Training-only preprocessing.
- Validation-selected frozen classification threshold.

### Held-Out Performance

| Metric | Random Forest |
|---|---:|
| Accuracy | 74.69% |
| Balanced accuracy | 69.63% |
| Precision | 92.97% |
| Recall | 76.55% |
| Specificity | 62.70% |
| False-positive rate | 37.30% |
| F1-score | 83.97% |
| ROC-AUC | 0.77584 |
| Average precision | 0.95388 |

### Confusion Matrix

| Dataset label | Predicted benign | Predicted malware |
|---|---:|---:|
| Benign | 158 | 94 |
| Malware | 381 | 1,244 |

The majority baseline achieves 86.57% accuracy but only 50% balanced accuracy.

The Random Forest model missed 381 malware-category observations and incorrectly flagged 94 benign-category observations.

The high positive predictive value does not establish reliable benign rejection.

Group-bootstrap intervals were approximately:

- Balanced accuracy: 64.88-74.23%.
- ROC-AUC: 0.7242-0.8232.

![Intermediate supervised classification](figures/publication/F05_Supervised_ML_Evaluation.png)

*Figure 9. Historical 47-feature snapshot classification results.*

### Feature Dependence

Validation permutation and refitted ablation identified substantial dependence on:

```text
pslist.nprocs64bit
```

Removing this feature reduced validation balanced accuracy from 79.04% to 70.93%.

This indicates a potential environment-specific shortcut rather than an independently verified malware signature.

![Feature dependence and ablation](figures/publication/F06_Feature_Dependence_and_Ablation.png)

*Figure 10. Historical feature-dependence evaluation.*

---

## External Transfer Evaluation

A separate Random Forest using three harmonized memory features was evaluated on 58,596 observations from a CIC-MalMem-2022 third-party mirror.

The full 47-feature intermediate model was not evaluated externally.

| Metric | External transfer |
|---|---:|
| Balanced accuracy | 46.78% |
| ROC-AUC | 0.52855 |
| Recall | 55.61% |
| Specificity | 37.94% |

The tested configuration did not outperform the 50% balanced-accuracy baseline at its frozen threshold.

This is an important negative research result.

Dataset shift and feature-definition differences may contribute to weak transfer, but their individual effects were not isolated.

The final Evaluation V2 classifiers have not undergone an equivalent new independent external validation.

![External transfer evaluation](figures/publication/F07_External_Transfer_Evaluation.png)

*Figure 11. Separate three-feature transfer evaluation.*

---

## Evaluation V2

Evaluation V2 extends the research methodology in response to limitations identified during the foundational and hybrid investigations.

### Research Extensions

| Research objective | Implementation |
|---|---|
| Expanded evaluation population | Larger publisher-labelled snapshot dataset |
| Leakage-conscious evaluation | Conservative grouped partitioning |
| Comparative ML evaluation | Four-model comparison |
| Statistical uncertainty | Group-bootstrap confidence intervals |
| Model comparison | Paired statistical analysis |
| Predictive uncertainty | Calibration and decision-margin auditing |
| Evidentiary uncertainty | Explicit evidence-completeness checks |
| Controlled defensive evaluation | Integrity and missing-feature experiments |
| Practical characterization | Historical guarded workflow and runtime comparison |

### Dataset Preparation

| Measurement | Count |
|---|---:|
| Integrity-verified dataset files | 8,632 |
| Original snapshot CSV observations | 8,629 |
| Extraction timeout exclusions | 215 |
| Ambiguous multi-row exclusions | 530 |
| Irregular file exclusions | 7 |
| Incomplete or ambiguous group exclusions | 42 |
| Total exclusions | 794 |
| Retained observations | 7,835 |

The original numerical schema contained 96 aggregate features.

Two entirely unavailable columns were removed, producing 94 candidate features.

Training-only feature filtering retained 47 numerical features.

### Dataset Categories

- Benign
- Backdoor
- Exploit
- HackTool
- Hoax
- Rootkit
- Trojan
- Virus
- Worm

For the binary classification experiment, Benign maps to class 0 and the other eight dataset categories map to class 1.

These are dataset-provided labels rather than independently authenticated maliciousness findings.

### Grouped Experimental Partitions

| Partition | Benign | Malware | Total | Conservative groups |
|---|---:|---:|---:|---:|
| Training | 495 | 4,205 | 4,700 | 641 |
| Validation | 200 | 1,355 | 1,555 | 213 |
| Held-out test | 215 | 1,365 | 1,580 | 215 |
| Total | 910 | 6,925 | 7,835 | 1,069 |

The partitioning procedure uses `StratifiedGroupKFold` with five folds and random seed 42.

```text
Fold 0: Held-out test
Fold 1: Validation
Folds 2-4: Training
```

Registered overlap checks examine:

- Candidate execution groups.
- Conservative split groups.
- Source-file fingerprints.
- Feature-vector fingerprints.

Twelve recorded overlap checks passed.

The execution groups remain provisional and do not establish complete statistical independence.

### Evaluated Models

1. Majority-class baseline.
2. Class-weighted Logistic Regression.
3. Isolation Forest fitted on benign-designated training observations.
4. Class-weighted Random Forest.

Data-dependent preprocessing is fitted using training observations only.

Classification thresholds are selected on validation data and frozen before held-out evaluation.

### Held-Out Model Performance

| Model | ROC-AUC | Balanced accuracy |
|---|---:|---:|
| Majority baseline | 0.50000 | 50.00% |
| Logistic Regression | 0.80882 | 74.16% |
| Isolation Forest | 0.63576 | 60.43% |
| Random Forest | 0.83113 | 76.43% |

Random Forest achieved the highest observed ROC-AUC and balanced accuracy.

The paired statistical analysis is required before making stronger model-superiority claims.

### Random Forest Performance

| Measurement | Result |
|---|---:|
| Frozen classification threshold | 0.88 |
| Accuracy | 79.24% |
| Balanced accuracy | 76.43% |
| Precision | 94.89% |
| Recall | 80.29% |
| Specificity | 72.56% |
| False-positive rate | 27.44% |
| False-negative rate | 19.71% |
| F1-score | 0.86984 |
| ROC-AUC | 0.83113 |
| Average precision | 0.96553 |

The majority baseline achieves 86.39% accuracy because the held-out population is strongly imbalanced.

Its balanced accuracy and ROC-AUC are both 0.50.

### Held-Out Confusion Matrix

| Dataset label | Predicted benign | Predicted malware | Total |
|---|---:|---:|---:|
| Benign | 156 | 59 | 215 |
| Malware | 269 | 1,096 | 1,365 |
| Total | 425 | 1,155 | 1,580 |

The Random Forest model missed 269 malware-category observations and incorrectly flagged 59 benign-category observations.

### Category-Specific Performance

| Category | Correct predictions | Total | Correct rate |
|---|---:|---:|---:|
| Benign | 156 | 215 | 72.56% |
| Backdoor | 165 | 190 | 86.84% |
| Exploit | 24 | 25 | 96.00% |
| HackTool | 83 | 110 | 75.45% |
| Hoax | 190 | 195 | 97.44% |
| Rootkit | 147 | 175 | 84.00% |
| Trojan | 158 | 245 | 64.49% |
| Virus | 132 | 170 | 77.65% |
| Worm | 197 | 255 | 77.25% |

The Benign correct rate represents specificity; the remaining categories represent category-specific recall.

Trojan-category recall remains substantially weaker than several other categories.

### Statistical Model Comparison

Held-out uncertainty estimation uses 1,000 group-bootstrap replicates.

Paired model comparison uses 5,000 replicates of the same 215 conservative test groups.

The three retrospectively designated primary Random Forest comparisons use Bonferroni-adjusted 98.33% individual confidence intervals.

| Comparison | ROC-AUC difference | Adjusted interval |
|---|---:|---|
| Random Forest - Logistic Regression | 0.02231 | [-0.01809, 0.06054] |
| Random Forest - Isolation Forest | 0.19536 | [0.11117, 0.28249] |
| Random Forest - Majority baseline | 0.33113 | [0.28132, 0.37707] |

The observed results support higher Random Forest discrimination relative to Isolation Forest and the majority baseline under the evaluated assumptions.

The interval relative to Logistic Regression includes zero.

Therefore:

- Random Forest superiority over Logistic Regression remains inconclusive.
- Statistical equivalence between these models is not established.
- External generalization of the final models is not established.
- The comparison is retrospective rather than prospectively registered.

### Evaluation V2 Documentation

- [Evaluation V2 overview](evaluation_v2/README.md)
- [Consolidated experimental results](evaluation_v2/EXPERIMENTAL_RESULTS.md)
- [Reproducibility documentation](evaluation_v2/REPRODUCIBILITY.md)
- [Research limitations](evaluation_v2/LIMITATIONS.md)
- [Proposed analyst evaluation protocol](evaluation_v2/ANALYST_EVALUATION_PROTOCOL.md)

---

## Uncertainty and Evidence Sufficiency

Predictive uncertainty and evidentiary uncertainty are distinct.

A numerical model score does not establish that its supporting forensic evidence is complete, authentic, or correctly attributed.

### Historical Process Missing-Data Sensitivity

The frozen process model was evaluated under three training-derived imputation scenarios.

| Imputation strategy | ML flags |
|---|---:|
| Training Q25 | 14 |
| Training median | 13 |
| Training Q75 | 14 |

Results:

- 270 of 271 process flags remained unchanged.
- Overall flag stability was 99.63%.
- Among eighteen incomplete records, seventeen retained their original flag.
- All 253 complete-feature records remained unchanged.

The Benign Memory Compression process, PID 1900, crossed the frozen threshold under alternative imputation values.

| Imputation | Anomaly score |
|---|---:|
| Median | 0.551571 |
| Q25 | 0.557218 |
| Q75 | 0.560394 |

These experiments characterize sensitivity to selected imputation alternatives rather than classification correctness or arbitrary missing-data robustness.

![Missing-data sensitivity](figures/publication/F12_Missing_Data_Robustness.png)

*Figure 12. Historical process-level imputation sensitivity.*

### Snapshot Missing-Feature Evaluation

Evaluation V2 includes 88 recorded robustness conditions:

- One unmodified control.
- Eighty random masking trials.
- Six plugin-group removal conditions.
- One complete feature-loss condition.

| Missing features | ROC-AUC | Balanced accuracy | False-positive rate |
|---|---:|---:|---:|
| 0% | 0.83113 | 0.76426 | 0.27442 |
| 10% | 0.80192 | 0.73165 | 0.34209 |
| 25% | 0.75683 | 0.68859 | 0.43186 |
| 50% | 0.67251 | 0.61702 | 0.59116 |
| 75% | 0.60190 | 0.55930 | 0.76744 |
| 100% | 0.50000 | 0.50000 | 1.00000 |

Under complete evidence loss, unguarded median imputation allowed the classifier to produce identical observation-independent scores and classify every observation as malicious.

This demonstrates why numerical inference must not be treated as evidence-supported inference.

### Plugin-Group Sensitivity

| Removed feature group | ROC-AUC |
|---|---:|
| None | 0.83113 |
| pslist | 0.66401 |
| handles | 0.77373 |
| dlllist | 0.82651 |
| ldrmodules | 0.83095 |
| malfind | 0.81781 |
| modules | 0.83127 |

The reliability implications of missing evidence depend on which artifacts are unavailable, not merely the total number of missing features.

### Calibration Audit

The validation-only Random Forest calibration audit produced:

| Measurement | Result |
|---|---:|
| Brier score | 0.09646 |
| Prevalence-reference Brier score | 0.11208 |
| Brier skill score | 0.13936 |
| Log loss | 0.31724 |
| Expected calibration error | 0.03334 |

Local calibration differences remain despite comparatively small aggregate calibration error.

No newly calibrated classifier was fitted.

### Decision-Margin Analysis

| Review margin | Validation observations routed to review | Retained prediction error |
|---|---:|---:|
| No abstention | 0% | 20.77% |
| 0.05 | 22.51% | 19.83% |
| 0.10 | 74.60% | 32.15% |

Increasing a symmetric review margin did not consistently reduce retained prediction errors.

Decision-threshold proximity is therefore not treated as a sufficient standalone uncertainty policy.

### Snapshot Evidence-Sufficiency Policy

The experimental snapshot policy requires:

1. Accepted integrity-verification status.
2. At least 90% overall selected-feature completeness.
3. Complete availability of selected `pslist` features.
4. At least 80% availability of selected `handles` features.

Completeness is evaluated before numerical imputation.

```text
Evidence gate =
    accepted_integrity
    AND overall_completeness >= 0.90
    AND pslist_completeness == 1.00
    AND handles_completeness >= 0.80
```

The policy produces:

| Status | Meaning |
|---|---|
| `HIGH_PRIORITY` | Evidence gate passes and score reaches 0.90 |
| `MANUAL_REVIEW` | Evidence gate passes but score is below 0.90 |
| `INSUFFICIENT_EVIDENCE` | Required evidence is unavailable |
| `INTEGRITY_FAILURE` | Accepted integrity status is unavailable |

The high-priority review threshold of 0.90 is separate from the frozen binary classification threshold of 0.88.

No score is generated when the evidence gate fails.

### Guarded Snapshot Abstention

| Missing features | Mean abstention |
|---|---:|
| 0% | 0.00% |
| 10% | 62.65% |
| 25% | 99.77% |
| 50% | 100% |
| 75% | 100% |
| 100% | 100% |

The policy prevents unsupported scoring under the tested conditions.

However, high abstention rates may increase evidence-recovery and manual-review requirements.

The thresholds were informed by completed experiments and require independent confirmation.

### Guarded Process Inference

The experimental process policy requires at least twelve of fourteen selected features before permitting ML scoring.

Independent deterministic findings remain available even when the ML score is withheld.

```text
Forensic evidence
        |
        v
Assess selected feature availability
        |
        +-- At least 12 of 14 available
        |              |
        |              v
        |       Frozen ML inference
        |
        +-- Fewer than 12 available
                       |
                       v
              Explicit abstention

Independent rule findings remain preserved.
```

### Guarded Process Results

| Capture | Total | Scored | Withheld |
|---|---:|---:|---:|
| Benign | 138 | 128 | 10 |
| Trojan | 133 | 125 | 8 |
| Combined | 271 | 253 | 18 |

The process-scoring coverage is 93.36%, with 6.64% withheld.

### Historical and Guarded Workflow Comparison

| Measurement | Historical | Guarded |
|---|---:|---:|
| Deterministic rule findings | 5 | 5 |
| ML alerts | 13 | 9 |
| Immediate hybrid review candidates | 15 | 11 |
| Historical alerts routed to evidence recovery | — | 4 |
| Historical alerts retrospectively accounted for | 15 | 15 |
| Additional insufficient-evidence records | — | 14 |

The immediate review queue decreased by 26.67%.

However, four historical ML alerts were retrospectively associated with evidence recovery, and fourteen additional incomplete observations require consideration.

This does not demonstrate:

- Improved malware detection recall.
- Reduced false positives.
- Preservation of every live malware alert.
- Reduced total analyst workload.
- Measured human analyst time savings.

The guarded workflow is an experimental prototype rather than a fully deployed replacement for every original inference entry point.

---

## Controlled Integrity Evaluation

SHA-256 fingerprints establish consistency with registered reference files.

They do not independently authenticate evidence acquisition or guarantee that the initial reference was trustworthy.

### Integrity Model

```text
Calculated SHA-256 == Registered reference SHA-256
```

The verification procedure also checks file availability and recorded byte counts where applicable.

### Controlled Modification Results

| Condition | Recorded behavior |
|---|---|
| Unmodified control | Accepted; 1,555 scores generated |
| Changed feature value | Rejected before scoring |
| Deleted row | Rejected before scoring |
| Inserted row | Rejected before scoring |
| Renamed column | Rejected before scoring |
| Truncated file | Rejected before scoring |
| Reordered rows | Rejected before scoring |
| Empty file | Rejected before scoring |
| Missing evidence | Rejected before scoring |
| Modified model artifact | Rejected before scoring |

The ten controlled checks passed.

The results establish defined rejection behavior under trusted-reference assumptions.

Row reordering represents a byte-level modification and is not necessarily a harmful semantic change.

These tests do not establish comprehensive adversarial resistance.

### Defensive Validation Summary

| Experiment | Recorded result |
|---|---:|
| Snapshot robustness conditions | 88 |
| Snapshot uncertainty conditions | 88 |
| Controlled integrity and tampering checks | 10/10 |
| Process pre-inference defensive checks | 14/14 |
| Integrated workflow checks | 12/12 |

These checks overlap with broader research validation and should not automatically be added to regression-suite totals.

---

## Computational Performance

### Historical Stage-Level Benchmark

Nine operations were evaluated using one warm-up and ten measured repetitions each, producing ninety measured observations.

The benchmark used one machine with warm-cache artifact processing.

| Operation | Benign mean (ms) | Trojan mean (ms) |
|---|---:|---:|
| Feature extraction from existing CSVs | 472.626 | 440.957 |
| Frozen model inference | 2.470 | 2.635 |
| Selected rule evaluation | 118.432 | 64.060 |
| Hybrid integration | 46.954 | 28.866 |

Combined hybrid integration:

| Measurement | Result |
|---|---:|
| Mean | 75.839 ms |
| Median | 74.512 ms |
| Standard deviation | 3.777 ms |
| Descriptive P95 | 81.863 ms |

The separate eight-plugin raw training extraction took 145.36 seconds.

Recorded model fitting took 76.525 ms.

![Stage-level computational performance](figures/publication/F13_Computational_Performance.png)

*Figure 13. Historical stage-level timing using existing artifacts.*

### Guarded Integrated Workflow

The integrated benchmark contains forty measurements and twenty paired comparisons.

| Capture | Original mean (ms) | Guarded mean (ms) | Change |
|---|---:|---:|---:|
| Benign | 607.273 | 611.418 | +0.68% |
| Trojan | 522.483 | 514.644 | -1.50% |

The benchmark includes:

- Feature extraction from existing CSV artifacts.
- Selected rule evaluation.
- Frozen model inference.
- In-memory evidence integration.

The benchmark excludes:

- Original evidence acquisition.
- Volatility memory extraction.
- Model loading.
- Final report serialization.
- Retrospective evidence-recovery annotations.
- Human analyst interpretation.

Peak memory usage was not measured.

The results support computational feasibility under the evaluated conditions, not statistical runtime equivalence, end-to-end latency, or demonstrated analyst time savings.

---

## Software Validation and Reproducibility

### Historical Validation

| Validation stage | Successful checks |
|---|---:|
| Foundational synthetic and regression checks | 30/30 |
| Intermediate regression tests | 245/245 |
| Intermediate synthetic detector cases | 12/12 |
| Intermediate combined checks | 257/257 |
| Final recorded local regression suite | 279/279 |

The intermediate 257 checks were repeated in a fresh same-machine environment using existing research artifacts.

The validation counts overlap and must not be added together.

### Final Recorded Local Regression

| Measurement | Result |
|---|---:|
| Tests passed | 279 |
| Failures | 0 |
| Errors | 0 |
| Skips | 0 |
| Runtime | 5.992 seconds |

A later recorded publication regression run also passed 279 tests in 5.653 seconds.

These results were obtained with the required historical experimental artifacts installed.

![Historical software validation](figures/publication/F14_Software_Validation_and_Reproducibility.png)

*Figure 14. Historical intermediate 257-check validation, distinct from the final recorded 279-test suite.*

### Independent Regression Verification

| Measurement | Recorded local run | Earlier source-only run | Artifact-inclusive independent run |
|---|---:|---:|---:|
| Runner entries | 279 | 222 | 272 |
| Successful entries | 279 | 221 | 269 |
| Assertion failures | 0 | 0 | 2 |
| Import errors | 0 | 1 | 1 |
| Skipped classes | 0 | 3 | 0 |
| Overall outcome | Pass | Fail | Fail |

The artifact-inclusive independent run recovered more test coverage than the earlier source-only checkout.

Its remaining problems involved:

- Missing `python-evtx` dependency.
- An incompatible scikit-learn version encountered before the expected validation error in two failure-path tests.

The affected tests were:

```text
test_forensic_logs
test_evaluation_quality_mismatch
test_incorrect_evaluation_source
```

The overall independent invocation did not pass.

The standalone synthetic detector invocation in the artifact-inclusive environment also timed out.

No fresh successful synthetic result is claimed for that invocation.

The earlier source-only result is retained as reported in the previous verification record; its original execution logs were not recovered.

### Experimental Environments

| Dependency | Recorded original environment | Artifact-inclusive independent environment |
|---|---|---|
| Python | 3.9.6 / 3.12.7 | 3.13.5 |
| NumPy | 1.26.4 | 2.3.5 |
| Pandas | 2.2.2 | 2.2.3 |
| scikit-learn | 1.5.1 | 1.8.0 |
| Joblib | 1.4.2 | 1.5.3 |
| SciPy | 1.13.1 | 1.17.0 |
| python-evtx | 0.8.1 | Unavailable |

The independent environment differs materially from the recorded pinned environments.

Model compatibility and integrity safeguards should not be disabled merely to obtain passing test results.

### Independent Research Integrity Verification

The final historical research manifest contains 334 registered files.

Three authorized documentation changes were recorded through a separate integrity amendment.

Independent consistency verification established:

| Measurement | Result |
|---|---:|
| Registered files | 334 |
| Unchanged files matching references | 331 |
| Documented amended files matching references | 3 |
| Unexpected mismatches | 0 |
| Missing registered files | 0 |

The original amended paths were:

```text
evaluation_v2/README.md
evaluation_v2/REPRODUCIBILITY.md
evaluation_v2/templates/captures.csv
```

These checks concern the registered research release before subsequent README edits.

Any later authorized documentation changes must be recorded separately rather than silently replacing the original reference manifest.

### Independent Parsed Sysmon Verification

The preserved Benign and Trojan parsed Sysmon exports were independently streamed and checked against their corresponding summaries.

| Measurement | Benign | Trojan |
|---|---:|---:|
| Recorded event count | 98,281 | 155,295 |
| Independently counted records | 98,281 | 155,295 |
| Invalid JSON records | 0 | 0 |
| Source-field mismatches | 0 | 0 |
| Event distribution matches | Yes | Yes |
| Recorded Sysmon Event ID 255 records | 190 | 832 |

All 253,576 parsed records were successfully read.

Event ID 255 identifies recorded Sysmon error events, not JSON parsing failures.

This verification establishes internal consistency of the preserved parsed outputs.

The original binary EVTX files were not independently examined, and the original EVTX extraction was not independently repeated.

### Reproducibility Boundary

| Research component | Verification status |
|---|---|
| Historical local regression | Recorded complete pass |
| Independent regression | Partial; overall invocation failed |
| Registered research integrity | Independently checked against recorded references |
| Parsed Sysmon exports | Independently checked for internal consistency |
| Original memory images | Retained locally |
| Original raw memory extraction | Not independently rerun |
| Original binary EVTX parsing | Not independently rerun |
| Frozen model artifacts | Preserved in authorized research archive |
| Full ML retraining and experimental reruns | Not independently completed |
| Independent process ground truth | Not available |
| Controlled human analyst evaluation | Proposed, not executed |

The public repository excludes restricted raw evidence and selected generated artifacts.

The authorized research archive preserves additional experimental evidence, including extracted artifacts, trained models, feature tables, partitions, predictions, validation records, and integrity manifests.

A source-only clone is not a complete reproduction package.

---

## Repository Structure

```text
ai-augmented-memory-forensics/
|
|-- forensic_logs/
|   EVTX parsing, process reconstruction,
|   behavioral indicators and evidence assessment
|
|-- forensic_correlation/
|   Normalization, identity matching,
|   temporal alignment and lifecycle validation
|
|-- hybrid_forensics/
|   Process feature extraction, feature auditing,
|   reference training, frozen inference,
|   deterministic rules and hybrid prioritization
|
|-- ml/
|   Foundational RedLine anomaly experiments
|
|-- ml_v2/
|   Intermediate aggregate memory classification
|   and exploratory external transfer
|
|-- evaluation_v2/
|   Grouped evaluation, statistical comparison,
|   uncertainty assessment, integrity safeguards,
|   guarded inference and research documentation
|
|-- research_results/
|   Published machine-readable aggregate results
|
|-- tests/
|   Synthetic, regression and artifact-dependent tests
|
|-- figures/
|   Research graphics and historical screenshots
|
|-- references/
|   Supporting research materials
|
|-- detector.py
|-- detector_redline.py
|-- detector_redline_baseline.py
|-- evidence_reconstruction.py
|-- evidence_reconstruction_v2.py
|-- evidence_reconstruction_v3.py
|-- integrate_evidence.py
|-- final_report.py
|-- validate_detector.py
|-- crossview.py
|
|-- requirements.txt
|-- requirements-lock.txt
|-- requirements-lock-v2.txt
|-- requirements-repro.txt
|-- requirements-snapshot-repro.txt
|
`-- README.md
```

Local dataset directories, generated reports, extracted evidence, and serialized models may not be present in a public checkout.

Their availability depends on the research release and authorized distribution package.

---

## Installation

### Requirements

The historical process experiments used Python 3.9.6.

The snapshot evaluation environment used Python 3.12.7.

Python 3.9 is retained for historical compatibility and is not recommended as a new production deployment environment.

### Clone the Repository

```bash
git clone https://github.com/ibansal3-beep/ai-augmented-memory-forensics.git

cd ai-augmented-memory-forensics
```

### Historical Process Environment

Create the environment using a compatible Python interpreter.

```bash
python3.9 --version

python3.9 -m venv .venv-process

source .venv-process/bin/activate

python -m pip install -r requirements-repro.txt

python -m pip check
```

The historical expanded lock file is also preserved:

```bash
python -m pip install -r requirements-lock-v2.txt
```

Use the dependency specification corresponding to the intended experiment rather than combining incompatible historical locks indiscriminately.

### Snapshot Evaluation Environment

```bash
python3.12 --version

python3.12 -m venv .venv-snapshot

source .venv-snapshot/bin/activate

python -m pip install -r requirements-snapshot-repro.txt

python -m pip check
```

### Volatility Verification

In the appropriate forensic environment:

```bash
vol --help
```

### Software Tests

From the repository root:

```bash
python -m unittest discover -s tests -v
```

Run the foundational synthetic detector validation:

```bash
python validate_detector.py
```

Check Python source compilation:

```bash
python -m compileall -q .
```

Artifact-dependent tests may require local models, extracted forensic evidence, generated reports, or registered metadata.

Report missing dependencies, skipped tests, assertion failures, and successful tests separately.

A successful source-only invocation does not necessarily reproduce the complete historical suite.

---

## Running the Expanded Experiment

The commands below describe the historical expanded hybrid experiment.

They do not constitute a complete automated reconstruction of every research stage.

Required evidence and historical artifacts must be available in the expected local directories.

Use a separate authorized working copy when regenerating artifacts. Several modules intentionally refuse to overwrite existing research outputs.

### Execution Prerequisites

| Stage | Required inputs |
|---|---|
| Memory extraction | Authorized original memory image and compatible Volatility environment |
| Feature extraction | Eight validated plugin CSVs and their integrity manifest |
| Cross-source correlation | Memory inventory and parsed Sysmon evidence |
| Selected rule evaluation | Integrated evidence and memory indicators |
| Frozen inference | Audited features, original model bundle and matching metadata |
| Hybrid prioritization | Corresponding rule and anomaly reports |
| Full regression | Required historical research artifacts |

### Step 1: Inspect and Extract Memory Artifacts

Set the path to the authorized memory image:

```bash
MEMORY_IMAGE="/path/to/authorized/memory-image.mem"
```

Inspect memory-image information:

```bash
vol -f "$MEMORY_IMAGE" windows.info.Info
```

Example CSV extraction:

```bash
vol -q -r csv \
  -f "$MEMORY_IMAGE" \
  windows.pslist.PsList > pslist.csv
```

The expanded process feature extractor requires the following plugin outputs:

| Plugin identifier | Expected CSV |
|---|---|
| `windows.pslist.PsList` | `pslist.csv` |
| `windows.pstree.PsTree` | `pstree.csv` |
| `windows.cmdline.CmdLine` | `cmdline.csv` |
| `windows.dlllist.DllList` | `dlllist.csv` |
| `windows.handles.Handles` | `handles.csv` |
| `windows.vadinfo.VadInfo` | `vadinfo.csv` |
| `windows.ldrmodules.LdrModules` | `ldrmodules.csv` |
| `windows.svcscan.SvcScan` | `svcscan.csv` |

Save validated outputs under the intended capture directory.

Record extraction commands, tool versions, exit statuses, schemas, file sizes, row counts, and fingerprints.

The feature extractor expects:

```text
artifact_integrity_manifest.csv
```

with fields:

```text
filename,size_bytes,sha256
```

A manifest should register validated outputs, not silently authenticate failed or incomplete extraction.

### Step 2: Generate Reference Process Features

```bash
python -m hybrid_forensics.process_features \
  --memory-dir reports/memory/training_benign \
  --output reports/hybrid_v1/training_benign_process_features.csv \
  --metadata reports/hybrid_v1/training_benign_feature_metadata.json
```

Audit the reference feature representation:

```bash
python -m hybrid_forensics.feature_quality \
  --features reports/hybrid_v1/training_benign_process_features.csv \
  --metadata reports/hybrid_v1/training_benign_feature_metadata.json \
  --output reports/hybrid_v1/training_benign_feature_quality.json
```

Repeat feature extraction and auditing using the corresponding evaluation-capture paths.

### Step 3: Train the Reference Model

```bash
python -m hybrid_forensics.train_anomaly_model \
  --features reports/hybrid_v1/training_benign_process_features.csv \
  --metadata reports/hybrid_v1/training_benign_feature_metadata.json \
  --quality reports/hybrid_v1/training_benign_feature_quality.json \
  --output-dir reports/hybrid_v1/frozen_model
```

The historical training and inference modules enforce experiment-specific population, feature, environment, and model-identity checks.

A newly trained model may have a different serialized fingerprint.

Do not represent a newly serialized model as the original frozen reference artifact.

Only deserialize trusted, verified local model files.

### Step 4: Evaluate the Selected Rule Baseline

Set the evaluation capture:

```bash
DATASET=benign
```

Run the selected hybrid rules:

```bash
python -m hybrid_forensics.rules_baseline \
  --input "reports/correlation_v1/${DATASET}_integrated_evidence.json" \
  --output "reports/hybrid_v1/${DATASET}_rules_baseline.json"
```

The corresponding integrated correlation report must already exist.

### Step 5: Perform Frozen Anomaly Inference

```bash
python -m hybrid_forensics.anomaly_inference \
  --dataset "$DATASET" \
  --features "reports/hybrid_v1/${DATASET}_process_features.csv" \
  --metadata "reports/hybrid_v1/${DATASET}_feature_metadata.json" \
  --quality "reports/hybrid_v1/${DATASET}_feature_quality_v2.json" \
  --model-dir reports/hybrid_v1/frozen_model \
  --output-dir "reports/hybrid_v1/ml_only/${DATASET}"
```

The corrected evaluation feature-quality filenames are intentionally retained.

The original model bundle and associated metadata must satisfy the recorded compatibility and integrity checks.

### Step 6: Generate Hybrid Priorities

```bash
python -m hybrid_forensics.hybrid_priority \
  --dataset "$DATASET" \
  --output "reports/hybrid_v1/hybrid/${DATASET}_hybrid.json"
```

Repeat Steps 4-6 using:

```bash
DATASET=trojan
```

### Step 7: Comparative Evaluation

After generating both evaluation reports:

```bash
python -m hybrid_forensics.comparative_evaluation
```

### Step 8: Missing-Data Sensitivity

```bash
python -m hybrid_forensics.missing_data_sensitivity
```

### Step 9: Computational Benchmark

```bash
python -m hybrid_forensics.performance_benchmark
```

### Step 10: Evaluation V2

Evaluation V2 contains separate dataset preparation, grouped evaluation, statistical analysis, integrity verification, and guarded inference procedures.

Follow the experiment-specific instructions in:

- [Evaluation V2 README](evaluation_v2/README.md)
- [Reproducibility guide](evaluation_v2/REPRODUCIBILITY.md)
- [Experimental results](evaluation_v2/EXPERIMENTAL_RESULTS.md)

The historical hybrid commands do not automatically reproduce Evaluation V2.

Independent process-ground-truth evaluation entry points remain available for future authorized labelled experiments.

Such a new labelled process evaluation has not been completed.

### Primary Generated Outputs

```text
reports/correlation_v1/final_integrated_report.json

reports/hybrid_v1/comparative_evaluation/
    comparative_evaluation.json
    comparative_evaluation.md
    method_comparison.csv
    priority_distribution.csv
    prioritized_review_queue.csv

reports/hybrid_v1/missing_data_sensitivity/
    sensitivity_summary.json

reports/hybrid_v1/performance_benchmark/
    benchmark_summary.json

reports/reproducibility/
    reproducibility_summary.json
```

These are recorded local output locations, not a guarantee that every generated file is included in a public checkout.

### Verify Existing Historical Artifacts

Where the corresponding trusted manifests and artifacts are available:

```bash
shasum -a 256 -c \
  reports/hybrid_v1/frozen_model_sha256.txt

shasum -a 256 -c \
  reports/hybrid_v1/comparative_evaluation_sha256.txt

shasum -a 256 -c \
  reports/hybrid_v1/sensitivity_sha256.txt

shasum -a 256 -c \
  reports/hybrid_v1/performance_sha256.txt

shasum -a 256 -c \
  reports/reproducibility/final_reproducibility_sha256.txt
```

The final research manifest additionally requires applying its documented authorized amendments.

Do not silently regenerate reference hashes to conceal unexpected mismatches.

---

## Published Experimental Results

Machine-readable aggregate research results are available in:

[`research_results/`](research_results/README.md)

| Research component | Supporting result |
|---|---|
| Method comparison | [Method comparison CSV](research_results/method_comparison.csv) |
| Evidence-aware priorities | [Priority distribution](research_results/priority_distribution.csv) |
| Hybrid evaluation | [Comparative evaluation](research_results/comparative_evaluation.json) |
| Missing-data sensitivity | [Sensitivity summary](research_results/sensitivity_summary.json) |
| Computational performance | [Benchmark results](research_results/benchmark_results.csv) |
| Historical reproducibility | [Reproducibility summary](research_results/reproducibility_summary.json) |

The published summaries provide supporting numerical evidence for the documented experiments.

They do not constitute independent malware ground truth or a complete raw-evidence reproduction package.

### Research Graphics

The fourteen historical publication graphics are available in:

[`figures/publication/`](figures/publication/)

They document the original research architecture, dataset separation, evidence correlation, machine-learning experiments, hybrid prioritization, missing-data sensitivity, computational performance, and software validation.

Evaluation V2 results are separately documented in its research documentation.

---

## Major Research Contributions

| Contribution | Supporting experimental evidence |
|---|---|
| Explainable suspicious-process detection | Four foundational rules and corrected twelve-case synthetic validation |
| Process-centered evidence reconstruction | Temporal validation and recovered kernel-offset grouping |
| Cross-source forensic correlation | 119 eligible process associations and 121,870 associated events |
| Capture-separated anomaly inference | 139 reference processes, 14 selected features, 271 evaluation processes |
| Complementary hybrid prioritization | Fifteen distinct candidates combining deterministic and statistical signals |
| Grouped snapshot evaluation | 7,835 retained observations and four-model comparison |
| Statistical model assessment | Group-bootstrap uncertainty and paired comparisons |
| Evidence-aware inference | Explicit abstention under insufficient feature availability |
| Controlled integrity safeguards | Rejection of nine modified or unavailable experimental inputs |
| Guarded process workflow | 253 scored observations and 18 abstentions while preserving deterministic findings |
| Computational feasibility | Historical component measurements and paired integrated workflow benchmarking |
| Research artifact preservation | Registered manifests, models, experimental results and validation records |

The contributions are primarily methodological, integrative, and experimental.

The project applies existing forensic tools and machine-learning algorithms rather than claiming a fundamentally new anomaly detection algorithm or memory acquisition mechanism.

---

## Limitations and Future Work

### Ground Truth

Independent malicious or benign labels for individual recovered processes are unavailable.

Consequently, process-level hybrid precision, recall, false-positive rate, and detection accuracy cannot be established.

Publisher-labelled memory snapshots cannot be used as direct labels for every process contained within them.

### Capture Independence

The reference process anomaly model uses one training capture.

Evaluation captures were previously inspected and may share an underlying experimental environment.

Capture separation is not equivalent to blinded independent evaluation.

### Evidence Association

PID reuse, ambiguous timestamps, missing telemetry, truncated process names, and incomplete extraction constrain association reliability.

Temporal plausibility does not establish ownership.

### Model Generalization

The aggregate snapshot experiments exhibit:

- Class imbalance.
- Potential environment-specific shortcuts.
- Provisional execution grouping.
- Category-specific classification weaknesses.
- Weak external transfer in a separate historical experiment.

The final Evaluation V2 models require independent external validation.

### Evidence Uncertainty

Imputation does not reconstruct missing forensic evidence.

The tested missing-feature conditions do not encompass every possible evidence-loss or misleading-value scenario.

The evidence-sufficiency thresholds remain exploratory and require independent confirmation.

### Integrity and Provenance

Registered fingerprints establish consistency with reference files.

They do not independently authenticate acquisition, prove chain of custody, or exclude manipulation before fingerprint registration.

The safeguards depend on trusted reference manifests and verification code.

### Practical Investigative Utility

The measured reduction in the immediate guarded review queue does not establish lower total analyst workload.

The computational benchmarks do not measure human investigation duration, complete acquisition-to-report latency, or peak memory consumption.

### Platform and Detection Scope

The implementation is offline and Windows-focused.

Additional operating systems, comprehensive threat coverage, and real-time monitoring remain outside the completed scope.

### Reproducibility

Original memory images are retained locally.

Historical models, extracted artifacts, predictions, and validation outputs are preserved in the authorized research archive.

The latest independent regression run remains partial because of dependency and environment differences.

Full independent raw-data reexecution, exact-environment reproduction, and complete experimental reruns remain outstanding.

### Future Research

Future work should investigate:

1. Independently labelled individual processes.
2. Multiple independent memory captures and execution environments.
3. Blinded process-ground-truth assessment.
4. Independent external snapshot evaluation.
5. Independent confirmation of evidence-sufficiency thresholds.
6. Structured missingness and misleading-value scenarios.
7. Stronger authenticated evidence provenance.
8. Broader forensic detection coverage.
9. Additional operating-system support.
10. End-to-end acquisition-to-report benchmarking.
11. Peak memory and resource measurements.
12. Controlled human analyst evaluation.

The proposed analyst evaluation protocol is documented separately and has not yet been executed.

---

## References

### Academic Research

- Casey, E. *Digital Evidence and Computer Crime: Forensic Science, Computers, and the Internet*, 3rd edition. Academic Press, 2011.

- Kent, K., Chevalier, S., Grance, T., and Dang, H. *Guide to Integrating Forensic Techniques into Incident Response*. NIST SP 800-86, 2006.  
  https://doi.org/10.6028/NIST.SP.800-86

- Oliveri, A., Dell'Amico, M., and Balzarotti, D. *An OS-agnostic Approach to Memory Forensics*. NDSS, 2023.  
  https://www.ndss-symposium.org/ndss-paper/an-os-agnostic-approach-to-memory-forensics/

- Liu, F. T., Ting, K. M., and Zhou, Z.-H. *Isolation Forest*. IEEE International Conference on Data Mining, 2008.  
  https://doi.org/10.1109/ICDM.2008.17

- Breiman, L. *Random Forests*. Machine Learning, 45, 5-32, 2001.  
  https://doi.org/10.1023/A:1010933404324

### Tools and Documentation

- [Volatility 3](https://github.com/volatilityfoundation/volatility3)
- [Microsoft Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [Scikit-learn Documentation](https://scikit-learn.org/stable/)

### Research Datasets

- [CyberDefenders RedLine](https://cyberdefenders.org/)
- [BCCC-MalMem-SnapLog-2025](http://bccc.laps.yorku.ca/BCCC-MalMem-SnapLog-2025/)
- [BCCC-Mal-NetMemLog-2026](http://bccc.laps.yorku.ca/BCCC-Mal-NetMemLog-2026/)
- [CIC-MalMem-2022 Publisher](https://www.unb.ca/cic/datasets/malmem-2022.html)
- [CIC-MalMem-2022 Third-Party Mirror](https://huggingface.co/datasets/bvk/CIC-MalMem-2022)

### Project Documentation

- [Project Repository](https://github.com/ibansal3-beep/ai-augmented-memory-forensics)
- [Published Research Results](research_results/README.md)
- [Evaluation V2](evaluation_v2/README.md)
- [Experimental Results](evaluation_v2/EXPERIMENTAL_RESULTS.md)
- [Reproducibility Documentation](evaluation_v2/REPRODUCIBILITY.md)
- [Research Limitations](evaluation_v2/LIMITATIONS.md)
- Previous project versions and supporting experimental documentation.

---

## Conclusion

This project demonstrates an explainable forensic investigation-support framework combining Windows memory artifacts, event-log reconstruction, deterministic forensic reasoning, and machine-learning-assisted investigative prioritization.

The capture-separated hybrid experiment evaluated 271 processes. Selected forensic rules identified five candidates, frozen anomaly detection identified thirteen candidates, and their union preserved fifteen distinct investigative alerts.

Evaluation V2 strengthens the internal snapshot-classification methodology through conservative grouped partitioning, training-only preprocessing, comparative model evaluation, and statistical uncertainty assessment.

Random Forest achieved a held-out ROC-AUC of 0.83113 and balanced accuracy of 76.43%. Its discrimination advantage over Logistic Regression remained statistically inconclusive.

The missing-evidence experiments demonstrated that numerical imputation can produce unsupported model outputs when forensic evidence is unavailable. Experimental guarded inference addressed this limitation through explicit evidence-sufficiency checks and abstention.

Historical guarded process evaluation scored 253 observations, withheld eighteen, and preserved all five deterministic findings. Four historical ML alerts were retrospectively associated with evidence recovery.

The final recorded local regression suite passed 279 tests. Independent artifact-inclusive regression verification remained partial, while all 334 registered research files and 253,576 parsed Sysmon records were independently checked for consistency within their respective verification scopes.

The central research contribution is the integration of explainable forensic reasoning, complementary statistical prioritization, qualified evidence association, and explicit evidentiary uncertainty.

The project supports human forensic triage and evidence reconstruction rather than autonomous malware confirmation.

Independent process-level detection accuracy, external generalization of the final models, comprehensive adversarial resistance, full raw-data reproduction, and measured human analyst time savings remain open research questions.
