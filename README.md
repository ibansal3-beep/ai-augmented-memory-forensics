# AI-Augmented Memory Forensics

An explainable, evidence-aware Windows memory forensics framework combining **Volatility 3, Python, Sysmon, deterministic forensic rules, and machine learning** to support suspicious-process investigation and forensic triage.

![Python](https://img.shields.io/badge/Python-3.9%20%7C%203.12-blue)
![Platform](https://img.shields.io/badge/Platform-Windows%20Forensics-blue)
![Volatility](https://img.shields.io/badge/Volatility-3-orange)
![Machine Learning](https://img.shields.io/badge/ML-scikit--learn-green)
![Research](https://img.shields.io/badge/Type-Academic%20Research-lightgrey)

---

## Overview

Memory forensic investigations involve examining processes, command-line arguments, loaded libraries, memory regions, network objects, and other volatile system artifacts.

Although tools such as Volatility 3 recover these artifacts, investigators must still determine which observations are suspicious, how they relate to one another, and whether sufficient evidence exists to support a conclusion.

This project addresses these challenges by integrating:

- Automated memory artifact analysis.
- Explainable suspicious-process detection.
- Process-centered evidence reconstruction.
- Windows Sysmon event-log analysis.
- Cross-source evidence correlation.
- Machine-learning-based anomaly detection.
- Hybrid investigative prioritization.
- Evidence sufficiency and integrity verification.

The framework is designed to **support forensic investigation rather than replace analyst judgment**.

A suspicious indicator or statistical anomaly is treated as an investigative lead, not a confirmed malware finding.

## Table of Contents

- [Research Motivation](#research-motivation)
- [Key Features](#key-features)
- [System Architecture](#system-architecture)
- [Research Datasets](#research-datasets)
- [Forensic Investigation](#forensic-investigation)
- [Process-Level Anomaly Detection](#process-level-anomaly-detection)
- [Hybrid Investigation Results](#hybrid-investigation-results)
- [Snapshot-Level Classification](#snapshot-level-classification)
- [Evaluation V2](#evaluation-v2)
- [Evidence-Aware Inference](#evidence-aware-inference)
- [Performance](#performance)
- [Validation and Reproducibility](#validation-and-reproducibility)
- [Repository Structure](#repository-structure)
- [Installation](#installation)
- [Usage](#usage)
- [Research Results](#research-results)
- [Limitations](#limitations)
- [Future Work](#future-work)
- [References](#references)

---

## Research Motivation

Traditional memory forensic investigations often require manual examination of multiple artifact sources.

This introduces several challenges:

| Research challenge | Proposed solution |
|---|---|
| Fragmented forensic evidence | Process-centered evidence reconstruction |
| Ambiguous process identity | Identity, timestamp, and lifecycle validation |
| Limited rule-based detection coverage | Complementary statistical anomaly detection |
| Missing process-level malware labels | Unsupervised process prioritization |
| Dataset leakage and class imbalance | Grouped evaluation and balanced performance metrics |
| Incomplete forensic evidence | Evidence-sufficiency checks and abstention |
| Modified research artifacts | SHA-256 integrity verification |

The central research question is:

> How can machine learning complement deterministic forensic analysis while preserving explainability, evidence provenance, and uncertainty?

### Research Background

The project is conceptually motivated by the research paper [An OS-agnostic Approach to Memory Forensics (Fossil)](https://www.ndss-symposium.org/ndss-paper/an-os-agnostic-approach-to-memory-forensics/).

Fossil emphasizes structural relationships and investigative prioritization during memory analysis.

This project applies similar conceptual principles to the interpretation of Windows forensic artifacts extracted using Volatility 3.

It does not reproduce Fossil's memory recovery algorithms or claim operating-system-independent extraction.

---

## Key Features

### Forensic Analysis

- Windows memory artifact extraction using Volatility 3.
- Explainable forensic detection rules.
- Process hierarchy and execution-context analysis.
- Process-centered evidence reconstruction.
- Temporal consistency validation.
- Recovered kernel-offset grouping.
- Sysmon behavioral event analysis.
- Cross-source evidence correlation.

### Machine Learning

- Isolation Forest process anomaly detection.
- Capture-separated reference training and evaluation.
- Frozen feature schemas and inference thresholds.
- Random Forest snapshot classification.
- Logistic Regression and baseline comparisons.
- Grouped train, validation, and test partitions.
- Statistical confidence intervals and paired model comparisons.

### Evidence Reliability

- SHA-256 integrity verification.
- Explicit missing-evidence representation.
- Evidence-sufficiency assessment.
- Guarded machine-learning inference.
- Explicit abstention when evidence is insufficient.
- Controlled integrity and tampering experiments.

### Research Validation

- Synthetic forensic detection tests.
- Automated regression testing.
- Missing-feature sensitivity analysis.
- Computational performance benchmarks.
- Preserved experimental results and reproducibility documentation.

---

## System Architecture

```text
Windows Memory Image          Windows Event Logs
        |                             |
        v                             v
Volatility 3 Extraction       Sysmon Reconstruction
        |                             |
        +-------------+---------------+
                      |
                      v
           Evidence Correlation
                      |
           Identity and Temporal
                 Validation
                      |
                      v
         Process-Centered Evidence
                      |
          +-----------+-----------+
          |                       |
          v                       v
   Forensic Rules         Process Features
          |                       |
          |                Isolation Forest
          |                       |
          +-----------+-----------+
                      |
                      v
           Hybrid Prioritization
                      |
                      v
           Analyst Evidence Review
```

![Research framework](figures/publication/F01_Research_Framework.png)

### Investigation Workflow

1. Preserve original memory images and event-log evidence.
2. Extract structured forensic artifacts.
3. Normalize process identifiers, paths, and timestamps.
4. Correlate compatible memory and event-log observations.
5. Evaluate explainable forensic rules.
6. Generate numerical process features.
7. Apply a frozen anomaly detection model.
8. Combine rule-based and statistical findings.
9. Present supporting evidence and investigative priorities.

Evaluation V2 additionally introduces experimental evidence-sufficiency checks before machine-learning inference.

---

## Research Datasets

| Dataset | Purpose |
|---|---|
| CyberDefenders RedLine | Foundational forensic investigation |
| Historical WinDump | Exploratory frozen-model inference |
| BCCC-MalMem-SnapLog-2025 | Memory and event-log correlation |
| BCCC-Mal-NetMemLog-2026 | Snapshot-level machine-learning evaluation |
| CIC-MalMem-2022 | Exploratory external transfer evaluation |

### Expanded Memory Investigation

| Capture | Role | Processes |
|---|---|---:|
| Benign reference | Training | 139 |
| Benign capture | Evaluation | 138 |
| Trojan capture | Evaluation | 133 |
| Total | | 410 |

The reference training capture is separate from the two evaluation captures.

The publisher-provided labels describe captures or snapshots, not every individual process contained within them.

![Experimental design](figures/publication/F02_Experimental_Design.png)

### Experimental Separation

The project maintains two distinct analytical tasks:

| Task | Prediction unit | Objective |
|---|---|---|
| Process anomaly detection | Individual process | Investigation prioritization |
| Snapshot classification | Aggregate memory snapshot | Classification against dataset labels |

These results must not be combined into a single malware detection accuracy measurement.

---

## Forensic Investigation

### Memory Artifact Extraction

The framework uses Volatility 3 to examine artifacts including:

| Plugin | Purpose |
|---|---|
| `pslist` | Process enumeration |
| `pstree` | Process hierarchy |
| `cmdline` | Execution arguments |
| `psscan` | Recovered process structures |
| `netscan` | Recovered network objects |
| `dlllist` | Loaded library records |
| `handles` | Process and object references |
| `vadinfo` | Virtual-memory regions |
| `ldrmodules` | Loader mappings |
| `svcscan` | Windows services |
| `malfind` | Potentially suspicious memory regions |
| `modules` | Kernel modules |

Plugin coverage varies between experiments. Missing plugin outputs are not treated as proof that suspicious activity is absent.

### Explainable Detection Rules

The foundational detector implements four forensic rules:

| Rule | Indicator |
|---|---|
| R1 | Suspicious Office-to-scripting process relationship |
| R2 | Encoded PowerShell execution |
| R3 | Selected sensitive Windows process outside its expected path |
| R4 | Temporary-directory execution |

The expanded event-log investigation adds behavioral indicators involving log clearing, remote-thread creation, process tampering, and suspicious execution context.

### Foundational RedLine Results

The initial investigation identified two `oneetx.exe` process observations executing from a temporary directory.

| Process | PID | Indicator |
|---|---:|---|
| oneetx.exe | 5480 | Temporary-directory execution |
| oneetx.exe | 5896 | Temporary-directory execution |

Guided manual and automated investigations identified the same two candidates.

The comparison was non-blind and establishes agreement rather than independently validated detection accuracy.

### Evidence Reconstruction

The framework reconstructs process-centered evidence using:

- Process identity.
- Parent-child relationships.
- Executable paths.
- Command-line arguments.
- Process creation timestamps.
- Network artifacts.
- Recovered kernel offsets.
- Unresolved evidence relationships.

Network timestamps are compared with process creation times:

```text
Time difference = Network timestamp - Process creation time
```

A negative time difference indicates a temporally inconsistent association.

Repeated network records sharing the same valid recovered kernel offset are grouped without discarding their original observations.

| PID | Network records | Distinct offsets | Temporally inconsistent |
|---|---:|---:|---:|
| 5896 | 1 | 1 | 0 |
| 5480 | 3 | 2 | 3 |

Temporal plausibility does not independently establish network ownership.

### Memory and Sysmon Correlation

Process associations are evaluated using:

- Process ID.
- Normalized process identity.
- Process creation time.
- Parent-process context.
- ProcessGuid.
- Lifecycle consistency.

PID matching alone is insufficient because process identifiers can be reused.

![Cross-source correlation](figures/publication/F03_Cross_Source_Correlation.png)

### Correlation Results

| Measurement | Benign | Trojan | Combined |
|---|---:|---:|---:|
| Memory processes | 138 | 133 | 271 |
| Parsed Sysmon records | 98,281 | 155,295 | 253,576 |
| Unique identity candidates | 89 | 41 | 130 |
| Log-eligible processes | 81 | 38 | 119 |
| Associated events | 79,737 | 42,133 | 121,870 |

Log association eligibility covers 43.91% of the evaluation population.

These measurements describe evidence coverage, not independently verified attribution accuracy.

![Evidence association](figures/publication/F04_Evidence_Association.png)

---

## Process-Level Anomaly Detection

Isolation Forest is used to identify statistically unusual process observations without requiring independently labelled malicious and benign processes.

### Why Isolation Forest?

- Independent process-level malware labels are unavailable.
- Unsupervised learning can identify unusual feature combinations.
- The model complements existing forensic indicators.
- Statistical anomalies can be presented as investigative leads.

A higher anomaly score indicates greater statistical unusualness, not a calibrated probability of malware.

### Model Configuration

| Parameter | Value |
|---|---|
| Algorithm | Isolation Forest |
| Estimators | 200 |
| Random seed | 42 |
| Reference training processes | 139 |
| Evaluation processes | 271 |
| Candidate features | 16 |
| Selected features | 14 |
| Missing-value treatment | Training-only median imputation |
| Threshold selection | Training score 95th percentile |
| Frozen threshold | 0.5549813452100737 |
| Score convention | Negative `score_samples` |

The model, selected features, preprocessing, and threshold remain frozen during evaluation.

### Selected Features

| Feature category | Selected features |
|---|---|
| Process structure | `threads`, `child_count`, `wow64` |
| Execution context | `command_length`, `command_missing`, `path_length` |
| Loaded libraries | `dll_record_count` |
| Object references | `observed_handle_count`, `process_handle_count`, `thread_handle_count` |
| Memory characteristics | `vad_region_count`, `private_vad_ratio`, `executable_vad_ratio` |
| Services | `running_service_count` |

Process identifiers are retained for forensic correlation rather than used as direct model features.

![Frozen Isolation Forest](figures/publication/F08_Frozen_Isolation_Forest.png)

---

## Hybrid Investigation Results

The hybrid framework combines deterministic forensic rules with statistical anomaly detection.

### Selected Hybrid Rules

| Rule | Indicator |
|---|---|
| M1 | Observed Malfind memory region |
| M2 | Additional private readable, writable, and executable memory region |
| L1 | Eligible Sysmon Event 8, source-process role |
| L2 | Eligible Sysmon Event 25 |

This selected rule baseline is narrower than the complete historical forensic detector.

### Comparative Results

| Method | Benign capture | Trojan capture | Total |
|---|---:|---:|---:|
| Selected forensic rules | 3 | 2 | 5 |
| Frozen Isolation Forest | 7 | 6 | 13 |
| Hybrid union | 8 | 7 | 15 |

The rule and ML counts include shared alerts.

| Alert category | Processes |
|---|---:|
| Rules-exclusive | 2 |
| ML-exclusive | 10 |
| Shared rule and ML alerts | 3 |
| Hybrid union | 15 |
| Neither signal | 256 |

```text
Hybrid candidates = Rule alerts + ML alerts - Shared alerts

                  = 5 + 13 - 3

                  = 15
```

The hybrid union flags 15 of 271 processes, representing 5.5351% of the evaluation population.

The result demonstrates complementary review coverage, not independently validated malware detection improvement.

![Hybrid alert coverage](figures/publication/F09_Hybrid_Alert_Coverage.png)

### Evidence-Aware Priority Levels

| Priority | Condition | Processes |
|---|---|---:|
| P1 | Both rule and ML signals | 3 |
| P2 | Rule signal only | 2 |
| P3 | ML signal only | 10 |
| P4 | Neither signal; insufficient log association | 144 |
| P5 | Neither signal; eligible log association | 112 |

P1-P3 represent the fifteen flagged candidates.

P4 identifies additional evidence-coverage review requirements.

P5 does not establish that a process is benign.

![Evidence-aware priorities](figures/publication/F10_Evidence_Aware_Priorities.png)

### Worked Investigation Example

| Process | PID | Rule | Anomaly score | Priority |
|---|---:|---|---:|---|
| SearchHost.exe | 3508 | M1 | 0.699738 | P1 |
| WWAHost.exe | 6656 | M1 | 0.597589 | P1 |
| PowerShell.exe | 5052 | M2 | 0.400824 | P2 |
| System | 4 | None | 0.737698 | P3 |

PowerShell illustrates why deterministic findings should remain available even when an anomaly score falls below the ML threshold.

System illustrates why statistical unusualness alone does not establish malicious activity.

![Forensic case study](figures/publication/F11_Process_Level_Case_Study.png)

---

## Snapshot-Level Classification

The separate supervised machine-learning experiment evaluates aggregate memory snapshots using publisher-provided dataset labels.

### Intermediate Random Forest Evaluation

The historical `ml_v2/` experiment uses:

- 47 selected numerical features.
- 300 Random Forest trees.
- Training-only preprocessing.
- Validation-selected classification threshold.
- 1,877 held-out test observations.

| Metric | Result |
|---|---:|
| Accuracy | 74.69% |
| Balanced accuracy | 69.63% |
| Precision | 92.97% |
| Recall | 76.55% |
| Specificity | 62.70% |
| F1-score | 83.97% |
| ROC-AUC | 0.77584 |

The majority baseline achieves 86.57% accuracy but only 50% balanced accuracy.

This demonstrates why accuracy alone is insufficient for imbalanced malware datasets.

![Supervised classification](figures/publication/F05_Supervised_ML_Evaluation.png)

### Feature Dependence

Feature importance and ablation analysis identified substantial dependence on `pslist.nprocs64bit`.

Removing this feature reduced validation balanced accuracy from 79.04% to 70.93%.

This suggests a potential dataset-specific shortcut rather than an independently verified malware signature.

![Feature ablation](figures/publication/F06_Feature_Dependence_and_Ablation.png)

### External Transfer Evaluation

A separate three-feature Random Forest was evaluated on 58,596 observations from a CIC-MalMem-2022 third-party mirror.

| Metric | Result |
|---|---:|
| ROC-AUC | 0.52855 |
| Balanced accuracy | 46.78% |
| Recall | 55.61% |
| Specificity | 37.94% |

The tested configuration did not outperform the 50% balanced-accuracy baseline at its frozen threshold.

The full 47-feature model was not evaluated externally.

This negative result highlights the limitations of transferring models between different forensic datasets.

![External transfer evaluation](figures/publication/F07_External_Transfer_Evaluation.png)

---

## Evaluation V2

Evaluation V2 extends the original framework with stronger experimental methodology, statistical assessment, and evidence-aware inference.

### Research Extensions

- Conservative grouped dataset partitioning.
- Comparative evaluation of four machine-learning models.
- Training-only feature selection and preprocessing.
- Frozen validation-selected thresholds.
- Group-bootstrap confidence intervals.
- Paired statistical model comparison.
- Calibration and uncertainty assessment.
- Missing-evidence and integrity experiments.
- Guarded process inference.

### Dataset Preparation

| Measurement | Count |
|---|---:|
| Integrity-verified dataset files | 8,632 |
| Original snapshot CSV observations | 8,629 |
| Excluded observations | 794 |
| Retained observations | 7,835 |
| Selected numerical features | 47 |
| Dataset categories | 9 |

### Grouped Evaluation

| Partition | Benign | Malware | Total |
|---|---:|---:|---:|
| Training | 495 | 4,205 | 4,700 |
| Validation | 200 | 1,355 | 1,555 |
| Held-out test | 215 | 1,365 | 1,580 |

Conservative execution grouping and fingerprint-based overlap checks reduce identifiable data leakage.

The grouping assumptions do not establish complete execution independence.

### Held-Out Model Comparison

| Model | ROC-AUC | Balanced accuracy |
|---|---:|---:|
| Majority baseline | 0.50000 | 50.00% |
| Logistic Regression | 0.80882 | 74.16% |
| Isolation Forest | 0.63576 | 60.43% |
| Random Forest | 0.83113 | 76.43% |

Random Forest achieved the highest observed ROC-AUC and balanced accuracy.

### Random Forest Results

| Metric | Result |
|---|---:|
| Frozen threshold | 0.88 |
| Accuracy | 79.24% |
| Balanced accuracy | 76.43% |
| Precision | 94.89% |
| Recall | 80.29% |
| Specificity | 72.56% |
| False-positive rate | 27.44% |
| ROC-AUC | 0.83113 |

### Confusion Matrix

| Actual dataset label | Predicted benign | Predicted malware |
|---|---:|---:|
| Benign | 156 | 59 |
| Malware | 269 | 1,096 |

The model incorrectly flagged 59 benign-category observations and missed 269 malware-category observations.

These errors remain important despite the comparatively strong aggregate discrimination.

### Statistical Comparison

Paired group-bootstrap analysis used 5,000 replicates.

| Random Forest compared with | ROC-AUC difference | Adjusted confidence interval |
|---|---:|---|
| Logistic Regression | 0.02231 | [-0.01809, 0.06054] |
| Isolation Forest | 0.19536 | [0.11117, 0.28249] |
| Majority baseline | 0.33113 | [0.28132, 0.37707] |

The analysis supports higher Random Forest discrimination relative to Isolation Forest and the majority baseline.

Its advantage over Logistic Regression remains statistically inconclusive.

### Detailed Evaluation Documentation

- [Evaluation V2 Overview](evaluation_v2/README.md)
- [Experimental Results](evaluation_v2/EXPERIMENTAL_RESULTS.md)
- [Reproducibility Guide](evaluation_v2/REPRODUCIBILITY.md)
- [Research Limitations](evaluation_v2/LIMITATIONS.md)
- [Proposed Analyst Evaluation Protocol](evaluation_v2/ANALYST_EVALUATION_PROTOCOL.md)

---

## Evidence-Aware Inference

A machine-learning model can generate a numerical score even when its supporting evidence is incomplete.

This does not mean that the resulting prediction is forensically reliable.

Evaluation V2 investigates this problem through missing-feature experiments, evidence-sufficiency policies, and explicit abstention.

### Process Missing-Data Sensitivity

| Imputation strategy | ML flags |
|---|---:|
| Training Q25 | 14 |
| Training median | 13 |
| Training Q75 | 14 |

Across the tested scenarios:

- 270 of 271 flags remained unchanged.
- Overall flag stability was 99.63%.
- Among eighteen incomplete observations, seventeen retained their original flag.

This measures stability under selected imputation alternatives, not arbitrary missing-data robustness.

![Missing-data robustness](figures/publication/F12_Missing_Data_Robustness.png)

### Snapshot Missing-Evidence Evaluation

| Missing features | ROC-AUC | Balanced accuracy |
|---|---:|---:|
| 0% | 0.83113 | 76.43% |
| 10% | 0.80192 | 73.17% |
| 25% | 0.75683 | 68.86% |
| 50% | 0.67251 | 61.70% |
| 75% | 0.60190 | 55.93% |
| 100% | 0.50000 | 50.00% |

Under complete evidence loss, the unguarded model classified every observation as malicious after numerical imputation.

This demonstrates the need to assess evidence availability before allowing inference.

### Evidence-Sufficiency Policy

The experimental snapshot policy requires:

- Accepted integrity verification.
- At least 90% overall selected-feature completeness.
- All selected `pslist` features available.
- At least 80% of selected `handles` features available.

When evidence is insufficient, the policy withholds scoring instead of generating an unsupported prediction.

| Missing features | Mean abstention |
|---|---:|
| 0% | 0.00% |
| 10% | 62.65% |
| 25% | 99.77% |
| 50% | 100% |
| 100% | 100% |

The conservative policy prevents unsupported inference under the tested conditions, but may increase evidence-recovery and manual-review requirements.

### Guarded Process Inference

The experimental process policy requires at least twelve of fourteen selected features before allowing ML inference.

```text
Process evidence
       |
       v
Check feature availability
       |
       +-- Sufficient evidence --> Frozen ML scoring
       |
       +-- Insufficient evidence --> Explicit abstention

Deterministic forensic findings remain available.
```

| Measurement | Result |
|---|---:|
| Evaluated processes | 271 |
| Processes scored | 253 |
| Processes withheld | 18 |
| Deterministic findings preserved | 5 |
| Immediate guarded review candidates | 11 |
| Historical alerts retrospectively routed to evidence recovery | 4 |

The immediate review queue decreased from fifteen to eleven candidates.

Four historical alerts were retrospectively associated with evidence recovery, while fourteen additional incomplete records also require consideration.

This does not establish reduced false positives, improved malware recall, or reduced total analyst workload.

### Integrity Evaluation

Controlled integrity testing examined modified, incomplete, and unavailable research artifacts.

| Validation experiment | Recorded result |
|---|---:|
| Snapshot robustness conditions | 88 |
| Snapshot uncertainty conditions | 88 |
| Controlled integrity checks | 10/10 |
| Pre-inference defensive checks | 14/14 |
| Integrated workflow checks | 12/12 |

The integrity safeguards depend on trustworthy reference fingerprints.

They establish defined rejection behavior under tested conditions, not comprehensive adversarial resistance or authenticated evidence acquisition.

---

## Performance

### Stage-Level Benchmark

The historical benchmark contains ninety measured operations using existing forensic artifacts.

| Operation | Benign mean | Trojan mean |
|---|---:|---:|
| Feature extraction | 472.626 ms | 440.957 ms |
| Frozen model scoring | 2.470 ms | 2.635 ms |
| Selected rule evaluation | 118.432 ms | 64.060 ms |
| Hybrid integration | 46.954 ms | 28.866 ms |

Combined hybrid integration averaged **75.839 ms**.

![Computational performance](figures/publication/F13_Computational_Performance.png)

### Guarded Workflow Benchmark

| Capture | Original workflow | Guarded workflow | Change |
|---|---:|---:|---:|
| Benign | 607.273 ms | 611.418 ms | +0.68% |
| Trojan | 522.483 ms | 514.644 ms | -1.50% |

The benchmark uses preserved artifacts and excludes original evidence acquisition, Volatility extraction, model loading, final serialization, and human interpretation.

The results support computational feasibility under the measured conditions, not demonstrated analyst time savings.

---

## Validation and Reproducibility

### Recorded Software Validation

| Development stage | Successful checks |
|---|---:|
| Foundational validation | 30/30 |
| Intermediate validation | 257/257 |
| Final local regression suite | 279/279 |

The final recorded regression suite completed in 5.992 seconds with zero failures, errors, or skips.

These validation counts overlap and must not be added together.

![Software validation](figures/publication/F14_Software_Validation_and_Reproducibility.png)

The figure documents the historical intermediate validation stage.

### Independent Regression Verification

| Measurement | Final recorded local run | Artifact-inclusive independent run |
|---|---:|---:|
| Runner entries | 279 | 272 |
| Successful entries | 279 | 269 |
| Assertion failures | 0 | 2 |
| Errors | 0 | 1 |
| Skips | 0 | 0 |
| Overall outcome | Pass | Fail |

The independent run encountered:

- A missing `python-evtx` dependency.
- A scikit-learn version mismatch affecting two failure-path tests.

The independent invocation therefore remains a partial verification rather than a complete successful reproduction.

### Research Integrity Verification

The registered research release contains 334 integrity-manifest entries.

Independent verification of that release confirmed:

| Measurement | Result |
|---|---:|
| Unchanged registered files | 331 |
| Documented amended files | 3 |
| Unexpected modifications | 0 |
| Missing registered files | 0 |

These checks apply to the audited research release before subsequent documentation edits.

Any later authorized changes should be recorded separately without overwriting the original integrity manifest.

### Parsed Sysmon Verification

| Capture | Independently checked records |
|---|---:|
| Benign | 98,281 |
| Trojan | 155,295 |
| Total | 253,576 |

The parsed event counts, event-type distributions, and recorded source identifiers matched their archived summaries.

No invalid JSON records were identified.

Original binary EVTX parsing was not independently repeated.

### Reproducibility Scope

The public repository contains source code, research documentation, and selected aggregate results.

The authorized research archive preserves additional artifacts, including trained models, extracted evidence, feature tables, experimental predictions, and validation logs.

Original memory images are retained locally.

Complete independent raw-data reexecution and exact-environment reproduction remain outstanding.

---

## Repository Structure

```text
ai-augmented-memory-forensics/
|
|-- forensic_logs/          Event-log analysis
|-- forensic_correlation/   Cross-source evidence correlation
|-- hybrid_forensics/       Process features and hybrid inference
|-- ml/                     Foundational anomaly experiments
|-- ml_v2/                  Intermediate snapshot classification
|-- evaluation_v2/          Final evaluation and research extensions
|-- research_results/       Published aggregate results
|-- figures/                Research graphics
|-- references/             Supporting research materials
|-- tests/                  Software validation
|
|-- detector.py
|-- detector_redline.py
|-- detector_redline_baseline.py
|-- evidence_reconstruction.py
|-- evidence_reconstruction_v2.py
|-- evidence_reconstruction_v3.py
|-- integrate_evidence.py
|-- final_report.py
|-- crossview.py
|-- validate_detector.py
|
|-- requirements.txt
|-- requirements-lock.txt
|-- requirements-lock-v2.txt
|-- requirements-repro.txt
|-- requirements-snapshot-repro.txt
|
`-- README.md
```

Raw datasets, generated reports, private evidence, and serialized models are not necessarily included in the public repository.

---

## Installation

### Clone the Repository

```bash
git clone https://github.com/ibansal3-beep/ai-augmented-memory-forensics.git

cd ai-augmented-memory-forensics
```

### Historical Process Environment

The historical process experiments used Python 3.9.6.

```bash
python3.9 -m venv .venv-process

source .venv-process/bin/activate

python -m pip install -r requirements-repro.txt

python -m pip check
```

The historical expanded dependency lock is also available in `requirements-lock-v2.txt`.

Use the dependency specification appropriate to the experiment.

### Snapshot Evaluation Environment

Evaluation V2 snapshot experiments used Python 3.12.7.

```bash
python3.12 -m venv .venv-snapshot

source .venv-snapshot/bin/activate

python -m pip install -r requirements-snapshot-repro.txt

python -m pip check
```

### Verify Volatility

```bash
vol --help
```

The historical Python environments are documented for experimental reproducibility, not as recommendations for a new production deployment.

---

## Usage

The following commands describe the expanded historical hybrid experiment.

The corresponding local forensic artifacts, manifests, and model files must be available before executing artifact-dependent stages.

Use a separate working copy when regenerating outputs.

### 1. Inspect a Memory Image

```bash
MEMORY_IMAGE="/path/to/authorized/memory-image.mem"

vol -f "$MEMORY_IMAGE" windows.info.Info
```

### 2. Extract Process Artifacts

```bash
vol -q -r csv \
  -f "$MEMORY_IMAGE" \
  windows.pslist.PsList > pslist.csv
```

The process feature pipeline requires these eight validated CSV files:

```text
pslist.csv
pstree.csv
cmdline.csv
dlllist.csv
handles.csv
vadinfo.csv
ldrmodules.csv
svcscan.csv
```

The corresponding `artifact_integrity_manifest.csv` must contain validated file records using:

```text
filename,size_bytes,sha256
```

Record extraction commands, tool versions, exit statuses, file sizes, schemas, and SHA-256 fingerprints.

### 3. Generate Reference Process Features

```bash
python -m hybrid_forensics.process_features \
  --memory-dir reports/memory/training_benign \
  --output reports/hybrid_v1/training_benign_process_features.csv \
  --metadata reports/hybrid_v1/training_benign_feature_metadata.json
```

### 4. Audit Process Features

```bash
python -m hybrid_forensics.feature_quality \
  --features reports/hybrid_v1/training_benign_process_features.csv \
  --metadata reports/hybrid_v1/training_benign_feature_metadata.json \
  --output reports/hybrid_v1/training_benign_feature_quality.json
```

Repeat the corresponding feature extraction and auditing procedures for the evaluation captures.

### 5. Train the Reference Model

```bash
python -m hybrid_forensics.train_anomaly_model \
  --features reports/hybrid_v1/training_benign_process_features.csv \
  --metadata reports/hybrid_v1/training_benign_feature_metadata.json \
  --quality reports/hybrid_v1/training_benign_feature_quality.json \
  --output-dir reports/hybrid_v1/frozen_model
```

A newly serialized model may have a different fingerprint from the original frozen artifact.

Do not bypass the historical model-identity or version checks.

Only deserialize trusted and verified local model files.

### 6. Run Selected Forensic Rules

The corresponding integrated evidence report must already exist.

```bash
DATASET=benign

python -m hybrid_forensics.rules_baseline \
  --input "reports/correlation_v1/${DATASET}_integrated_evidence.json" \
  --output "reports/hybrid_v1/${DATASET}_rules_baseline.json"
```

### 7. Run Frozen Anomaly Inference

```bash
python -m hybrid_forensics.anomaly_inference \
  --dataset "$DATASET" \
  --features "reports/hybrid_v1/${DATASET}_process_features.csv" \
  --metadata "reports/hybrid_v1/${DATASET}_feature_metadata.json" \
  --quality "reports/hybrid_v1/${DATASET}_feature_quality_v2.json" \
  --model-dir reports/hybrid_v1/frozen_model \
  --output-dir "reports/hybrid_v1/ml_only/${DATASET}"
```

### 8. Generate Hybrid Investigation Priorities

```bash
python -m hybrid_forensics.hybrid_priority \
  --dataset "$DATASET" \
  --output "reports/hybrid_v1/hybrid/${DATASET}_hybrid.json"
```

Repeat Steps 6-8 using:

```bash
DATASET=trojan
```

### 9. Generate Experimental Reports

```bash
python -m hybrid_forensics.comparative_evaluation

python -m hybrid_forensics.missing_data_sensitivity

python -m hybrid_forensics.performance_benchmark
```

These stages require the corresponding preserved input artifacts.

### 10. Run Software Validation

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

Artifact-dependent tests may be skipped or fail when required data or dependencies are unavailable.

### Evaluation V2

For the final grouped evaluation, statistical comparisons, uncertainty experiments, and guarded inference procedures, follow the dedicated documentation:

[Evaluation V2 Reproducibility Guide](evaluation_v2/REPRODUCIBILITY.md)

The historical hybrid commands above do not automatically reproduce all Evaluation V2 experiments.

---

## Research Results

Machine-readable aggregate experimental results are available in the [`research_results/`](research_results/) directory.

| Research component | Supporting results |
|---|---|
| Hybrid method comparison | [Method comparison](research_results/method_comparison.csv) |
| Investigation priorities | [Priority distribution](research_results/priority_distribution.csv) |
| Comparative evaluation | [Evaluation results](research_results/comparative_evaluation.json) |
| Missing-data sensitivity | [Sensitivity summary](research_results/sensitivity_summary.json) |
| Computational performance | [Benchmark results](research_results/benchmark_results.csv) |
| Historical reproducibility | [Reproducibility summary](research_results/reproducibility_summary.json) |
| Final evaluation | [Evaluation V2 results](evaluation_v2/EXPERIMENTAL_RESULTS.md) |

Research graphics are available in [`figures/publication/`](figures/publication/).

These results provide supporting numerical evidence for the documented experiments, not independently verified malware ground truth.

---

## Limitations

- Independent process-level malicious and benign labels are unavailable.
- Statistical anomalies do not establish malicious activity.
- The process reference model uses one training capture.
- Evaluation captures were previously inspected and may share an underlying testbed.
- Cross-source evidence association remains conditional on available artifacts.
- Dataset labels and grouped partitions do not guarantee execution independence.
- The historical external transfer experiment demonstrated weak generalization.
- Evidence-sufficiency thresholds require independent confirmation.
- Integrity fingerprints do not independently authenticate evidence acquisition.
- The implementation focuses on offline Windows memory investigation.
- Full independent raw-data reproduction remains incomplete.
- Human analyst time savings have not been experimentally established.

---

## Future Work

Future research will focus on:

- Independently labelled process-level evaluation.
- Multiple independent memory captures.
- Improved cross-source evidence association.
- External validation of the final snapshot models.
- Additional forensic detection rules.
- Independent evidence-sufficiency policy evaluation.
- Stronger authenticated evidence provenance.
- Broader operating-system support.
- End-to-end computational benchmarking.
- Controlled human analyst evaluation.

The proposed analyst evaluation protocol is available in:

[Analyst Evaluation Protocol](evaluation_v2/ANALYST_EVALUATION_PROTOCOL.md)

This protocol has not yet been executed.

---

## References

### Research Papers

- [An OS-agnostic Approach to Memory Forensics — Fossil](https://www.ndss-symposium.org/ndss-paper/an-os-agnostic-approach-to-memory-forensics/)
- [Isolation Forest — Liu, Ting, and Zhou](https://doi.org/10.1109/ICDM.2008.17)
- [Random Forests — Breiman](https://doi.org/10.1023/A:1010933404324)
- [NIST SP 800-86 — Guide to Integrating Forensic Techniques into Incident Response](https://doi.org/10.6028/NIST.SP.800-86)

### Tools and Documentation

- [Volatility 3](https://github.com/volatilityfoundation/volatility3)
- [Microsoft Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [Scikit-learn](https://scikit-learn.org/stable/)

### Datasets

- [CyberDefenders](https://cyberdefenders.org/)
- [BCCC-MalMem-SnapLog-2025](http://bccc.laps.yorku.ca/BCCC-MalMem-SnapLog-2025/)
- [BCCC-Mal-NetMemLog-2026](http://bccc.laps.yorku.ca/BCCC-Mal-NetMemLog-2026/)
- [CIC-MalMem-2022](https://www.unb.ca/cic/datasets/malmem-2022.html)
- [CIC-MalMem-2022 Third-Party Mirror](https://huggingface.co/datasets/bvk/CIC-MalMem-2022)

### Project Documentation

- [Published Research Results](research_results/README.md)
- [Evaluation V2](evaluation_v2/README.md)
- [Experimental Results](evaluation_v2/EXPERIMENTAL_RESULTS.md)
- [Reproducibility Guide](evaluation_v2/REPRODUCIBILITY.md)
- Previous project versions and supporting experimental documentation.

---

## Conclusion

AI-Augmented Memory Forensics demonstrates how deterministic forensic indicators, statistical anomaly detection, evidence correlation, and uncertainty-aware inference can support explainable Windows forensic investigation.

The hybrid experiment retained fifteen distinct review candidates across 271 evaluated processes, demonstrating complementary rule-based and statistical signals.

Evaluation V2 strengthened the snapshot classification methodology, achieving a highest observed ROC-AUC of 0.83113 and balanced accuracy of 76.43% using Random Forest.

Evidence-sufficiency and integrity experiments further demonstrate the importance of withholding unsupported model outputs when forensic evidence is incomplete or inconsistent.

The framework supports forensic triage, evidence reconstruction, and human investigative decision-making rather than autonomous malware confirmation.

---

**Academic Research Project | Digital Forensics | Memory Analysis | Explainable Machine Learning**
