# AI-Augmented Memory Forensics

**Explainable suspicious-process detection and evidence reconstruction using Volatility 3, Python, and machine learning.**

Team KIRB | Forensic Computing Project

## Overview

This project implements a Windows memory-forensics framework that combines rule-based suspicious-process detection, process-centered evidence reconstruction, and unsupervised machine learning.

The system processes artifacts extracted using Volatility 3, identifies processes exhibiting suspicious characteristics, reconstructs supporting forensic evidence, and generates anomaly rankings using an Isolation Forest model.

The machine learning component supplements the heuristic detector rather than replacing it. Its purpose is to help prioritize processes for further forensic investigation.

## Project Objectives

- Detect suspicious Windows processes using explainable heuristic rules.
- Analyze process relationships, executable paths, command lines, and network artifacts.
- Reconstruct process-centered evidence from multiple memory-forensic artifacts.
- Extract numerical features suitable for machine learning.
- Identify unusual process patterns using Isolation Forest.
- Compare machine learning anomaly rankings against rule-based findings.
- Evaluate sensitivity to different feature configurations.
- Test a frozen model on another Windows process snapshot without retraining.
- Generate integrated forensic investigation reports.

## Technologies Used

| Technology | Purpose |
|---|---|
| Python 3 | Core implementation |
| Volatility 3 | Windows memory artifact extraction |
| pandas | Process feature processing |
| NumPy | Numerical operations |
| scikit-learn | Isolation Forest anomaly detection |
| joblib | Model serialization |
| Git and GitHub | Version control |

## System Architecture

```text
Windows Memory Image
        |
        v
Volatility 3 Artifact Extraction
        |
        v
CSV Forensic Artifacts
(pslist, pstree, psscan, cmdline, netscan)
        |
        +--------------------------+
        |                          |
        v                          v
Rule-Based Detector         ML Feature Extraction
        |                          |
        v                          v
Heuristic Findings          Isolation Forest
        |                          |
        |                          v
        |                    Anomaly Rankings
        |                          |
        +-------------+------------+
                      |
                      v
              Result Comparison
                      |
                      v
         Integrated Forensic Report
                      |
                      v
          Evidence Reconstruction Join
                      |
                      v
             Analyst Investigation
```

## Rule-Based Detection

The framework implements four heuristic detection rules.

| Rule | Description |
|---|---|
| R1 | Suspicious Office application and scripting-process relationships |
| R2 | Encoded or potentially obfuscated command-line execution |
| R3 | Executables running from unexpected system-directory locations |
| R4 | Executables running from temporary directories |

These rules generate explainable findings supported by forensic artifacts.

Rule matches indicate processes that require further investigation; they are not definitive malware classifications.

## Evidence Reconstruction

The system uses multiple Volatility 3 artifacts to examine potentially suspicious processes.

The supported evidence sources include:

- `pslist.csv` — Process enumeration and metadata.
- `pstree.csv` — Process hierarchy and related information.
- `psscan.csv` — Process objects recovered through scanning.
- `cmdline.csv` — Process command-line artifacts.
- `netscan.csv` — Recovered network objects.

Evidence reconstruction helps relate process identifiers, parent-child relationships, executable paths, command-line data, timestamps, and recovered network artifacts.

Recovered artifacts may be incomplete or inconsistent. In particular, matching network objects to processes by PID does not independently prove historical ownership.

## Machine Learning Approach

### Algorithm

The project uses **Isolation Forest**, an unsupervised anomaly detection algorithm.

Isolation Forest identifies unusual observations based on numerical feature patterns without requiring process-level malware labels during training.

### Feature Extraction

The current feature extractor produces 17 numerical process-level features.

These include:

- Thread count.
- Handle information and missing-value indicators.
- Child process count.
- Command-line length and availability.
- Executable-path length and availability.
- Temporary-directory execution indicator.
- Network record and distinct-object counts.
- Foreign-address observations.
- Process-scan presence.
- WoW64 information.
- Network timestamp consistency indicators.

The baseline Isolation Forest experiment uses 12 variable features. The temporary-path indicator is excluded from this experiment to reduce direct duplication of the existing heuristic rule.

### Model Configuration

| Parameter | Value |
|---|---|
| Algorithm | Isolation Forest |
| Estimators | 200 |
| Contamination | `auto` |
| Random state | 42 |
| Missing-value preprocessing | Median imputation |
| Training dataset | RedLine |
| Training observations | 100 processes |
| Active baseline features | 12 |

Anomaly scores are used for investigative prioritization. They are not malware probabilities.

## Experimental Evaluation

### Dataset 1 — RedLine

The RedLine Windows memory snapshot contains 100 processes in the extracted `pslist` artifact.

The heuristic detector identified two `oneetx.exe` process candidates:

- PID 5480.
- PID 5896.

Both candidates appeared among the top ten Isolation Forest rankings in the baseline experiment.

### Feature Sensitivity Experiments

Four feature configurations were evaluated.

| Experiment | Active features | PID 5480 rank | PID 5896 rank |
|---|---:|---:|---:|
| Baseline | 12 | 8 | 9 |
| Structural | 7 | 13 | 10 |
| Network-aware | 11 | 7 | 8 |
| Network without temporal inconsistency | 10 | 13 | 7 |

The results show that anomaly rankings are sensitive to feature selection.

PID 5480 moved from rank 7 to rank 13 when the temporal-inconsistency feature was removed from the network-aware model.

This is relevant because some recovered network timestamps precede the process creation time. Such records require additional forensic interpretation and cannot automatically be treated as verified process activity.

### Dataset 2 — Unverified Windows Snapshot

A second set of Windows forensic CSV artifacts was used for exploratory transfer testing.

| Property | Result |
|---|---|
| Processes extracted | 139 |
| Numerical features generated | 17 |
| Frozen model features used | 12 |
| Model retrained | No |
| Missing model input values | 0 |

The RedLine-trained Isolation Forest successfully generated anomaly rankings for all 139 processes without retraining.

The provenance and ground-truth labels of the second snapshot have not been independently verified. Consequently, this experiment demonstrates technical model transfer, not validated malware-detection generalization.

## Validation

The rule-based detector was evaluated using 12 synthetic regression test cases.

| Metric | Result |
|---|---:|
| Tests executed | 12 |
| Tests passed | 12 |
| True-positive cases | 5 |
| True-negative cases | 7 |
| False positives | 0 |
| False negatives | 0 |

All 12 synthetic test cases passed.

**The reported 100% accuracy, precision, and recall apply only to the synthetic rule-validation cases. They must not be interpreted as real-world malware detection accuracy or machine learning performance.**

## Repository Structure

```text
ai-augmented-memory-forensics/
|
|-- detector.py
|-- detector_redline.py
|-- detector_redline_baseline.py
|-- crossview.py
|-- evidence_reconstruction.py
|-- evidence_reconstruction_v2.py
|-- evidence_reconstruction_v3.py
|-- validate_detector.py
|-- final_report.py
|-- integrate_evidence.py
|
|-- ml/
|   |-- __init__.py
|   |-- feature_extraction.py
|   |-- train_model.py
|   |-- anomaly_detection.py
|   |-- compare_results.py
|   |-- feature_sensitivity.py
|
|-- datasets/
|-- results/
|-- reports/
|-- models/
|-- tests/
|
|-- requirements.txt
|-- requirements-lock.txt
|-- README.md
|-- .gitignore
```

The repository contains the implementation code. Memory dumps, forensic data, generated reports, and serialized trained models may be excluded through `.gitignore`.

## Installation

### 1. Clone the repository

```bash
git clone https://github.com/ibansal3-beep/ai-augmented-memory-forensics.git

cd ai-augmented-memory-forensics
```

### 2. Create a Python virtual environment

On macOS or Linux:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

On Windows PowerShell:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
```

### 3. Install dependencies

```bash
python -m pip install -r requirements.txt
```

Volatility 3 is used separately to acquire forensic plugin outputs. The ML pipeline operates on the extracted CSV artifacts rather than directly parsing raw memory images.

## Running the Project

The following instructions assume compatible forensic CSVs are available in `results/redline/`.

### Step 1 — Prepare Volatility 3 artifacts

Place the extracted CSV files in:

```text
results/redline/
    pslist.csv
    pstree.csv
    psscan.csv
    cmdline.csv
    netscan.csv
```

The CSV headers and data formats must be compatible with the feature extraction scripts.

### Step 2 — Extract ML features

```bash
python -m ml.feature_extraction --dataset redline
```

Expected output:

```text
reports/ml/redline_process_features.csv
```

### Step 3 — Train Isolation Forest

```bash
python -m ml.train_model --dataset redline
```

Outputs include:

```text
models/redline_isolation_forest.joblib
reports/ml/redline_anomaly_scores.csv
reports/ml/redline_training_metadata.json
```

### Step 4 — Compare heuristic and ML findings

This step requires an existing heuristic report at:

```text
reports/redline/detection_report.json
```

Run:

```bash
python -m ml.compare_results --dataset redline
```

### Step 5 — Run feature-sensitivity experiments

```bash
python -m ml.feature_sensitivity --dataset redline
```

The experiment compares the baseline, structural, network-aware, and temporal-feature-ablation configurations.

### Step 6 — Apply the frozen model to another dataset

First extract the target dataset's features:

```bash
python -m ml.feature_extraction --dataset unverified
```

Then score them with the existing RedLine-trained model:

```bash
python -m ml.anomaly_detection \
    --train-dataset redline \
    --dataset unverified
```

The inference script loads the trained model and applies it without refitting.

### Step 7 — Generate the integrated report

This step requires the heuristic detection report and RedLine anomaly scores.

```bash
python final_report.py --dataset redline
```

Outputs:

```text
reports/final/redline_integrated_report.md
reports/final/redline_integrated_report.json
reports/final/redline_integrated_processes.csv
```

The base integrated report combines heuristic findings, associated rule evidence, and machine learning rankings. To add the process-centered reconstruction evidence, run the following additional step.

### Step 8 — Integrate reconstructed forensic evidence

This step requires the RedLine reconstruction report at `reports/redline/evidence_reconstruction_v3.json` and the base outputs generated in Step 7.

```bash
python integrate_evidence.py --dataset redline
```

Outputs:

```text
reports/final/redline_integrated_evidence_report.json
reports/final/redline_integrated_evidence_report.md
```

The enhanced reports include process identity and relationships, executable and command-line artifacts, recovered network objects, network summaries, and temporal-consistency warnings. They preserve the base report files.

The RedLine experiment successfully matched both available reconstructions to the integrated 100-process report. Matching is provisional because PID and process name alone do not establish historical process identity or network-object ownership.

## Testing

Run the heuristic regression tests:

```bash
python validate_detector.py
```

Run the six synthetic ML pipeline regression tests:

```bash
python -m unittest discover -s tests -p "test_ml_pipeline.py" -v
```

In the project's verified run, all 12 heuristic tests and all 6 ML tests passed. The ML tests check training outputs, reproducibility, frozen-model inference, missing-feature rejection, synthetic feature extraction, and base report generation. Four evidence-integration tests and eight V3 reconstruction tests extend this coverage.

Check Python syntax:

```bash
python -m compileall -q ml detector.py \
    evidence_reconstruction.py final_report.py integrate_evidence.py
```

Verify Python package dependencies:

```bash
python -m pip check
```

These synthetic checks verify implemented behaviors but do not establish real-world detection accuracy, cross-platform support, or comprehensive end-to-end performance on independent labeled memory images.

## Limitations

1. **Windows-focused implementation:** The current evidence extractors and experiments use Windows memory forensic artifacts.

2. **Limited training data:** The initial Isolation Forest was fitted using 100 processes from one memory snapshot.

3. **Unverified labels:** Independently verified process-level malware labels are unavailable, preventing reliable estimates of detection accuracy, precision, recall, or false-positive rates on real forensic data.

4. **In-sample analysis:** The RedLine anomaly rankings were generated from the same process data used to fit the model.

5. **Unverified second dataset:** The second snapshot was scored without retraining, but its source and ground truth have not been independently established.

6. **Network attribution uncertainty:** Recovered network objects may contain stale timestamps, PID reuse artifacts, or other inconsistencies. PID-based associations require independent validation.

7. **Explainability:** The heuristic detector produces rule-based explanations. Isolation Forest scores provide anomaly prioritization but do not automatically explain which behavior is malicious.

8. **Operating-system portability:** A future cross-platform implementation would require OS-specific forensic extraction, standardized behavioral features, and separate evaluation.

## Future Work

Potential extensions include:

- Expanding the collection of independently sourced memory datasets.
- Obtaining verified process-level ground-truth labels.
- Evaluating out-of-sample detection performance.
- Improving anomaly explanations and feature attribution.
- Assessing model robustness to missing or unreliable forensic artifacts.
- Adding dedicated Linux and macOS evidence extraction adapters.
- Adding a dedicated regression test for evidence-reconstruction integration and verifying provenance-sensitive joins.
- Expanding automated end-to-end tests using independently sourced, labeled memory images.

## Conclusion

Team KIRB demonstrates an AI-augmented approach to Windows memory forensics by combining explainable heuristic detection, process-centered evidence reconstruction, and unsupervised machine learning.

The current implementation successfully extracts process-level features, identifies rule-supported suspicious-process candidates, generates anomaly rankings, evaluates feature sensitivity, applies a frozen model to a separate process snapshot, and integrates reconstruction evidence with rule findings and ML rankings.

The results demonstrate a working forensic investigation pipeline while recognizing that anomaly detection is an investigative aid rather than proof of malicious activity.

## Repository

https://github.com/ibansal3-beep/ai-augmented-memory-forensics


## Final Reproducibility Update

### Pinned Dependencies

Install the verified analysis dependencies:

    python -m pip install -r requirements-lock.txt
    python -m pip check

Fresh-environment installation has not been independently tested.

### Evidence Reconstruction V3

The evidence_reconstruction_v3.py script groups recovered network
records by kernel offset while preserving original evidence.

Reproduce the V3 transformation without overwriting the original:

    python evidence_reconstruction_v3.py --output reports/redline/evidence_reconstruction_v3_reproduced.json

The reproduced report matched the original parsed JSON content
exactly for both RedLine findings.

### Final Automated Validation

| Test group | Passed | Total |
|---|---:|---:|
| Heuristic rule validation | 12 | 12 |
| ML pipeline tests | 6 | 6 |
| Evidence integration tests | 4 | 4 |
| V3 reconstruction tests | 8 | 8 |
| **Combined** | **30** | **30** |

Run the complete validation suite:

    python validate_detector.py
    python -m unittest discover -s tests -v

The V3 tests are implemented in tests/test_evidence_reconstruction.py.

All 30 checks passed in the verified local environment.
These results do not establish real-world malware detection accuracy
or independently verified network-object ownership.
