# AI-Augmented Memory Forensics

**Explainable Windows memory analysis, machine learning, event-log reconstruction, and context-aware forensic evidence assessment.**

**Team KIRB · CSE 598-494 Forensics Computing · Arizona State University**

Ishita Bansal · Keenan Tait · Ryan Williamson

> Research prototype — current experimental checkpoint. The individual analysis components are implemented; unified memory–log correlation and independently validated hybrid detection remain ongoing work.

## Overview

This project investigates how traditional memory forensics and machine learning can complement each other in Windows investigations. It preserves the original process-level Isolation Forest and rule-based detector while adding supervised snapshot-level classification, cross-dataset evaluation, Windows EVTX analysis, expanded behavioral rules, evidence-quality assessment, and direct raw-memory artifact extraction.

The goal is to prioritize evidence for analyst review, not automatically declare a process malicious. Anomaly scores, rule matches, writable executable memory, and module-list discrepancies are investigative indicators rather than proof of malware.

## Research objectives

- Extract and preserve interpretable forensic evidence with traceable provenance.
- Evaluate model performance using group-aware training, validation, and test partitions.
- Investigate dataset shift, feature semantics, and potential shortcut learning.
- Reconstruct event-log process histories using source-aware process GUIDs.
- Expand behavioral detection and explicitly represent uncertainty.
- Ultimately compare rules-only, ML-only, and hybrid detection using independently established ground truth.

## Key results

| Experiment or evidence source | Recorded result |
|---|---:|
| Primary consolidated memory features | 9,631 records from 8,629 CSV files |
| Full Random Forest internal test balanced accuracy | 69.63% |
| Full Random Forest internal test ROC-AUC | 0.7758 |
| Three-feature transfer model external balanced accuracy | 46.78% |
| External evaluation records | 58,596 |
| Parsed Sysmon events | 253,576 |
| Behavioral rule identifiers | 10 |
| Previously successful automated checks | 83 unit tests + 12 synthetic cases |
| Benign raw-memory extraction | 11 of 13 planned plugins |
| Malfind–VAD exact region matches | 10/10 |
| Benign derived artifact integrity checks | 30/30 |

These measurements describe different experimental units and must not be combined into a single detection accuracy statistic.

## Architecture

```mermaid
flowchart TD
  A[Windows raw memory] --> B[Volatility 3]
  B --> C[Process and memory artifacts]
  C --> D[Original process rules and Isolation Forest]
  C --> E[Cross-plugin evidence assessment]
  F[Academic memory feature CSVs] --> G[Provenance audit and grouped split]
  G --> H[Supervised snapshot classifiers]
  H --> I[Frozen internal and external evaluation]
  J[Windows EVTX logs] --> K[EVTX parser]
  K --> L[Source-aware process reconstruction]
  L --> M[Behavioral rules and context assessment]
  D -.-> N[Planned unified correlation and hybrid evaluation]
  E -.-> N
  I -.-> N
  M -.-> N
```

Solid arrows represent component workflows; dashed arrows represent planned integration. Process-level anomaly rankings and snapshot-level supervised predictions are separate outputs, not interchangeable classifications.

## Datasets

| Dataset | Local research use | Provenance limitation |
|---|---|---|
| BCCC-Mal-NetMemLog-2026 | 9,631 aggregate memory feature records; 541,414 merged Application, Security and System log records | Candidate filename groups are not independently verified execution IDs |
| BCCC-MalMem-SnapLog-2025 | Benign and Trojan EVTX archives; selected raw-memory investigations | Local integrity baselines; publisher authentication and paired execution identity unverified |
| CIC-MalMem-2022 | Exploratory external transfer evaluation on a balanced 58,596-row third-party mirror | Mirror equivalence to publisher distribution not independently established |
| Original RedLine and unverified snapshots | Legacy process-level anomaly detection | Independent process-level ground truth unavailable |

The primary memory dataset contains 8,506 malware-labelled and 1,125 benign-labelled rows with 96 original feature columns. Seven provenance and label fields were added. The merged 2026 event logs are not joined to memory records merely by category because reliable execution identifiers are unavailable.

Large memory dumps, EVTX logs, derived evidence and serialized models may not be tracked in Git. Obtain datasets from their respective sources, follow their terms, and keep raw evidence and sensitive outputs outside public commits. Do not execute malware samples.

## Repository layout

```text
ai-augmented-memory-forensics/
├── detector.py
├── detector_redline.py
├── detector_redline_baseline.py
├── crossview.py
├── evidence_reconstruction.py
├── evidence_reconstruction_v2.py
├── evidence_reconstruction_v3.py
├── final_report.py
├── integrate_evidence.py
├── validate_detector.py
├── ml/                         # Original process-level ML
│   ├── feature_extraction.py
│   ├── train_model.py
│   ├── anomaly_detection.py
│   ├── compare_results.py
│   └── feature_sensitivity.py
├── ml_v2/                      # Supervised snapshot-level experiments
│   ├── prepare_dataset.py
│   ├── audit_dataset.py
│   ├── split_dataset.py
│   ├── train_models.py
│   ├── optimize_threshold.py
│   ├── evaluate_test.py
│   ├── visualize_results.py
│   ├── permutation_analysis.py
│   ├── ablation_analysis.py
│   ├── bootstrap_evaluation.py
│   ├── duplicate_sensitivity.py
│   ├── external_schema_audit.py
│   ├── harmonization_audit.py
│   ├── train_transfer_model.py
│   ├── evaluate_external.py
│   └── visualize_external.py
├── forensic_logs/
│   ├── evtx_parser.py
│   ├── process_reconstruction.py
│   ├── behavioral_detector.py
│   ├── evidence_quality.py
│   └── context_assessment.py
├── datasets/                   # Local evidence and metadata
├── results/                    # Legacy extracted artifacts
├── reports/                    # Derived research outputs
├── models/
├── tests/
├── requirements.txt
├── requirements-lock.txt
└── README.md
```

This is a logical development layout, not a verified inventory of currently tracked Git files.

## Installation

The recorded development environment uses macOS, Python 3.9.6, pandas, NumPy, scikit-learn, joblib, Volatility 3 and python-evtx. Windows is the target evidence platform, not a requirement for the analysis host.

```bash
git clone https://github.com/ibansal3-beep/ai-augmented-memory-forensics.git
cd ai-augmented-memory-forensics
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-lock.txt
python -m pip install volatility3==2.28.2 pefile==2024.8.26 python-evtx==0.8.1 hexdump==3.3
python -m pip check
vol --help
```

On Windows PowerShell, activate using `.venv\Scripts\Activate.ps1`. The original lock file predates some additions; the explicit package installation above reflects observed versions, not a newly verified complete lock. Fresh-environment reproducibility remains pending. Kernel symbols may need to be downloaded by Volatility.

## Original process-level workflow

Place compatible CSVs (`pslist`, `pstree`, `psscan`, `cmdline`, `netscan`) under `results/redline/`. The original workflow requires an existing heuristic report at `reports/redline/detection_report.json` and the reconstruction report for the integration step.

```bash
python -m ml.feature_extraction --dataset redline
python -m ml.train_model --dataset redline
python -m ml.compare_results --dataset redline
python -m ml.feature_sensitivity --dataset redline
python final_report.py --dataset redline
python integrate_evidence.py --dataset redline
```

For a separate compatible snapshot under `results/unverified/`:

```bash
python -m ml.feature_extraction --dataset unverified
python -m ml.anomaly_detection --train-dataset redline --dataset unverified
```

Reproduce the original V3 evidence transformation without replacing the reference report:

```bash
python evidence_reconstruction_v3.py --output reports/redline/evidence_reconstruction_v3_reproduced.json
```

The original Isolation Forest uses 200 trees, seed 42, median imputation and 12 variable baseline features from 17 candidate features. It was trained on 100 RedLine process records. The heuristic candidates `oneetx.exe` (PIDs 5480 and 5896) ranked eighth and ninth in the baseline in-sample analysis.

| Feature configuration | Features | PID 5480 rank | PID 5896 rank |
|---|---:|---:|---:|
| Baseline | 12 | 8 | 9 |
| Structural | 7 | 13 | 10 |
| Network-aware | 11 | 7 | 8 |
| Network without temporal inconsistency | 10 | 13 | 7 |

The frozen model also scored 139 records from an unverified second snapshot without refitting. This demonstrates technical transfer, not validated malware detection. Network-object ownership remains provisional even when PID and process name match. V3 groups recovered network records by kernel offset while preserving original evidence.

## Supervised machine learning (ML V2)

### Methodology

The preparation module records source file, SHA-256, source row, category, binary label, candidate group and group type. The audit identifies missing values, constants, duplicates and candidate leakage. Eight unresolved grouping rows were quarantined. Stratified group-aware splitting (five folds, seed 42) yielded:

| Partition | Total | Malware | Benign | Candidate groups |
|---|---:|---:|---:|---:|
| Train | 5,798 | 5,135 | 663 | 797 |
| Validation | 1,948 | 1,738 | 210 | 261 |
| Test | 1,877 | 1,625 | 252 | 260 |

Nine partition overlap checks passed for candidate groups, exact numerical fingerprints and source-file hashes. Group semantics are conservative assumptions, not verified execution identities.

Training-only feature selection retained 47 of 96 features. Dummy, balanced Logistic Regression and balanced Random Forest (300 trees, seed 42) models were evaluated. Validation-only threshold optimization maximized balanced accuracy, the mean of recall and specificity. The selected Random Forest threshold was `0.8566666666666667` and was frozen before testing.

### Results

| Metric | Full RF validation | Full RF test |
|---|---:|---:|
| Accuracy | 80.90% | 74.69% |
| Balanced accuracy | 79.04% | 69.63% |
| Precision | 96.65% | 92.97% |
| Recall | 81.42% | 76.55% |
| Specificity | 76.67% | 62.70% |
| F1 | 88.38% | 83.97% |
| ROC-AUC | 0.8400 | 0.7758 |
| Average precision | 0.9726 | 0.9539 |

Internal test confusion matrix (rows = dataset label, columns = prediction):

| | Benign | Malware |
|---|---:|---:|
| Benign | 158 | 94 |
| Malware | 381 | 1,244 |

The majority-class baseline has 50% balanced accuracy. The optimized model's test false-positive rate is 37.30%. Scores are not calibrated malware probabilities.

### Robustness studies

- Permuting `pslist.nprocs64bit` reduced validation balanced accuracy by 19.75 percentage points, suggesting possible environment-sensitive shortcut learning.
- Ablation validation balanced accuracy: full model 79.04%; without dominant feature 70.93%; dominant feature alone 75.33%; without pslist features 69.66%.
- Group bootstrap (2,000 repetitions) produced a 95% percentile interval of 64.88–74.23% for test balanced accuracy, conditional on the frozen model and candidate groups.
- Removing 280 training duplicates yielded 78.60% validation balanced accuracy at the original threshold and 79.24% at a separately optimized validation threshold. The original model remained unchanged.

### External transfer experiment

The 47-feature model was **not** directly evaluated on CIC-MalMem-2022. Schema auditing found 16 exact-name matches, 13 candidate aliases and 18 unavailable features. VolMemLyzer source review identified semantic differences, including an older `pslist.nprocs64bit` calculation based on WOW64 values rather than native 64-bit process counts.

A separate three-feature Random Forest used these candidate harmonizations:

| Primary feature | External feature |
|---|---|
| `dlllist.avg_dllPerProc` | `dlllist.avg_dlls_per_proc` |
| `malfind.ninjections` | `malfind.ninjections` |
| `malfind.avgInjec_per_proc` | `malfind.uniqueInjections` |

The threshold `0.9213135063742428` was optimized on primary validation data and frozen before external testing.

| Metric | Transfer validation | CIC external |
|---|---:|---:|
| Balanced accuracy | 55.89% | 46.78% |
| Recall | 74.17% | 55.61% |
| Specificity | 37.62% | 37.94% |
| ROC-AUC | 0.5689 | 0.5286 |
| Average precision | 0.9110 | 0.5580 |

External confusion matrix: TN 11,116; FP 18,182; FN 13,004; TP 16,294. External precision was 47.26% and F1 was 51.10%. This negative transfer result highlights generalization and feature-equivalence limitations, not a universal failure of ML-based forensics.

### ML V2 reproduction and outputs

Use the modules in the order listed in the repository layout: preparation, audit, split, training, threshold optimization, frozen test evaluation, robustness studies, external schema audit, harmonization, transfer training, external evaluation. Consult each script's argument parser for exact local paths; CLI options for these newer scripts have not been independently checked for this README. Do not rerun training or overwrite frozen evaluation artifacts merely to inspect results.

Key local outputs:

- `reports/ml_v2/consolidated_memory_dataset.csv`
- `reports/ml_v2/dataset_quality_audit.json`
- `reports/ml_v2/splits/split_summary.json`
- `reports/ml_v2/models/validation_results.json`
- `reports/ml_v2/models/threshold_optimization.json`
- `reports/ml_v2/models/test_results.json`
- `reports/ml_v2/figures/`
- `reports/ml_v2/external_validation/transfer_model/`

## Behavioral detection and event logs

| Rule | Indicator | Evidence branch |
|---|---|---|
| R1 | Suspicious Office/scripting relationships | Memory |
| R2 | Encoded or obfuscated command line | Memory |
| R3 | Unexpected system-directory executable path | Memory |
| R4 | Temporary-directory execution | Memory |
| R5 | Event log clearing | EVTX |
| R6 | Office launching scripting interpreters | EVTX |
| R7 | Encoded PowerShell | EVTX |
| R8 | Temporary-location execution | EVTX |
| R9 | Remote thread creation indicator | EVTX |
| R10 | Sysmon process tampering indicator | EVTX |

The ten identifiers span two detectors; overlapping behavioral concepts are not ten independent attack techniques.

The EVTX parser preserves record index, event ID, event record ID, timestamp, event data and source SHA-256. Reconstruction groups events by `(source_sha256, ProcessGuid)` rather than PID alone. Context assessment verifies supporting records, retains alternative explanations, and marks findings for analyst review without confirming malware.

| Metric | Benign sample | Trojan sample |
|---|---:|---:|
| Parsed Sysmon events | 98,281 | 155,295 |
| Reported parsing errors | 0 | 0 |
| Reconstructed process GUIDs | 263 | 280 |
| Associated events | 97,977 | 154,444 |
| Observed process creations | 175 | 190 |
| Partial process records | 88 | 90 |
| Findings | 4 | 1 |

Benign findings consisted of four log-clearing operations sharing a PowerShell parent; testbed preparation is a plausible alternative explanation. The Trojan finding was Sysmon Event 25 for `wmiadap.exe` PID 6224, reporting “Image is locked for access.” This was assigned elevated review priority, not confirmed injection.

All five supporting events were verified. After accounting for system-level events without process GUIDs, adjusted event association coverage was 100% in both samples; this is an accounting measure, not attribution accuracy or monitoring completeness. There were 1,022 monitoring-error events across the two logs.

Outputs are stored under `reports/evtx/` and `reports/context_analysis/`. The context assessment CLI supports explicit input reports:

```bash
python -m forensic_logs.context_assessment \
  --findings reports/evtx/benign_findings_full.json \
  --processes reports/evtx/benign_process_full.json \
  --quality reports/evtx/benign_quality.json \
  --output reports/context_analysis/benign_context.json
```

## Raw memory investigation

The selected Benign image is 4,412,228,315 bytes, recognized as an ELF64 memory layer containing Windows build 22621. Its memory-resident system time is `2025-02-14T21:54:45Z`.

SHA-256 local baseline:

```text
81d87020b24928baf903f100b8decd949af442b81f36d7d752518fba86fcd001
```

| Plugin | Result |
|---|---:|
| windows.info | Kernel and symbol identification completed |
| pslist | 138 process records |
| pstree | 138 process records |
| cmdline | 138 records; 128 available commands |
| dlllist | 6,956 records |
| handles | 52,641 records |
| malfind | 10 regions |
| vadinfo | 17,292 regions |
| ldrmodules | 7,149 mapped records |
| modules | 171 kernel modules |
| svcscan | 1,461 raw records; 768 distinct rows |
| psscan | Interrupted; unavailable |
| netscan | Interrupted; unavailable |

The three process plugins agree on 138 PIDs; pslist and pstree also agree on all PID/virtual-offset pairs. All ten Malfind records match VAD addresses and attributes. VADINFO identified five additional RWX regions in PowerShell PID 4860. SearchHost.exe and WWAHost.exe accounted for the ten Malfind regions. Task Scheduler context and .NET runtime modules provide plausible alternatives for PowerShell's memory behavior, but do not prove its cause. Of 502 mappings absent from all three loader lists, 350 were language resources, two font resources, 102 executable image candidates and 48 other mappings. No finding is independently confirmed malicious.

### Example extraction

From the repository root, with the virtual environment activated and the evidence acquired:

```bash
BENIGN_ID=01a38ae91ae28ca9dcc89790292ad106a3f5bf8c16318b7ac9c1e7ab4ca628d4
BENIGN_FILE="datasets/BCCC-MalMem-SnapLog-2025/memory/Benign/${BENIGN_ID}_timeout.vmem"
shasum -a 256 -c datasets/BCCC-MalMem-SnapLog-2025/metadata/benign_memory_sha256.txt
vol -f "$BENIGN_FILE" windows.info
mkdir -p reports/memory/reproduction_benign
vol -q -f "$BENIGN_FILE" -r csv windows.pslist \
  > reports/memory/reproduction_benign/pslist.csv.part \
  2> reports/memory/reproduction_benign/pslist_stderr.txt && \
  mv -n reports/memory/reproduction_benign/pslist.csv.part reports/memory/reproduction_benign/pslist.csv
```

Use separate output directories for reproduction, check exit status and parse CSV records rather than count physical lines. The newer plugin paths used were `windows.malware.malfind.Malfind` and `windows.malware.ldrmodules.LdrModules`. Preserve incomplete outputs separately; do not convert missing scans to zero-valued evidence. Observed successful runtimes: Malfind 65.98 s, Handles 34.44 s, Svcscan 13.62 s. These are not end-to-end benchmarks.

The completed Benign reports are `reports/memory/benign/benign_memory_evidence_summary.json` and `reports/memory/benign/artifact_integrity_manifest.csv`. All 30 manifest entries passed local integrity verification. The raw image matched its SHA-256 baseline both before and after extraction. The Trojan image download was in progress at the last recorded checkpoint; its extraction and memory–log correlation are not yet reported complete.

## Evidence integrity and responsible interpretation

- Preserve original evidence, record local SHA-256 baselines and verify before and after analysis.
- Retain acquisition headers, source metadata, tool versions, diagnostics and interrupted outputs.
- Preserve original service rows; deduplicate only derived reports and retain distinct records with the same name.
- Do not mistake local hash consistency for publisher authentication, successful extraction for complete coverage, or dataset labels for independent ground truth.
- Keep real evidence and sensitive data out of public Git commits; inspect `.gitignore` and staged files before committing.

## Testing

```bash
python validate_detector.py
python -m unittest discover -s tests -v
python -m pip check
```

| Test group | Previously passed |
|---|---:|
| Original unit tests | 18 |
| EVTX parsing and reconstruction | 8 |
| Behavioral detector | 11 |
| Behavioral integration | 1 |
| Evidence quality | 8 |
| ML V2 | 15 |
| External transfer | 10 |
| Context assessment | 12 |
| Unit test subtotal | 83 |
| Separate synthetic heuristic cases | 12 |
| Total checks | 95 |

The 95 checks passed before the subsequent Volatility installation. A new full regression run and clean-environment reproduction remain unconfirmed. Some tests depend on locally generated artifacts. Synthetic success does not establish real-world accuracy.

## Limitations and future work

| Research objective | Status |
|---|---|
| Additional verified datasets | Partial — acquired, local integrity checks |
| Independent ground truth | Pending |
| Dataset-independent detection | Partial — external transfer limitations identified |
| Separate training, validation and testing | Completed under candidate grouping assumptions |
| Independent evaluation metrics | Partial — dataset labels only |
| Rules-only, ML-only and hybrid comparison | Pending |
| Evidence verification statuses | Implemented |
| Expanded behavioral detection | Implemented |
| Blind manual comparison | Pending |
| End-to-end performance | Pending |
| Fresh-environment reproducibility | Pending |

Next priorities are completing Trojan acquisition and comparable extraction, establishing memory–Sysmon execution correspondence using multiple identity and timestamp attributes, investigating deferred scans, and creating independent labels. A fair hybrid evaluation requires a common unit of analysis, frozen criteria, and independently labelled evidence. Linux/macOS target evidence support is a possible future extension.

## Individual contributions

| Team member | Contribution |
|---|---|
| Ishita Bansal | Project implementation, experiments, validation and research report |
| Keenan Tait | Poster design and preparation |
| Ryan Williamson | Presentation preparation |

## References

- [Volatility 3 Framework](https://github.com/volatilityfoundation/volatility3)
- [VolMemLyzer reference implementation](https://github.com/ahlashkari/VolMemLyzer)
- [BCCC-Mal-NetMemLog-2026 dataset](https://www.yorku.ca/research/bccc/ucs-technical/cybersecurity-datasets-cds/multi-source-malware-analysis-dataset-using-network-traffic-memory-and-logs-bccc-mal-netmemlog-2026/)
- [BCCC-MalMem-SnapLog-2025 memory archive](http://bccc.laps.yorku.ca/BCCC-MalMem-SnapLog-2025/MemoryDumps/)
- [Related VADViT study](https://doi.org/10.1016/j.jisa.2025.104200)
- [CIC-MalMem-2022 official dataset description](https://www.unb.ca/cic/datasets/malmem-2022.html)
- [CIC-MalMem-2022 third-party mirror used for evaluation](https://huggingface.co/datasets/bvk/CIC-MalMem-2022)

## Conclusion

The project demonstrates complementary process anomaly ranking, supervised snapshot classification, event-log reconstruction and contextual raw-memory analysis. Internal evaluation shows useful discrimination, while the exploratory external experiment exposes serious generalization limitations. The central contribution is an evidence-oriented investigation workflow that retains uncertainty and provenance rather than treating AI predictions as definitive forensic conclusions. Independent ground truth and unified hybrid evaluation are the next research milestones.
