# Evaluation V2: Consolidated Experimental Results

## Scope

Evaluation V2 addresses five peer recommendations:

1. Build a real evaluation set.
2. Evaluate machine learning properly.
3. Model uncertainty.
4. Harden against evidence manipulation.
5. Demonstrate practical forensic value.

Expanded detection coverage and additional operating
systems were intentionally excluded.

## Dataset Preparation

- Dataset files integrity-verified: 8,632
- Original snapshot CSV observations: 8,629
- Retained snapshot observations: 7,835
- Excluded observations: 794
- Candidate features: 94
- Model features retained after training-only filtering: 47
- Provisional execution groups: 1,567

The dataset was partitioned using conservative grouped
splitting to reduce related-observation leakage.

| Partition | Snapshots |
|---|---:|
| Training | 4,700 |
| Validation | 1,555 |
| Held-out test | 1,580 |

All nine dataset categories were represented.

Execution grouping remains provisional.

## Held-Out Snapshot Classification

| Model | ROC-AUC | Balanced Accuracy |
|---|---:|---:|
| Majority baseline | 0.50000 | 0.50000 |
| Logistic Regression | 0.80882 | 0.74158 |
| Isolation Forest | 0.63576 | 0.60427 |
| Random Forest | 0.83113 | 0.76426 |

Random Forest additionally achieved:

- Accuracy: 79.24%
- Precision: 94.89%
- Recall: 80.29%
- Specificity: 72.56%
- F1-score: 0.86984
- Average precision: 0.96553

Confusion matrix:

| Actual category | Predicted benign | Predicted malicious |
|---|---:|---:|
| Benign | 156 | 59 |
| Malicious | 269 | 1,096 |

These are snapshot-level classification results.
They do not establish process-level detection accuracy.

## Statistical Comparison

A paired group-bootstrap analysis used 5,000 replicates
and 215 conservative held-out split groups.

Thirty-six metric comparisons were calculated.

The primary ROC-AUC comparisons used Bonferroni-adjusted
98.33% individual percentile confidence intervals.

| Comparison | Difference | Adjusted CI |
|---|---:|---|
| RF versus Logistic Regression | 0.02231 | -0.01809 to 0.06054 |
| RF versus Isolation Forest | 0.19536 | 0.11117 to 0.28249 |
| RF versus Majority | 0.33113 | 0.28132 to 0.37707 |

Random Forest achieved the highest observed ROC-AUC.
Its advantage over Logistic Regression was inconclusive.

The comparison was retrospective and internal.
Secondary comparisons remain exploratory.

## Missing-Evidence Robustness

Eighty-eight experimental runs evaluated the frozen
Random Forest under simulated evidence loss.

| Missing features | ROC-AUC | Balanced Accuracy |
|---|---:|---:|
| 0% | 0.83113 | 0.76426 |
| 10% | 0.80192 | 0.73165 |
| 25% | 0.75683 | 0.68859 |
| 50% | 0.67251 | 0.61702 |
| 75% | 0.60190 | 0.55930 |
| 100% | 0.50000 | 0.50000 |

Complete feature loss caused the unguarded classifier
to classify every observation as malicious.

This motivated explicit evidence-sufficiency safeguards.

Missing-feature simulations do not establish resistance
against all adversarial manipulation techniques.

## Uncertainty Evaluation

The validation-only calibration audit produced:

- Brier score: 0.09646
- Expected calibration error: 0.03334
- Log loss: 0.31724

Model scores are not treated as verified probabilities
that individual forensic findings are correct.

The experimental evidence policy evaluated 88 conditions.
Nine defensive checks passed.

The policy prevented scoring when minimum evidence
requirements were not satisfied.

## Integrity and Tampering

Ten integrity and tampering checks passed, including
one unmodified control and nine rejection conditions.

The evaluated safeguard rejected modified or missing
registered evidence and modified model artifacts.

The approach assumes trusted reference fingerprints.
It does not independently authenticate acquisition
provenance or detect every pre-acquisition manipulation.

## Process-Level Evaluation

Historical reproduction covered:

- 138 benign-capture process records
- 133 Trojan-capture process records
- 271 total evaluation process records

The historical hybrid detector produced 15 alerts.

The guarded inference policy required at least 12 of
14 selected features before permitting ML scoring.

Results:

- Processes scored: 253
- Processes withheld from scoring: 18
- Historical alerts retained: 15 of 15
- Immediate investigation alerts: 11
- Historical alerts routed to evidence recovery: 4

The immediate investigation queue decreased by 26.67%.

This represents a prioritization change, not a proven
reduction in total analyst workload or false positives.

Independent process-level ground truth was unavailable.

## Integrated Workflow Benchmark

Twenty paired comparisons produced 40 timing measurements.

| Capture | Original mean ms | Guarded mean ms |
|---|---:|---:|
| Benign | 607.273 | 611.418 |
| Trojan | 522.483 | 514.644 |

Twelve integrated workflow checks passed.

The benchmark included artifact feature extraction,
rule evaluation, inference and in-memory integration.

It excluded acquisition, Volatility extraction,
model loading, final serialization and human review.

No statistically established runtime advantage is claimed.

## Software Validation

The expanded regression suite completed:

- Tests passed: 279
- Failures: 0
- Errors: 0
- Skipped: 0
- Execution time: 5.992 seconds

The initial master integrity baseline registered and
verified 289 files without integrity failures.

## Conclusion

The evaluation demonstrates improved methodological
rigour, explicit evidence-sufficiency handling,
reproducible historical analysis and computational
feasibility under the tested conditions.

It does not establish universal malware detection
accuracy, independent external generalization or
measured human analyst time savings.
