# Research Limitations

## Ground Truth

Snapshot execution-category labels do not establish
which individual processes are malicious.

Independent process-level ground truth remains unavailable.

## Dataset Independence

Execution grouping is provisional.

Grouped partitioning reduces the observed leakage risks
but cannot establish independent execution provenance.

## External Generalization

The new snapshot models were evaluated internally on
a held-out subset of the existing dataset collection.

Historical external validation results do not establish
external generalization for the new models.

## Statistical Interpretation

The paired bootstrap analysis was retrospective.

Confidence intervals depend on assumed group independence
and quantify held-out sampling variability rather than
variation across independent model-training runs.

## Uncertainty Policy

Evidence-completeness thresholds are exploratory.

Missingness does not necessarily imply manipulation.

Present values, including zeros, may conceal incomplete
or misleading underlying evidence.

The proposed policy requires independent confirmation.

## Adversarial Resistance

Simulated missingness and controlled artifact tampering
represent limited defensive scenarios.

An attacker able to modify reference hashes or trusted
policy code may bypass the evaluated integrity controls.

## Practical Value

Historical alert retention is not equivalent to
malicious-process recall.

A reduced immediate investigation queue does not establish
reduced total workload.

Human analyst time savings have not been measured.

## Reproducibility

Recovered historical scripts passed syntax validation
but have not been independently reproduced end-to-end.

Pinned dependency specifications have not been tested
in clean independent environments.

## Software Validation

All 279 regression tests passed in the recorded local
environment with the required historical artifacts.

Passing these tests establishes behaviour under the
tested conditions, not universal software correctness.

## Scope

Expanded detection coverage and additional operating
systems were intentionally excluded.
