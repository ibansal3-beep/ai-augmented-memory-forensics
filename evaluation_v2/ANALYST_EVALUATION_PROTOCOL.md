# Proposed Blinded Analyst Evaluation Protocol

Status: Proposed; not yet conducted.

## Objective

Evaluate whether uncertainty-aware forensic prioritization
improves analyst efficiency without reducing investigation
quality relative to the original hybrid workflow.

## Study Design

Use a counterbalanced within-participant comparison of:

- Condition A: original hybrid prioritization.
- Condition B: uncertainty-aware guarded prioritization.

Use comparable cases, randomize condition order and
counterbalance case assignment to reduce learning effects.

Participants should not be told which condition is
expected to perform better.

Where interface differences reveal the condition,
document the resulting limits on blinding.

## Participants

Recruit consenting participants with relevant forensic
computing knowledge.

Record experience level using anonymized identifiers.

Determine the target sample size before the study using
pilot variability or a justified feasibility rationale.

Obtain any required institutional ethics approval.

## Ground Truth

Use independently documented case evidence.

Process labels must be established independently of
model predictions and heuristic alert outputs.

Unknown process labels must remain unknown.

## Tasks

Participants should identify suspicious processes,
inspect supporting evidence, prioritize investigation,
and document their conclusions.

Both conditions must use equivalent evidence access,
instructions and investigation time limits.

Record evidence-recovery tasks rather than excluding
them from workload measurements.

## Outcome Measures

Primary outcome:

- Total investigation completion time.

Secondary outcomes:

- Time to first supported malicious-process finding.
- Correctly identified malicious processes.
- Incorrect malicious-process identifications.
- Missed known malicious processes.
- Unsupported conclusions.
- Number of evidence-recovery actions.
- Analyst confidence and perceived workload.

## Statistical Analysis

Analyze paired participant-level outcomes.

Report effect sizes, uncertainty intervals and the
number of completed participant-case observations.

Use a prespecified statistical procedure suitable for
the paired observations and sample size.

Account for case difficulty and condition order.

Do not treat repeated measurements from the same
participant as independent observations.

## Data Collection

Use templates/analyst_trials.csv as a starting template.
Extend it where necessary to capture the specified
outcomes, case assignment and missing observations.

Exclude personal identifiers from published data.

## Interpretation

A smaller immediate alert queue does not automatically
establish lower total analyst workload.

The study must measure actual investigation behaviour,
including deferred evidence-recovery work.

No analyst study results are currently claimed.
