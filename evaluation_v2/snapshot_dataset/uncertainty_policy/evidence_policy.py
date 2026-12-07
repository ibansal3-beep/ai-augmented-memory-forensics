
import numpy as np
import pandas as pd

POLICY = {
    "overall_completeness_min": 0.90,
    "pslist_completeness_min": 1.00,
    "handles_completeness_min": 0.80,
    "high_priority_score": 0.90
}

def assess_evidence(
    frame, model, features, integrity_verified=False
):
    result = pd.DataFrame(index=frame.index)

    if integrity_verified is not True:
        result["status"] = "INTEGRITY_FAILURE"
        result["suspiciousness_score"] = np.nan
        result["reason"] = "Integrity not verified"
        return result

    X = frame.reindex(columns=features).apply(
        pd.to_numeric, errors="coerce"
    ).replace([np.inf, -np.inf], np.nan)

    pslist = [
        f for f in features
        if f.startswith("pslist.")
    ]

    handles = [
        f for f in features
        if f.startswith("handles.")
    ]

    if not pslist or not handles:
        raise ValueError(
            "Critical feature definitions missing"
        )

    result["overall_completeness"] = (
        X.notna().mean(axis=1)
    )

    result["pslist_completeness"] = (
        X[pslist].notna().mean(axis=1)
    )

    result["handles_completeness"] = (
        X[handles].notna().mean(axis=1)
    )

    sufficient = (
        (result["overall_completeness"] >=
         POLICY["overall_completeness_min"])
        &
        (result["pslist_completeness"] >=
         POLICY["pslist_completeness_min"])
        &
        (result["handles_completeness"] >=
         POLICY["handles_completeness_min"])
    )

    result["status"] = "INSUFFICIENT_EVIDENCE"
    result["suspiciousness_score"] = np.nan
    result["reason"] = "Evidence sufficiency gate failed"

    if sufficient.any():
        scores = model.predict_proba(
            X.loc[sufficient]
        )[:, 1]

        if not np.isfinite(scores).all():
            raise ValueError("Invalid model scores")

        result.loc[
            sufficient, "suspiciousness_score"
        ] = scores

        result.loc[
            sufficient, "status"
        ] = "MANUAL_REVIEW"

        result.loc[
            sufficient, "reason"
        ] = "Further corroboration required"

        high = (
            sufficient &
            (result["suspiciousness_score"] >=
             POLICY["high_priority_score"])
        )

        result.loc[
            high, "status"
        ] = "HIGH_PRIORITY"

        result.loc[
            high, "reason"
        ] = "Elevated score; corroboration required"

    return result
