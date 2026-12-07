
import numpy as np
import pandas as pd

def guarded_score(
    frame,
    pipeline,
    selected,
    threshold,
    minimum=12,
    integrity_verified=False
):
    if integrity_verified is not True:
        raise ValueError("Input integrity not verified")

    if not frame.columns.is_unique:
        raise ValueError("Duplicate input columns")

    if len(selected) != len(set(selected)):
        raise ValueError("Duplicate feature definitions")

    if not 1 <= minimum <= len(selected):
        raise ValueError("Invalid completeness requirement")

    if not set(selected).issubset(frame.columns):
        raise ValueError("Required feature schema missing")

    X = frame[selected].apply(
        pd.to_numeric, errors="raise"
    )

    if np.isinf(X.to_numpy(dtype=float)).any():
        raise ValueError("Infinite input feature")

    available = X.notna().sum(axis=1)
    eligible = available >= minimum

    result = pd.DataFrame(index=frame.index)

    result["available_features"] = available
    result["missing_features"] = len(selected) - available

    result["evidence_completeness"] = (
        available / len(selected)
    )

    result["ml_eligible"] = eligible

    result["guarded_anomaly_score"] = np.nan

    result["guarded_anomaly_flag"] = pd.Series(
        pd.NA,
        index=frame.index,
        dtype="boolean"
    )

    result["ml_status"] = "INSUFFICIENT_EVIDENCE"

    if eligible.any():

        scores = -pipeline.score_samples(
            X.loc[eligible]
        )

        if not np.isfinite(scores).all():
            raise ValueError("Invalid anomaly scores")

        result.loc[
            eligible, "guarded_anomaly_score"
        ] = scores

        result.loc[
            eligible, "guarded_anomaly_flag"
        ] = scores >= threshold

        result.loc[
            eligible, "ml_status"
        ] = "SCORED"

    return result
