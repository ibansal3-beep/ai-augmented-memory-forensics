import argparse
import hashlib
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import sklearn

from sklearn.dummy import DummyClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.impute import SimpleImputer
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import Pipeline

from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
    average_precision_score,
    confusion_matrix
)


def numeric_features(df, features):

    return df[features].apply(
        pd.to_numeric, errors="coerce"
    ).replace([np.inf, -np.inf], np.nan)


def evaluate(model, X, y):

    predictions = model.predict(X)

    probabilities = model.predict_proba(X)[:, 1]

    tn, fp, fn, tp = confusion_matrix(
        y, predictions, labels=[0, 1]
    ).ravel()

    return {
        "accuracy": float(
            accuracy_score(y, predictions)
        ),

        "balanced_accuracy": float(
            balanced_accuracy_score(y, predictions)
        ),

        "precision": float(
            precision_score(
                y, predictions, zero_division=0
            )
        ),

        "recall": float(
            recall_score(
                y, predictions, zero_division=0
            )
        ),

        "f1": float(
            f1_score(
                y, predictions, zero_division=0
            )
        ),

        "specificity": float(
            tn / (tn + fp)
        ),

        "false_positive_rate": float(
            fp / (fp + tn)
        ),

        "roc_auc": float(
            roc_auc_score(y, probabilities)
        ),

        "average_precision": float(
            average_precision_score(
                y, probabilities
            )
        ),

        "confusion_matrix": {
            "TN": int(tn),
            "FP": int(fp),
            "FN": int(fn),
            "TP": int(tp)
        }
    }


def train_models(split_dir, summary_file, output_dir):

    split_dir = Path(split_dir)
    output_dir = Path(output_dir)

    output_dir.mkdir(
        parents=True, exist_ok=True
    )

    split_summary = json.loads(
        (split_dir / "split_summary.json").read_text()
    )

    if not split_summary[
        "partition_overlap_checks_passed"
    ]:
        raise ValueError("Partition validation failed")

    train = pd.read_csv(split_dir / "train.csv")

    validation = pd.read_csv(
        split_dir / "validation.csv"
    )

    summary = json.loads(
        Path(summary_file).read_text()
    )

    original_features = summary[
        "original_feature_columns"
    ]

    X_train = numeric_features(
        train, original_features
    )

    X_validation = numeric_features(
        validation, original_features
    )

    # Select features using training records only.

    selected = [
        column for column in original_features
        if X_train[column].nunique(dropna=True) > 1
    ]

    removed = [
        column for column in original_features
        if column not in selected
    ]

    if not selected:
        raise ValueError("No variable training features")

    X_train = X_train[selected]
    X_validation = X_validation[selected]

    y_train = train["binary_label"]
    y_validation = validation["binary_label"]

    models = {
        "dummy": Pipeline([
            ("imputer", SimpleImputer(
                strategy="median"
            )),
            ("classifier", DummyClassifier(
                strategy="most_frequent"
            ))
        ]),

        "logistic_regression": Pipeline([
            ("imputer", SimpleImputer(
                strategy="median"
            )),
            ("scaler", StandardScaler()),
            ("classifier", LogisticRegression(
                class_weight="balanced",
                max_iter=5000,
                random_state=42
            ))
        ]),

        "random_forest": Pipeline([
            ("imputer", SimpleImputer(
                strategy="median"
            )),
            ("classifier", RandomForestClassifier(
                n_estimators=300,
                class_weight="balanced",
                random_state=42,
                n_jobs=-1
            ))
        ])
    }

    result = {
        "training_rows": len(train),
        "validation_rows": len(validation),

        "training_sha256": hashlib.sha256(
            (split_dir / "train.csv").read_bytes()
        ).hexdigest(),

        "validation_sha256": hashlib.sha256(
            (split_dir / "validation.csv").read_bytes()
        ).hexdigest(),

        "original_features": len(original_features),
        "selected_feature_count": len(selected),
        "selected_features": selected,
        "removed_features": removed,

        "random_state": 42,
        "sklearn_version": sklearn.__version__,

        "test_dataset_used": False,
        "probability_calibration_performed": False,
        "independent_ground_truth_verified": False,
        "models": {}
    }

    for name, model in models.items():

        print("\nTRAINING:", name)

        model.fit(X_train, y_train)

        metrics = evaluate(
            model,
            X_validation,
            y_validation
        )

        result["models"][name] = metrics

        model_path = output_dir / f"{name}.joblib"

        joblib.dump({
            "model": model,
            "features": selected,
            "model_name": name
        }, model_path)

        print(json.dumps(metrics, indent=2))
        print("Model saved:", model_path)

    # Select between supervised models using
    # validation balanced accuracy.

    candidates = [
        "logistic_regression",
        "random_forest"
    ]

    best = max(
        candidates,
        key=lambda name: (
            result["models"][name]["balanced_accuracy"],
            result["models"][name]["average_precision"]
        )
    )

    result["selected_model"] = best

    result["selection_metric"] = (
        "validation_balanced_accuracy"
    )

    report = output_dir / "validation_results.json"

    report.write_text(
        json.dumps(result, indent=2),
        encoding="utf-8"
    )

    print("\n===== TRAINING COMPLETE =====")
    print("Selected features:", len(selected))
    print("Removed features:", len(removed))
    print("Selected model:", best)
    print("Test dataset used: False")
    print("Report:", report)

    return result


if __name__ == "__main__":

    parser = argparse.ArgumentParser()

    parser.add_argument("--split-dir", required=True)
    parser.add_argument("--summary", required=True)
    parser.add_argument("--output-dir", required=True)

    args = parser.parse_args()

    train_models(
        args.split_dir,
        args.summary,
        args.output_dir
    )
