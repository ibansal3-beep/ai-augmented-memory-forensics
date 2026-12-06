import json
import hashlib
from pathlib import Path

import numpy as np
import pandas as pd

from ml_v2.train_models import numeric_features


base = Path("reports/ml_v2")

output = base / "external_validation"
output.mkdir(parents=True, exist_ok=True)

external_path = Path(
    "datasets/CIC-MalMem-2022/mirror/MalMem2022.csv"
)

train_path = base / "splits" / "train.csv"

training = json.loads(
    (base / "models" / "validation_results.json").read_text()
)


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


if sha256(train_path) != training["training_sha256"]:
    raise ValueError("Original training dataset changed")

external = pd.read_csv(external_path)
train = pd.read_csv(train_path)

required = training["selected_features"]

metadata = ["Class", "Category", "Filename"]

external_features = [
    column for column in external.columns
    if column not in metadata
]

# Candidate mappings only.
# Matching names do not establish semantic equivalence.

aliases = {
    "dlllist.avg_dllPerProc": "dlllist.avg_dlls_per_proc",
    "handles.avgHandles_per_proc": "handles.avg_handles_per_proc",
    "handles.nHandles": "handles.nhandles",
    "handles.nTypeDesktop": "handles.ndesktop",
    "handles.nTypeDirectory": "handles.ndirectory",
    "handles.nTypeEvent": "handles.nevent",
    "handles.nTypeFile": "handles.nfile",
    "handles.nTypeKey": "handles.nkey",
    "handles.nTypeMutant": "handles.nmutant",
    "handles.nTypeSection": "handles.nsection",
    "handles.nTypeSemaphore": "handles.nsemaphore",
    "handles.nTypeThread": "handles.nthread",
    "handles.nTypeTimer": "handles.ntimer"
}

rows = []

for feature in required:

    if feature in external_features:
        target = feature
        match = "exact_name"

    elif aliases.get(feature) in external_features:
        target = aliases[feature]
        match = "candidate_alias"

    else:
        rows.append({
            "primary_feature": feature,
            "external_feature": None,
            "match_type": "unavailable",
            "semantic_equivalence_verified": False,
            "eligible_candidate": False
        })
        continue

    a = numeric_features(
        train, [feature]
    )[feature]

    b = pd.to_numeric(
        external[target], errors="coerce"
    ).replace([np.inf, -np.inf], np.nan)

    rows.append({
        "primary_feature": feature,
        "external_feature": target,
        "match_type": match,
        "primary_unique": int(a.nunique()),
        "external_unique": int(b.nunique()),
        "primary_min": float(a.min()),
        "primary_max": float(a.max()),
        "external_min": float(b.min()),
        "external_max": float(b.max()),
        "primary_median": float(a.median()),
        "external_median": float(b.median()),
        "primary_zero_pct": float((a == 0).mean() * 100),
        "external_zero_pct": float((b == 0).mean() * 100),
        "external_missing": int(b.isna().sum()),
        "external_constant": bool(b.nunique() <= 1),
        "outside_primary_range_pct": float(
            ((b < a.min()) | (b > a.max())).mean() * 100
        ),
        "semantic_equivalence_verified": False,
        "eligible_candidate": bool(
            a.nunique() > 1 and b.nunique() > 1
        )
    })

audit = pd.DataFrame(rows)

audit.to_csv(
    output / "external_feature_compatibility.csv",
    index=False
)

report = {
    "external_rows": len(external),
    "external_sha256": sha256(external_path),
    "primary_required_features": len(required),
    "external_features": len(external_features),
    "exact_name_matches": int(
        (audit["match_type"] == "exact_name").sum()
    ),
    "candidate_alias_matches": int(
        (audit["match_type"] == "candidate_alias").sum()
    ),
    "unavailable_features": int(
        (audit["match_type"] == "unavailable").sum()
    ),
    "nonconstant_candidate_features": int(
        audit["eligible_candidate"].sum()
    ),
    "semantic_equivalence_verified": False,
    "publisher_equivalence_verified": False,
    "external_model_evaluated": False,
    "original_model_modified": False,
    "primary_test_partition_accessed": False
}

(output / "external_schema_audit.json").write_text(
    json.dumps(report, indent=2),
    encoding="utf-8"
)

print("\n===== EXTERNAL SCHEMA AUDIT =====")
print(json.dumps(report, indent=2))

print("\n===== FEATURE COMPATIBILITY =====")

columns = [
    "primary_feature",
    "external_feature",
    "match_type",
    "primary_unique",
    "external_unique",
    "outside_primary_range_pct",
    "eligible_candidate"
]

print(audit[columns].round(2).to_string(index=False))

print("\nAudit completed.")
