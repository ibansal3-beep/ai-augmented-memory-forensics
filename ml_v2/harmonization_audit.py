import json
import hashlib
from pathlib import Path

import numpy as np
import pandas as pd


base = Path("reports/ml_v2")
output = base / "external_validation"

output.mkdir(parents=True, exist_ok=True)

primary_path = base / "splits/train.csv"

external_path = Path(
    "datasets/CIC-MalMem-2022/mirror/MalMem2022.csv"
)


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


training = json.loads(
    (base / "models/validation_results.json").read_text()
)

schema = json.loads(
    (output / "external_schema_audit.json").read_text()
)

if sha256(primary_path) != training["training_sha256"]:
    raise ValueError("Primary training dataset changed")

if sha256(external_path) != schema["external_sha256"]:
    raise ValueError("External dataset changed")


primary = pd.read_csv(primary_path)
external = pd.read_csv(external_path)


# 1. Verify the modern Malfind arithmetic relationship.

p_count = primary["malfind.ninjections"].to_numpy(float)

p_unique = primary["malfind.uniqueInjections"].to_numpy(float)

p_average = primary["malfind.avgInjec_per_proc"].to_numpy(float)

valid = (
    np.isfinite(p_count)
    & np.isfinite(p_unique)
    & np.isfinite(p_average)
    & (p_unique > 0)
    & (p_count >= p_unique)
)

expected = p_count[valid] / p_unique[valid]

matches = np.isclose(
    expected,
    p_average[valid],
    rtol=1e-6,
    atol=1e-8
)

primary_check = {
    "rows": len(primary),
    "eligible_rows": int(valid.sum()),
    "matching_rows": int(matches.sum()),
    "mismatching_rows": int((~matches).sum()),
    "excluded_rows": int((~valid).sum())
}


# 2. Reconstruct historical distinct PID counts.

e_count = external["malfind.ninjections"].to_numpy(float)

e_average = external["malfind.uniqueInjections"].to_numpy(float)

valid_external = (
    np.isfinite(e_count)
    & np.isfinite(e_average)
    & (e_average > 0)
    & (e_count > 0)
)

reconstructed = np.full(len(external), np.nan)

reconstructed[valid_external] = (
    e_count[valid_external] /
    e_average[valid_external]
)

rounded = np.rint(reconstructed)

integer_match = (
    valid_external
    & np.isclose(
        reconstructed,
        rounded,
        rtol=1e-6,
        atol=1e-6
    )
    & (rounded >= 1)
    & (rounded <= e_count)
)

external_check = {
    "rows": len(external),
    "eligible_rows": int(valid_external.sum()),
    "valid_reconstructed_counts": int(integer_match.sum()),
    "invalid_or_unresolved_counts": int(
        (~integer_match).sum()
    ),
    "reconstruction_success_pct": float(
        integer_match.mean() * 100
    )
}


# 3. Verify the modern DLL arithmetic relationship.

dll_count = primary["dlllist.ndlls"].to_numpy(float)

dll_pids = primary["dlllist.nproc_dll"].to_numpy(float)

dll_average = primary[
    "dlllist.avg_dllPerProc"
].to_numpy(float)

dll_valid = (
    np.isfinite(dll_count)
    & np.isfinite(dll_pids)
    & np.isfinite(dll_average)
    & (dll_pids > 0)
)

dll_matches = np.isclose(
    dll_count[dll_valid] / dll_pids[dll_valid],
    dll_average[dll_valid],
    rtol=1e-6,
    atol=1e-8
)

dll_check = {
    "eligible_rows": int(dll_valid.sum()),
    "matching_rows": int(dll_matches.sum()),
    "mismatching_rows": int((~dll_matches).sum())
}


# 4. Compare candidate harmonized features.

comparisons = {
    "average_dlls_per_process": (
        primary["dlllist.avg_dllPerProc"],
        external["dlllist.avg_dlls_per_proc"]
    ),

    "malfind_region_count": (
        primary["malfind.ninjections"],
        external["malfind.ninjections"]
    ),

    "malfind_total_commit_charge": (
        primary["malfind.commitCharge"],
        external["malfind.commitCharge"]
    ),

    "malfind_regions_per_process": (
        primary["malfind.avgInjec_per_proc"],
        external["malfind.uniqueInjections"]
    ),

    "malfind_distinct_process_count": (
        primary["malfind.uniqueInjections"],
        pd.Series(
            np.where(integer_match, rounded, np.nan)
        )
    )
}

rows = []

for name, (a, b) in comparisons.items():

    a = pd.to_numeric(a, errors="coerce")
    b = pd.to_numeric(b, errors="coerce")

    outside = (
        (b.dropna() < a.min())
        | (b.dropna() > a.max())
    )

    rows.append({
        "harmonized_feature": name,
        "primary_min": float(a.min()),
        "primary_max": float(a.max()),
        "primary_median": float(a.median()),
        "external_min": float(b.min()),
        "external_max": float(b.max()),
        "external_median": float(b.median()),
        "primary_missing": int(a.isna().sum()),
        "external_missing": int(b.isna().sum()),
        "outside_primary_range_pct": float(
            outside.mean() * 100
        ),
        "dataset_semantic_equivalence_verified": False
    })

comparison = pd.DataFrame(rows)

comparison.to_csv(
    output / "harmonized_feature_comparison.csv",
    index=False
)


# 5. Preserve numerical reconstruction evidence.

pd.DataFrame({
    "source_row": np.arange(1, len(external) + 1),
    "historical_region_count": e_count,
    "historical_regions_per_process": e_average,
    "reconstructed_pid_count": reconstructed,
    "reconstruction_valid": integer_match
}).to_csv(
    output / "malfind_reconstruction_audit.csv",
    index=False
)


# 6. Generate audit report.

report = {
    "primary_training_rows": len(primary),
    "external_rows": len(external),

    "primary_sha256": sha256(primary_path),
    "external_sha256": sha256(external_path),

    "primary_malfind_arithmetic_check": primary_check,

    "external_pid_reconstruction_check": external_check,

    "primary_dll_arithmetic_check": dll_check,

    "candidate_harmonized_features": list(comparisons),

    "excluded_features": {
        "pslist.nprocs64bit":
            "Constant external feature and misleading name",

        "malfind.protection":
            "Different historical and modern calculations"
    },

    "extractor_revision_match_verified": False,
    "commit_charge_units_verified": False,
    "external_model_evaluated": False,
    "model_trained": False,
    "primary_test_partition_accessed": False
}

(output / "harmonization_audit.json").write_text(
    json.dumps(report, indent=2),
    encoding="utf-8"
)

print("\n===== HARMONIZATION AUDIT =====")
print(json.dumps(report, indent=2))

print("\n===== HARMONIZED FEATURE COMPARISON =====")
print(comparison.round(4).to_string(index=False))

print("\nAudit complete.")
