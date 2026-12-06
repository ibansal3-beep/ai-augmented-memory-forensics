"""Process-level statistical features for hybrid forensic analysis."""

import argparse
import json
from pathlib import Path
from collections import Counter

import pandas as pd

from forensic_correlation.normalization import (
    normalize_pid,
    normalize_image,
    normalize_integer,
    normalize_text
)

from forensic_correlation.temporal_alignment import (
    sha256_file
)

from forensic_correlation.evidence_integration import (
    verify_memory_artifacts
)


PLUGINS = [
    "pslist",
    "pstree",
    "cmdline",
    "dlllist",
    "handles",
    "vadinfo",
    "ldrmodules",
    "svcscan"
]

FEATURE_COLUMNS = [
    "threads",
    "child_count",
    "wow64",
    "command_length",
    "command_missing",
    "path_length",
    "path_missing",
    "dll_record_count",
    "observed_handle_count",
    "process_handle_count",
    "thread_handle_count",
    "vad_region_count",
    "private_vad_ratio",
    "executable_vad_ratio",
    "loader_mapping_count",
    "running_service_count"
]


def parse_boolean(value):

    text = normalize_text(value)

    if text is None:
        return None

    text = text.lower()

    if text in ("true", "1", "yes"):
        return 1

    if text in ("false", "0", "no"):
        return 0

    return None


def load_artifact(path):

    return pd.read_csv(
        path,
        dtype=str,
        keep_default_na=False
    )


def pid_groups(frame, known_pids, pid_column="PID"):

    groups = {}

    for row in frame.to_dict("records"):

        pid = normalize_pid(
            row.get(pid_column)
        )

        if pid not in known_pids:
            raise ValueError(
                f"Unmatched artifact PID: {pid}"
            )

        groups.setdefault(pid, []).append(row)

    return groups


def unique_rows(groups, pid):

    rows = groups.get(pid, [])

    if len(rows) != 1:
        raise ValueError(
            f"Expected one record for PID {pid}"
        )

    return rows[0]


def extract_features(memory_dir):

    root = Path(memory_dir)

    paths = {
        plugin: root / f"{plugin}.csv"
        for plugin in PLUGINS
    }

    manifest_path = (
        root / "artifact_integrity_manifest.csv"
    )

    manifest_hash = sha256_file(manifest_path)

    manifest = load_artifact(manifest_path)

    reference_column = (
        "filename"
        if "filename" in manifest.columns
        else "file"
    )

    entries = {}

    for row in manifest.to_dict("records"):

        reference = Path(row[reference_column])
        name = reference.name

        if reference_column == "filename":

            if str(reference) != name:
                raise ValueError("Invalid filename")

        else:

            if reference.resolve() != (root / name).resolve():
                raise ValueError("Manifest path mismatch")

        if name in entries:
            raise ValueError("Duplicate manifest entry")

        entries[name] = row

    hashes = {}

    for plugin, path in paths.items():

        entry = entries.get(path.name)

        if entry is None:
            raise ValueError(
                f"Missing manifest entry: {path.name}"
            )

        digest = sha256_file(path)

        if (
            digest != entry["sha256"]
            or path.stat().st_size
                != int(entry["size_bytes"])
        ):
            raise ValueError(
                f"Artifact integrity failure: {path}"
            )

        hashes[plugin] = digest

    frames = {
        plugin: load_artifact(path)
        for plugin, path in paths.items()
    }

    memory = frames["pslist"]

    pids = [
        normalize_pid(value)
        for value in memory["PID"]
    ]

    if None in pids or len(set(pids)) != len(pids):
        raise ValueError("Invalid process inventory")

    known_pids = set(pids)

    groups = {}

    for plugin in [
        "pstree",
        "cmdline",
        "dlllist",
        "handles",
        "vadinfo",
        "ldrmodules"
    ]:

        groups[plugin] = pid_groups(
            frames[plugin],
            known_pids,
            "Pid" if plugin == "ldrmodules" else "PID"
        )

    children = Counter()

    for row in memory.to_dict("records"):

        pid = normalize_pid(row["PID"])
        parent = normalize_pid(row["PPID"])

        if parent is not None and parent != pid:
            children[parent] += 1

    services = {}

    for row in frames["svcscan"].to_dict("records"):

        if row["State"] != "SERVICE_RUNNING":
            continue

        pid = normalize_pid(row.get("PID"))

        if pid in (None, 0):
            continue

        if pid not in known_pids:
            raise ValueError(
                f"Unmatched running service PID: {pid}"
            )

        name = normalize_text(row.get("Name"))

        if name is not None:

            services.setdefault(pid, set()).add(
                name.lower()
            )

    results = []

    for process in memory.to_dict("records"):

        pid = normalize_pid(process["PID"])

        image = normalize_image(
            process["ImageFileName"]
        )

        tree = unique_rows(
            groups["pstree"], pid
        )

        command_row = unique_rows(
            groups["cmdline"], pid
        )

        if normalize_image(tree["ImageFileName"]) != image:
            raise ValueError(
                f"Tree image mismatch: PID {pid}"
            )

        if tree["Offset(V)"] != process["Offset(V)"]:
            raise ValueError(
                f"Tree offset mismatch: PID {pid}"
            )

        if normalize_image(command_row["Process"]) != image:
            raise ValueError(
                f"Command image mismatch: PID {pid}"
            )

        command = normalize_text(
            command_row.get("Args")
        )

        path = normalize_text(
            tree.get("Path")
        )

        dlls = groups["dlllist"].get(pid)
        handles = groups["handles"].get(pid)
        vads = groups["vadinfo"].get(pid)
        loaders = groups["ldrmodules"].get(pid)

        for records in [dlls, handles, vads, loaders]:

            if records is None:
                continue

            for item in records:

                if normalize_image(item["Process"]) != image:
                    raise ValueError(
                        f"Artifact image mismatch: PID {pid}"
                    )

        private_ratio = None
        executable_ratio = None

        if vads:

            private_flags = [
                parse_boolean(v["PrivateMemory"])
                for v in vads
            ]

            protections = [
                normalize_text(v["Protection"])
                for v in vads
            ]

            if all(v is not None for v in private_flags):

                private_ratio = (
                    sum(private_flags) / len(vads)
                )

            if all(v is not None for v in protections):

                executable_ratio = sum(
                    "EXECUTE" in v.upper()
                    for v in protections
                ) / len(vads)

        row = {
            "pid": pid,
            "process_name": image,
            "process_offset": process["Offset(V)"],
            "threads": normalize_integer(
                process["Threads"]
            ),
            "child_count": children[pid],
            "wow64": parse_boolean(
                process["Wow64"]
            ),
            "command_length":
                len(command) if command else None,
            "command_missing": int(command is None),
            "path_length":
                len(path) if path else None,
            "path_missing": int(path is None),
            "dll_record_count":
                len(dlls) if dlls is not None else None,
            "observed_handle_count":
                len(handles) if handles is not None else None,
            "process_handle_count": (
                sum(h["Type"] == "Process" for h in handles)
                if handles is not None else None
            ),
            "thread_handle_count": (
                sum(h["Type"] == "Thread" for h in handles)
                if handles is not None else None
            ),
            "vad_region_count":
                len(vads) if vads is not None else None,
            "private_vad_ratio": private_ratio,
            "executable_vad_ratio": executable_ratio,
            "loader_mapping_count":
                len(loaders) if loaders is not None else None,
            "running_service_count":
                len(services.get(pid, set()))
        }

        results.append(row)

    for plugin, path in paths.items():

        if sha256_file(path) != hashes[plugin]:
            raise RuntimeError(
                f"Artifact changed: {plugin}"
            )

    if sha256_file(manifest_path) != manifest_hash:
        raise RuntimeError("Manifest changed")

    output = pd.DataFrame(results)

    if len(output) != len(memory):
        raise ValueError("Process accounting mismatch")

    metadata = {
        "source_directory": str(root),
        "feature_columns": FEATURE_COLUMNS,
        "process_count": len(output),
        "candidate_feature_count": len(FEATURE_COLUMNS),
        "input_sha256": hashes,
        "manifest_sha256": manifest_hash,
        "missing_values": {
            column: int(output[column].isna().sum())
            for column in FEATURE_COLUMNS
        },
        "constant_or_unavailable_features": [
            column
            for column in FEATURE_COLUMNS
            if output[column].nunique(dropna=True) <= 1
        ],
        "source_integrity_verified": True,
        "model_trained": False,
        "independent_ground_truth_verified": False
    }

    return output, metadata


def main():

    parser = argparse.ArgumentParser()

    parser.add_argument("--memory-dir", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--metadata", required=True)

    args = parser.parse_args()

    output = Path(args.output)
    metadata_path = Path(args.metadata)

    if output.resolve() == metadata_path.resolve():
        raise ValueError("Output paths must differ")

    for path in [output, metadata_path]:

        if path.exists():
            raise FileExistsError(path)

    frame, metadata = extract_features(
        args.memory_dir
    )

    for path in [output, metadata_path]:
        path.parent.mkdir(
            parents=True, exist_ok=True
        )

    frame.to_csv(output, index=False, mode="x")

    with metadata_path.open("x") as f:
        json.dump(metadata, f, indent=2)

    print(json.dumps(metadata, indent=2))

    print("\nSaved:", output)
    print("Saved:", metadata_path)


if __name__ == "__main__":
    main()
