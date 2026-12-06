import csv
import tempfile
import unittest
from pathlib import Path

from forensic_correlation.evidence_integration import (
    verify_memory_artifacts
)

from forensic_correlation.temporal_alignment import (
    sha256_file
)


class TestManifestCompatibility(unittest.TestCase):

    def setUp(self):

        self.temp = tempfile.TemporaryDirectory()
        self.base = Path(self.temp.name)

        self.names = [
            "pslist.csv",
            "malfind.csv",
            "additional_rwx_regions.csv"
        ]

        for name in self.names:
            (self.base / name).write_text(
                "synthetic evidence\n"
            )

        self.manifest = (
            self.base / "artifact_integrity_manifest.csv"
        )

    def tearDown(self):
        self.temp.cleanup()

    def write_manifest(
        self,
        schema="filename",
        duplicate=False,
        incorrect_path=False,
        missing_entry=False
    ):

        rows = []

        names = (
            self.names[:-1]
            if missing_entry
            else self.names
        )

        for name in names:

            path = self.base / name

            reference = (
                name
                if schema == "filename"
                else str(path)
            )

            if incorrect_path:
                reference = str(
                    self.base / "wrong" / name
                )

            rows.append({
                schema: reference,
                "size_bytes": path.stat().st_size,
                "sha256": sha256_file(path)
            })

        if duplicate:
            rows.append(rows[0].copy())

        with self.manifest.open(
            "w", newline=""
        ) as f:

            writer = csv.DictWriter(
                f,
                fieldnames=[
                    schema,
                    "size_bytes",
                    "sha256"
                ]
            )

            writer.writeheader()
            writer.writerows(rows)

    def test_filename_schema(self):

        self.write_manifest("filename")

        result = verify_memory_artifacts(self.base)

        self.assertEqual(len(result), 3)

    def test_legacy_file_schema(self):

        self.write_manifest("file")

        result = verify_memory_artifacts(self.base)

        self.assertEqual(len(result), 3)

    def test_duplicate_entries_rejected(self):

        self.write_manifest(duplicate=True)

        with self.assertRaises(ValueError):
            verify_memory_artifacts(self.base)

    def test_incorrect_path_rejected(self):

        self.write_manifest(
            schema="file",
            incorrect_path=True
        )

        with self.assertRaises(ValueError):
            verify_memory_artifacts(self.base)

    def test_modified_artifact_rejected(self):

        self.write_manifest("file")

        with (self.base / "malfind.csv").open("a") as f:
            f.write("modified")

        with self.assertRaises(ValueError):
            verify_memory_artifacts(self.base)

    def test_missing_entry_rejected(self):

        self.write_manifest(missing_entry=True)

        with self.assertRaises(ValueError):
            verify_memory_artifacts(self.base)


if __name__ == "__main__":
    unittest.main()
