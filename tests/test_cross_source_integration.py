import csv
import json
import tempfile
import unittest
from pathlib import Path

import pandas as pd

from forensic_correlation.identity_matching import (
    match_identities
)

from forensic_correlation.lifecycle_validation import (
    validate_lifecycle
)

from forensic_correlation.evidence_integration import (
    integrate_evidence
)

from forensic_correlation.temporal_alignment import (
    sha256_file
)


class TestCrossSourceIntegration(unittest.TestCase):

    def setUp(self):

        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

        self.memory = self.root / "pslist.csv"
        self.sysmon = self.root / "events.jsonl"
        self.identity = self.root / "identity.json"
        self.lifecycle = self.root / "lifecycle.json"

        self.guid = (
            "{986f052c-b94f-67af-8900-000000005900}"
        )

        self.capture = "2025-02-14T21:54:45Z"
        self.created = "2025-02-14T21:44:47Z"

        pd.DataFrame([
            {
                "PID": 3508,
                "PPID": 828,
                "ImageFileName": "SearchHost.exe",
                "CreateTime": self.created,
                "ExitTime": ""
            },
            {
                "PID": 828,
                "PPID": 624,
                "ImageFileName": "svchost.exe",
                "CreateTime": "2025-02-14T21:40:00Z",
                "ExitTime": ""
            }
        ]).to_csv(self.memory, index=False)

        pd.DataFrame([{
            "PID": 3508,
            "Start VPN": "0x1000",
            "End VPN": "0x1fff",
            "Protection": "PAGE_EXECUTE_READWRITE"
        }]).to_csv(
            self.root / "malfind.csv", index=False
        )

        pd.DataFrame([{
            "PID": 828,
            "Start VPN": "0x2000",
            "End VPN": "0x2fff",
            "Protection": "PAGE_EXECUTE_READWRITE"
        }]).to_csv(
            self.root / "additional_rwx_regions.csv",
            index=False
        )

        data = {
            "ProcessId": "3508",
            "Image": r"C:\Windows\SearchHost.exe",
            "UtcTime": self.created,
            "ProcessGuid": self.guid,
            "ParentProcessId": "828",
            "ParentImage": "svchost.exe"
        }

        creation = self.event(
            1, "100", self.created, data
        )

        valid = self.event(
            7, "101", "2025-02-14T21:45:00Z",
            {
                "ProcessGuid": self.guid,
                "UtcTime": "2025-02-14T21:45:00Z"
            }
        )

        future = self.event(
            7, "102", "2025-02-14T22:00:00Z",
            {
                "ProcessGuid": self.guid,
                "UtcTime": "2025-02-14T22:00:00Z"
            }
        )

        before = self.event(
            7, "103", "2025-02-14T21:40:00Z",
            {
                "ProcessGuid": self.guid,
                "UtcTime": "2025-02-14T21:40:00Z"
            }
        )

        with self.sysmon.open("w") as f:

            for event in [
                creation, valid, future, before
            ]:
                f.write(json.dumps(event) + "\n")

        identity = match_identities(
            self.memory,
            self.sysmon,
            self.capture
        )

        self.identity.write_text(
            json.dumps(identity)
        )

        lifecycle = validate_lifecycle(
            self.memory,
            self.sysmon,
            self.identity
        )

        self.lifecycle.write_text(
            json.dumps(lifecycle)
        )

        self.write_manifest()

    def tearDown(self):
        self.temp.cleanup()

    def event(self, eid, record_id, timestamp, data):

        return {
            "event_id": eid,
            "event_record_id": record_id,
            "timestamp": timestamp,
            "source_sha256": "a" * 64,
            "event_data": [
                {"name": k, "value": v}
                for k, v in data.items()
            ]
        }

    def write_manifest(self):

        path = (
            self.root / "artifact_integrity_manifest.csv"
        )

        with path.open("w", newline="") as f:

            writer = csv.DictWriter(
                f,
                fieldnames=[
                    "filename",
                    "size_bytes",
                    "sha256"
                ]
            )

            writer.writeheader()

            for name in [
                "pslist.csv",
                "malfind.csv",
                "additional_rwx_regions.csv"
            ]:

                source = self.root / name

                writer.writerow({
                    "filename": name,
                    "size_bytes": source.stat().st_size,
                    "sha256": sha256_file(source)
                })

    def run_integration(self):

        return integrate_evidence(
            self.root,
            self.sysmon,
            self.identity,
            self.lifecycle
        )

    def test_all_processes_preserved(self):

        self.assertEqual(
            self.run_integration()["memory_processes"],
            2
        )

    def test_eligible_process(self):

        self.assertEqual(
            self.run_integration()["eligible_processes"],
            1
        )

    def test_event_association(self):

        self.assertEqual(
            self.run_integration()["associated_event_count"],
            2
        )

    def test_future_event_excluded(self):

        row = self.run_integration()["processes"][0]

        self.assertEqual(
            row["excluded_events"]["after_capture"],
            1
        )

    def test_pre_creation_event_excluded(self):

        row = self.run_integration()["processes"][0]

        self.assertEqual(
            row["excluded_events"]["before_creation"],
            1
        )

    def test_unmatched_evidence_preserved(self):

        row = self.run_integration()["processes"][1]

        self.assertEqual(
            row["memory_indicator_count"], 1
        )

        self.assertIsNone(
            row["associated_event_count"]
        )

        self.assertFalse(
            row["event_association_eligible"]
        )

    def test_region_accounting(self):

        report = self.run_integration()

        self.assertEqual(
            report["memory_indicator_regions"], 2
        )

        self.assertEqual(
            report["priority_associated_memory_regions"],
            1
        )

    def test_modified_memory_artifact_rejected(self):

        with (self.root / "malfind.csv").open("a") as f:
            f.write("\n")

        with self.assertRaises(ValueError):
            self.run_integration()

    def test_modified_sysmon_rejected(self):

        with self.sysmon.open("a") as f:
            f.write("\n")

        with self.assertRaises(ValueError):
            self.run_integration()

    def test_modified_identity_report_rejected(self):

        with self.identity.open("a") as f:
            f.write("\n")

        with self.assertRaises(ValueError):
            self.run_integration()

    def test_no_automatic_malware_confirmation(self):

        report = self.run_integration()

        self.assertFalse(report["malware_confirmed"])

        self.assertFalse(
            report["independent_ground_truth_verified"]
        )

        self.assertFalse(
            report["same_execution_verified"]
        )


if __name__ == "__main__":
    unittest.main()
