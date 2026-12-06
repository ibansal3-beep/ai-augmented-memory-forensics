import json
import tempfile
import unittest
from pathlib import Path

import pandas as pd

from forensic_correlation.identity_matching import (
    match_identities
)

from forensic_correlation.lifecycle_validation import (
    validate_lifecycle,
    compare_values
)


class TestLifecycleValidation(unittest.TestCase):

    def setUp(self):

        self.temp = tempfile.TemporaryDirectory()

        root = Path(self.temp.name)

        self.memory = root / "memory.csv"
        self.sysmon = root / "events.jsonl"
        self.identity = root / "identity.json"

        self.capture = "2025-02-14T21:54:45Z"
        self.created = "2025-02-14T21:44:47Z"

        self.guid = (
            "{986f052c-b94f-67af-8900-000000005900}"
        )

    def tearDown(self):
        self.temp.cleanup()

    def prepare(
        self,
        parent_pid=828,
        parent_image="svchost.exe",
        exit_time="",
        terminate=False,
        parent_created="2025-02-14T21:40:00Z",
        include_parent=True,
        termination_pid=3508
    ):

        rows = [{
            "PID": 3508,
            "PPID": 828,
            "ImageFileName": "SearchHost.exe",
            "CreateTime": self.created,
            "ExitTime": exit_time
        }]

        if include_parent:

            rows.append({
                "PID": 828,
                "PPID": 624,
                "ImageFileName": "svchost.exe",
                "CreateTime": parent_created,
                "ExitTime": ""
            })

        pd.DataFrame(rows).to_csv(
            self.memory, index=False
        )

        data = {
            "ProcessId": "3508",
            "Image": r"C:\Windows\SearchHost.exe",
            "UtcTime": self.created,
            "ProcessGuid": self.guid,
            "ParentProcessId": str(parent_pid),
            "ParentImage": parent_image
        }

        events = [{
            "event_id": 1,
            "timestamp": self.created,
            "event_record_id": "5000283",
            "source_sha256": "a" * 64,
            "event_data": [
                {"name": k, "value": v}
                for k, v in data.items()
            ]
        }]

        if terminate:

            termination_time = "2025-02-14T21:45:00Z"

            term_data = {
                "ProcessId": str(termination_pid),
                "Image": data["Image"],
                "ProcessGuid": self.guid,
                "UtcTime": termination_time
            }

            events.append({
                "event_id": 5,
                "timestamp": termination_time,
                "event_record_id": "5000284",
                "source_sha256": "a" * 64,
                "event_data": [
                    {"name": k, "value": v}
                    for k, v in term_data.items()
                ]
            })

        with self.sysmon.open("w") as f:

            for event in events:
                f.write(json.dumps(event) + "\n")

        identity = match_identities(
            self.memory,
            self.sysmon,
            self.capture
        )

        self.identity.write_text(
            json.dumps(identity)
        )

    def run_validation(self):

        return validate_lifecycle(
            self.memory,
            self.sysmon,
            self.identity
        )

    def test_parent_agreement(self):

        self.prepare()

        report = self.run_validation()

        self.assertEqual(
            report["processes"][0]["status"],
            "parent_corroborated_candidate"
        )

    def test_parent_pid_conflict(self):

        self.prepare(parent_pid=999)

        row = self.run_validation()["processes"][0]

        self.assertEqual(
            row["parent_pid_status"],
            "conflict"
        )

        self.assertEqual(
            row["status"],
            "requires_conflict_review"
        )

    def test_parent_image_conflict(self):

        self.prepare(parent_image="other.exe")

        row = self.run_validation()["processes"][0]

        self.assertEqual(
            row["parent_image_status"],
            "conflict"
        )

    def test_missing_parent(self):

        self.prepare(include_parent=False)

        row = self.run_validation()["processes"][0]

        self.assertEqual(
            row["status"],
            "partial_corroboration"
        )

    def test_memory_exit(self):

        self.prepare(
            exit_time="2025-02-14T21:45:00Z"
        )

        row = self.run_validation()["processes"][0]

        self.assertEqual(
            row["lifecycle_status"],
            "memory_exit_observed"
        )

    def test_termination_before_capture(self):

        self.prepare(terminate=True)

        row = self.run_validation()["processes"][0]

        self.assertEqual(
            row["lifecycle_status"],
            "termination_before_capture"
        )

    def test_termination_identity_conflict(self):

        self.prepare(
            terminate=True,
            termination_pid=999
        )

        row = self.run_validation()["processes"][0]

        self.assertIn(
            "termination_identity_conflict",
            row["lifecycle_conflicts"]
        )

    def test_parent_pid_reuse(self):

        self.prepare(
            parent_created="2025-02-14T21:50:00Z"
        )

        row = self.run_validation()["processes"][0]

        self.assertIn(
            "memory_parent_created_after_child",
            row["lifecycle_conflicts"]
        )

    def test_creation_record_verified(self):

        self.prepare()

        self.assertEqual(
            self.run_validation()
            ["creation_records_verified"],
            1
        )

    def test_modified_input_rejected(self):

        self.prepare()

        with self.sysmon.open("a") as f:
            f.write("\n")

        with self.assertRaises(ValueError):
            self.run_validation()

    def test_modified_record_reference(self):

        self.prepare()

        identity = json.loads(
            self.identity.read_text()
        )

        for row in identity["processes"]:

            if row["status"] == "unique_identity_candidate":
                row["sysmon_event_record_id"] = "999"

        self.identity.write_text(
            json.dumps(identity)
        )

        with self.assertRaises(ValueError):
            self.run_validation()

    def test_missing_is_not_agreement(self):

        self.assertEqual(
            compare_values(None, None),
            "unavailable"
        )

    def test_no_malware_confirmation(self):

        self.prepare()

        report = self.run_validation()

        self.assertFalse(
            report["processes"][0]["malware_confirmed"]
        )

        self.assertFalse(
            report["independent_ground_truth_verified"]
        )


if __name__ == "__main__":
    unittest.main()
