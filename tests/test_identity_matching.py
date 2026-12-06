import json
import tempfile
import unittest
from pathlib import Path

import pandas as pd

from forensic_correlation.identity_matching import (
    match_identities
)

from forensic_correlation.temporal_alignment import (
    sha256_file
)


class TestIdentityMatching(unittest.TestCase):

    def setUp(self):

        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)

        self.memory = root / "memory.csv"
        self.sysmon = root / "events.jsonl"

        self.capture = "2025-02-14T21:54:45Z"

        self.created = "2025-02-14T21:44:47Z"

        self.guid = (
            "{986f052c-b94f-67af-8900-000000005900}"
        )

    def tearDown(self):
        self.temp.cleanup()

    def write_memory(
        self,
        pid=5920,
        image="SearchHost.exe",
        created=None
    ):

        pd.DataFrame([{
            "PID": pid,
            "ImageFileName": image,
            "CreateTime": (
                self.created
                if created is None else created
            )
        }]).to_csv(self.memory, index=False)

    def event(
        self,
        pid=5920,
        image=r"C:\Windows\SearchHost.exe",
        created=None,
        guid=None,
        record_id="5000283"
    ):

        time = (
            self.created
            if created is None else created
        )

        return {
            "event_id": 1,
            "timestamp": time,
            "source_sha256": "a" * 64,
            "event_record_id": record_id,
            "record_index": 1,
            "event_data": [
                {"name": "ProcessId", "value": str(pid)},
                {"name": "Image", "value": image},
                {"name": "UtcTime", "value": time},
                {
                    "name": "ProcessGuid",
                    "value": self.guid if guid is None else guid
                }
            ]
        }

    def write_events(self, events):

        with self.sysmon.open("w") as f:

            for event in events:
                f.write(json.dumps(event) + "\n")

    def run_match(self, tolerance=1.0):

        return match_identities(
            self.memory,
            self.sysmon,
            self.capture,
            tolerance
        )

    def test_exact_identity(self):

        self.write_memory()
        self.write_events([self.event()])

        result = self.run_match()

        self.assertEqual(
            result["unique_identity_candidates"], 1
        )

    def test_timestamp_tolerance(self):

        self.write_memory()

        self.write_events([
            self.event(
                created="2025-02-14T21:44:47.966Z"
            )
        ])

        result = self.run_match()

        self.assertEqual(
            result["unique_identity_candidates"], 1
        )

    def test_timestamp_boundary(self):

        self.write_memory()

        self.write_events([
            self.event(
                created="2025-02-14T21:44:48Z"
            )
        ])

        self.assertEqual(
            self.run_match()["unique_identity_candidates"],
            1
        )

    def test_timestamp_mismatch(self):

        self.write_memory()

        self.write_events([
            self.event(
                created="2025-02-14T21:44:49Z"
            )
        ])

        result = self.run_match()

        self.assertEqual(
            result["processes"][0]["status"],
            "creation_time_mismatch"
        )

    def test_pid_reuse(self):

        self.write_memory()

        self.write_events([
            self.event(
                created="2024-12-25T06:00:00Z"
            ),
            self.event()
        ])

        result = self.run_match()

        self.assertEqual(
            result["unique_identity_candidates"], 1
        )

    def test_image_mismatch(self):

        self.write_memory()

        self.write_events([
            self.event(image="other.exe")
        ])

        self.assertEqual(
            self.run_match()["processes"][0]["status"],
            "image_name_mismatch"
        )

    def test_truncated_name_not_accepted(self):

        self.write_memory(image="launcher-x64.e")

        self.write_events([
            self.event(image="launcher-x64.exe")
        ])

        self.assertEqual(
            self.run_match()["processes"][0]["status"],
            "image_name_mismatch"
        )

    def test_missing_pid_candidate(self):

        self.write_memory()
        self.write_events([self.event(pid=100)])

        self.assertEqual(
            self.run_match()["processes"][0]["status"],
            "no_pid_candidate"
        )

    def test_ambiguous_identity(self):

        self.write_memory()

        self.write_events([
            self.event(),
            self.event(record_id="5000284")
        ])

        result = self.run_match()

        self.assertEqual(
            result["processes"][0]["status"],
            "ambiguous_identity"
        )

        self.assertEqual(
            len(result["processes"][0]["candidate_references"]),
            2
        )

    def test_future_creation_excluded(self):

        self.write_memory()

        self.write_events([
            self.event(
                created="2025-02-14T22:00:00Z"
            )
        ])

        self.assertEqual(
            self.run_match()["excluded_future_events"],
            1
        )

    def test_invalid_guid_excluded(self):

        self.write_memory()

        self.write_events([
            self.event(guid="invalid")
        ])

        self.assertEqual(
            self.run_match()["invalid_creation_events"],
            1
        )

    def test_missing_memory_time(self):

        self.write_memory(created="")
        self.write_events([self.event()])

        self.assertEqual(
            self.run_match()["processes"][0]["status"],
            "missing_creation_time"
        )

    def test_large_record_id_preserved(self):

        self.write_memory()

        self.write_events([
            self.event(
                record_id="9007199254740993"
            )
        ])

        self.assertEqual(
            self.run_match()["processes"][0]
            ["sysmon_event_record_id"],
            "9007199254740993"
        )

    def test_source_integrity(self):

        self.write_memory()
        self.write_events([self.event()])

        before = sha256_file(self.memory)

        result = self.run_match()

        self.assertEqual(
            before, sha256_file(self.memory)
        )

        self.assertTrue(
            result["source_integrity_verified"]
        )

    def test_no_automatic_malware_confirmation(self):

        self.write_memory()
        self.write_events([self.event()])

        result = self.run_match()

        self.assertFalse(
            result["same_execution_verified"]
        )

        self.assertFalse(
            result["processes"][0]["malware_confirmed"]
        )

    def test_invalid_tolerance(self):

        self.write_memory()
        self.write_events([self.event()])

        with self.assertRaises(ValueError):
            self.run_match(tolerance=-1)

    def test_duplicate_memory_pid(self):

        self.write_memory()

        frame = pd.read_csv(self.memory)

        pd.concat([frame, frame]).to_csv(
            self.memory, index=False
        )

        self.write_events([self.event()])

        with self.assertRaises(ValueError):
            self.run_match()

    def test_invalid_source_hash(self):

        self.write_memory()

        event = self.event()
        event["source_sha256"] = "invalid"

        self.write_events([event])

        self.assertEqual(
            self.run_match()["invalid_creation_events"],
            1
        )


if __name__ == "__main__":
    unittest.main()
