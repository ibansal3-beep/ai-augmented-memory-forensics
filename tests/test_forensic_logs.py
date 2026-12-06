import unittest
import json
import tempfile

from pathlib import Path
from forensic_logs.process_reconstruction import reconstruct
from forensic_logs.evtx_parser import sha256_file


def make_event(guid, pid, event_id="1", index=1,
               source="test_source"):
    return {
        "source_sha256": source,
        "event_id": event_id,
        "timestamp": "2025-01-01T00:00:00Z",
        "record_index": index,
        "event_record_id": str(index),
        "event_data": [
            {"name": "ProcessGuid", "value": guid},
            {"name": "ProcessId", "value": pid},
            {"name": "Image", "value": "test.exe"}
        ]
    }


class TestForensicLogs(unittest.TestCase):

    def run_reconstruction(self, events):
        with tempfile.TemporaryDirectory() as directory:
            file = Path(directory) / "events.jsonl"

            file.write_text(
                "\n".join(json.dumps(e) for e in events),
                encoding="utf-8"
            )

            return reconstruct(file)

    def test_same_guid_grouping(self):
        result = self.run_reconstruction([
            make_event("GUID-A", "100", "1", 1),
            make_event("GUID-A", "100", "3", 2)
        ])

        self.assertEqual(result["unique_process_guids"], 1)
        self.assertEqual(result["associated_events"], 2)

    def test_pid_reuse(self):
        result = self.run_reconstruction([
            make_event("GUID-A", "100", "1", 1),
            make_event("GUID-B", "100", "1", 2)
        ])

        self.assertEqual(result["unique_process_guids"], 2)

    def test_missing_guid(self):
        result = self.run_reconstruction([
            make_event(None, "100")
        ])

        self.assertEqual(
            result["events_without_process_guid"], 1
        )

    def test_partial_evidence(self):
        result = self.run_reconstruction([
            make_event("GUID-A", "100", "3")
        ])

        self.assertEqual(result["partial_process_records"], 1)

    def test_creation_observed(self):
        result = self.run_reconstruction([
            make_event("GUID-A", "100", "1")
        ])

        self.assertEqual(
            result["observed_process_creations"], 1
        )

    def test_source_isolation(self):
        result = self.run_reconstruction([
            make_event("GUID-A", "100", source="source-A"),
            make_event("GUID-A", "100", source="source-B")
        ])

        self.assertEqual(result["unique_process_guids"], 2)

    def test_event_accounting(self):
        result = self.run_reconstruction([
            make_event("GUID-A", "100"),
            make_event(None, "200", index=2)
        ])

        self.assertEqual(
            result["total_input_events"],
            result["associated_events"] +
            result["events_without_process_guid"]
        )

    def test_sha256(self):
        with tempfile.TemporaryDirectory() as directory:
            file = Path(directory) / "test.txt"
            file.write_bytes(b"abc")

            self.assertEqual(
                sha256_file(file),
                "ba7816bf8f01cfea414140de5dae2223"
                "b00361a396177a9cb410ff61f20015ad"
            )


if __name__ == "__main__":
    unittest.main()
