import json
import tempfile
import unittest

from pathlib import Path
from forensic_logs.process_reconstruction import reconstruct
from forensic_logs.behavioral_detector import detect


class TestBehavioralIntegration(unittest.TestCase):

    def test_remote_thread_pipeline(self):
        event = {
            "source_sha256": "synthetic-source",
            "event_id": "8",
            "timestamp": "2025-01-01T00:00:00Z",
            "record_index": 1,
            "event_record_id": "1",
            "event_data": [
                {
                    "name": "SourceProcessGuid",
                    "value": "SOURCE-GUID"
                },
                {
                    "name": "TargetProcessGuid",
                    "value": "TARGET-GUID"
                },
                {
                    "name": "SourceProcessId",
                    "value": "100"
                },
                {
                    "name": "TargetProcessId",
                    "value": "200"
                }
            ]
        }

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.jsonl"

            path.write_text(
                json.dumps(event) + "\n",
                encoding="utf-8"
            )

            report = reconstruct(path)
            result = detect(report)

        self.assertEqual(report["associated_events"], 1)
        self.assertEqual(report["unique_process_guids"], 1)

        self.assertEqual(result["total_findings"], 1)
        self.assertEqual(
            result["findings"][0]["rule_id"], "R9"
        )

        self.assertFalse(
            result["findings"][0]["malware_confirmed"]
        )

        evidence = result["findings"][0]["supporting_event"]

        self.assertEqual(
            evidence["event_data"], event["event_data"]
        )


if __name__ == "__main__":
    unittest.main()
