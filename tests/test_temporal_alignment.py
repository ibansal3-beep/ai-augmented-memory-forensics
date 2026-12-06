import json
import tempfile
import unittest
from pathlib import Path

from forensic_correlation.temporal_alignment import (
    assess_temporal_alignment,
    sha256_file
)


class TestTemporalAlignment(unittest.TestCase):

    def setUp(self):

        self.temp = tempfile.TemporaryDirectory()

        self.path = (
            Path(self.temp.name) / "events.jsonl"
        )

        self.capture = "2025-02-14T21:54:45Z"

    def tearDown(self):
        self.temp.cleanup()

    def write_events(self, events):

        with self.path.open("w") as f:
            for event in events:
                f.write(json.dumps(event) + "\n")

    def test_before_capture(self):

        self.write_events([
            {
                "event_id": 1,
                "timestamp": "2025-02-14T21:54:40Z"
            }
        ])

        report = assess_temporal_alignment(
            self.path, self.capture
        )

        self.assertEqual(
            report["events_at_or_before_capture"], 1
        )

        self.assertEqual(
            report["preceding_event_gap_seconds"], 5
        )

    def test_after_capture(self):

        self.write_events([
            {
                "event_id": 1,
                "timestamp": "2025-02-14T21:54:50Z"
            }
        ])

        report = assess_temporal_alignment(
            self.path, self.capture
        )

        self.assertEqual(
            report["events_after_capture"], 1
        )

        self.assertIsNone(
            report["preceding_event_gap_seconds"]
        )

    def test_exact_capture_boundary(self):

        self.write_events([
            {
                "event_id": 1,
                "timestamp": self.capture
            }
        ])

        report = assess_temporal_alignment(
            self.path, self.capture
        )

        self.assertEqual(
            report["events_at_or_before_capture"], 1
        )

        self.assertEqual(
            report["preceding_event_gap_seconds"], 0
        )

    def test_invalid_timestamp(self):

        self.write_events([
            {
                "event_id": 1,
                "timestamp": "invalid"
            }
        ])

        report = assess_temporal_alignment(
            self.path, self.capture
        )

        self.assertEqual(
            report["invalid_timestamps"], 1
        )

        self.assertEqual(
            report[
                "process_creation_events_invalid_time"
            ], 1
        )

    def test_empty_input(self):

        self.write_events([])

        report = assess_temporal_alignment(
            self.path, self.capture
        )

        self.assertEqual(report["total_events"], 0)
        self.assertIsNone(report["earliest_event"])

        self.assertFalse(
            report["capture_within_log_range"]
        )

    def test_capture_within_range(self):

        self.write_events([
            {
                "event_id": 1,
                "timestamp": "2025-02-14T21:54:40Z"
            },
            {
                "event_id": 5,
                "timestamp": "2025-02-14T21:54:50Z"
            }
        ])

        report = assess_temporal_alignment(
            self.path, self.capture
        )

        self.assertTrue(
            report["capture_within_log_range"]
        )

    def test_event_accounting(self):

        self.write_events([
            {
                "event_id": 1,
                "timestamp": self.capture
            },
            {
                "event_id": 5,
                "timestamp": "2025-02-14T21:55:00Z"
            },
            {
                "event_id": 1,
                "timestamp": None
            }
        ])

        report = assess_temporal_alignment(
            self.path, self.capture
        )

        self.assertEqual(report["total_events"], 3)
        self.assertEqual(report["valid_timestamps"], 2)
        self.assertEqual(report["invalid_timestamps"], 1)
        self.assertEqual(report["process_creation_events"], 2)

        self.assertTrue(
            report["event_accounting_valid"]
        )

    def test_invalid_capture(self):

        self.write_events([])

        with self.assertRaises(ValueError):

            assess_temporal_alignment(
                self.path, "invalid"
            )

    def test_malformed_json(self):

        self.path.write_text("{invalid json")

        with self.assertRaises(ValueError):

            assess_temporal_alignment(
                self.path, self.capture
            )

    def test_source_preserved(self):

        self.write_events([
            {
                "event_id": 1,
                "timestamp": self.capture
            }
        ])

        before = sha256_file(self.path)

        report = assess_temporal_alignment(
            self.path, self.capture
        )

        self.assertEqual(
            before, sha256_file(self.path)
        )

        self.assertEqual(
            before, report["source_sha256"]
        )

    def test_no_automatic_execution_confirmation(self):

        self.write_events([
            {
                "event_id": 1,
                "timestamp": self.capture
            }
        ])

        report = assess_temporal_alignment(
            self.path, self.capture
        )

        self.assertFalse(
            report["same_execution_verified"]
        )

        self.assertFalse(
            report["independent_ground_truth_verified"]
        )

        self.assertFalse(
            report["monitoring_completeness_verified"]
        )


if __name__ == "__main__":
    unittest.main()
