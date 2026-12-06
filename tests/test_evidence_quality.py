import json
import tempfile
import unittest

from pathlib import Path
from forensic_logs.evidence_quality import assess


def make_event(event_id, guid=None, description=None):
    data = []

    if guid is not None:
        data.append({
            "name": "ProcessGuid",
            "value": guid
        })

    if description is not None:
        data.append({
            "name": "Description",
            "value": description
        })

    return {
        "event_id": event_id,
        "event_data": data
    }


class TestEvidenceQuality(unittest.TestCase):

    def run_assessment(self, events):
        with tempfile.TemporaryDirectory() as directory:
            file = Path(directory) / "events.jsonl"

            file.write_text(
                "\n".join(json.dumps(e) for e in events),
                encoding="utf-8"
            )

            return assess(file)

    def test_associated_event(self):
        result = self.run_assessment([
            make_event("1", "GUID-A")
        ])

        self.assertEqual(result["associated_events"], 1)

    def test_system_level_events(self):
        result = self.run_assessment([
            make_event("4"),
            make_event("6"),
            make_event("255")
        ])

        self.assertEqual(
            result["system_level_unassociated_events"], 3
        )

        self.assertEqual(
            result["unresolved_process_events"], 0
        )

    def test_unresolved_process_event(self):
        result = self.run_assessment([
            make_event("1")
        ])

        self.assertEqual(
            result["unresolved_process_events"], 1
        )

    def test_adjusted_association(self):
        result = self.run_assessment([
            make_event("1", "GUID-A"),
            make_event("255")
        ])

        self.assertEqual(
            result["raw_association_percentage"], 50.0
        )

        self.assertEqual(
            result["adjusted_association_percentage"], 100.0
        )

    def test_monitoring_warning(self):
        result = self.run_assessment([
            make_event("255", description="Test error")
        ])

        self.assertTrue(result["monitoring_warning"])
        self.assertEqual(result["monitoring_error_count"], 1)

    def test_event_accounting(self):
        result = self.run_assessment([
            make_event("1", "GUID-A"),
            make_event("6"),
            make_event("3")
        ])

        self.assertTrue(result["event_accounting_valid"])

    def test_empty_input(self):
        result = self.run_assessment([])

        self.assertEqual(result["total_events"], 0)
        self.assertIsNone(
            result["adjusted_association_percentage"]
        )

    def test_ground_truth_not_assumed(self):
        result = self.run_assessment([
            make_event("1", "GUID-A")
        ])

        self.assertFalse(result["ground_truth_verified"])
        self.assertFalse(
            result["monitoring_completeness_verified"]
        )


if __name__ == "__main__":
    unittest.main()
