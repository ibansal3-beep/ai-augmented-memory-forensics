import copy
import unittest

from forensic_logs.context_assessment import (
    assess_context,
    parse_timestamp
)


class TestContextAssessment(unittest.TestCase):

    def setUp(self):

        self.source = "a" * 64
        self.guid = "{PROCESS-A}"
        self.parent = "{PARENT-A}"

        self.event = {
            "event_id": "1",
            "event_record_id": "100",
            "record_index": 1,
            "timestamp": "2025-01-01T10:00:00Z",
            "event_data": [
                {
                    "name": "ProcessGuid",
                    "value": self.guid
                },
                {
                    "name": "CommandLine",
                    "value": "wevtutil.exe cl Security"
                }
            ]
        }

        self.process = {
            "source_sha256": self.source,
            "process_guid": self.guid,
            "process_id": "1000",
            "image": r"C:\Windows\System32\wevtutil.exe",
            "command_line": "wevtutil.exe cl Security",
            "creation_observed": True,
            "creation_time": self.event["timestamp"],
            "parent_process_guid": self.parent,
            "parent_process_id": "500",
            "parent_image": "powershell.exe",
            "parent_observed": True,
            "events": [copy.deepcopy(self.event)]
        }

        self.finding = {
            "rule_id": "R5",
            "source_sha256": self.source,
            "process_guid": self.guid,
            "process_id": "1000",
            "image": self.process["image"],
            "record_index": 1,
            "event_record_id": "100",
            "timestamp": self.event["timestamp"],
            "supporting_event": copy.deepcopy(self.event)
        }

        self.findings = {
            "total_findings": 1,
            "processes_examined": 1,
            "findings": [self.finding]
        }

        self.processes = {
            "processes": [self.process]
        }

        self.quality = {
            "event_accounting_valid": True,
            "monitoring_warning": False,
            "monitoring_error_count": 0
        }

    def assess(self):

        return assess_context(
            self.findings,
            self.processes,
            self.quality
        )

    def test_valid_supporting_event(self):

        result = self.assess()

        self.assertEqual(
            result["verified_supporting_events"], 1
        )

        self.assertTrue(
            result["assessments"][0][
                "supporting_event_verified"
            ]
        )

    def test_original_finding_preserved(self):

        original = copy.deepcopy(self.finding)

        result = self.assess()

        self.assertEqual(
            result["assessments"][0]["original_finding"],
            original
        )

        self.assertEqual(self.finding, original)

        self.assertEqual(
            result["findings_suppressed"], 0
        )

    def test_log_clearing_target(self):

        item = self.assess()["assessments"][0]

        self.assertEqual(
            item["rule_details"]["target_log"],
            "Security"
        )

        self.assertTrue(
            item["rule_details"][
                "command_syntax_verified"
            ]
        )

    def test_no_automatic_malware_confirmation(self):

        result = self.assess()

        self.assertEqual(
            result["malware_confirmed_findings"], 0
        )

        self.assertFalse(
            result["assessments"][0]["malware_confirmed"]
        )

        self.assertFalse(
            result["ground_truth_verified"]
        )

    def test_modified_supporting_event_rejected(self):

        self.finding["supporting_event"][
            "timestamp"
        ] = "2025-01-02T10:00:00Z"

        item = self.assess()["assessments"][0]

        self.assertFalse(
            item["supporting_event_verified"]
        )

        self.assertEqual(
            item["classification"],
            "unresolved_evidence"
        )

    def test_missing_process_match(self):

        self.finding["process_guid"] = "{UNKNOWN}"

        item = self.assess()["assessments"][0]

        self.assertFalse(
            item["supporting_event_verified"]
        )

        self.assertEqual(
            item["review_priority"],
            "evidence_verification_required"
        )

    def test_source_isolation(self):

        self.finding["source_sha256"] = "b" * 64

        item = self.assess()["assessments"][0]

        self.assertFalse(
            item["supporting_event_verified"]
        )

    def test_duplicate_process_identity_rejected(self):

        self.processes["processes"].append(
            copy.deepcopy(self.process)
        )

        with self.assertRaises(ValueError):
            self.assess()

    def test_finding_count_mismatch(self):

        self.findings["total_findings"] = 2

        with self.assertRaises(ValueError):
            self.assess()

    def test_monitoring_warning_preserved(self):

        self.quality["monitoring_warning"] = True
        self.quality["monitoring_error_count"] = 5

        result = self.assess()

        self.assertEqual(
            result["monitoring_error_count"], 5
        )

        self.assertIn(
            "Source log contains monitoring errors",
            result["assessments"][0]["evidence_limitations"]
        )

    def test_process_tampering_priority(self):

        self.event["event_id"] = "25"

        self.event["event_data"].append({
            "name": "Type",
            "value": "Image is locked for access"
        })

        self.process["events"] = [
            copy.deepcopy(self.event)
        ]

        self.finding["rule_id"] = "R10"

        self.finding["supporting_event"] = (
            copy.deepcopy(self.event)
        )

        item = self.assess()["assessments"][0]

        self.assertTrue(
            item["supporting_event_verified"]
        )

        self.assertEqual(
            item["classification"],
            "process_tampering_indicator"
        )

        self.assertEqual(
            item["review_priority"],
            "elevated_review"
        )

        self.assertFalse(item["malware_confirmed"])

    def test_timestamp_validation(self):

        self.assertIsNotNone(
            parse_timestamp("2025-01-01T10:00:00Z")
        )

        self.assertIsNone(
            parse_timestamp("invalid")
        )

        self.assertIsNone(
            parse_timestamp("2025-01-01T10:00:00")
        )


if __name__ == "__main__":
    unittest.main()
