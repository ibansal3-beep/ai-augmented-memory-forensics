import copy
import unittest

from hybrid_forensics.rules_baseline import (
    evaluate_process
)


class TestHybridRulesBaseline(unittest.TestCase):

    def setUp(self):

        self.process = {
            "memory_pid": 3508,
            "memory_image": "searchhost.exe",
            "memory_creation_time": "2025-02-07T16:27:40Z",
            "identity_status": "unique_identity_candidate",
            "event_association_eligible": True,
            "malfind_regions": [],
            "additional_rwx_regions": [],
            "event_references": []
        }

    def test_malfind_indicator(self):

        self.process["malfind_regions"] = [
            {"PID": 3508}
        ]

        result = evaluate_process(self.process)

        self.assertTrue(result["rule_flag"])
        self.assertIn("M1", result["triggered_rules"])

    def test_additional_rwx_indicator(self):

        self.process["additional_rwx_regions"] = [
            {"PID": 3508}
        ]

        result = evaluate_process(self.process)

        self.assertIn("M2", result["triggered_rules"])

    def test_remote_thread_indicator(self):

        self.process["event_references"] = [
            {"event_id": 8}
        ]

        result = evaluate_process(self.process)

        self.assertIn("L1", result["triggered_rules"])

    def test_process_tampering_indicator(self):

        self.process["event_references"] = [
            {"event_id": 25}
        ]

        result = evaluate_process(self.process)

        self.assertIn("L2", result["triggered_rules"])

    def test_no_selected_indicator(self):

        result = evaluate_process(self.process)

        self.assertFalse(result["rule_flag"])

        self.assertEqual(
            result["review_status"],
            "no_selected_indicator_observed"
        )

    def test_missing_log_context(self):

        self.process["event_association_eligible"] = False

        result = evaluate_process(self.process)

        self.assertEqual(
            result["review_status"],
            "insufficient_cross_source_evidence"
        )

    def test_memory_only_indicator_preserved(self):

        self.process["event_association_eligible"] = False

        self.process["malfind_regions"] = [
            {"PID": 3508}
        ]

        result = evaluate_process(self.process)

        self.assertTrue(result["rule_flag"])

    def test_ineligible_log_event_not_used(self):

        self.process["event_association_eligible"] = False

        self.process["event_references"] = [
            {"event_id": 25}
        ]

        result = evaluate_process(self.process)

        self.assertNotIn(
            "L2", result["triggered_rules"]
        )

    def test_multiple_rules(self):

        self.process["malfind_regions"] = [
            {"PID": 3508}
        ]

        self.process["additional_rwx_regions"] = [
            {"PID": 3508}
        ]

        result = evaluate_process(self.process)

        self.assertEqual(
            result["rule_trigger_count"], 2
        )

    def test_evidence_count(self):

        self.process["malfind_regions"] = [
            {"region": 1},
            {"region": 2}
        ]

        result = evaluate_process(self.process)

        self.assertEqual(
            result["findings"][0]["evidence_count"],
            2
        )

    def test_no_malware_confirmation(self):

        result = evaluate_process(self.process)

        self.assertFalse(result["malware_confirmed"])
        self.assertIsNone(result["ground_truth_label"])

    def test_original_evidence_unchanged(self):

        before = copy.deepcopy(self.process)

        evaluate_process(self.process)

        self.assertEqual(self.process, before)


if __name__ == "__main__":
    unittest.main()
