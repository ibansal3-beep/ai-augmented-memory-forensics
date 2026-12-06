import copy
import unittest

from forensic_correlation.integrated_report import (
    validate_report,
    percentage
)


class TestIntegratedReport(unittest.TestCase):

    def setUp(self):

        self.report = {
            "processes": [],
            "memory_processes": 0,
            "eligible_processes": 0,
            "associated_event_count": 0,
            "memory_indicator_regions": 0,
            "priority_processes": 0,
            "priority_processes_associated": 0,
            "priority_associated_events": 0,
            "priority_associated_memory_regions": 0,
            "source_integrity_verified": True,
            "same_execution_verified": False,
            "independent_ground_truth_verified": False,
            "monitoring_completeness_verified": False,
            "malware_confirmed": False
        }

    def test_valid_accounting(self):

        result = validate_report(self.report)

        self.assertEqual(
            result["memory_processes"], 0
        )

    def test_invalid_accounting_rejected(self):

        report = copy.deepcopy(self.report)

        report["associated_event_count"] = 10

        with self.assertRaises(ValueError):
            validate_report(report)

    def test_unsupported_confirmation_rejected(self):

        report = copy.deepcopy(self.report)

        report["malware_confirmed"] = True

        with self.assertRaises(ValueError):
            validate_report(report)

    def test_zero_denominator(self):

        self.assertIsNone(percentage(0, 0))

    def test_coverage_calculation(self):

        self.assertEqual(
            percentage(20, 24), 83.3333
        )


if __name__ == "__main__":
    unittest.main()
