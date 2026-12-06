import unittest
from itertools import product

from hybrid_forensics.hybrid_priority import (
    assign_priority
)


class TestHybridPriority(unittest.TestCase):

    def test_dual_signal(self):

        self.assertEqual(
            assign_priority(True, True, True)[0],
            "P1"
        )

    def test_dual_signal_without_logs(self):

        self.assertEqual(
            assign_priority(True, True, False)[0],
            "P1"
        )

    def test_rule_only(self):

        self.assertEqual(
            assign_priority(True, False, True)[0],
            "P2"
        )

    def test_rule_only_without_logs(self):

        self.assertEqual(
            assign_priority(True, False, False)[0],
            "P2"
        )

    def test_ml_only(self):

        self.assertEqual(
            assign_priority(False, True, True)[0],
            "P3"
        )

    def test_ml_only_without_logs(self):

        self.assertEqual(
            assign_priority(False, True, False)[0],
            "P3"
        )

    def test_insufficient_evidence(self):

        self.assertEqual(
            assign_priority(False, False, False)[0],
            "P4"
        )

    def test_routine_review(self):

        self.assertEqual(
            assign_priority(False, False, True)[0],
            "P5"
        )

    def test_no_rule_suppression(self):

        for ml, eligible in product(
            [False, True], repeat=2
        ):

            tier, _ = assign_priority(
                True, ml, eligible
            )

            self.assertIn(tier, ["P1", "P2"])

    def test_no_ml_suppression(self):

        for rule, eligible in product(
            [False, True], repeat=2
        ):

            tier, _ = assign_priority(
                rule, True, eligible
            )

            self.assertIn(tier, ["P1", "P3"])

    def test_union_policy(self):

        for rule, ml, eligible in product(
            [False, True], repeat=3
        ):

            tier, _ = assign_priority(
                rule, ml, eligible
            )

            self.assertEqual(
                tier in ["P1", "P2", "P3"],
                rule or ml
            )

    def test_deterministic_assignment(self):

        for args in product(
            [False, True], repeat=3
        ):

            self.assertEqual(
                assign_priority(*args),
                assign_priority(*args)
            )


if __name__ == "__main__":
    unittest.main()
