import json
import unittest

from run import ROOT, record


class ShippingExample(unittest.TestCase):
    def test_receipt_replays(self):
        self.assertEqual(record(), json.loads((ROOT / "observations.json").read_bytes()))

    def test_author_examples_pass_on_proposal(self):
        tests = record()["author_tests_on_proposal"]
        self.assertEqual(len(tests), 3)
        for row in tests:
            self.assertEqual(row["observed"], row["expected"])

    def test_original_policy_and_independent_boundary(self):
        rows = record()["scenarios"]
        self.assertEqual([(r["basket"], r["coupon"], r["expected"]) for r in rows[:3]],
                         [(1100, 99, 0), (1100, 100, 0), (1100, 101, 60)])
        self.assertEqual([r["observed"]["before"] for r in rows], [60, 60, 60, 60, 60])
        failures = [(r["basket"], r["coupon"]) for r in rows
                    if r["observed"]["bug"] != r["expected"]]
        self.assertEqual(failures, [(1100, 101)])
        for row in rows:
            self.assertEqual(row["observed"]["fixed"], row["expected"])


if __name__ == "__main__":
    unittest.main()
