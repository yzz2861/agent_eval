import sys
import unittest
from os import path

sys.path.insert(0, path.dirname(path.dirname(path.abspath(__file__))))

from cvss import CVSS2, CVSS3, CVSS4, evaluate_missing
from cvss.exceptions import CVSS3MalformedError


class TestOfflineEvaluation(unittest.TestCase):
    def test_complete_vector_uses_regular_validation(self):
        vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"
        result = evaluate_missing(vector, version="3.1")

        self.assertFalse(result.empty)
        self.assertEqual([], result.missing_metrics)
        self.assertEqual(1, result.combination_count)
        self.assertEqual(CVSS3(vector).scores(), result.minimum.scores)
        self.assertEqual(result.minimum.scores, result.maximum.scores)
        self.assertEqual(result.minimum.vector, result.maximum.vector)

    def test_complete_vector_keeps_old_malformed_error(self):
        vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:X"
        with self.assertRaises(CVSS3MalformedError):
            evaluate_missing(vector, version="3.1")

    def test_v3_missing_metrics_are_not_assumed_lowest(self):
        vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U"
        result = evaluate_missing(
            vector,
            allowed={"C": ["N", "H"], "I": ["N", "H"], "A": ["N", "H"]},
            version="3.1",
        )

        self.assertEqual(["C", "I", "A"], result.missing_metrics)
        self.assertEqual((0.0, 9.8), (result.min_score, result.max_score))
        self.assertIn("/C:N/I:N/A:N", result.min_vector)
        self.assertIn("/C:H/I:H/A:H", result.max_vector)

        self.assertEqual(result.min_score, CVSS3(result.min_vector).scores()[0])
        self.assertEqual(result.max_score, CVSS3(result.max_vector).scores()[0])

    def test_empty_allowed_combinations_are_reported(self):
        vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N"
        result = evaluate_missing(vector, allowed=[], version="3.1")

        self.assertTrue(result.empty)
        self.assertFalse(result.ok)
        self.assertEqual(0, result.combination_count)
        self.assertIsNone(result.minimum)
        self.assertIsNone(result.maximum)
        self.assertIsNone(result.min_score)
        self.assertIsNone(result.max_score)
        self.assertTrue(result.reason)

    def test_conflicting_allowed_values_are_empty(self):
        vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N"
        result = evaluate_missing(vector, allowed={"C": ["H"]}, version="3.1")

        self.assertTrue(result.empty)
        self.assertEqual(0, result.combination_count)

    def test_explicit_combination_list(self):
        vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H"
        result = evaluate_missing(
            vector, allowed=[{"A": "N"}, {"A": "H"}], version="3.1"
        )

        self.assertEqual(2, result.combination_count)
        self.assertEqual((9.1, 9.8), (result.min_score, result.max_score))
        self.assertIn("/A:N", result.min_vector)
        self.assertIn("/A:H", result.max_vector)

    def test_v2_bounds(self):
        vector = "AV:N/AC:L/Au:N/C:P/I:P"
        result = evaluate_missing(vector, allowed={"A": ["N", "C"]}, version=2)

        self.assertEqual(["A"], result.missing_metrics)
        self.assertEqual((6.4, 9.0), (result.min_score, result.max_score))
        self.assertEqual(result.min_score, CVSS2(result.min_vector).scores()[0])
        self.assertEqual(result.max_score, CVSS2(result.max_vector).scores()[0])

    def test_v4_bounds(self):
        vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N"
        result = evaluate_missing(vector, allowed={"SA": ["N", "H"]}, version="4.0")

        self.assertEqual(["SA"], result.missing_metrics)
        self.assertEqual((9.3, 9.9), (result.min_score, result.max_score))
        self.assertEqual(result.min_score, CVSS4(result.min_vector).scores()[0])
        self.assertEqual(result.max_score, CVSS4(result.max_vector).scores()[0])

    def test_result_is_attribute_and_mapping_accessible(self):
        vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H"
        result = evaluate_missing(vector, allowed={"A": ["N", "H"]}, version="3.1")

        self.assertEqual(result.min_score, result["min_score"])
        self.assertEqual(result.maximum.vector, result["max_vector"])
        self.assertIsInstance(result.as_dict(), dict)


if __name__ == "__main__":
    unittest.main()
