import sys
import unittest
from os import path

sys.path.insert(0, path.dirname(path.dirname(path.abspath(__file__))))

from cvss import (
    CVSS3,
    Control,
    cvss_score_function,
    exhaustive_marginal_contributions,
    enumerate_permutation_distribution,
    marginal_contributions,
)


VECTOR = (
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/"
    "E:H/RL:U/RC:C/CR:H/IR:H/AR:H/"
    "MAV:N/MAC:L/MPR:N/MUI:N/MS:U/MC:H/MI:H/MA:H"
)
FIELDS = VECTOR.split("/")[1:]
INITIAL_METRICS = dict(field.split(":") for field in FIELDS)


class TestContributions(unittest.TestCase):
    def test_memoization_matches_brute_force_oracle(self):
        controls = (
            Control("network", "blue", {"MAV": "L"}),
            Control("confidentiality", "red", {"MC": "N"}),
            Control("integrity", "green", {"MI": "N"}),
        )
        distribution = enumerate_permutation_distribution(controls)
        score = cvss_score_function(CVSS3, score_index=2, prefix="CVSS:3.1/")

        oracle = exhaustive_marginal_contributions(
            INITIAL_METRICS, controls, distribution, score
        )
        optimized = marginal_contributions(
            INITIAL_METRICS, controls, distribution, score, use_memoization=True
        )

        self.assertEqual(oracle.control_contributions, optimized.control_contributions)
        self.assertEqual(oracle.team_contributions, optimized.team_contributions)
        self.assertEqual(oracle.sequence_results, optimized.sequence_results)
        team_sum = sum(optimized.team_contributions.values())
        self.assertAlmostEqual(team_sum, optimized.total_contribution)
        self.assertAlmostEqual(
            optimized.initial_score - optimized.final_score, optimized.total_contribution
        )

    def test_memoization_reuses_identical_metric_states(self):
        controls = (
            Control("first", "red", {"MC": "N"}),
            Control("second", "green", {"MI": "N"}),
        )
        raw_score = cvss_score_function(CVSS3, score_index=2, prefix="CVSS:3.1/")
        calls = []

        def counted_score(metrics):
            calls.append(tuple(sorted(metrics.items())))
            return raw_score(metrics)

        marginal_contributions(
            INITIAL_METRICS,
            controls,
            enumerate_permutation_distribution(controls),
            counted_score,
        )

        self.assertEqual(4, len(calls))
        self.assertEqual(len(calls), len(set(calls)))

    def test_individually_ineffective_controls_are_jointly_effective(self):
        controls = (
            Control("reduce-confidentiality", "red", {"MC": "L"}),
            Control("remove-integrity", "green", {"MI": "N"}),
        )
        analysis = marginal_contributions(
            INITIAL_METRICS,
            controls,
            enumerate_permutation_distribution(controls),
            cvss_score_function(CVSS3, score_index=2, prefix="CVSS:3.1/"),
        )

        self.assertEqual(9.8, analysis.initial_score)
        self.assertEqual(9.7, analysis.final_score)
        self.assertAlmostEqual(0.1, analysis.total_contribution)
        for result in analysis.sequence_results:
            self.assertAlmostEqual(0.0, result.applications[0].marginal_contribution)
            self.assertAlmostEqual(0.1, result.applications[1].marginal_contribution)
        self.assertAlmostEqual(0.05, analysis.control_contributions["reduce-confidentiality"])
        self.assertAlmostEqual(0.05, analysis.control_contributions["remove-integrity"])
        self.assertAlmostEqual(0.05, analysis.team_contributions["red"])
        self.assertAlmostEqual(0.05, analysis.team_contributions["green"])

    def test_prerequisites_mutual_exclusion_and_inapplicable_sequences_are_retained(self):
        controls = (
            Control("baseline", "blue", {"MAC": "H"}),
            Control(
                "dependent",
                "red",
                {"MC": "N"},
                prerequisites=("baseline",),
                exclusive_with=("blocker",),
            ),
            Control("blocker", "green", {"MI": "N"}),
        )
        distribution = [
            (("dependent", "baseline", "blocker"), 2.0),
            (("baseline", "blocker", "dependent"), 3.0),
            (("baseline", "dependent", "blocker"), 5.0),
        ]
        analysis = marginal_contributions(
            INITIAL_METRICS,
            controls,
            distribution,
            cvss_score_function(CVSS3, score_index=2, prefix="CVSS:3.1/"),
        )

        self.assertEqual(3, len(analysis.sequence_results))
        first, second, third = analysis.sequence_results
        self.assertFalse(first.applications[0].applied)
        self.assertTrue(first.applications[0].reason.startswith("missing prerequisites:"))
        self.assertFalse(second.applications[2].applied)
        self.assertTrue(
            second.applications[2].reason.startswith("exclusive controls already applied:")
        )
        self.assertTrue(third.applications[1].applied)
        self.assertEqual(
            (0.2, 0.3, 0.5), tuple(result.weight for result in analysis.sequence_results)
        )
        self.assertAlmostEqual(
            sum(analysis.team_contributions.values()), analysis.total_contribution
        )

    def test_mutual_exclusion_is_symmetric_even_when_declared_once(self):
        controls = (
            Control("first", "red", {"MC": "N"}, exclusive_with=("second",)),
            Control("second", "green", {"MI": "N"}),
        )
        analysis = marginal_contributions(
            INITIAL_METRICS,
            controls,
            [(("first", "second"), 1.0), (("second", "first"), 1.0)],
            cvss_score_function(CVSS3, score_index=2, prefix="CVSS:3.1/"),
        )

        self.assertFalse(analysis.sequence_results[0].applications[1].applied)
        self.assertFalse(analysis.sequence_results[1].applications[1].applied)

    def test_negative_contributions_are_preserved(self):
        low_state = dict(INITIAL_METRICS)
        low_state.update({"MC": "N", "MI": "N"})
        controls = (Control("restore-confidentiality", "red", {"MC": "H"}),)
        analysis = marginal_contributions(
            low_state,
            controls,
            [(("restore-confidentiality",), 1.0)],
            cvss_score_function(CVSS3, score_index=2, prefix="CVSS:3.1/"),
        )

        self.assertEqual(-0.5, analysis.control_contributions["restore-confidentiality"])
        self.assertEqual(-0.5, analysis.team_contributions["red"])
        self.assertEqual(-0.5, analysis.total_contribution)

    def test_invalid_metric_value_is_reported_without_dropping_sequence(self):
        controls = (Control("bad", "red", {"MC": "INVALID"}),)
        analysis = marginal_contributions(
            INITIAL_METRICS,
            controls,
            [(("bad",), 1.0)],
            cvss_score_function(CVSS3, score_index=2, prefix="CVSS:3.1/"),
        )

        self.assertEqual(1, len(analysis.sequence_results))
        self.assertFalse(analysis.sequence_results[0].applications[0].applied)
        self.assertTrue(
            analysis.sequence_results[0].applications[0].reason.startswith(
                "score function rejected control:"
            )
        )
        self.assertEqual(0.0, analysis.total_contribution)

    def test_teams_aggregate_multiple_controls(self):
        controls = (
            Control("one", "red", {"MC": "N"}),
            Control("two", "red", {"MI": "N"}),
            Control("three", "green", {"MA": "N"}),
        )
        analysis = marginal_contributions(
            INITIAL_METRICS,
            controls,
            [(("one", "two", "three"), 1.0)],
            cvss_score_function(CVSS3, score_index=2, prefix="CVSS:3.1/"),
        )

        self.assertAlmostEqual(
            analysis.team_contributions["red"],
            analysis.control_contributions["one"]
            + analysis.control_contributions["two"],
        )
        self.assertAlmostEqual(
            analysis.team_contributions["green"], analysis.control_contributions["three"]
        )
        self.assertAlmostEqual(
            sum(analysis.team_contributions.values()), analysis.total_contribution
        )


if __name__ == "__main__":
    unittest.main()
