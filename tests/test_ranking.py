import json
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from cvss.ranking import (  # noqa: E402
    RankingError,
    analyze_ranking,
    apply_metric,
    get_metric_value,
    load_candidates,
    load_rule,
    parse_candidates,
)
from cvss.ranking_cli import main  # noqa: E402

SAMPLE_CANDIDATES = os.path.join(ROOT, "examples", "ranking", "candidates.json")
SAMPLE_RULE = os.path.join(ROOT, "examples", "ranking", "rule.json")

CVSS4_HIGH = (
    "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
)


class TestRankingSample(unittest.TestCase):
    def sample_report(self):
        return analyze_ranking(load_rule(SAMPLE_RULE), load_candidates(SAMPLE_CANDIDATES))

    def test_sets(self):
        report = self.sample_report()
        self.assertEqual(
            report.required,
            ["F-01", "F-02", "F-03", "F-04", "F-05", "F-06", "F-07", "F-08"],
        )
        self.assertEqual(report.possible, ["F-09", "F-10", "F-11", "F-14"])
        self.assertEqual(report.excluded, ["F-12", "F-13"])
        self.assertEqual(report.membership["F-14"], "possible")

    def test_first_out_and_transitions(self):
        options = {option["id"]: option for option in self.sample_report().options}

        self.assertIsNone(options["F-01"]["first_out"])

        self.assertEqual(options["F-09"]["first_out"]["code"], "S01")
        self.assertEqual(options["F-09"]["first_out"]["rank"], 11)
        self.assertEqual(options["F-09"]["first_drop"]["code"], "S01")
        self.assertEqual(options["F-09"]["first_drop"]["previous"]["code"], "S00")

        self.assertEqual(options["F-10"]["first_out"]["code"], "S01")
        self.assertEqual(options["F-10"]["first_out"]["rank"], 12)

        self.assertEqual(options["F-11"]["first_out"]["code"], "S00")
        self.assertEqual(options["F-11"]["first_entry"]["code"], "S01")
        self.assertIsNone(options["F-11"]["first_drop"])

        self.assertEqual(options["F-14"]["first_out"]["code"], "S00")
        self.assertEqual(options["F-14"]["first_entry"]["code"], "S01")
        self.assertEqual(options["F-14"]["first_entry"]["rank"], 10)

        self.assertEqual(options["F-12"]["first_out"]["code"], "S00")
        self.assertIsNone(options["F-12"]["first_entry"])

    def test_alternative_value_changes_score_and_rank(self):
        report = self.sample_report()
        options = {option["id"]: option for option in report.options}
        f06 = options["F-06"]
        self.assertEqual(f06["scores"]["S00"], 8.6)
        self.assertEqual(f06["scores"]["S01"], 7.5)
        self.assertEqual(f06["ranks"]["S00"], 6)
        self.assertEqual(f06["ranks"]["S01"], 8)

    def test_tie_at_cutoff_uses_manual_priority(self):
        report = self.sample_report()
        options = {option["id"]: option for option in report.options}
        self.assertEqual(options["F-08"]["scores"]["S01"], 7.3)
        self.assertEqual(options["F-09"]["scores"]["S01"], 7.3)
        self.assertEqual(options["F-14"]["scores"]["S01"], 7.3)
        self.assertEqual(options["F-08"]["ranks"]["S01"], 9)
        self.assertEqual(options["F-14"]["ranks"]["S01"], 10)
        self.assertEqual(options["F-09"]["ranks"]["S01"], 11)

    def test_json_audit_record(self):
        payload = self.sample_report().as_dict()
        json.dumps(payload)
        self.assertEqual(payload["sets"]["required"], self.sample_report().required)
        self.assertEqual(payload["condition_count"], 2)
        self.assertEqual(payload["conditions"][1]["ranking"][9]["id"], "F-14")
        self.assertEqual(payload["rule"]["top_n"], 10)

    def test_cli_writes_json_report(self):
        with tempfile.TemporaryDirectory() as directory:
            output = os.path.join(directory, "report.json")
            code = main(
                [
                    "--candidates",
                    SAMPLE_CANDIDATES,
                    "--rule",
                    SAMPLE_RULE,
                    "--format",
                    "json",
                    "--output",
                    output,
                ]
            )
            self.assertEqual(code, 0)
            with open(output, "r", encoding="utf-8") as handle:
                payload = json.load(handle)
            self.assertEqual(payload["sets"]["excluded"], ["F-12", "F-13"])
            self.assertEqual(payload["sources"]["rule"], SAMPLE_RULE)


class TestRankingRules(unittest.TestCase):
    def test_manual_priority_is_only_a_tie_break(self):
        candidates = [
            {"id": "HIGH", "vector": CVSS4_HIGH},
            {"id": "LOW", "vector": CVSS4_HIGH.replace("PR:N", "PR:H")},
        ]
        rule = {
            "scorer": "CVSS4",
            "top_n": 1,
            "manual_priority": ["LOW", "HIGH"],
        }
        report = analyze_ranking(rule, candidates)
        self.assertEqual(report.required, ["HIGH"])
        self.assertEqual(report.excluded, ["LOW"])

        tie_candidates = [
            {"id": "A", "vector": CVSS4_HIGH},
            {"id": "B", "vector": CVSS4_HIGH},
        ]
        tie_rule = {"scorer": "CVSS4", "top_n": 1, "manual_priority": ["B", "A"]}
        tie_report = analyze_ranking(tie_rule, tie_candidates)
        self.assertEqual(tie_report.required, ["B"])
        self.assertEqual(tie_report.excluded, ["A"])

    def test_unlisted_tie_falls_back_to_id(self):
        candidates = [
            {"id": "B", "vector": CVSS4_HIGH},
            {"id": "A", "vector": CVSS4_HIGH},
        ]
        report = analyze_ranking({"scorer": "CVSS4", "top_n": 1}, candidates)
        self.assertEqual(report.required, ["A"])

    def test_apply_metric(self):
        changed = apply_metric(CVSS4_HIGH, "AC", "H", "CVSS4")
        self.assertEqual(get_metric_value(changed, "AC"), "H")
        with self.assertRaises(RankingError):
            apply_metric(CVSS4_HIGH, "AC", "X", "CVSS4")
        with self.assertRaises(RankingError):
            apply_metric(CVSS4_HIGH, "NOPE", "H", "CVSS4")

    def test_cvss3_scorer(self):
        candidates = [
            {
                "id": "S3",
                "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            }
        ]
        rule = {
            "scorer": "CVSS3",
            "top_n": 1,
            "disputed_metrics": [{"metric": "AC", "allowed_values": ["L", "H"]}],
        }
        report = analyze_ranking(rule, candidates)
        self.assertEqual(len(report.conditions), 2)
        self.assertEqual(report.required, ["S3"])

    def test_invalid_rules_fail(self):
        candidate_data = [{"id": "A", "vector": CVSS4_HIGH}]

        with self.assertRaises(RankingError):
            analyze_ranking(
                {
                    "scorer": "CVSS4",
                    "disputed_metrics": [
                        {"metric": "NOPE", "allowed_values": ["L", "H"]}
                    ],
                },
                candidate_data,
            )

        with self.assertRaises(RankingError):
            analyze_ranking(
                {
                    "scorer": "CVSS4",
                    "disputed_metrics": [{"metric": "AC", "allowed_values": ["L", "Z"]}],
                },
                candidate_data,
            )

        with self.assertRaises(RankingError):
            analyze_ranking(
                {
                    "scorer": "CVSS4",
                    "disputed_metrics": [
                        {
                            "metric": "AC",
                            "allowed_values": ["L", "H"],
                            "applies_to": ["UNKNOWN"],
                        }
                    ],
                },
                candidate_data,
            )

        with self.assertRaises(RankingError):
            parse_candidates(
                [{"id": "A", "vector": CVSS4_HIGH}, {"id": "A", "vector": CVSS4_HIGH}]
            )

        with self.assertRaises(RankingError):
            analyze_ranking(
                {
                    "scorer": "CVSS4",
                    "max_scenarios": 2,
                    "disputed_metrics": [
                        {"metric": "AC", "allowed_values": ["L", "H"]},
                        {"metric": "PR", "allowed_values": ["N", "L", "H"]},
                    ],
                },
                candidate_data,
            )

    def test_baseline_must_be_first_allowed_value(self):
        candidates = [{"id": "A", "vector": CVSS4_HIGH.replace("AC:L", "AC:H")}]
        rule = {
            "scorer": "CVSS4",
            "disputed_metrics": [{"metric": "AC", "allowed_values": ["L", "H"]}],
        }
        with self.assertRaises(RankingError):
            analyze_ranking(rule, candidates)

    def test_overlapping_disputed_dimensions_fail(self):
        rule = {
            "scorer": "CVSS4",
            "disputed_metrics": [
                {"metric": "AC", "allowed_values": ["L", "H"], "applies_to": ["A"]},
                {"metric": "AC", "allowed_values": ["L", "H"], "applies_to": ["A"]},
            ],
        }
        with self.assertRaises(RankingError):
            analyze_ranking(rule, [{"id": "A", "vector": CVSS4_HIGH}])


if __name__ == "__main__":
    unittest.main()
