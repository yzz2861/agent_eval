import io
import json
import os
import sys
import unittest
from contextlib import redirect_stdout

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import handoff_audit
from handoff_audit import (
    MacroSource,
    STATUS_MACRO_PARTICIPATES,
    STATUS_OTHER_CHECKS_SATISFIED,
    STATUS_UNDECIDABLE,
)

SAMPLES_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "handoff_audit_samples",
)
TARGET_MACRO = "LEGACY_AUTH_OK"
HANDOFF_FUNCS = ("handoff",)


def _load_source(name):
    with open(os.path.join(SAMPLES_DIR, name), "r", encoding="utf-8") as handle:
        return MacroSource.from_json(handle.read())


def _audit_sample(filename, source):
    return handoff_audit.audit_file(
        os.path.join(SAMPLES_DIR, filename), source, TARGET_MACRO, HANDOFF_FUNCS,
    )


def _exit_for(report, function, kind="return"):
    matches = [
        e for e in report.exits
        if e.function == function and e.kind == kind and e.guards
    ]
    assert len(matches) == 1, (function, report.exits)
    return matches[0]


class TestExitClassification(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = _audit_sample("sample_generated.c", _load_source("macro_source_a.json"))

    def test_macro_participates(self):
        exit_proof = _exit_for(self.report, "exit_by_legacy_auth")
        self.assertEqual(exit_proof.status, STATUS_MACRO_PARTICIPATES)
        self.assertTrue(exit_proof.reachable)
        self.assertIn(TARGET_MACRO, exit_proof.macro_names)
        self.assertEqual(
            exit_proof.attribution, ["config/limits_a.h:9", "config/team_a.h:14"],
        )

    def test_other_checks_satisfied(self):
        exit_proof = _exit_for(self.report, "exit_by_config")
        self.assertEqual(exit_proof.status, STATUS_OTHER_CHECKS_SATISFIED)
        self.assertTrue(exit_proof.reachable)
        self.assertNotIn(TARGET_MACRO, exit_proof.macro_names)
        self.assertEqual(exit_proof.attribution, ["config/limits_a.h:9"])

    def test_undecidable(self):
        exit_proof = _exit_for(self.report, "exit_by_runtime_check")
        self.assertEqual(exit_proof.status, STATUS_UNDECIDABLE)
        self.assertIsNone(exit_proof.reachable)
        self.assertEqual(exit_proof.macro_names, [])

    def test_summary_counts(self):
        counts = self.report.summary()["counts"]
        self.assertEqual(counts[STATUS_MACRO_PARTICIPATES], 1)
        self.assertEqual(counts[STATUS_UNDECIDABLE], 1)
        self.assertGreaterEqual(counts[STATUS_OTHER_CHECKS_SATISFIED], 1)

    def test_safe_exits_exclude_macro_and_undecidable(self):
        safe = self.report.safe_exits()
        self.assertTrue(safe)
        for exit_proof in safe:
            self.assertEqual(exit_proof.status, STATUS_OTHER_CHECKS_SATISFIED)
            self.assertNotIn(TARGET_MACRO, exit_proof.macro_names)


class TestProvenanceIsolation(unittest.TestCase):
    """Two samples with identical expansion results but different sources.

    sample_origin_a.c and sample_origin_b.c are byte-identical and both
    sources expand LEGACY_AUTH_OK to 1; only the origins differ.  Auditing
    both in one process must attribute each proof to its own source.
    """

    @classmethod
    def setUpClass(cls):
        cls.report_a = _audit_sample("sample_origin_a.c", _load_source("macro_source_a.json"))
        cls.report_b = _audit_sample("sample_origin_b.c", _load_source("macro_source_b.json"))
        cls.report_a_again = _audit_sample("sample_origin_a.c", _load_source("macro_source_a.json"))

    def test_samples_are_identical(self):
        with open(os.path.join(SAMPLES_DIR, "sample_origin_a.c"), "rb") as handle:
            text_a = handle.read()
        with open(os.path.join(SAMPLES_DIR, "sample_origin_b.c"), "rb") as handle:
            text_b = handle.read()
        self.assertEqual(text_a, text_b)

    def test_same_expansion_same_classification(self):
        exit_a = _exit_for(self.report_a, "route")
        exit_b = _exit_for(self.report_b, "route")
        self.assertEqual(exit_a.status, STATUS_MACRO_PARTICIPATES)
        self.assertEqual(exit_b.status, STATUS_MACRO_PARTICIPATES)
        self.assertEqual(exit_a.reachable, exit_b.reachable)
        self.assertEqual(
            [g.result for g in exit_a.guards], [g.result for g in exit_b.guards],
        )

    def test_attribution_follows_own_source(self):
        exit_a = _exit_for(self.report_a, "route")
        exit_b = _exit_for(self.report_b, "route")
        self.assertEqual(exit_a.attribution, ["config/team_a.h:14"])
        self.assertEqual(exit_b.attribution, ["cli:-DLEGACY_AUTH_OK=1"])
        self.assertNotIn("cli:-DLEGACY_AUTH_OK=1", exit_a.attribution)
        self.assertNotIn("config/team_a.h:14", exit_b.attribution)

    def test_no_cross_run_contamination(self):
        exit_a = _exit_for(self.report_a_again, "route")
        self.assertEqual(exit_a.attribution, ["config/team_a.h:14"])

    def test_guard_level_provenance(self):
        exit_b = _exit_for(self.report_b, "route")
        refs = [m for guard in exit_b.guards for m in guard.macros]
        self.assertEqual(len(refs), 1)
        self.assertEqual(refs[0].name, TARGET_MACRO)
        self.assertEqual(refs[0].replacement, "1")
        self.assertEqual(refs[0].origin, "cli:-DLEGACY_AUTH_OK=1")


class TestLimitedSource(unittest.TestCase):
    def test_unknown_macro_is_undecidable(self):
        source = MacroSource.from_mapping({})
        report = handoff_audit.audit_text(
            "int f(int ctx) { if (LEGACY_AUTH_OK) { return 0; } return 1; }",
            source, TARGET_MACRO, HANDOFF_FUNCS,
        )
        guarded = [e for e in report.exits if e.guards][0]
        self.assertEqual(guarded.status, STATUS_MACRO_PARTICIPATES)
        self.assertIsNone(guarded.reachable)

    def test_unparseable_replacement_is_undecidable_but_attributed(self):
        source = MacroSource.from_mapping({
            "LEGACY_AUTH_OK": {
                "replacement": "do { } while (0)",
                "origin": "header:odd.h:3",
            },
        })
        report = handoff_audit.audit_text(
            "int f(int ctx) { if (LEGACY_AUTH_OK) { return 0; } return 1; }",
            source, TARGET_MACRO, HANDOFF_FUNCS,
        )
        guarded = [e for e in report.exits if e.guards][0]
        self.assertEqual(guarded.status, STATUS_MACRO_PARTICIPATES)
        self.assertIsNone(guarded.reachable)
        self.assertEqual(guarded.attribution, ["header:odd.h:3"])

    def test_handoff_call_exit_kind(self):
        source = MacroSource.from_mapping({
            "LEGACY_AUTH_OK": {"replacement": "0", "origin": "cli:-D"},
        })
        report = handoff_audit.audit_text(
            "int handoff(int ctx);\n"
            "void f(int ctx) { if (LEGACY_AUTH_OK) { handoff(ctx); } }",
            source, TARGET_MACRO, HANDOFF_FUNCS,
        )
        self.assertEqual(len(report.exits), 1)
        exit_proof = report.exits[0]
        self.assertEqual(exit_proof.kind, "handoff")
        self.assertEqual(exit_proof.status, STATUS_MACRO_PARTICIPATES)
        self.assertFalse(exit_proof.reachable)


class TestCli(unittest.TestCase):
    def test_json_output(self):
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            rc = handoff_audit.main([
                "--target-macro", TARGET_MACRO,
                "--macro-source", os.path.join(SAMPLES_DIR, "macro_source_a.json"),
                "--handoff-func", "handoff",
                "--format", "json",
                os.path.join(SAMPLES_DIR, "sample_generated.c"),
            ])
        self.assertEqual(rc, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["summary"]["target_macro"], TARGET_MACRO)
        self.assertEqual(payload["summary"]["counts"][STATUS_UNDECIDABLE], 1)
        statuses = {e["status"] for e in payload["exits"]}
        self.assertIn(STATUS_MACRO_PARTICIPATES, statuses)
        self.assertIn(STATUS_OTHER_CHECKS_SATISFIED, statuses)


if __name__ == "__main__":
    unittest.main()

