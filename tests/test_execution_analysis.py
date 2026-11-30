import base64
import json
import os
import struct
import unittest

import LnkParse3
from LnkParse3.execution_analysis import ExecutionAnalysis
from LnkParse3.execution_analysis import ExecutionEvidenceRegistry
from LnkParse3.execution_analysis import VERDICT_NO_OBSERVED_EVENTS
from LnkParse3.execution_analysis import VERDICT_OBSERVED_EVENTS


SAMPLE = os.path.join(os.path.dirname(__file__), "samples", "padded_cli_arguments")

SW_SHOWMINNOACTIVE = 7
HOTKEY_CONTROL_K = 0x024B  # low byte 'K', high byte CONTROL


def load_lnk(show_command=None, hotkey=None):
    with open(SAMPLE, "rb") as fp:
        indata = bytearray(base64.b64decode(fp.read()))
    if show_command is not None:
        struct.pack_into("<i", indata, 60, show_command)
    if hotkey is not None:
        struct.pack_into("<H", indata, 64, hotkey)
    return LnkParse3.lnk_file(indata=bytes(indata))


class TestExecutionAnalysis(unittest.TestCase):
    def setUp(self):
        self.maxDiff = None
        # A shortcut that *declares* a hidden window and a launch hotkey:
        # exactly the fields once misread as proof of a real launch.
        self.lnk = load_lnk(show_command=SW_SHOWMINNOACTIVE, hotkey=HOTKEY_CONTROL_K)

    def test_declared_fields_recorded_separately(self):
        report = self.lnk.execution_analysis().report()

        display = report["declared"]["display"]
        self.assertEqual(display["role"], "declared_by_file")
        self.assertFalse(display["is_execution_evidence"])
        self.assertEqual(display["show_command"]["window_style"], "SW_SHOWMINNOACTIVE")

        flags = report["declared"]["application_flags"]
        self.assertEqual(flags["role"], "declared_by_file")
        self.assertFalse(flags["is_execution_evidence"])
        self.assertEqual(flags["hotkey"]["decoded"], "CONTROL - K {0x4b02}")
        self.assertEqual(flags["hotkey"]["raw"], HOTKEY_CONTROL_K)

    def test_declared_fields_do_not_create_run_evidence(self):
        report = self.lnk.execution_analysis().report()

        self.assertEqual(report["observed_events"], [])
        assessment = report["assessment"]
        self.assertEqual(assessment["verdict"], VERDICT_NO_OBSERVED_EVENTS)
        self.assertEqual(assessment["observed_event_count"], 0)
        self.assertFalse(assessment["declared_fields_are_execution_evidence"])

    def test_multiple_candidate_events_linkable_under_same_identifier(self):
        registry = ExecutionEvidenceRegistry()
        analysis = self.lnk.execution_analysis(
            identifier="case-7:exhibit-12", registry=registry
        )
        analysis.add_observed_event(
            source="prefetch",
            summary="TARGET.EXE prefetch hit",
            timestamp="2026-11-30T08:15:00Z",
            details={"path": "C:/Windows/Prefetch/TARGET.EXE-1A2B3C4D.pf"},
        )
        analysis.add_observed_event(
            source="event_log",
            summary="Security 4688 process creation",
            timestamp="2026-11-30T08:15:02Z",
        )

        report = analysis.report()
        self.assertEqual(len(report["observed_events"]), 2)
        self.assertEqual(
            {event["origin"] for event in report["observed_events"]},
            {"caller_provided"},
        )
        assessment = report["assessment"]
        self.assertEqual(assessment["verdict"], VERDICT_OBSERVED_EVENTS)
        self.assertEqual(assessment["observed_event_count"], 2)
        # Declarations stay non-evidence even when events exist.
        self.assertFalse(assessment["declared_fields_are_execution_evidence"])
        self.assertFalse(report["declared"]["display"]["is_execution_evidence"])
        self.assertFalse(report["declared"]["application_flags"]["is_execution_evidence"])

    def test_shared_registry_links_candidates_across_analyses(self):
        registry = ExecutionEvidenceRegistry()
        first = self.lnk.execution_analysis(identifier="exhibit-12", registry=registry)
        second = self.lnk.execution_analysis(identifier="exhibit-12", registry=registry)

        first.add_observed_event(source="usn_journal", summary="LNK accessed")
        second.add_observed_event(source="edr", summary="process start seen")

        self.assertEqual(len(first.observed_events()), 2)
        self.assertEqual(len(second.observed_events()), 2)

    def test_default_identifier_is_content_derived(self):
        analysis = self.lnk.execution_analysis()
        self.assertTrue(analysis.identifier.startswith("lnk-sha256:"))

    def test_report_is_json_serializable(self):
        analysis = self.lnk.execution_analysis()
        analysis.add_observed_event(source="prefetch", summary="hit")
        json.dumps(analysis.report())

    def test_lnk_file_entry_point_returns_analysis(self):
        self.assertIsInstance(self.lnk.execution_analysis(), ExecutionAnalysis)


if __name__ == "__main__":
    unittest.main()
