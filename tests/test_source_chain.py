import json
import subprocess
import sys
import unittest
from os import path

sys.path.insert(0, path.dirname(path.dirname(path.abspath(__file__))))

from cvss.source_chain import (
    LedgerError,
    SourceChainLedger,
    analyze_ledger,
    load_records,
    loads_records,
    parse_vector,
)

ROOT = path.dirname(path.dirname(path.abspath(__file__)))

V31_98 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
V31_91 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"
V31_75 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"
V31_73 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L"
V30_98 = "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
V40_93 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
V40_69 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:L/SC:N/SI:N/SA:N"
V2_75 = "AV:N/AC:L/Au:N/C:P/I:P/A:P"


def record(**overrides):
    data = {
        "submission_id": "s1",
        "component": "pkg",
        "claim_id": "CVE-2026-0001",
        "source_id": "source:a",
        "source_type": "original",
        "vector": V31_98,
        "observed_at": "2026-10-01T00:00:00Z",
    }
    data.update(overrides)
    return data


class TestVectors(unittest.TestCase):
    def test_all_supported_versions(self):
        cases = [
            (V2_75, "2.0", 7.5, "High", "High"),
            (V30_98, "3.0", 9.8, "Critical", "Critical"),
            (V31_98, "3.1", 9.8, "Critical", "Critical"),
            (V40_93, "4.0", 9.3, "Critical", "Critical"),
        ]
        for vector, version, score, native, band in cases:
            evidence = parse_vector(vector)
            self.assertEqual("valid", evidence.status, vector)
            self.assertEqual(version, evidence.version, vector)
            self.assertEqual(score, evidence.base_score, vector)
            self.assertEqual(native, evidence.native_severity, vector)
            self.assertEqual(band, evidence.risk_band, vector)

    def test_v2_has_no_critical_native_label(self):
        evidence = parse_vector("AV:N/AC:L/Au:N/C:C/I:C/A:C")
        self.assertEqual("High", evidence.native_severity)
        self.assertEqual("Critical", evidence.risk_band)

    def test_red_hat_notation_and_mismatch_warning(self):
        evidence = parse_vector("9.8/" + V31_98)
        self.assertEqual(9.8, evidence.declared_score)
        report = analyze_ledger([record(vector="1.0/" + V31_98)])
        self.assertEqual("declared_score_mismatch", report["issues"][0]["code"])

    def test_invalid_vector_is_flagged(self):
        evidence = parse_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H")
        self.assertEqual("invalid", evidence.status)
        self.assertIn("CVSS3MandatoryError", evidence.error)


class TestProvenance(unittest.TestCase):
    def test_relay_chain_and_correction_dedupe(self):
        records = [
            record(
                submission_id="s1",
                source_id="vendor:a",
                owner="sec",
                vector=V31_98,
            ),
            record(
                submission_id="s2",
                source_id="relay:b",
                source_type="relay",
                derived_from="vendor:a",
                vector=V31_98,
            ),
            record(
                submission_id="s3",
                source_id="relay:c",
                source_type="relay",
                derived_from="relay:b",
                vector=V31_98,
            ),
            record(
                submission_id="s4",
                source_id="human:d",
                source_type="correction",
                derived_from="vendor:a",
                owner="sec",
                vector=V31_91,
                observed_at="2026-10-02T00:00:00Z",
            ),
        ]
        report = analyze_ledger(records, generated_at="2026-11-29T00:00:00Z")
        summary = report["summary"]
        self.assertEqual(4, summary["submissions"])
        self.assertEqual(1, summary["claims"])
        self.assertEqual(3, summary["duplicate_submissions"])
        self.assertEqual(1, summary["independent_sources"])

        claim = report["claims"][0]
        self.assertEqual("single_source", claim["independence"])
        self.assertEqual(1, claim["chains"])
        self.assertEqual(9.1, claim["highest_score"])
        chain = claim["source_chains"][0]
        self.assertEqual("correction", chain["selected_source_type"])
        self.assertEqual("s4", chain["selected_submission_id"])
        self.assertEqual(["human:d", "vendor:a"], chain["selected_chain_path"])
        self.assertEqual(4, chain["submissions"])
        self.assertEqual({"original": 1, "relay": 2, "correction": 1}, chain["source_types"])
        entries = {item["submission_id"]: item for item in report["submissions"]}
        self.assertTrue(entries["s4"]["selected"])
        self.assertTrue(entries["s1"]["collapsed"])
        self.assertFalse(entries["s1"]["selected"])
        self.assertEqual("vendor:a", entries["s2"]["chain_root"])
        self.assertEqual(["relay:b", "vendor:a"], entries["s2"]["chain_path"])

    def test_repeat_source_is_flagged_on_entries(self):
        records = [
            record(submission_id="s1", source_id="vendor:a", agent_id="agent-a"),
            record(submission_id="s2", source_id="vendor:a", agent_id="agent-b"),
        ]
        report = analyze_ledger(records)
        entries = {item["submission_id"]: item for item in report["submissions"]}
        self.assertTrue(entries["s1"]["repeat_source"])
        self.assertTrue(entries["s2"]["repeat_source"])
        self.assertTrue(entries["s2"]["selected"])
        self.assertTrue(entries["s1"]["collapsed"])

    def test_cross_version_corroboration(self):
        records = [
            record(submission_id="s1", source_id="vendor:a", vector=V31_98),
            record(
                submission_id="s2",
                source_id="vendor:b",
                vector=V40_93,
                observed_at="2026-10-02T00:00:00Z",
            ),
        ]
        report = analyze_ledger(records)
        claim = report["claims"][0]
        self.assertEqual("verified_cross_version", claim["independence"])
        self.assertEqual(2, claim["independent_sources"])
        self.assertEqual(2, claim["verified_independent_sources"])
        self.assertEqual(["3.1", "4.0"], claim["vector_versions"])
        self.assertFalse(claim["same_base_score"])
        self.assertTrue(claim["same_risk_band"])
        self.assertEqual(0.5, claim["score_spread"])
        self.assertEqual(9.8, claim["highest_score"])

    def test_identical_vector_across_roots_is_suspected_copy(self):
        records = [
            record(submission_id="s1", source_id="vendor:a", vector=V31_75),
            record(submission_id="s2", source_id="vendor:b", vector=V31_75),
        ]
        report = analyze_ledger(records)
        claim = report["claims"][0]
        self.assertEqual("suspected_copy", claim["independence"])
        self.assertEqual(2, claim["independent_sources"])
        self.assertEqual(1, claim["verified_independent_sources"])
        self.assertEqual(1, len(claim["duplicate_vector_groups"]))
        self.assertEqual(1, report["summary"]["suspected_copy_claims"])

    def test_identical_summary_across_roots_is_suspected_copy(self):
        records = [
            record(
                submission_id="s1",
                source_id="vendor:a",
                vector=V31_98,
                summary="Remote code execution in TLS handshake",
            ),
            record(
                submission_id="s2",
                source_id="vendor:b",
                vector=V31_91,
                summary="Remote code execution in TLS handshake",
            ),
        ]
        report = analyze_ledger(records)
        claim = report["claims"][0]
        self.assertEqual("suspected_copy", claim["independence"])
        self.assertEqual([], claim["duplicate_vector_groups"])
        self.assertEqual(1, len(claim["duplicate_summary_groups"]))

    def test_conflicting_risk_bands_use_highest_risk(self):
        records = [
            record(submission_id="s1", source_id="vendor:a", vector=V2_75),
            record(submission_id="s2", source_id="vendor:b", vector=V40_69),
        ]
        report = analyze_ledger(records)
        claim = report["claims"][0]
        self.assertEqual("conflicting", claim["independence"])
        self.assertEqual(2, claim["verified_independent_sources"])
        self.assertFalse(claim["same_risk_band"])
        self.assertEqual(7.5, claim["highest_score"])
        self.assertEqual("High", claim["highest_risk_band"])
        self.assertEqual(1, report["quarterly"]["risk_counts"]["High"])

    def test_missing_parent_groups_duplicates_and_is_reported(self):
        records = [
            record(
                submission_id="s1",
                source_id="relay:a",
                source_type="relay",
                derived_from="vendor:missing",
                vector=V31_98,
            ),
            record(
                submission_id="s2",
                source_id="relay:b",
                source_type="relay",
                derived_from="vendor:missing",
                vector=V31_98,
            ),
        ]
        report = analyze_ledger(records)
        self.assertEqual(1, report["summary"]["duplicate_submissions"])
        self.assertEqual(1, report["summary"]["unresolved_parents"])
        parent = report["unresolved_parents"][0]
        self.assertEqual("vendor:missing", parent["source_id"])
        self.assertEqual(["relay:a", "relay:b"], parent["referenced_by"])
        self.assertEqual(2, parent["submissions"])
        missing = [
            item for item in report["unclaimed_sources"] if item["source_id"] == "vendor:missing"
        ][0]
        self.assertEqual("missing_parent", missing["reason"])
        self.assertTrue(missing["is_root"])
        self.assertEqual(2, missing["submissions"])

    def test_parent_can_appear_after_child(self):
        records = [
            record(
                submission_id="s1",
                source_id="relay:a",
                source_type="relay",
                derived_from="vendor:x",
                vector=V31_98,
            ),
            record(
                submission_id="s2",
                source_id="vendor:x",
                source_type="original",
                vector=V31_98,
            ),
        ]
        report = analyze_ledger(records)
        self.assertEqual(0, report["summary"]["unresolved_parents"])
        self.assertEqual(1, report["summary"]["duplicate_submissions"])
        entries = {item["submission_id"]: item for item in report["submissions"]}
        self.assertEqual("vendor:x", entries["s1"]["chain_root"])
        self.assertTrue(entries["s1"]["root_resolved"])

    def test_unclaimed_roots_and_relays(self):
        records = [
            record(submission_id="s1", claim_id="CVE-1", source_id="vendor:a", vector=V31_98),
            record(
                submission_id="s2",
                claim_id="CVE-1",
                source_id="relay:b",
                source_type="relay",
                derived_from="vendor:a",
                vector=V31_98,
            ),
            record(
                submission_id="s3",
                claim_id="CVE-1",
                source_id="relay:c",
                source_type="relay",
                derived_from="vendor:missing",
                vector=V31_98,
            ),
            record(
                submission_id="s4",
                claim_id="CVE-2",
                source_id="vendor:d",
                owner="team",
                vector=V31_73,
            ),
        ]
        report = analyze_ledger(records)
        self.assertEqual(4, report["summary"]["unclaimed_sources"])
        self.assertEqual(2, report["summary"]["unclaimed_root_sources"])
        self.assertEqual(1, report["summary"]["unresolved_parents"])
        unclaimed_ids = set(item["source_id"] for item in report["unclaimed_sources"])
        self.assertEqual({"vendor:a", "relay:b", "relay:c", "vendor:missing"}, unclaimed_ids)

    def test_cycle_is_rejected(self):
        records = [
            record(
                submission_id="s1",
                source_id="relay:a",
                source_type="relay",
                derived_from="relay:b",
            ),
            record(
                submission_id="s2",
                source_id="relay:b",
                source_type="relay",
                derived_from="relay:a",
            ),
        ]
        with self.assertRaises(LedgerError):
            SourceChainLedger(records)

    def test_conflicting_source_metadata_is_rejected(self):
        records = [
            record(submission_id="s1", source_id="source:a", source_type="original"),
            record(
                submission_id="s2",
                source_id="source:a",
                source_type="relay",
                derived_from="vendor:b",
            ),
        ]
        with self.assertRaises(LedgerError):
            SourceChainLedger(records)


class TestReporting(unittest.TestCase):
    def test_highest_risk_per_component(self):
        records = [
            record(submission_id="s1", claim_id="CVE-1", vector=V31_98),
            record(submission_id="s2", claim_id="CVE-2", vector=V31_73),
        ]
        report = analyze_ledger(records)
        component = report["quarterly"]["components"][0]
        self.assertEqual(2, component["claims"])
        self.assertEqual(9.8, component["highest_score"])
        self.assertEqual("Critical", component["highest_risk_band"])
        self.assertEqual({"Critical": 1, "High": 1}, component["risk_band_counts"])
        self.assertEqual(1, report["quarterly"]["risk_counts"]["Critical"])
        self.assertEqual(0, report["quarterly"]["risk_counts"]["High"])
        self.assertEqual(1, report["quarterly"]["claim_risk_counts"]["Critical"])
        self.assertEqual(1, report["quarterly"]["claim_risk_counts"]["High"])

    def test_invalid_vector_unscored_and_strict_mode(self):
        records = [
            record(
                submission_id="s1",
                source_id="vendor:a",
                vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",
            )
        ]
        report = analyze_ledger(records)
        self.assertEqual(1, report["summary"]["invalid_vectors"])
        self.assertEqual(1, report["summary"]["unscored_claims"])
        self.assertEqual(1, report["quarterly"]["risk_counts"]["Unscored"])
        self.assertIsNone(report["claims"][0]["highest_score"])
        self.assertEqual("Unscored", report["claims"][0]["highest_risk_band"])
        self.assertEqual("invalid_vector", report["issues"][0]["code"])
        self.assertEqual("CVE-2026-0001", report["issues"][0]["claim_label"])
        with self.assertRaises(LedgerError):
            SourceChainLedger(records, strict=True)

    def test_claim_fallback_without_claim_id(self):
        records = [
            record(submission_id="s1", claim_id=None, source_id="vendor:a"),
            record(submission_id="s2", claim_id=None, source_id="vendor:b"),
        ]
        report = analyze_ledger(records)
        self.assertEqual(1, report["summary"]["claims"])
        self.assertEqual("suspected_copy", report["claims"][0]["independence"])
        codes = [issue["code"] for issue in report["issues"]]
        self.assertEqual(2, codes.count("missing_claim_id"))

    def test_report_is_json_serializable(self):
        report = analyze_ledger([record()], generated_at="2026-11-29T00:00:00Z")
        encoded = json.dumps(report)
        self.assertEqual("2026-11-29T00:00:00Z", json.loads(encoded)["generated_at"])
        self.assertEqual("2026-11-29T00:00:00Z", report["generated_at"])


class TestLoadingAndCli(unittest.TestCase):
    def test_json_jsonl_and_csv_loading(self):
        one = record(submission_id="s1")
        two = record(submission_id="s2", source_id="vendor:b")
        as_json = json.dumps([one, two])
        as_jsonl = "\n".join(json.dumps(item) for item in [one, two])
        as_csv = (
            "id,product,cve,source_id,relation,cvss_vector,claimed_by\n"
            "s1,pkg,CVE-1,vendor:a,original,{0},team\n".format(V31_98)
        )
        self.assertEqual(2, len(loads_records(as_json, "json")))
        self.assertEqual(2, len(loads_records(as_jsonl, "auto")))
        csv_records = loads_records(as_csv, "csv")
        self.assertEqual(1, len(csv_records))
        report = analyze_ledger(csv_records)
        self.assertEqual("pkg", report["claims"][0]["component"])
        self.assertEqual("CVE-1", report["claims"][0]["claim_id"])
        self.assertEqual([], report["unclaimed_sources"])

    def test_sample_ledger_loads_and_cli_runs(self):
        sample = path.join(ROOT, "examples", "offline-score-ledger.jsonl")
        records = load_records(sample)
        self.assertEqual(19, len(records))
        output = subprocess.check_output(
            [sys.executable, "-m", "cvss.source_chain", sample, "-f", "markdown"],
            cwd=ROOT,
        )
        text = output.decode("utf-8")
        self.assertIn("# Offline score ledger report", text)
        self.assertIn("Quarterly risk counts", text)
        self.assertIn("Source chain evidence", text)


if __name__ == "__main__":
    unittest.main()
