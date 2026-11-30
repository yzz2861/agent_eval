"""Tests for oletools.oleevidence occurrence evidence."""

import hashlib
import json
import os
import shutil
import tempfile
import unittest

import olefile

from oletools.oleevidence import SCHEMA, EvidenceLimits, collect_evidence
from oletools.oleevidence_synthetic import build_attachment_ole, build_demo_case
from tests.test_utils import DATA_BASE_DIR, call_and_capture


def _duplicate_for(report, member_path):
    for duplicate in report["duplicates"]:
        for provider in duplicate["providers"]:
            if (provider["kind"] == "zip-member" and
                    provider["display_path"].endswith("!/" + member_path)):
                return duplicate
    raise AssertionError("no duplicate for %s" % member_path)


def _provider_for(duplicate, member_path):
    for provider in duplicate["providers"]:
        if provider["display_path"].endswith("!/" + member_path):
            return provider
    raise AssertionError("no provider for %s" % member_path)


class TestOleEvidence(unittest.TestCase):
    """Synthetic cases with duplicate bytes in independent chart locations."""

    def setUp(self):
        self.temp_dir = tempfile.mkdtemp(prefix="oleevidence-test-")
        self.demo_case = build_demo_case(self.temp_dir)

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_synthetic_attachment_roundtrips_through_olefile(self):
        path = os.path.join(self.temp_dir, "attachment.ole")
        with open(path, "wb") as stream:
            stream.write(build_attachment_ole())
        ole = olefile.OleFileIO(path)
        try:
            self.assertIn(["Payload"], ole.listdir())
            self.assertTrue(ole.openstream(["Payload"]).read().startswith(
                b"%PDF-1.4"))
            self.assertTrue(ole.openstream(
                ["ObjectPool", "Embedding", "\x01Ole10Native"]).read())
        finally:
            ole.close()

    def test_real_ole_package_payload_is_located(self):
        path = os.path.join(DATA_BASE_DIR, "oleobj",
                            "embedded-simple-2007.doc")
        if not os.path.isfile(path):
            self.skipTest("sample file is not available")
        report = collect_evidence(path, EvidenceLimits(
            max_total_bytes=4 * 1024 * 1024,
            max_member_bytes=2 * 1024 * 1024))
        payloads = [record for record in report["records"]
                    if record["kind"] == "package-payload"]
        self.assertEqual(len(payloads), 1)
        payload = payloads[0]
        self.assertEqual(payload["payload"]["filename"], "simple-text-file.txt")
        self.assertGreater(payload["location"]["offset"], 0)
        self.assertEqual(payload["location"]["length"],
                         payload["content"]["size"])

    def test_xlsx_duplicate_keeps_two_chart_provenances(self):
        report = collect_evidence(
            self.demo_case["xlsx"],
            EvidenceLimits(max_total_bytes=1024 * 1024,
                           max_member_bytes=512 * 1024))

        self.assertEqual(report["schema"], SCHEMA)
        self.assertEqual(report["errors"], [])
        self.assertIs(report["input"]["sha256_complete"], True)

        duplicate = _duplicate_for(report, "xl/embeddings/oleObject1.bin")
        self.assertEqual(duplicate["occurrence_count"], 2)
        self.assertIs(duplicate["distinct_locations"], True)
        self.assertIs(duplicate["independent_provenance"], True)

        chart1 = _provider_for(duplicate, "xl/embeddings/oleObject1.bin")
        chart2 = _provider_for(duplicate, "xl/embeddings/oleObject2.bin")
        self.assertTrue(any("xl/charts/chart1.xml" in chain
                            for chain in chart1["reference_chains"]))
        self.assertTrue(any("xl/charts/chart2.xml" in chain
                            for chain in chart2["reference_chains"]))
        self.assertTrue(any("xl/drawings/drawing1.xml" in chain
                            for chain in chart1["reference_chains"]))
        self.assertTrue(any("xl/drawings/drawing2.xml" in chain
                            for chain in chart2["reference_chains"]))

        index_key = "sha256:" + duplicate["sha256"]
        self.assertEqual(len(report["content_index"][index_key]), 2)

    def test_xlsx_inner_package_payload_is_a_separate_occurrence(self):
        report = collect_evidence(
            self.demo_case["xlsx"],
            EvidenceLimits(max_total_bytes=1024 * 1024,
                           max_member_bytes=512 * 1024))
        payload_duplicates = [item for item in report["duplicates"]
                              if all(provider["kind"] == "package-payload"
                                     for provider in item["providers"])]
        self.assertEqual(len(payload_duplicates), 1)
        duplicate = payload_duplicates[0]
        self.assertEqual(duplicate["occurrence_count"], 2)
        self.assertIs(duplicate["independent_provenance"], True)
        paths = [provider["display_path"] for provider in duplicate["providers"]]
        self.assertTrue(any("ObjectPool/Embedding/\x01Ole10Native#" in path
                            for path in paths))

        record = None
        for item in report["records"]:
            if item["record_id"] == duplicate["records"][0]:
                record = item
                break
        self.assertIsNotNone(record)
        self.assertEqual(record["ownership"]["member_chain"][0],
                         "xl/embeddings/oleObject1.bin")
        self.assertEqual(record["ownership"]["input_member"],
                         "xl/embeddings/oleObject1.bin")
        self.assertEqual(record["ownership"]["input_member_sha256"],
                         record["ownership"]["container_member_digests"][0])
        self.assertNotEqual(record["ownership"]["owner_member_sha256"],
                            record["ownership"]["input_member_sha256"])
        self.assertGreater(record["location"]["offset"], 0)
        self.assertEqual(record["location"]["length"],
                         record["content"]["size"])

    def test_ole_workbook_duplicate_is_split_by_storage(self):
        report = collect_evidence(
            self.demo_case["ole"],
            EvidenceLimits(max_total_bytes=1024 * 1024,
                           max_member_bytes=512 * 1024))
        self.assertEqual(report["errors"], [])
        self.assertGreaterEqual(report["summary"]["duplicate_groups"], 1)

        providers = []
        for duplicate in report["duplicates"]:
            providers.extend(duplicate["providers"])
        chart1 = [item for item in providers
                  if "Charts/Chart1/" in item["display_path"]]
        chart2 = [item for item in providers
                  if "Charts/Chart2/" in item["display_path"]]
        self.assertTrue(chart1)
        self.assertTrue(chart2)
        self.assertTrue(any(item["kind"] == "package-payload"
                            for item in chart1))
        self.assertTrue(any(item["kind"] == "package-payload"
                            for item in chart2))

        nested = [container for container in report["containers"]
                  if container["locator"].get("kind") == "ole-payload"]
        self.assertEqual(len(nested), 2)
        self.assertTrue(all(container["format"] == "ole"
                            for container in nested))

    def test_total_budget_exhaustion_is_explicit(self):
        report = collect_evidence(
            self.demo_case["xlsx"],
            EvidenceLimits(max_total_bytes=500,
                           max_member_bytes=2000,
                           max_metadata_bytes=100000,
                           chunk_size=64))
        self.assertIs(report["read"]["exhausted"], True)
        self.assertEqual(report["read"]["stop_reason"], "total_budget")
        self.assertLessEqual(report["read"]["content_bytes"], 500)

        truncated = [record for record in report["records"]
                     if not record["content"].get("complete")]
        self.assertTrue(truncated)
        self.assertTrue(any(record["content"].get("truncation_reason") ==
                            "total_budget" for record in truncated))
        self.assertTrue(all(record["content"].get("sha256") is None
                            for record in truncated))
        self.assertEqual(report["content_index"], {})
        self.assertTrue(any(container["skipped_count"]
                            for container in report["containers"]))

    def test_member_limit_is_not_a_global_budget_exhaustion(self):
        report = collect_evidence(
            self.demo_case["xlsx"],
            EvidenceLimits(max_total_bytes=1024 * 1024,
                           max_member_bytes=64,
                           max_metadata_bytes=100000,
                           chunk_size=16))
        self.assertIs(report["read"]["exhausted"], False)
        reasons = set(record["content"].get("truncation_reason")
                      for record in report["records"]
                      if not record["content"].get("complete"))
        self.assertIn("member_limit", reasons)
        self.assertNotIn("total_budget", reasons)
        self.assertGreater(report["read"]["content_bytes"],
                           report["policy"]["max_member_bytes"])

    def test_input_is_not_modified(self):
        path = self.demo_case["xlsx"]
        with open(path, "rb") as stream:
            before = hashlib.sha256(stream.read()).hexdigest()
        before_stat = os.stat(path)
        report = collect_evidence(path, EvidenceLimits())
        with open(path, "rb") as stream:
            after = hashlib.sha256(stream.read()).hexdigest()
        after_stat = os.stat(path)
        self.assertEqual(before, after)
        self.assertEqual(before_stat.st_mtime_ns, after_stat.st_mtime_ns)
        self.assertEqual(report["input"]["access"], "read-only")

    def test_cli_json_and_exhausted_exit_code(self):
        output, code = call_and_capture(
            "oletools.oleevidence",
            ["--json", "--max-total-bytes", "1M", self.demo_case["xlsx"]],
            exclude_stderr=True)
        self.assertEqual(code, 0)
        report = json.loads(output)
        self.assertEqual(report["schema"], SCHEMA)
        self.assertGreaterEqual(report["summary"]["duplicate_groups"], 1)

        output, code = call_and_capture(
            "oletools.oleevidence",
            ["--json", "--fail-on-exhausted", "--max-total-bytes", "100",
             "--max-metadata-bytes", "100000",
             self.demo_case["xlsx"]],
            accept_nonzero_exit=True, exclude_stderr=True)
        self.assertEqual(code, 3)
        self.assertIs(json.loads(output)["read"]["exhausted"], True)

    def test_cli_refuses_to_overwrite_input(self):
        path = self.demo_case["xlsx"]
        with open(path, "rb") as stream:
            before = stream.read()
        _output, code = call_and_capture(
            "oletools.oleevidence",
            ["--json", "--output", path, path],
            accept_nonzero_exit=True)
        self.assertEqual(code, 2)
        with open(path, "rb") as stream:
            self.assertEqual(stream.read(), before)


if __name__ == "__main__":
    unittest.main()
