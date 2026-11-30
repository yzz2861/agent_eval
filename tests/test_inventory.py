import hashlib
import io
import json
import sys
import unittest
from contextlib import redirect_stdout
from os.path import dirname, join
from unittest import mock

import msoffcrypto
from msoffcrypto.inventory import build_inventory

DATA_DIR = join(dirname(__file__), "inputs")
OUTPUT_DIR = join(dirname(__file__), "outputs")


class InventoryTest(unittest.TestCase):
    def test_encrypted_ooxml_evidence(self):
        path = join(DATA_DIR, "example_password.docx")
        with open(path, "rb") as file:
            record = build_inventory(file)

        self.assertTrue(record["read_only"])
        self.assertFalse(record["decryption_attempted"])
        self.assertFalse(record["password_attempted"])
        self.assertEqual(record["format"], "ooxml")
        self.assertTrue(record["encrypted"])
        self.assertEqual(record["encryption"]["method"], "agile")
        self.assertEqual(record["evidence_status"], "sufficient")
        self.assertEqual(record["source"]["sha256"], hashlib.sha256(open(path, "rb").read()).hexdigest())
        self.assertIn("EncryptionInfo", record["evidence"] and [item.get("name") for item in record["evidence"]])
        self.assertTrue(any(item["reason"] == "encrypted_package_payload" for item in record["unread_ranges"]))
        self.assertFalse(record["decrypted"])
        json.dumps(record)

    def test_plain_ooxml_has_evidence_record(self):
        path = join(OUTPUT_DIR, "example.docx")
        with open(path, "rb") as file:
            record = build_inventory(file)

        self.assertEqual(record["format"], "ooxml")
        self.assertFalse(record["encrypted"])
        self.assertEqual(record["record_type"], "evidence")
        self.assertEqual(record["evidence_status"], "sufficient")
        self.assertTrue(any(item["kind"] == "content_types_xml" for item in record["format_evidence"]))

    def test_name_only_sample_gets_declaration_record(self):
        file = io.BytesIO(b"this is not an OLE or ZIP container")
        file.name = "sample_encrypted.docx"
        record = build_inventory(file)

        self.assertEqual(record["format"], "unknown")
        self.assertIsNone(record["encrypted"])
        self.assertEqual(record["record_type"], "declaration")
        self.assertEqual(record["evidence_status"], "declaration_only")
        self.assertTrue(record["declaration_only"])
        self.assertFalse(record["declaration"]["verified"])

    def test_plain_ooxml_named_encrypted_keeps_evidence_and_claim_separate(self):
        with open(join(OUTPUT_DIR, "example.docx"), "rb") as source:
            data = source.read()
        file = io.BytesIO(data)
        file.name = "encrypted_looking.docx"
        record = build_inventory(file)

        self.assertEqual(record["record_type"], "evidence")
        self.assertFalse(record["encrypted"])
        self.assertFalse(record["declaration"]["verified"])

    def test_truncated_ole_header_describes_known_fields(self):
        with open(join(DATA_DIR, "example_password.docx"), "rb") as source:
            data = source.read()
        file = io.BytesIO(data[:100])
        file.name = "truncated_encrypted.docx"
        record = build_inventory(file)

        self.assertEqual(record["format"], "ole")
        self.assertTrue(record["partial"])
        self.assertTrue(record["truncation"]["truncated"])
        self.assertFalse(record["truncation"]["header_complete"])
        self.assertEqual(record["header"]["major_version"], 3)
        self.assertEqual(
            record["source"]["sha256"],
            hashlib.sha256(data[:100]).hexdigest(),
        )
        self.assertEqual(record["evidence_status"], "partial")

    def test_stream_names_without_version_are_declaration_only(self):
        path = join(DATA_DIR, "ecma376standard_password.docx")
        data = bytearray(open(path, "rb").read())
        # For this fixture the first EncryptionInfo bytes are in a mini-stream
        # sector at file offset 2048.  Zeroing the version header leaves only
        # the stream name as a claim about encryption.
        data[2048:2056] = b"\x00" * 8
        file = io.BytesIO(bytes(data))
        file.name = "sample.docx"
        record = build_inventory(file)

        self.assertIsNone(record["encrypted"])
        self.assertEqual(record["record_type"], "declaration")
        self.assertEqual(record["evidence_status"], "declaration_only")
        self.assertEqual(record["encryption"]["record_type"], "declaration")

    def test_inventory_never_calls_decryption_or_key_loader(self):
        path = join(DATA_DIR, "example_password.docx")
        with mock.patch("msoffcrypto.method.ecma376_agile.ECMA376Agile.decrypt", side_effect=AssertionError("decrypt called")):
            with mock.patch("msoffcrypto.format.ooxml.OOXMLFile.load_key", side_effect=AssertionError("load_key called")):
                with open(path, "rb") as file:
                    record = msoffcrypto.inventory(file)
        self.assertEqual(record["encryption"]["method"], "agile")

    def test_cli_prints_json_record(self):
        from msoffcrypto.__main__ import main

        output = io.StringIO()
        argv = ["msoffcrypto-tool", "--inventory", join(OUTPUT_DIR, "example.docx")]
        with mock.patch.object(sys, "argv", argv), redirect_stdout(output):
            main()
        record = json.loads(output.getvalue())
        self.assertEqual(record["format"], "ooxml")
        self.assertFalse(record["encrypted"])

    def test_does_not_close_source_handle(self):
        with open(join(DATA_DIR, "example_password.docx"), "rb") as file:
            build_inventory(file)
            self.assertFalse(file.closed)


if __name__ == "__main__":
    unittest.main()
