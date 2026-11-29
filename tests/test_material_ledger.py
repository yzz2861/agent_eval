"""Retry, concurrency and crash-recovery tests for OOXML random material."""

import base64
import gc
import hashlib
import io
import os
import subprocess
import sys
import tempfile
import textwrap
import threading
import unittest
import zipfile
from concurrent.futures import ThreadPoolExecutor

from msoffcrypto import exceptions
from msoffcrypto.format.ooxml import OOXMLFile
from msoffcrypto.material import (
    MaterialLedger,
    MaterialPurpose,
    MaterialState,
    RandomMaterialProvider,
)

CONTENT_TYPES = b"""<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
</Types>"""

DOCUMENT_XML = b"""<?xml version="1.0" encoding="UTF-8"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body><w:p><w:r><w:t>short drill document</w:t></w:r></w:p></w:body>
</w:document>"""


def make_short_document(label=b"drill"):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_STORED) as archive:
        archive.writestr("[Content_Types].xml", CONTENT_TYPES)
        archive.writestr("word/document.xml", DOCUMENT_XML + b"<!--" + label + b"-->")
    return out.getvalue()


class FaultyRandomSource(Exception):
    pass


class DrillRandomSource:
    """Deterministic, inspectable bytes with optional single-shot failures."""

    def __init__(self, seed=b"drill-key", fail_at=()):
        self.seed = seed
        self.fail_at = set(fail_at)
        self.draws = []
        self._lock = threading.Lock()

    def get_material(self, purpose, length):
        with self._lock:
            index = len(self.draws)
            if index in self.fail_at:
                self.fail_at.remove(index)
                raise FaultyRandomSource("drill source failed at draw {}".format(index))
            label = getattr(purpose, "value", str(purpose)).encode("ascii")
            block = hashlib.sha256(
                self.seed + b"\0" + label + b"\0" + index.to_bytes(8, "little")
            ).digest()
            value = (block * ((length + len(block) - 1) // len(block)))[:length]
            self.draws.append((str(label, "ascii"), length, value))
            return value


class ConstantRandomSource:
    """Faulty source that returns the same value for every request/purpose."""

    def __init__(self):
        self.draws = []

    def get_material(self, purpose, length):
        value = bytes([sum(getattr(purpose, "value", str(purpose)).encode("ascii")) % 251 + 1]) * length
        self.draws.append((purpose, length, value))
        return value


class ShortRandomSource:
    def get_material(self, purpose, length):
        return b"short"


def encrypt_document(plain, password, **kwargs):
    office = OOXMLFile(io.BytesIO(plain))
    output = io.BytesIO()
    office.encrypt(password, output, **kwargs)
    return output.getvalue()


def decrypt_document(encrypted, password):
    office = OOXMLFile(io.BytesIO(encrypted))
    office.load_key(password=password, verify_password=True)
    output = io.BytesIO()
    office.decrypt(output, verify_integrity=True)
    return output.getvalue()


def salts_of(encrypted):
    office = OOXMLFile(io.BytesIO(encrypted))
    return office.info["passwordSalt"], office.info["keyDataSalt"]


class MaterialLedgerTest(unittest.TestCase):
    def test_injected_source_round_trip_and_registration(self):
        password = "Drill-Key-0001"
        plain = make_short_document(b"round-trip")
        source = DrillRandomSource(seed=b"round-trip-seed")
        ledger = MaterialLedger()
        provider = RandomMaterialProvider(source=source, ledger=ledger)

        encrypted = encrypt_document(
            plain,
            password,
            material_provider=provider,
            operation_id="round-trip",
            spin_count=500,
        )

        self.assertEqual(decrypt_document(encrypted, password), plain)
        operations = ledger.operations("round-trip")
        self.assertEqual([op["state"] for op in operations], [MaterialState.COMMITTED.value])
        materials = ledger.materials("round-trip")
        self.assertEqual(
            [(item["purpose"], item["length"], item["state"]) for item in materials],
            [
                (MaterialPurpose.PASSWORD_SALT.value, 16, MaterialState.COMMITTED.value),
                (MaterialPurpose.VERIFIER_HASH_INPUT.value, 16, MaterialState.COMMITTED.value),
                (MaterialPurpose.SECRET_KEY.value, 16, MaterialState.COMMITTED.value),
                (MaterialPurpose.KEY_DATA_SALT.value, 16, MaterialState.COMMITTED.value),
                (MaterialPurpose.INTEGRITY_SALT.value, 64, MaterialState.COMMITTED.value),
            ],
        )
        password_salt, key_data_salt = salts_of(encrypted)
        self.assertEqual(password_salt, source.draws[0][2])
        self.assertEqual(key_data_salt, source.draws[3][2])

    def test_failed_attempt_is_abandoned_and_retry_requests_new_material(self):
        plain = make_short_document(b"retry")
        password = "Drill-Key-0002"
        source = DrillRandomSource(seed=b"retry-seed", fail_at={3})
        ledger = MaterialLedger()
        provider = RandomMaterialProvider(source=source, ledger=ledger)

        with self.assertRaises(exceptions.MaterialSourceError):
            encrypt_document(
                plain,
                password,
                material_provider=provider,
                operation_id="retry-op",
                spin_count=500,
            )

        first_attempt = ledger.get_operation("retry-op")[0]
        self.assertEqual(first_attempt["state"], MaterialState.ABANDONED.value)
        abandoned = ledger.materials("retry-op", state=MaterialState.ABANDONED)
        self.assertEqual(len(abandoned), 4)
        self.assertEqual(ledger.materials("retry-op", state=MaterialState.COMMITTED), [])

        first_salt = source.draws[0][2]
        encrypted = encrypt_document(
            plain,
            password,
            material_provider=provider,
            operation_id="retry-op",
            spin_count=500,
        )

        attempts = ledger.get_operation("retry-op")
        self.assertEqual([item["attempt"] for item in attempts], [0, 1])
        self.assertEqual(
            [item["state"] for item in attempts],
            [MaterialState.ABANDONED.value, MaterialState.COMMITTED.value],
        )
        retry_materials = ledger.materials("retry-op", attempt_id="retry-op#1")
        self.assertEqual(len(retry_materials), 5)
        self.assertTrue(
            all(item["state"] == MaterialState.COMMITTED.value for item in retry_materials)
        )
        retry_password_salt = next(
            item for item in retry_materials if item["purpose"] == MaterialPurpose.PASSWORD_SALT.value
        )
        first_password_salt = ledger.materials("retry-op", attempt_id="retry-op#0")[0]
        self.assertNotEqual(
            retry_password_salt["fingerprint"], first_password_salt["fingerprint"]
        )
        output_salt, _ = salts_of(encrypted)
        self.assertNotEqual(output_salt, first_salt)
        self.assertEqual(output_salt, source.draws[3][2])
        self.assertEqual(decrypt_document(encrypted, password), plain)

    def test_public_logs_do_not_contain_password_or_complete_material(self):
        password = "Drill-Key-0003-sensitive"
        source = DrillRandomSource(seed=b"log-seed")
        provider = RandomMaterialProvider(source=source, ledger=MaterialLedger())

        with self.assertLogs(level="DEBUG") as captured:
            encrypted = encrypt_document(
                make_short_document(b"logs"),
                password,
                material_provider=provider,
                operation_id="log-op",
                spin_count=200,
            )

        log_text = "\n".join(captured.output)
        self.assertNotIn(password, log_text)
        for _purpose, _length, value in source.draws:
            self.assertNotIn(value.hex(), log_text)
            self.assertNotIn(base64.b64encode(value).decode("ascii"), log_text)
            self.assertNotIn(repr(value), log_text)
        self.assertTrue(encrypted)

    def test_repeated_material_from_faulty_source_is_rejected(self):
        plain = make_short_document(b"constant")
        password = "Drill-Key-0004"
        source = ConstantRandomSource()
        provider = RandomMaterialProvider(source=source, ledger=MaterialLedger())

        first = encrypt_document(
            plain,
            password,
            material_provider=provider,
            operation_id="constant-op",
            spin_count=200,
        )
        self.assertTrue(first)

        output = io.BytesIO()
        with self.assertRaises(exceptions.MaterialReuseError):
            OOXMLFile(io.BytesIO(plain)).encrypt(
                password,
                output,
                material_provider=provider,
                operation_id="constant-op",
                spin_count=200,
            )
        self.assertEqual(output.getvalue(), b"")
        attempts = provider.ledger.get_operation("constant-op")
        self.assertEqual(
            [item["state"] for item in attempts],
            [MaterialState.COMMITTED.value, MaterialState.ABANDONED.value],
        )

    def test_wrong_length_source_fails_closed(self):
        ledger = MaterialLedger()
        provider = RandomMaterialProvider(source=ShortRandomSource(), ledger=ledger)
        with self.assertRaises(exceptions.MaterialSourceError):
            encrypt_document(
                make_short_document(b"short-source"),
                "Drill-Key-0005",
                material_provider=provider,
                operation_id="short-source-op",
                spin_count=100,
            )
        self.assertEqual(
            ledger.get_operation("short-source-op")[0]["state"],
            MaterialState.ABANDONED.value,
        )
        self.assertEqual(
            ledger.materials("short-source-op", state=MaterialState.COMMITTED), []
        )

    def test_output_write_failure_abandons_before_commit(self):
        class FailingOutput:
            def write(self, data):
                raise OSError("drill disk full")

        plain = make_short_document(b"write-failure")
        password = "Drill-Key-0008"
        source = DrillRandomSource(seed=b"write-failure-seed")
        provider = RandomMaterialProvider(source=source, ledger=MaterialLedger())

        with self.assertRaises(OSError):
            OOXMLFile(io.BytesIO(plain)).encrypt(
                password,
                FailingOutput(),
                material_provider=provider,
                operation_id="write-op",
                spin_count=100,
            )

        self.assertEqual(
            provider.ledger.get_operation("write-op")[0]["state"],
            MaterialState.ABANDONED.value,
        )
        self.assertEqual(
            provider.ledger.materials("write-op", state=MaterialState.COMMITTED), []
        )

        first_salt = source.draws[0][2]
        encrypted = encrypt_document(
            plain,
            password,
            material_provider=provider,
            operation_id="write-op",
            spin_count=100,
        )
        self.assertNotEqual(salts_of(encrypted)[0], first_salt)
        self.assertEqual(decrypt_document(encrypted, password), plain)

    def test_concurrent_encryptions_have_disjoint_material(self):
        count = 6
        password = "Drill-Key-0006"
        plain = make_short_document(b"concurrent")
        source = DrillRandomSource(seed=b"concurrent-seed")
        provider = RandomMaterialProvider(source=source, ledger=MaterialLedger())

        def run(index):
            return encrypt_document(
                plain,
                password,
                material_provider=provider,
                operation_id="parallel-{}".format(index),
                spin_count=100,
            )

        with ThreadPoolExecutor(max_workers=count) as pool:
            encrypted_documents = list(pool.map(run, range(count)))

        self.assertEqual(len(encrypted_documents), count)
        password_salts = set()
        key_data_salts = set()
        for encrypted in encrypted_documents:
            password_salt, key_data_salt = salts_of(encrypted)
            password_salts.add(password_salt)
            key_data_salts.add(key_data_salt)
            self.assertEqual(decrypt_document(encrypted, password), plain)
        self.assertEqual(len(password_salts), count)
        self.assertEqual(len(key_data_salts), count)
        for purpose in MaterialPurpose:
            fingerprints = provider.ledger.committed_fingerprints(purpose)
            self.assertEqual(len(fingerprints), count)

    def test_live_operation_survives_second_ledger_recovery(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "live-ledger.sqlite")
            first = MaterialLedger(path)
            provider = RandomMaterialProvider(source=DrillRandomSource(), ledger=first)
            operation = provider.open_operation("live-op")
            operation.request(MaterialPurpose.PASSWORD_SALT, 16)

            second = MaterialLedger(path)
            self.assertEqual(
                provider.ledger.get_operation("live-op")[0]["state"],
                MaterialState.RESERVED.value,
            )
            operation.abandon("test_done")
            second.close()
            first.close()

    def test_unfinished_operation_is_recovered_after_gc(self):
        ledger = MaterialLedger()
        provider = RandomMaterialProvider(source=DrillRandomSource(), ledger=ledger)
        operation = provider.open_operation("forgotten-op")
        operation.request(MaterialPurpose.PASSWORD_SALT, 16)

        del operation
        gc.collect()

        self.assertEqual(ledger.recover_stale(), 1)
        self.assertEqual(
            ledger.get_operation("forgotten-op")[0]["state"],
            MaterialState.ABANDONED.value,
        )
        self.assertEqual(
            ledger.materials("forgotten-op")[0]["state"],
            MaterialState.ABANDONED.value,
        )

    def test_process_concurrency_shares_ledger_without_reuse(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "process-ledger.sqlite")
            script = textwrap.dedent(
                """
                import io
                import sys
                from msoffcrypto.format.ooxml import OOXMLFile
                from msoffcrypto.material import MaterialLedger, RandomMaterialProvider
                from tests.test_material_ledger import make_short_document

                ledger = MaterialLedger(sys.argv[1])
                provider = RandomMaterialProvider(ledger=ledger)
                output = io.BytesIO()
                OOXMLFile(io.BytesIO(make_short_document(sys.argv[2].encode()))).encrypt(
                    "Drill-Key-0009",
                    output,
                    material_provider=provider,
                    operation_id=sys.argv[2],
                    spin_count=20,
                )
                assert output.getvalue()
                """
            )
            processes = [
                subprocess.Popen(
                    [sys.executable, "-c", script, path, "process-{}".format(index)],
                    cwd=os.getcwd(),
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
                for index in range(4)
            ]
            for process in processes:
                _stdout, stderr = process.communicate(timeout=60)
                self.assertEqual(process.returncode, 0, stderr.decode())

            ledger = MaterialLedger(path)
            operations = ledger.operations()
            self.assertEqual(len(operations), 4)
            self.assertTrue(
                all(item["state"] == MaterialState.COMMITTED.value for item in operations)
            )
            for purpose in MaterialPurpose:
                self.assertEqual(len(ledger.committed_fingerprints(purpose)), 4)
            ledger.close()

    def test_crash_recovery_rejects_old_material_then_allows_fresh_retry(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "crash-ledger.sqlite")
            script = textwrap.dedent(
                """
                import os
                import sys
                from msoffcrypto.material import MaterialLedger, MaterialPurpose, RandomMaterialProvider

                CRASH_SALT = b"C" * 16

                class CrashSource:
                    def get_material(self, purpose, length):
                        if purpose is MaterialPurpose.PASSWORD_SALT:
                            return CRASH_SALT
                        return (purpose.value.encode("ascii") * length)[:length]

                ledger = MaterialLedger(sys.argv[1])
                provider = RandomMaterialProvider(source=CrashSource(), ledger=ledger)
                operation = provider.open_operation("crash-op")
                operation.request(MaterialPurpose.PASSWORD_SALT, 16)
                os._exit(23)
                """
            )
            completed = subprocess.run(
                [sys.executable, "-c", script, path],
                cwd=os.getcwd(),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=30,
            )
            self.assertEqual(completed.returncode, 23, completed.stderr.decode())

            ledger = MaterialLedger(path)
            crashed = ledger.get_operation("crash-op")
            self.assertEqual(len(crashed), 1)
            self.assertEqual(crashed[0]["state"], MaterialState.ABANDONED.value)
            crashed_materials = ledger.materials("crash-op")
            self.assertEqual(len(crashed_materials), 1)
            self.assertEqual(crashed_materials[0]["state"], MaterialState.ABANDONED.value)

            class CrashReplaySource:
                def get_material(self, purpose, length):
                    if purpose is MaterialPurpose.PASSWORD_SALT:
                        return b"C" * 16
                    return (purpose.value.encode("ascii") * length)[:length]

            with self.assertRaises(exceptions.MaterialReuseError):
                encrypt_document(
                    make_short_document(b"crash-replay"),
                    "Drill-Key-0007",
                    ledger=ledger,
                    random_source=CrashReplaySource(),
                    operation_id="crash-op",
                    spin_count=100,
                )

            encrypted = encrypt_document(
                make_short_document(b"crash-retry"),
                "Drill-Key-0007",
                ledger=ledger,
                random_source=DrillRandomSource(seed=b"post-crash"),
                operation_id="crash-op",
                spin_count=100,
            )
            attempts = ledger.get_operation("crash-op")
            self.assertEqual(
                [item["state"] for item in attempts],
                [
                    MaterialState.ABANDONED.value,
                    MaterialState.ABANDONED.value,
                    MaterialState.COMMITTED.value,
                ],
            )
            self.assertEqual(decrypt_document(encrypted, "Drill-Key-0007"), make_short_document(b"crash-retry"))
            ledger.close()


if __name__ == "__main__":
    unittest.main()
