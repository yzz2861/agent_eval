#-------------------------------------------------------------------------------
# elftools tests
#
# This code is in the public domain.
#-------------------------------------------------------------------------------
import io
import json
import os
import struct
import tempfile
import unittest

from elftools.elf.elffile import ELFFile
from elftools.elf.interp import (
    DeploymentManifest,
    DeploymentRoot,
    InterpreterStatus,
    assess_deployment,
    load_manifest,
    read_program_interpreters,
)


INTERPRETER = '/lib64/ld-linux-x86-64.so.2'


def build_elf64(interpreters=()):
    """Build a minimal little-endian ELF64 with optional PT_INTERP segments."""
    interpreters = tuple(interpreters)
    phnum = len(interpreters)
    phoff = 64
    data_offset = phoff + 56 * phnum

    ident = b'\x7fELF' + bytes([2, 1, 1, 0]) + b'\x00' * 8
    header = struct.pack(
        '<16sHHIQQQIHHHHHH',
        ident, 2, 0x3e, 1, 0, phoff, 0, 0,
        64, 56, phnum, 64, 0, 0)

    program_headers = b''
    data = b''
    for interpreter in interpreters:
        payload = interpreter.encode('utf-8') + b'\x00'
        offset = data_offset + len(data)
        program_headers += struct.pack(
            '<IIQQQQQQ',
            3, 4, offset, offset, offset, len(payload), len(payload), 1)
        data += payload

    return header + program_headers + data


class TestProgramInterpreterReading(unittest.TestCase):
    def test_reads_declared_interpreter_from_synthetic_elf(self):
        blob = build_elf64([INTERPRETER])
        self.assertEqual(read_program_interpreters(io.BytesIO(blob)),
                         (INTERPRETER,))

        elf = ELFFile(io.BytesIO(blob))
        segment = elf.get_segment(0)
        self.assertEqual(segment.get_interp_name(), INTERPRETER)

    def test_no_pt_interp_is_reported_as_no_interpreter(self):
        assessment = assess_deployment(
            io.BytesIO(build_elf64()),
            DeploymentManifest(
                roots=(DeploymentRoot('blue', ('bin/app',)),),
                deployment_approved=True,
            ))

        self.assertIs(assessment.status, InterpreterStatus.NO_INTERPRETER)
        self.assertFalse(assessment.loader_declaration_present)
        self.assertEqual(assessment.declared_interpreters, ())
        self.assertIs(assessment.deployment_approved, True)

    def test_reads_a_path_without_reading_past_filesz(self):
        # A valid declaration followed by an unrelated byte in the same file
        # must still stop at the NUL inside the PT_INTERP range.
        blob = build_elf64([INTERPRETER]) + b'not part of PT_INTERP'
        self.assertEqual(read_program_interpreters(io.BytesIO(blob)),
                         (INTERPRETER,))


class TestInterpreterAttribution(unittest.TestCase):
    def setUp(self):
        self.elf = io.BytesIO(build_elf64([INTERPRETER]))

    def test_attribution_ignores_root_leading_slash(self):
        manifest = DeploymentManifest(roots=(
            DeploymentRoot('blue', ('opt/app/bin/tool',
                                    'lib64/ld-linux-x86-64.so.2')),
            DeploymentRoot('green', ('opt/app/bin/tool',)),
        ))

        assessment = assess_deployment(self.elf, manifest)

        self.assertIs(assessment.status, InterpreterStatus.ATTRIBUTED)
        self.assertEqual(assessment.attributed_root, 'blue')
        self.assertEqual(assessment.candidate_roots, ('blue',))
        self.assertTrue(assessment.loader_declaration_present)

    def test_two_roots_listing_the_path_are_multiple_candidates(self):
        manifest = DeploymentManifest(roots=(
            DeploymentRoot('blue', ('lib64/ld-linux-x86-64.so.2',)),
            DeploymentRoot('green', ('/lib64/ld-linux-x86-64.so.2',)),
        ))

        assessment = assess_deployment(self.elf, manifest)

        self.assertIs(assessment.status,
                      InterpreterStatus.MULTIPLE_CANDIDATES)
        self.assertIsNone(assessment.attributed_root)
        self.assertEqual(set(assessment.candidate_roots), {'blue', 'green'})

    def test_partial_inventory_is_insufficient_material(self):
        manifest = DeploymentManifest(roots=(
            DeploymentRoot('blue', ('lib64/ld-linux-x86-64.so.2',)),
            DeploymentRoot('green', None),
        ))

        assessment = assess_deployment(self.elf, manifest)

        self.assertIs(assessment.status,
                      InterpreterStatus.INSUFFICIENT_MATERIAL)
        self.assertIn('green', assessment.detail)

    def test_complete_inventory_without_the_path_is_insufficient_material(self):
        manifest = DeploymentManifest(roots=(
            DeploymentRoot('blue', ('bin/app',)),
            DeploymentRoot('green', ('bin/app',)),
        ))

        assessment = assess_deployment(self.elf, manifest)

        self.assertIs(assessment.status,
                      InterpreterStatus.INSUFFICIENT_MATERIAL)
        self.assertIn('absent', assessment.detail)

    def test_missing_manifest_is_insufficient_material(self):
        assessment = assess_deployment(self.elf, None)

        self.assertIs(assessment.status,
                      InterpreterStatus.INSUFFICIENT_MATERIAL)
        self.assertTrue(assessment.loader_declaration_present)
        self.assertIsNone(assessment.deployment_approved)

    def test_multiple_pt_interp_segments_are_multiple_candidates(self):
        elf = io.BytesIO(build_elf64([INTERPRETER, '/lib/ld-musl.so.1']))
        manifest = DeploymentManifest(roots=(
            DeploymentRoot('blue', ('lib64/ld-linux-x86-64.so.2',)),
        ))

        assessment = assess_deployment(elf, manifest)

        self.assertIs(assessment.status,
                      InterpreterStatus.MULTIPLE_CANDIDATES)
        self.assertEqual(assessment.declared_interpreters,
                         (INTERPRETER, '/lib/ld-musl.so.1'))
        self.assertEqual(assessment.candidate_roots, ('blue',))

    def test_duplicate_root_names_are_rejected(self):
        with self.assertRaises(ValueError):
            DeploymentManifest(roots=(
                DeploymentRoot('blue', ('a',)),
                DeploymentRoot('blue', ('b',)),
            ))


class TestApprovalIndependence(unittest.TestCase):
    def test_loader_declaration_and_approval_are_independent(self):
        manifest_files = ('lib64/ld-linux-x86-64.so.2',)

        for has_interp in (False, True):
            for approved in (False, True):
                with self.subTest(has_interp=has_interp, approved=approved):
                    blob = build_elf64(
                        [INTERPRETER] if has_interp else [])
                    manifest = DeploymentManifest(
                        roots=(DeploymentRoot('blue', manifest_files),),
                        deployment_approved=approved,
                    )

                    assessment = assess_deployment(
                        io.BytesIO(blob), manifest)

                    self.assertIs(
                        assessment.loader_declaration_present, has_interp)
                    self.assertIs(assessment.deployment_approved, approved)
                    if has_interp:
                        self.assertIs(assessment.status,
                                      InterpreterStatus.ATTRIBUTED)
                    else:
                        self.assertIs(assessment.status,
                                      InterpreterStatus.NO_INTERPRETER)


class TestManifestLoading(unittest.TestCase):
    def test_json_manifest_round_trip(self):
        data = {
            'deployment_approved': True,
            'roots': [
                {'name': 'blue', 'files': ['bin/app', 'lib64/ld.so']},
                {'name': 'green', 'files': ['bin/app']},
            ],
        }
        with tempfile.TemporaryDirectory() as tmpdir:
            path = os.path.join(tmpdir, 'manifest.json')
            with open(path, 'w', encoding='utf-8') as stream:
                json.dump(data, stream)

            manifest = load_manifest(path)

        self.assertIs(manifest.deployment_approved, True)
        self.assertEqual(tuple(root.name for root in manifest.roots),
                         ('blue', 'green'))

    def test_root_without_files_is_not_an_empty_inventory(self):
        manifest = DeploymentManifest.from_mapping({
            'roots': [{'name': 'blue'}],
        })
        self.assertIsNone(manifest.roots[0].files)


if __name__ == '__main__':
    unittest.main()
