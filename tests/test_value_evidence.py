#!/usr/bin/python
# -*- coding: utf-8 -*-
import os
import unittest

from Registry import Registry


class TestRegistryValueEvidence(unittest.TestCase):
    def setUp(self):
        self.path = os.path.join(os.path.dirname(__file__), 'reg_samples', 'EVIDENCE_TESTS')
        self.registry = Registry.Registry(self.path)

    def test_evidence_contains_stable_raw_location_type_and_status(self):
        value = self.registry.root().value('Same', evidence=True)

        self.assertEqual('Root', value.key_path)
        self.assertEqual('Root\\Same', value.path)
        self.assertEqual('Same', value.name)
        self.assertEqual(Registry.RegDWord, value.value_type)
        self.assertEqual('RegDWord', value.value_type_str)
        self.assertEqual(b'*\x00\x00\x00', value.raw_data)
        self.assertIsNone(value.encoding)
        self.assertEqual(4, value.raw_length)
        self.assertEqual(4, value.declared_length)
        self.assertEqual(0x80000004, value.stored_length)
        self.assertEqual(0x11a4, value.record_offset)
        self.assertEqual(0x11ac, value.data_offset)
        self.assertEqual(0x11a4, value.source_location['record_offset'])
        self.assertEqual(0x11ac, value.source_location['data_offset'])
        self.assertEqual(64, len(value.raw_data_hash))
        self.assertEqual(value.credential, value.evidence_id)
        self.assertEqual('confirmed', value.interpretation_status)
        self.assertIsNone(value.parsed_value)
        self.assertIsNone(value.legacy_parsing)

    def test_legacy_parsing_is_included_only_when_requested(self):
        strict = self.registry.root().value('Same', evidence=True)
        raw_only = self.registry.root().value('Same', raw_only=True)
        compatible = self.registry.root().value(
            'Same', evidence=True, include_legacy_parsing=True)

        self.assertIsNone(strict.legacy_parsing)
        self.assertIsNone(raw_only.legacy_parsing)
        self.assertEqual(strict.credential, raw_only.credential)
        self.assertEqual(42, compatible.parsed_value)
        self.assertEqual(42, compatible.legacy_parsing)
        self.assertEqual('confirmed', compatible.interpretation_status)
        self.assertEqual(strict.credential, compatible.credential)

    def test_string_evidence_records_encoding_without_parsing(self):
        registry = Registry.Registry(os.path.join(
            os.path.dirname(__file__), 'reg_samples', 'UNICODE_TESTS'))
        evidence = registry.open('ASCII_KEY_NAME0').value(
            'ASCII_VALUE_NAME0', evidence=True)

        self.assertEqual('utf-16le', evidence.encoding)
        self.assertEqual(48, evidence.raw_length)
        self.assertIsNone(evidence.parsed_value)

    def test_external_value_reports_data_cell_location(self):
        evidence = self.registry.root().value('External', evidence=True)
        legacy = self.registry.root().value(
            'External', evidence=True, include_legacy_parsing=True)

        self.assertEqual(b'o\x00k\x00\x00\x00', evidence.raw_data)
        self.assertEqual(0x1214, evidence.record_offset)
        self.assertEqual(0x1200, evidence.data_offset)
        self.assertEqual(6, evidence.declared_length)
        self.assertEqual(6, evidence.stored_length)
        self.assertEqual('utf-16le', evidence.encoding)
        self.assertEqual('ok', legacy.legacy_parsing)

    def test_same_value_at_different_levels_has_distinct_credentials(self):
        root = self.registry.root().value('Same', evidence=True)
        child = self.registry.open('Child').value('Same', evidence=True)

        self.assertEqual(root.raw_data, child.raw_data)
        self.assertEqual(root.parsed_value, child.parsed_value)
        self.assertNotEqual(root.record_offset, child.record_offset)
        self.assertNotEqual(root.data_offset, child.data_offset)
        self.assertNotEqual(root.path, child.path)
        self.assertNotEqual(root.credential, child.credential)

    def test_evidence_query_remains_backward_compatible(self):
        value = self.registry.root().value('Same')

        self.assertIsInstance(value, Registry.RegistryValue)
        self.assertEqual(42, value.value())

    def test_failed_legacy_parsing_keeps_raw_evidence(self):
        class BrokenVKRecord(object):
            def raw_data(self):
                return b'broken'

            def data_length(self):
                return 6

            def raw_data_length(self):
                return 6

            def offset(self):
                return 0x1234

            def data_offset(self):
                return 0x1240

        class BrokenValue(Registry.RegistryValue):
            def name(self):
                return 'Broken'

            def value_type(self):
                return Registry.RegBin

            def value_type_str(self):
                return 'RegBin'

            def value(self):
                raise ValueError('bad legacy interpretation')

        evidence = Registry.RegistryValueEvidence(
            'Root', BrokenValue(BrokenVKRecord()), include_legacy_parsing=True)

        self.assertEqual(b'broken', evidence.raw_data)
        self.assertEqual('failed', evidence.interpretation_status)
        self.assertEqual('bad legacy interpretation', evidence.interpretation_error)
        self.assertIsNone(evidence.legacy_parsing)

    def test_length_mismatch_marks_legacy_parsing_ambiguous(self):
        class ShortVKRecord(object):
            def raw_data(self):
                return b'ab'

            def data_length(self):
                return 4

            def raw_data_length(self):
                return 4

            def offset(self):
                return 0x1234

            def data_offset(self):
                return 0x1240

        class ShortValue(Registry.RegistryValue):
            def name(self):
                return 'Short'

            def value_type(self):
                return Registry.RegBin

            def value_type_str(self):
                return 'RegBin'

            def value(self):
                return b'ab'

        evidence = Registry.RegistryValueEvidence(
            'Root', ShortValue(ShortVKRecord()), include_legacy_parsing=True)

        self.assertEqual(b'ab', evidence.raw_data)
        self.assertEqual('ambiguous', evidence.interpretation_status)
        self.assertEqual(b'ab', evidence.legacy_parsing)

    def test_raw_read_failure_remains_evidence_failure(self):
        class MissingVKRecord(object):
            def raw_data(self):
                raise Registry.RegistryParse.ParseException('raw cell unavailable')

            def data_length(self):
                return 4

            def raw_data_length(self):
                return 4

            def offset(self):
                return 0x2000

            def data_offset(self):
                return 0x2004

        class MissingValue(Registry.RegistryValue):
            def name(self):
                return 'Missing'

            def value_type(self):
                return Registry.RegDWord

            def value_type_str(self):
                return 'RegDWord'

        evidence = Registry.RegistryValueEvidence('Root', MissingValue(MissingVKRecord()))

        self.assertEqual(b'', evidence.raw_data)
        self.assertEqual('failed', evidence.interpretation_status)
        self.assertEqual(
            'Registry Parse Exception (raw cell unavailable)',
            evidence.interpretation_error)


if __name__ == '__main__':
    unittest.main(verbosity=2)
