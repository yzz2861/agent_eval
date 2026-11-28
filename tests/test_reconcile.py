"""Tests for collision-safe, three-way directory receipt reconciliation."""

from __future__ import print_function
import json
import unittest

import olefile


class TestDirectoryManifest(unittest.TestCase):

    def setUp(self):
        self.ole_file = 'tests/images/test-ole-file.doc'

    def test_manifest_keeps_stable_sids_for_original_file(self):
        with olefile.OleFileIO(self.ole_file) as ole:
            listed = ole.listdir()
            entries = ole.listdir_entries(streams=True, storages=True)
        self.assertEqual(len(listed), len(entries))
        self.assertEqual(len(set(entry['sid'] for entry in entries)),
                         len(entries))
        for entry in entries:
            self.assertIn(list(entry['path']), listed)
            self.assertEqual(entry['path'][-1], entry['name'])
            self.assertEqual(entry['type'], 'stream')
            self.assertEqual(entry['stable_key'], 'sid:%d' % entry['sid'])


class TestThreeWaySignoff(unittest.TestCase):

    def setUp(self):
        self.ole_file = 'tests/images/test-ole-file.doc'
        self.manifest = olefile.directory_manifest(self.ole_file)

    def test_original_labels_and_merged_manifest_align(self):
        labels = {entry['sid']: 'receipt-%d' % entry['sid']
                  for entry in self.manifest}
        merged = {'receipt-%d' % entry['sid']: {'source_sid': entry['sid']}
                  for entry in self.manifest}
        result = olefile.three_way_compare(
            self.ole_file, labels, merged)

        self.assertTrue(result.signed_off)
        self.assertEqual(result.summary['matched'], len(self.manifest))
        self.assertEqual(result.quarantined, [])
        for item in result.matched:
            self.assertEqual(item['source_sid'], item['approved']['source_sid'])
            self.assertEqual(item['source_sid'], item['merged']['source_sid'])

    def test_approved_index_accepts_paths_and_records(self):
        labels = [{'source_path': entry['path'],
                   'label': 'receipt-%s' % entry['sid']}
                  for entry in self.manifest]
        merged = [{'label': 'receipt-%s' % entry['sid'],
                   'source': entry['path']}
                  for entry in self.manifest]
        result = olefile.three_way_compare(
            self.ole_file, approved_labels=labels, merged_manifest=merged)
        self.assertTrue(result.signed_off)

    def test_duplicate_display_name_is_never_folded_into_one_item(self):
        original = [
            {'sid': 11, 'path': ('Store', 'same'), 'type': 'stream'},
            {'sid': 12, 'path': ('Store', 'same'), 'type': 'stream'},
        ]
        labels = {11: 'receipt-a', 12: 'receipt-b'}
        merged = ['receipt-a', 'receipt-b']
        result = olefile.three_way_compare(original, labels, merged)

        self.assertFalse(result.signed_off)
        self.assertEqual(result.summary['source_name_collisions'], 1)
        self.assertEqual(result.summary['matched'], 2)
        self.assertEqual(result.unmatched_approved, [])

    def test_two_streams_under_one_approved_label_are_quarantined(self):
        original = [
            {'sid': 11, 'path': ('Store', 'same'), 'type': 'stream'},
            {'sid': 12, 'path': ('Store', 'same'), 'type': 'stream'},
        ]
        labels = {11: 'one-name', 12: 'one-name'}
        merged = {'one-name': {'source_sid': 11}}
        result = olefile.three_way_compare(original, labels, merged)

        self.assertFalse(result.signed_off)
        collision = [item for item in result.collisions
                     if item['reason'] == 'approval_label_collision']
        self.assertEqual(len(collision), 1)
        self.assertEqual([entry['sid'] for entry in collision[0]['originals']],
                         [11, 12])
        issue = [item for item in result.quarantined
                 if item['status'] == 'approval_label_collision'][0]
        self.assertEqual([entry['sid'] for entry in issue['originals']],
                         [11, 12])

    def test_source_storage_rename_is_retained(self):
        original = [
            {'sid': 12, 'path': ('Archive A', 'stream'), 'type': 'stream'},
        ]
        labels = {12: 'receipt-12'}
        merged = {'receipt-12': {'source_path': ('Archive B', 'stream')}}
        result = olefile.three_way_compare(original, labels, merged)

        self.assertFalse(result.signed_off)
        issue = result.quarantined[0]
        self.assertEqual(issue['status'], 'source_storage_renamed')
        self.assertEqual(issue['original']['sid'], 12)
        self.assertEqual(issue['original']['path'],
                         ('Archive A', 'stream'))
        self.assertEqual(issue['merged']['source_path'],
                         ('Archive B', 'stream'))

    def test_approved_label_with_renamed_storage_is_retained(self):
        original = [
            {'sid': 12, 'path': ('Archive A', 'stream'), 'type': 'stream'},
        ]
        result = olefile.three_way_compare(
            original, {('Archive B', 'stream'): 'receipt-12'}, {})

        self.assertFalse(result.signed_off)
        issue = result.quarantined[0]
        self.assertEqual(issue['status'], 'source_storage_renamed')
        self.assertEqual(issue['original']['sid'], 12)
        self.assertEqual(issue['approved']['source_path'],
                         ('Archive B', 'stream'))

    def test_storages_and_their_streams_match_level_by_level(self):
        original = [
            {'sid': 5, 'path': ('Store',), 'type': 'storage'},
            {'sid': 6, 'path': ('Store', 'stream'), 'type': 'stream'},
        ]
        labels = {5: 'store-label', 6: 'stream-label'}
        merged = {
            'store-label': {'source_sid': 5},
            'stream-label': {'source_sid': 6},
        }
        result = olefile.three_way_compare(
            original, labels, merged, include_storages=True)
        self.assertTrue(result.signed_off)
        self.assertEqual(result.summary['matched'], 2)
        self.assertEqual([item['source_path'] for item in result.matched],
                         [('Store',), ('Store', 'stream')])

    def test_missing_label_and_orphan_manifest_entries_are_retained(self):
        original = [
            {'sid': 12, 'path': ('Archive', 'stream'), 'type': 'stream'},
        ]
        result = olefile.three_way_compare(
            original, {}, {'unknown-label': {'name': 'unknown-label'}})

        self.assertFalse(result.signed_off)
        self.assertEqual([item['status'] for item in result.quarantined],
                         ['missing_label'])
        self.assertEqual(result.unmatched_original[0]['path'],
                         ('Archive', 'stream'))
        self.assertEqual(result.unmatched_merged[0]['label'], 'unknown-label')

    def test_merged_display_name_must_match_approved_label(self):
        original = [
            {'sid': 12, 'path': ('Archive', 'stream'), 'type': 'stream'},
        ]
        labels = {12: 'approved-name'}
        merged = {'approved-name': {'name': 'draft-name', 'source_sid': 12}}
        result = olefile.three_way_compare(original, labels, merged)

        self.assertFalse(result.signed_off)
        self.assertEqual(result.quarantined[0]['status'], 'label_mismatch')

    def test_result_is_mapping_compatible_and_serializable_shape(self):
        labels = {entry['sid']: 'label-%d' % entry['sid']
                  for entry in self.manifest}
        merged = ['label-%d' % entry['sid'] for entry in self.manifest]
        result = olefile.compare_receipts(self.ole_file, labels, merged)
        data = result.to_dict()
        self.assertIn('matched', data)
        self.assertIn('quarantined', data)
        self.assertEqual(data['status'], 'signed_off')
        json.dumps(result.to_dict(json_safe=True))
        self.assertEqual(json.loads(result.to_json())['status'], 'signed_off')


if __name__ == '__main__':
    unittest.main()
