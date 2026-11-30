import copy
import json
import unittest

from unfurl.core import Unfurl
from unfurl.export_contract import (
    CONTRACT_NAME,
    CONTRACT_VERSION,
    JUDGMENT_CHANGED,
    LOSSLESS,
    NEEDS_EVIDENCE,
    load_export,
    normalize_export,
    replay_export,
    verify_migration,
)


def contract(nodes, edges, source=None):
    payload = {
        'contract': {'name': CONTRACT_NAME, 'version': CONTRACT_VERSION},
        'nodes': nodes,
        'edges': edges,
    }
    if source is not None:
        payload['source'] = source
    return payload


def old_query_pair(value='cats'):
    return contract(
        nodes=[
            {'node_id': 1, 'data_type': 'url', 'key': None,
             'value': 'https://example.com/?q=cats', 'label': 'https://example.com/?q=cats',
             'parent_id': None},
            {'node_id': 2, 'data_type': 'url.query', 'key': None, 'value': 'q=cats',
             'label': 'q=cats', 'parent_id': 1},
            {'node_id': 3, 'data_type': 'url.query.pair', 'key': 'q', 'value': value,
             'label': f'q: {value}', 'parent_id': 2},
        ],
        edges=[{'from': 1, 'to': 2}, {'from': 2, 'to': 3}],
    )


def new_split_pair(value='cats', key='q'):
    return contract(
        nodes=[
            {'node_id': 1, 'data_type': 'url', 'key': None,
             'value': 'https://example.com/?q=cats', 'label': 'https://example.com/?q=cats',
             'parent_id': None},
            {'node_id': 2, 'data_type': 'url.query', 'key': None, 'value': 'q=cats',
             'label': 'q=cats', 'parent_id': 1},
            {'node_id': 3, 'data_type': 'url.query.key', 'key': None, 'value': key,
             'label': key, 'parent_id': 2},
            {'node_id': 4, 'data_type': 'url.query.value', 'key': None, 'value': value,
             'label': value, 'parent_id': 2},
        ],
        edges=[{'from': 1, 'to': 2}, {'from': 2, 'to': 3}, {'from': 2, 'to': 4}],
    )


class TestOutcomes(unittest.TestCase):

    def test_split_pair_is_lossless_when_both_parts_survive(self):
        report = verify_migration(old_query_pair(), new_split_pair())

        self.assertEqual(report.counts['old_facts'], 3)
        self.assertEqual(report.counts[LOSSLESS], 3)
        self.assertEqual(report.counts[NEEDS_EVIDENCE], 0)
        self.assertEqual(report.counts[JUDGMENT_CHANGED], 0)

        pair = [finding for finding in report.findings
                if finding.old.node_id == 3][0]
        self.assertEqual(pair.status.value, LOSSLESS)
        self.assertEqual(pair.new[0].data_type, 'url.query.key')
        self.assertEqual(pair.new[1].data_type, 'url.query.value')
        self.assertEqual([fact.value for fact in pair.new], ['q', 'cats'])

    def test_a_changed_value_is_a_changed_judgment(self):
        report = verify_migration(old_query_pair(), new_split_pair(value='dogs'))

        pair = [finding for finding in report.findings
                if finding.old.node_id == 3][0]
        self.assertEqual(pair.status.value, JUDGMENT_CHANGED)
        self.assertIn("value was 'cats'", pair.reason)
        self.assertEqual(sorted(fact.value for fact in pair.new), ['dogs', 'q'])

    def test_missing_old_fields_require_evidence(self):
        old = {
            'nodes': [
                {'id': 1, 'label': 'https://example.com/?q=cats'},
                {'id': 2, 'label': 'q: cats'},
            ],
            'edges': [{'from': 1, 'to': 2}],
        }
        new = new_split_pair()

        report = verify_migration(old, new)
        for finding in report.findings:
            self.assertEqual(finding.status.value, NEEDS_EVIDENCE)
            self.assertIn('data_type', finding.missing_evidence)
            self.assertIn('value', finding.missing_evidence)

    def test_no_fields_are_invented_for_an_old_export(self):
        old = {
            'nodes': [
                {'id': 1, 'label': 'https://example.com/?q=cats'},
                {'id': 2, 'label': 'q: cats'},
            ],
            'edges': [{'from': 1, 'to': 2}],
        }
        before = copy.deepcopy(old)

        report = verify_migration(old, new_split_pair())
        self.assertEqual(old, before)

        for finding in report.findings:
            observed = finding.to_dict()['old']
            self.assertNotIn('data_type', observed)
            self.assertNotIn('value', observed)
            self.assertNotIn('parent_id', observed)

    def test_new_only_facts_are_listed_but_not_counted_as_migrated(self):
        report = verify_migration(old_query_pair(), new_split_pair())

        introduced = report.to_dict()['introduced']
        self.assertEqual(report.counts['introduced_facts'], len(introduced))
        self.assertTrue(all('node_id' in fact for fact in introduced))

    def test_a_new_export_without_values_cannot_prove_a_change(self):
        new_vis = {
            'nodes': [
                {'id': 1, 'label': 'https://example.com/?q=cats'},
                {'id': 3, 'label': 'q: dogs'},
            ],
            'edges': [{'from': 1, 'to': 3}],
        }
        report = verify_migration(old_query_pair(), new_vis)

        pair = [finding for finding in report.findings
                if finding.old.node_id == 3][0]
        self.assertEqual(pair.status.value, NEEDS_EVIDENCE)
        self.assertIn('new_export_match', pair.missing_evidence)

    def test_a_type_rename_with_the_same_value_is_lossless(self):
        old = contract(
            nodes=[
                {'node_id': 1, 'data_type': 'url', 'key': None, 'value': 'x',
                 'parent_id': None},
                {'node_id': 2, 'data_type': 'timestamp', 'key': None, 'value': '1735689600',
                 'parent_id': 1},
            ],
            edges=[{'from': 1, 'to': 2}],
        )
        new = contract(
            nodes=[
                {'node_id': 1, 'data_type': 'url', 'key': None, 'value': 'x',
                 'parent_id': None},
                {'node_id': 2, 'data_type': 'epoch-seconds', 'key': None,
                 'value': '1735689600', 'parent_id': 1},
            ],
            edges=[{'from': 1, 'to': 2}],
        )

        report = verify_migration(old, new)
        finding = [item for item in report.findings if item.old.node_id == 2][0]
        self.assertEqual(finding.status.value, LOSSLESS)


class TestSourceChain(unittest.TestCase):

    def test_chain_is_replayed_from_stored_links(self):
        event = normalize_export(old_query_pair())
        verifier_report = verify_migration(old_query_pair(), new_split_pair())

        self.assertTrue(verifier_report.source_chain['replayable'])
        self.assertEqual(event.parent_chain(3), (1, 2, 3))

        pair = [finding for finding in verifier_report.findings
                if finding.old.node_id == 3][0]
        self.assertEqual(pair.source_chain, (1, 2, 3))

    def test_missing_parent_is_not_papered_over(self):
        old = old_query_pair()
        old['nodes'][2]['parent_id'] = 99
        old['edges'] = [{'from': 1, 'to': 2}]

        pair = [finding for finding in verify_migration(old, old_query_pair()).findings
                if finding.old.node_id == 3][0]
        self.assertEqual(pair.status.value, NEEDS_EVIDENCE)
        self.assertIn('source_chain', pair.missing_evidence)
        self.assertFalse(pair.source_chain_replayable)

    def test_parent_id_and_edges_must_agree(self):
        old = old_query_pair()
        old['nodes'][2]['parent_id'] = 1

        pair = [finding for finding in verify_migration(old, new_split_pair()).findings
                if finding.old.node_id == 3][0]
        self.assertEqual(pair.status.value, NEEDS_EVIDENCE)
        self.assertIn('source_chain', pair.missing_evidence)


class TestRealProtoSplit(unittest.TestCase):

    def test_old_proto_container_migrates_to_proto_dict(self):
        instance = Unfurl(remote_lookups=False)
        instance.add_to_queue(
            data_type='url', key=None,
            value='CkQKCEpvaG4gRG9lENIJGhBqZG9lQGV4YW1wbGUuY29tIOr//////////wEoks28w/3B2LS5'
                  'ATF90LNZ9TkSQDoEABI0Vg==')
        instance.parse_queue()
        new = instance.generate_local_export()

        old = copy.deepcopy(new)
        container_ids = []
        for node in old['nodes']:
            if node['data_type'] in ('proto.dict', 'proto.list'):
                container_ids.append(node['node_id'])
                node['data_type'] = 'proto'

        report = verify_migration(old, new)
        findings = {finding.old.node_id: finding for finding in report.findings}
        for node_id in container_ids:
            self.assertEqual(findings[node_id].status.value, LOSSLESS)
            self.assertIn(findings[node_id].new[0].data_type,
                          ('proto.dict', 'proto.list'))


class TestReplayAndLoading(unittest.TestCase):

    def test_replay_uses_the_recorded_source_not_the_labels(self):
        old = contract(
            nodes=[{'node_id': 1, 'data_type': 'url', 'key': None,
                    'value': 'https://example.com/?q=cats', 'label': 'wrong label',
                    'parent_id': None}],
            edges=[],
            source={'node_id': 1, 'data_type': 'url', 'key': None,
                    'value': 'https://example.com/?q=cats'},
        )

        replayed = replay_export(old)
        self.assertEqual(replayed['nodes'][0]['value'], 'https://example.com/?q=cats')
        self.assertGreater(len(replayed['nodes']), 1)

        report = verify_migration(old)
        self.assertEqual(report.findings[0].status.value, LOSSLESS)

    def test_legacy_cli_python_repr_can_be_read(self):
        instance = Unfurl()
        instance.add_to_queue(
            data_type='url', key=None, value='https://example.com/?q=cats')
        instance.parse_queue()

        legacy_text = repr(instance.generate_full_json())
        loaded = load_export(legacy_text)
        self.assertIsInstance(loaded, dict)
        self.assertEqual(loaded['nodes'][0]['value'], 'https://example.com/?q=cats')

    def test_versioned_export_is_json_serializable_for_simple_values(self):
        instance = Unfurl()
        instance.add_to_queue(
            data_type='url', key=None, value='https://example.com/?q=cats')
        instance.parse_queue()

        exported = instance.generate_local_export()
        self.assertEqual(exported['contract']['name'], CONTRACT_NAME)
        self.assertEqual(exported['contract']['version'], CONTRACT_VERSION)
        self.assertTrue(all({'from', 'to'} == set(edge) for edge in exported['edges']))
        self.assertEqual(exported['source']['value'], 'https://example.com/?q=cats')
        json.dumps(exported)

    def test_report_has_the_three_outcome_buckets(self):
        payload = verify_migration(
            old_query_pair(), new_split_pair(value='dogs')).to_dict()

        self.assertEqual(set(payload) >= {
            'lossless', 'needs_evidence', 'judgment_changed', 'introduced'}, True)
        self.assertEqual(
            payload['counts']['lossless'] + payload['counts']['needs_evidence']
            + payload['counts']['judgment_changed'],
            payload['counts']['old_facts'])


if __name__ == '__main__':
    unittest.main()
