import sys
import types
import unittest

from unfurl import parsers
from unfurl.core import Unfurl


LITERAL_PARSER = 'parse_fact_literal_sample'
DERIVED_PARSER = 'parse_fact_derived_sample'
TEST_URL = 'https://example.org/facts?candidate=42'


def literal_parser_run(unfurl, node):
    if node.node_id != 1:
        return

    unfurl.add_to_queue(
        data_type='test.fact', key='candidate', value='42',
        parent_id=node.node_id, fact_kind=Unfurl.FACT_KIND_LITERAL)


def derived_parser_run(unfurl, node):
    if node.node_id == 1:
        unfurl.add_to_queue(
            data_type='test.derived.source', key='candidate_source',
            value='answer=42', parent_id=node.node_id,
            fact_kind=Unfurl.FACT_KIND_DERIVED)
    elif (node.data_type == 'test.derived.source'
          and node.value == 'answer=42'):
        unfurl.add_to_queue(
            data_type='test.fact', key='candidate', value='42',
            parent_id=node.node_id, fact_kind=Unfurl.FACT_KIND_DERIVED)


class TestFactProtocol(unittest.TestCase):

    def test_url_extraction_and_interpretation_have_different_strengths(self):
        unfurl = Unfurl(remote_lookups=False)
        unfurl.add_to_queue(
            data_type='url', key=None,
            value='https://example.test/a?lang=en&q=a%20b')
        unfurl.parse_queue()
        result = unfurl.generate_full_json()

        def fact_for(data_type, key, value):
            matches = [
                fact for fact in result['facts']
                if fact['data_type'] == data_type
                and fact['key'] == key
                and fact['value'] == value
            ]
            self.assertEqual(1, len(matches))
            return matches[0]

        scheme = fact_for('url.scheme', 'Scheme', 'https')
        decoded_query = fact_for('url.query.pair', 'q', 'a b')
        language = fact_for('descriptor', 'Language', 'English')

        self.assertEqual(Unfurl.FACT_KIND_LITERAL, scheme['fact_kind'])
        self.assertEqual(Unfurl.FACT_KIND_DERIVED, decoded_query['fact_kind'])
        self.assertEqual(Unfurl.FACT_KIND_DERIVED, language['fact_kind'])

    def run_sample(self, include_literal=True, include_derived=True):
        enabled_parsers = []
        parser_modules = {}

        if include_literal:
            module = types.ModuleType(LITERAL_PARSER)
            module.run = literal_parser_run
            parser_modules[LITERAL_PARSER] = module
            enabled_parsers.append(LITERAL_PARSER)

        if include_derived:
            module = types.ModuleType(DERIVED_PARSER)
            module.run = derived_parser_run
            parser_modules[DERIVED_PARSER] = module
            enabled_parsers.append(DERIVED_PARSER)

        original_parsers = parsers.__all__[:]
        original_modules = {
            name: sys.modules.get(f'unfurl.parsers.{name}')
            for name in parser_modules
        }
        parsers.__all__[:] = enabled_parsers
        sys.modules.update({
            f'unfurl.parsers.{name}': module
            for name, module in parser_modules.items()
        })

        try:
            unfurl = Unfurl(remote_lookups=False)
            unfurl.add_to_queue(data_type='url', key=None, value=TEST_URL)
            unfurl.parse_queue()
            return unfurl.generate_full_json()
        finally:
            parsers.__all__[:] = original_parsers
            for name, module in original_modules.items():
                if module is None:
                    sys.modules.pop(f'unfurl.parsers.{name}', None)
                else:
                    sys.modules[f'unfurl.parsers.{name}'] = module

    def test_same_value_from_two_chains_is_merged_with_provenance(self):
        result = self.run_sample()

        self.assertEqual({
            'version': Unfurl.FACT_PROTOCOL_VERSION,
            'offline': True,
            'merge_key': ['data_type', 'key', 'value'],
            'strengths': Unfurl.FACT_STRENGTHS,
            'literal_parsers': sorted(Unfurl.LITERAL_PARSER_NAMES),
        }, result['fact_protocol'])

        matching_facts = [
            fact for fact in result['facts']
            if fact['data_type'] == 'test.fact'
            and fact['key'] == 'candidate'
            and fact['value'] == '42'
        ]
        self.assertEqual(1, len(matching_facts))
        fact = matching_facts[0]

        self.assertEqual(Unfurl.FACT_KIND_LITERAL, fact['fact_kind'])
        literal_strength = Unfurl.FACT_STRENGTHS[Unfurl.FACT_KIND_LITERAL]
        self.assertEqual(literal_strength, fact['strength'])
        self.assertTrue(fact['merged'])
        self.assertEqual(2, fact['assertion_count'])
        self.assertEqual(2, len(fact['assertions']))

        assertions = {
            assertion['parser']: assertion
            for assertion in fact['assertions']
        }
        self.assertEqual({LITERAL_PARSER, DERIVED_PARSER}, set(assertions))
        self.assertEqual(
            {LITERAL_PARSER, DERIVED_PARSER},
            {source['parser'] for source in fact['sources']})
        self.assertEqual(
            {f'assertion-{node_id}' for node_id in
             (assertions[LITERAL_PARSER]['node_id'],
              assertions[DERIVED_PARSER]['node_id'])},
            {source['assertion_id'] for source in fact['sources']})
        self.assertEqual(
            {LITERAL_PARSER, DERIVED_PARSER},
            {assertion['depends_on_parser']
             for assertion in assertions.values()})
        self.assertEqual(
            Unfurl.FACT_KIND_LITERAL,
            assertions[LITERAL_PARSER]['fact_kind'])
        self.assertEqual(
            Unfurl.FACT_KIND_DERIVED,
            assertions[DERIVED_PARSER]['fact_kind'])

        literal_chains = assertions[LITERAL_PARSER]['generation_chains']
        derived_chains = assertions[DERIVED_PARSER]['generation_chains']
        self.assertEqual(1, len(literal_chains))
        self.assertEqual(1, len(derived_chains))
        self.assertEqual(
            1, literal_chains[0]['node_ids'][0])
        self.assertEqual(
            assertions[LITERAL_PARSER]['node_id'],
            literal_chains[0]['node_ids'][-1])
        self.assertEqual(1, derived_chains[0]['node_ids'][0])
        self.assertEqual(
            assertions[DERIVED_PARSER]['node_id'],
            derived_chains[0]['node_ids'][-1])
        self.assertLess(
            len(literal_chains[0]['node_ids']),
            len(derived_chains[0]['node_ids']))
        self.assertEqual(
            literal_chains[0]['steps'][-1]['fact_kind'],
            Unfurl.FACT_KIND_LITERAL)
        self.assertEqual(
            derived_chains[0]['steps'][-1]['fact_kind'],
            Unfurl.FACT_KIND_DERIVED)

    def test_removing_literal_parser_invalidates_only_literal_assertion(self):
        result = self.run_sample(include_literal=False)
        fact = self.find_candidate_fact(result)

        self.assertEqual(1, fact['assertion_count'])
        self.assertEqual([DERIVED_PARSER], [
            assertion['parser'] for assertion in fact['assertions']])
        self.assertFalse(fact['merged'])
        self.assertEqual(Unfurl.FACT_KIND_DERIVED, fact['fact_kind'])

    def test_removing_derived_parser_invalidates_only_derived_assertion(self):
        result = self.run_sample(include_derived=False)
        fact = self.find_candidate_fact(result)

        self.assertEqual(1, fact['assertion_count'])
        self.assertEqual([LITERAL_PARSER], [
            assertion['parser'] for assertion in fact['assertions']])
        self.assertFalse(fact['merged'])
        self.assertEqual(Unfurl.FACT_KIND_LITERAL, fact['fact_kind'])

    @staticmethod
    def find_candidate_fact(result):
        matching_facts = [
            fact for fact in result['facts']
            if fact['data_type'] == 'test.fact'
            and fact['key'] == 'candidate'
            and fact['value'] == '42'
        ]
        assert len(matching_facts) == 1
        return matching_facts[0]
