import json
import unittest

from unfurl import provenance
from unfurl.core import Unfurl


def find_nodes(unfurl_instance, value):
    return [node for node in unfurl_instance.nodes.values() if node.value == value]


def provenance_of(node):
    return provenance.DecodedString.from_dict(node.extra_options['provenance'])


class TestPercentDecodeUnits(unittest.TestCase):
    """The decoder itself: unit kinds, minimal fragments, replay."""

    def test_delimiter_escapes_trace_to_minimal_fragment(self):
        decoded = provenance.percent_decode('a%26b%3Dc')
        self.assertEqual('a&b=c', decoded.text)
        self.assertEqual(
            [provenance.RAW, provenance.ESCAPE, provenance.RAW,
             provenance.ESCAPE, provenance.RAW],
            [unit.kind for unit in decoded.units])

        # "&" came from exactly "%26", not the whole value.
        trace = decoded.trace(decoded.text.index('&'))
        self.assertEqual('%26', trace.origin_text)
        self.assertEqual((1, 4), trace.origin_span)
        self.assertEqual('&', trace.replay())

        trace = decoded.trace(decoded.text.index('='))
        self.assertEqual('%3D', trace.origin_text)
        self.assertEqual('=', trace.replay())

        # A raw character traces to itself alone.
        trace = decoded.trace(0)
        self.assertEqual('a', trace.origin_text)
        self.assertEqual('a', trace.replay())

    def test_multibyte_character_is_one_unicode_unit(self):
        decoded = provenance.percent_decode('x%E4%B8%ADy')
        self.assertEqual('x中y', decoded.text)

        unit = decoded.unit_at(1)
        self.assertEqual(provenance.UNICODE, unit.kind)
        self.assertEqual('中', unit.text)

        # The same bytes also exist as three individual escape units: each
        # byte takes part in both interpretations, recorded as components.
        self.assertEqual(((1, 4), (4, 7), (7, 10)), unit.components)

        trace = decoded.trace(1)
        self.assertEqual('%E4%B8%AD', trace.origin_text)
        self.assertEqual('中', trace.replay())

    def test_nested_encoding_composes_layers(self):
        first = provenance.percent_decode('%2526')
        self.assertEqual('%26', first.text)

        second = first.decode()
        self.assertEqual('&', second.text)
        self.assertEqual(2, second.depth)

        # Two layers down, the character still traces to the original input.
        trace = second.trace(0)
        self.assertEqual('%2526', trace.origin_text)
        self.assertEqual('&', trace.replay())

    def test_no_silent_double_decoding(self):
        # One pass decodes once; "%25" -> "%" is output, not a new escape.
        self.assertEqual('%26', provenance.percent_decode('%2526').text)
        self.assertEqual('%', provenance.percent_decode('%25').text)

        # Re-decoding is only possible as explicit composition.
        with self.assertRaises(ValueError):
            provenance.percent_decode('%26', parent=provenance.percent_decode('%41'))
        with self.assertRaises(TypeError):
            provenance.percent_decode('%26', parent='%26')

    def test_invalid_percent_escape_kept_as_written(self):
        for value, kept, reason_part in (
                ('100%', '%', 'truncated percent escape'),
                ('a%', '%', 'truncated percent escape'),
                ('%2G', '%2G', 'invalid hex digits'),
                ('%ZZ', '%ZZ', 'invalid hex digits')):
            decoded = provenance.percent_decode(value)
            self.assertEqual(value, decoded.text)
            errors = [u for u in decoded.units if u.kind == provenance.ERROR]
            self.assertEqual(1, len(errors))
            self.assertEqual(kept, errors[0].text)
            self.assertIn(reason_part, errors[0].reason)

    def test_invalid_utf8_kept_as_written(self):
        # A byte that cannot start a UTF-8 sequence.
        decoded = provenance.percent_decode('%FF')
        self.assertEqual('%FF', decoded.text)
        self.assertIn('invalid UTF-8 start byte', decoded.units[0].reason)

        # A multi-byte sequence cut short.
        decoded = provenance.percent_decode('%E4%B8')
        self.assertEqual('%E4%B8', decoded.text)
        self.assertIn('truncated UTF-8 sequence', decoded.units[0].reason)

        # A start byte followed by a non-continuation byte: the bad sequence
        # is kept, the valid escape next to it still decodes.
        decoded = provenance.percent_decode('%C3%28')
        self.assertEqual('%C3(', decoded.text)
        errors = [u for u in decoded.units if u.kind == provenance.ERROR]
        self.assertEqual('%C3', errors[0].text)
        self.assertIn('invalid UTF-8 sequence', errors[0].reason)

    def test_plus_is_space_is_opt_in(self):
        self.assertEqual('a+b', provenance.percent_decode('a+b').text)

        decoded = provenance.percent_decode('a+b', plus_is_space=True)
        self.assertEqual('a b', decoded.text)
        unit = decoded.unit_at(1)
        self.assertEqual(provenance.ESCAPE, unit.kind)

        trace = decoded.trace(1)
        self.assertEqual('+', trace.origin_text)
        self.assertEqual(' ', trace.replay())

    def test_every_character_traces_and_replays(self):
        decoded = provenance.percent_decode('q=%E4%B8%AD%26%ZZx+', plus_is_space=True)
        expected_origins = {
            '中': '%E4%B8%AD', '&': '%26', '%': '%ZZ', 'Z': '%ZZ', ' ': '+'}
        for index, char in enumerate(decoded.text):
            trace = decoded.trace(index)
            self.assertEqual(trace.derived_text, trace.replay())
            if char in expected_origins:
                self.assertEqual(expected_origins[char], trace.origin_text)

    def test_serialization_round_trip(self):
        decoded = provenance.percent_decode('%2526').decode()
        restored = provenance.DecodedString.from_dict(
            json.loads(json.dumps(decoded.to_dict())))
        self.assertEqual(2, restored.depth)
        trace = restored.trace(0)
        self.assertEqual('%2526', trace.origin_text)
        self.assertEqual('&', trace.replay())


class TestUnquoteEdgeProvenance(unittest.TestCase):
    """The decoding edge in the URL parser, offline on ordinary URLs."""

    def parse(self, url):
        unfurl_instance = Unfurl(remote_lookups=False)
        unfurl_instance.add_to_queue(data_type='url', key=None, value=url)
        unfurl_instance.parse_queue()
        return unfurl_instance

    def test_unquote_edge_records_provenance(self):
        test = self.parse('https://example.com/?q=%2541')
        nodes = [n for n in find_nodes(test, 'A')
                 if n.extra_options and 'provenance' in n.extra_options]
        self.assertEqual(1, len(nodes))

        # The node keeps the default display constraint alongside the map.
        self.assertIn('widthConstraint', nodes[0].extra_options)

        decoded = provenance_of(nodes[0])
        trace = decoded.trace(0)
        self.assertEqual('%41', trace.origin_text)
        self.assertEqual('A', trace.replay())

    def test_nested_encoding_composes_across_the_graph(self):
        test = self.parse('https://example.com/?q=%252541')
        nodes = [n for n in find_nodes(test, 'A')
                 if n.extra_options and 'provenance' in n.extra_options]
        self.assertEqual(1, len(nodes))

        # "%252541" -> "%2541" (parse_qs) -> "%41" -> "A": the edge composed
        # onto the chain recorded by the previous edge rather than decoding
        # silently, so "A" traces back through both unquote layers.
        decoded = provenance_of(nodes[0])
        self.assertEqual(2, decoded.depth)
        trace = decoded.trace(0)
        self.assertEqual('%2541', trace.origin_text)
        self.assertEqual('A', trace.replay())

    def test_multibyte_character_through_the_graph(self):
        test = self.parse('https://example.com/?q=%25E4%25B8%25AD')
        nodes = [n for n in find_nodes(test, '中')
                 if n.extra_options and 'provenance' in n.extra_options]
        self.assertEqual(1, len(nodes))

        decoded = provenance_of(nodes[0])
        unit = decoded.unit_at(0)
        self.assertEqual(provenance.UNICODE, unit.kind)
        self.assertEqual(3, len(unit.components))
        trace = decoded.trace(0)
        self.assertEqual('%E4%B8%AD', trace.origin_text)
        self.assertEqual('中', trace.replay())

    def test_escaped_delimiter_through_the_graph(self):
        test = self.parse('https://example.com/?q=%2526')
        nodes = [n for n in find_nodes(test, '&')
                 if n.extra_options and 'provenance' in n.extra_options]
        self.assertEqual(1, len(nodes))

        decoded = provenance_of(nodes[0])
        trace = decoded.trace(0)
        self.assertEqual('%26', trace.origin_text)
        self.assertEqual('&', trace.replay())

    def test_undecodable_sequence_kept_with_reason(self):
        test = self.parse('https://example.com/?q=%2541%25ZZ')
        nodes = [n for n in find_nodes(test, 'A%ZZ')
                 if n.extra_options and 'provenance' in n.extra_options]
        self.assertEqual(1, len(nodes))
        self.assertIn('kept as written', nodes[0].hover)
        self.assertIn('invalid hex digits', nodes[0].hover)

        decoded = provenance_of(nodes[0])
        errors = [u for u in decoded.units if u.kind == provenance.ERROR]
        self.assertEqual('%ZZ', errors[0].text)
        # The decodable prefix still traced on its own.
        trace = decoded.trace(0)
        self.assertEqual('%41', trace.origin_text)
        self.assertEqual('A', trace.replay())


if __name__ == '__main__':
    unittest.main()
