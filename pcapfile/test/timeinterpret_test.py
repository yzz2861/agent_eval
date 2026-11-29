#!/usr/bin/env python
"""Tests for the optional wrapped-timestamp interpretation layer."""

import io
import struct
import unittest

from pcapfile import savefile
from pcapfile import timeinterpret as ti


M32 = 1 << 32


class NamedBytesIO(io.BytesIO):
    name = '<memory>'


def make_pcap(records, byte_order='<', nanosecond=False, linktype=1):
    magic = 0xa1b23c4d if nanosecond else 0xa1b2c3d4
    header = struct.pack(byte_order + 'IHHIIII', magic, 2, 4, 0, 0,
                         65535, linktype)
    body = []
    for seconds, fraction in records:
        payload = b'\x00'
        body.append(struct.pack(byte_order + 'IIII', seconds, fraction,
                                len(payload), len(payload)))
        body.append(payload)
    return NamedBytesIO(header + b''.join(body))


def load_pcap(records, **kwargs):
    handle = make_pcap(records, **kwargs)
    return savefile.load_savefile(handle)


class TestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        print('[+] testing wrapped timestamp interpretation...')

    def test_one_wrap(self):
        raw = [M32 - 3, M32 - 2, M32 - 1, 0, 1, 2]
        cap = load_pcap([(value, 0) for value in raw])

        # The standard reader still exposes exactly what was on disk.
        self.assertEqual([packet.timestamp for packet in cap.packets], raw)
        self.assertEqual([packet.timestamp_us for packet in cap.packets],
                         [0] * len(raw))

        result = cap.interpret_time(
            window=(M32 - 3, (M32 + 2, 0)),
            wrap=ti.WrapModel(bits=32))
        self.assertTrue(result.consistent)
        self.assertFalse(result.ambiguous)
        interpretation = result.require_unique()
        self.assertEqual(list(interpretation.wraps),
                         [0, 0, 0, 1, 1, 1])
        self.assertEqual(interpretation.wrap_events, 1)
        self.assertEqual(list(interpretation.seconds),
                         [M32 - 3, M32 - 2, M32 - 1, M32, M32 + 1, M32 + 2])
        self.assertEqual(interpretation.precision, 'microsecond')
        self.assertEqual(interpretation.records[0].bit_width, 32)

        # Raw values were not rewritten by the interpretation layer.
        self.assertEqual([packet.timestamp for packet in cap.packets], raw)

    def test_multiple_gaps(self):
        raw = [250, 253, 2, 5, 200, 3]
        result = ti.interpret_timestamps(
            raw, window=(240, 522), wrap=ti.WrapModel(bits=8))
        self.assertEqual(len(result), 1)
        interpretation = result[0]
        self.assertEqual(list(interpretation.wraps), [0, 0, 1, 1, 1, 2])
        self.assertEqual(interpretation.wrap_events, 2)
        self.assertEqual(interpretation.total_wraps, 2)
        self.assertEqual(interpretation.sum_wrap_offsets, 5)
        self.assertEqual(list(interpretation.seconds),
                         [250, 253, 258, 261, 456, 515])

    def test_all_feasible_interpretations_are_kept(self):
        result = ti.interpret_timestamps(
            [M32 - 1, 0], window=(M32 - 5, 2 * M32 + 5),
            wrap=ti.WrapModel(bits=32))
        self.assertTrue(result.consistent)
        self.assertTrue(result.ambiguous)
        self.assertEqual(sorted(item.wraps for item in result),
                         [(0, 1), (0, 2), (1, 2)])

    def test_contradictory_anchors_report_minimal_core(self):
        result = ti.interpret_timestamps(
            [100, 50], window=(0, M32), wrap=ti.WrapModel(bits=32),
            anchors={0: 100, 1: 50})
        self.assertFalse(result.consistent)
        self.assertEqual(len(result.conflicts), 1)
        conflict = result.conflicts[0]
        self.assertTrue(conflict.minimal)
        self.assertEqual(conflict.kinds, ('order', 'anchor'))
        # The core really is minimal: dropping the order constraint makes the
        # remaining packet anchors independently satisfiable.
        anchor_indexes = [constraint.packet
                          for constraint in result.minimal_constraints
                          if constraint.kind == 'anchor']
        self.assertEqual(len(anchor_indexes), 1)
        independent = ti.interpret_timestamps(
            [100, 50], window=(0, M32), wrap=ti.WrapModel(bits=32),
            anchors={anchor_indexes[0]: 100 if anchor_indexes[0] == 0 else 50},
            order=False)
        self.assertTrue(independent.consistent)

    def test_two_anchors_and_order_form_minimal_core(self):
        # Each anchor alone is consistent with the window and packet order;
        # together they put packet 0 after packet 1.
        result = ti.interpret_timestamps(
            [0, 5], window=(0, 100), wrap=ti.WrapModel(modulus=10),
            anchors={0: 20, 1: 15})
        self.assertFalse(result.consistent)
        self.assertEqual(result.conflicts[0].kinds,
                         ('order', 'anchor', 'anchor'))
        self.assertEqual(result.conflicts[0].packets, (0, 1))

    def test_window_and_anchor_conflict(self):
        result = ti.interpret_timestamps(
            [100], window=(100, 100), wrap=ti.WrapModel(bits=32),
            anchors={0: 100 + M32})
        self.assertFalse(result.consistent)
        self.assertEqual(result.conflicts[0].kinds, ('window', 'anchor'))

    def test_nanosecond_big_endian_metadata(self):
        raw = [M32 - 1, 0]
        fractions = [999999999, 1]
        cap = load_pcap(list(zip(raw, fractions)), byte_order='>',
                        nanosecond=True)
        result = cap.interpret_time(
            window=((M32 - 1, 999999999), (M32, 1)),
            wrap=ti.WrapModel(bits=32))
        self.assertEqual(len(result), 1)
        interpretation = result[0]
        self.assertEqual(interpretation.precision, 'nanosecond')
        self.assertEqual(interpretation.resolution, 10 ** 9)
        self.assertEqual([record.byte_order
                          for record in interpretation.records],
                         ['big', 'big'])
        self.assertEqual(list(interpretation.wraps), [0, 1])
        self.assertEqual(list(interpretation.fractions), fractions)
        self.assertEqual(str(interpretation.timestamps[0]),
                         str(M32 - 1) + '.999999999')
        self.assertEqual(str(interpretation.timestamps[1]),
                         str(M32) + '.000000001')

    def test_no_era_guessing_without_bound(self):
        with self.assertRaises(ti.UnboundedTimeModel):
            ti.interpret_timestamps([0, 1], wrap=ti.WrapModel(bits=32))

    def test_wrap_limit_can_be_conflicting(self):
        result = ti.interpret_timestamps(
            [M32 - 1, 0], window=(M32 - 1, M32),
            wrap=ti.WrapModel(bits=32, max_wraps=0))
        self.assertFalse(result.consistent)
        self.assertIn('wrap_limit', result.conflicts[0].kinds)

    def test_result_serialisation(self):
        result = ti.interpret_timestamps(
            [M32 - 1, 0], window=(M32 - 1, M32),
            wrap=ti.WrapModel(bits=32))
        payload = result.to_dict()
        self.assertTrue(payload['consistent'])
        self.assertEqual(payload['interpretations'][0]['wraps'], [0, 1])
        self.assertEqual(payload['interpretations'][0]['total_wraps'], 1)
        self.assertEqual(payload['raw'][0]['bit_width'], 32)

    def test_optional_loader_entry_point(self):
        cap = savefile.load_savefile(
            make_pcap([(M32 - 1, 0), (0, 0)]),
            interpret={'window': (M32 - 1, M32),
                       'wrap': ti.WrapModel(bits=32)})
        self.assertEqual([packet.timestamp for packet in cap.packets],
                         [M32 - 1, 0])
        self.assertEqual(cap.time_interpretation[0].wraps, (0, 1))

    def test_reader_facade(self):
        reader = savefile.Reader(make_pcap([(M32 - 1, 0), (0, 0)]))
        self.assertEqual([packet.timestamp for packet in reader.packets],
                         [M32 - 1, 0])
        result = reader.interpret_time(window=(M32 - 1, M32),
                                       wrap=ti.WrapModel(bits=32))
        self.assertEqual(result[0].wraps, (0, 1))


if __name__ == '__main__':
    unittest.main()
