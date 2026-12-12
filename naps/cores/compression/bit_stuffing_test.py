import random
import unittest
from amaranth import *

from naps.stream.formal_util import verify_stream_output_contract, LegalStreamSource
from naps.stream.sim_util import write_to_stream, read_from_stream
from naps.cores.compression.bit_stuffing import BitStuffer, VariableWidthStream
from naps.util.sim import SimPlatform


class BitStufferTest(unittest.TestCase):
    def assert_bit_stuffer_packets(self, packets, stall_schedule=()):
        platform = SimPlatform()
        m = Module()

        input = VariableWidthStream(8)
        dut = m.submodules.bit_stuffer = BitStuffer(input, 8)
        inputs = [(value, width, last) for packet in packets for value, width, last in packet]
        expected = []
        for packet in packets:
            bit_buffer = 0
            bit_count = 0
            for value, width, _ in packet:
                bit_buffer |= (value & ((1 << width) - 1)) << bit_count
                bit_count += width
                while bit_count >= 8:
                    expected.append((bit_buffer & 0xff, False))
                    bit_buffer >>= 8
                    bit_count -= 8
            expected.append((bit_buffer & 0xff, True))

        def driver():
            received = []
            input_index = 0
            cycle = 0

            yield input.valid.eq(0)
            yield dut.output.ready.eq(0)
            yield

            while input_index < len(inputs) or len(received) < len(expected):
                if input_index < len(inputs):
                    value, width, _ = inputs[input_index]
                    yield input.valid.eq(1)
                    yield input.payload.eq(value)
                    yield input.current_width.eq(width)
                    yield input.last.eq(inputs[input_index][2])
                else:
                    yield input.valid.eq(0)

                ready = cycle not in stall_schedule
                yield dut.output.ready.eq(int(ready))
                input_ready = yield input.ready
                output_valid = yield dut.output.valid
                output_ready = yield dut.output.ready
                if output_valid and output_ready:
                    payload = yield dut.output.payload
                    last = yield dut.output.last
                    received.append((payload, bool(last)))

                input_accepted = bool(input_ready) and input_index < len(inputs)
                yield

                if input_accepted:
                    input_index += 1
                cycle += 1

            yield input.valid.eq(0)
            self.assertEqual(received, expected)
            yield
            self.assertFalse((yield dut.output.valid))
            self.assertEqual((yield dut.output.valid), 0)
            self.assertEqual((yield dut.output.last), 0)

        platform.add_sim_clock("sync", 100e6)
        platform.sim(m, driver)

    def test_masks_garbage_and_pads_short_packets(self):
        packets = [
            [(0b11101, 3, False), (0b10110, 4, True)],
            [(0b101, 0, True)],
            [(0b100, 1, False), (0b110, 2, False), (0b11111, 3, True)],
        ]
        self.assert_bit_stuffer_packets(packets)

    def test_exact_byte_and_garbage_boundaries(self):
        packets = [
            [(0b10101010, 8, True)],
            [(0b11100110, 3, False), (0b11100101, 5, True)],
            [(0b101, 0, False), (0b1100101, 7, True)],
        ]
        self.assert_bit_stuffer_packets(packets)

    def test_random_widths_with_backpressure(self):
        random.seed(24)
        packets = []
        for packet_index in range(8):
            packet = []
            for beat_index in range(random.randrange(1, 12)):
                width = random.randrange(8)
                packet.append((random.randrange(256), width, beat_index == 10))
            if not packet[-1][2]:
                packet[-1] = (packet[-1][0], packet[-1][1], True)
            packets.append(packet)

        self.assert_bit_stuffer_packets(packets, stall_schedule={3, 8, 9, 17, 26, 31, 42})

    def test_continuous_ready_delivers_full_bytes_every_cycle(self):
        random.seed(7)
        packet = []
        for _ in range(40):
            width = random.randrange(1, 8)
            packet.append((random.randrange(256), width, False))
        packet[-1] = (packet[-1][0], packet[-1][1], True)

        platform = SimPlatform()
        m = Module()
        input = VariableWidthStream(8)
        dut = m.submodules.bit_stuffer = BitStuffer(input, 8)
        outputs = []
        bit_buffer = 0
        bit_count = 0
        expected = []
        for value, width, _ in packet:
            bit_buffer |= (value & ((1 << width) - 1)) << bit_count
            bit_count += width
            while bit_count >= 8:
                expected.append((bit_buffer & 0xff, False))
                bit_buffer >>= 8
                bit_count -= 8
        expected.append((bit_buffer, True))

        def driver():
            yield input.valid.eq(1)
            yield dut.output.ready.eq(1)
            yield

            output_cycles = []
            first_output_cycle = None
            for cycle, (value, width, last) in enumerate(packet):
                yield input.payload.eq(value)
                yield input.current_width.eq(width)
                yield input.last.eq(last)
                self.assertTrue((yield input.ready))
                if (yield dut.output.valid):
                    self.assertTrue((yield dut.output.ready))
                    outputs.append(((yield dut.output.payload), (yield dut.output.last)))
                    output_cycles.append(cycle)
                    if first_output_cycle is None:
                        first_output_cycle = cycle
                yield

            yield input.valid.eq(0)
            drain_cycle = len(packet)
            while len(outputs) < len(expected):
                self.assertTrue((yield dut.output.valid))
                outputs.append(((yield dut.output.payload), (yield dut.output.last)))
                output_cycles.append(drain_cycle)
                drain_cycle += 1
                yield

            self.assertIsNotNone(first_output_cycle)
            output_gaps = [b - a for a, b in zip(output_cycles, output_cycles[1:])]
            self.assertEqual(output_gaps, [1] * (len(output_cycles) - 1))
            self.assertLessEqual(output_cycles[-1] - len(packet) + 1, 2)
            yield
            self.assertFalse((yield dut.output.valid))
            self.assertEqual(outputs, expected)

        platform.add_sim_clock("sync", 100e6)
        platform.sim(m, driver)

    def test_basic(self):
        platform = SimPlatform()
        m = Module()

        input_data = ['00000001', '00000011', '00000111', '00001111']

        input = VariableWidthStream(32)
        bit_stuffer = m.submodules.bit_stuffer = BitStuffer(input, 32)

        def write_process():
            for word in input_data:
                yield from write_to_stream(input, payload=int(word, 2), current_width=len(word))

        def read_process():
            read = "{:032b}".format((yield from read_from_stream(bit_stuffer.output)))
            print(read)
            self.assertEqual(read, "".join(reversed(input_data)))

        platform.add_sim_clock("sync", 100e6)
        platform.add_process(write_process, "sync")
        platform.sim(m, read_process)

    def test_advanced(self):
        platform = SimPlatform()
        m = Module()

        input_data = ['1110010', '1101001', '1111101', '1111101', '000110', '11010111000101', '0100111110010011', '011100', '000110', '001110', '1111101', '1100101', '0100111110010011',
                      '111111101101', '111111101111111']

        input = VariableWidthStream(32)
        bit_stuffer = m.submodules.bit_stuffer = BitStuffer(input, 32)

        def write_process():
            for word in input_data:
                yield from write_to_stream(input, payload=int(word, 2), current_width=len(word))

        def read_process():
            read = []
            while True:
                try:
                    read.append("{:032b}".format((yield from read_from_stream(bit_stuffer.output))))
                except TimeoutError:
                    break
            read_bitstring = "".join("".join(reversed(x)) for x in read)
            print(read_bitstring)
            input_bitstring = "".join("".join(reversed(x)) for x in input_data)
            print(input_bitstring)
            print(read_bitstring)
            self.assertTrue(input_bitstring.startswith(read_bitstring))

        platform.add_sim_clock("sync", 100e6)
        platform.add_process(write_process, "sync")
        platform.sim(m, read_process)

    def test_advanced_last(self):
        platform = SimPlatform()
        m = Module()

        input_data = ['1110010', '1101001', '1111101', '1111101', '000110', '11010111000101', '0100111110010011', '011100', '000110', '001110', '1111101', '1100101', '0100111110010011',
                      '111111101101', '111111101111111']

        input = VariableWidthStream(32)
        bit_stuffer = m.submodules.bit_stuffer = BitStuffer(input, 32)

        def write_process():
            for i, word in enumerate(input_data):
                yield from write_to_stream(input, payload=int(word, 2), current_width=len(word), last=(i == len(input_data) - 1))

        def read_process():
            read = []
            for i in range(100):
                v, last = (yield from read_from_stream(bit_stuffer.output, extract=("payload", "last")))
                read.append("{:032b}".format(v))
                if last:
                    break
            assert i != 99, "timeout"
            read_bitstring = "".join("".join(reversed(x)) for x in read)
            print(read_bitstring)
            input_bitstring = "".join("".join(reversed(x)) for x in input_data)
            print(input_bitstring)
            print(read_bitstring)
            self.assertTrue(read_bitstring.startswith(input_bitstring))

        platform.add_sim_clock("sync", 100e6)
        platform.add_process(write_process, "sync")
        platform.sim(m, read_process)

    def test_output_stream_properties(self):
        input = VariableWidthStream(32)
        verify_stream_output_contract(BitStuffer(input, 32), support_modules=(LegalStreamSource(input),))
