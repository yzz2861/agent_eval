import unittest

from amaranth import *

from naps import SimPlatform, verify_stream_output_contract, do_nothing, SimSocPlatform
from naps.cores.debug.packet_console import ConsolePacketSource, ConsolePacketSink


class PacketConsoleTest(unittest.TestCase):
    def check_roundtrip(self, test_packets, max_packet_size=1024):
        platform = SimSocPlatform(SimPlatform())

        m = Module()

        source = m.submodules.source = ConsolePacketSource(max_packet_size=max_packet_size)
        sink = m.submodules.sink = ConsolePacketSink(source.output, max_packet_size=max_packet_size)

        def driver(design):
            for test_packet in test_packets:
                design.source.write_packet(test_packet)
                yield from do_nothing(20)
                self.assertEqual(test_packet, design.sink.read_packet())
                yield from do_nothing(20)
        platform.add_driver(driver)

        platform.add_sim_clock("sync", 100e6)
        platform.sim(m)

    def check_roundtrip_complex(self, test_packet):
        platform = SimSocPlatform(SimPlatform())

        m = Module()

        source = m.submodules.source = ConsolePacketSource()
        sink = m.submodules.sink = ConsolePacketSink(source.output)

        def driver(design):

            design.source.write_packet(test_packet)
            yield from do_nothing(20)
            design.source.write_packet(test_packet)
            yield from do_nothing(20)
            self.assertEqual(test_packet, design.sink.read_packet())
            yield from do_nothing(20)
            self.assertEqual(test_packet, design.sink.read_packet())
        platform.add_driver(driver)

        platform.add_sim_clock("sync", 100e6)
        platform.sim(m)

    def test_roundtrip_complex(self):
        self.check_roundtrip_complex(test_packet=[10, 20, 30, 40, 0])

    def test_roundtrip_one_byte(self):
        self.check_roundtrip_complex(test_packet=[0x42])

    def test_roundtrip_exactly_full_buffer(self):
        self.check_roundtrip(
            test_packets=[[10, 20, 30, 40], [50, 60, 70], [80, 90, 100, 110], [120]],
            max_packet_size=4,
        )

    def test_roundtrip_exactly_full_buffer_sizes(self):
        for max_packet_size in range(4, 33):
            full_packet = [i & 0xFF for i in range(max_packet_size)]
            short_packet = [i & 0xFF for i in range(max_packet_size - 1)]
            with self.subTest(max_packet_size=max_packet_size):
                self.check_roundtrip(
                    test_packets=[full_packet, short_packet, full_packet],
                    max_packet_size=max_packet_size,
                )

    def test_source_output_stream_contract(self):
        def dut():
            dut = ConsolePacketSource()
            return (dut, dut.output, [])
        verify_stream_output_contract(dut)
