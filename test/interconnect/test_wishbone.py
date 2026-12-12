#
# This file is part of LiteX.
#
# Copyright (c) 2019 Florent Kermarrec <florent@enjoy-digital.fr>
# SPDX-License-Identifier: BSD-2-Clause

import re
import random
import unittest

from migen import *

from litex.gen import *
from litex.gen.fhdl import verilog

from litex.soc.interconnect import csr_bus, wishbone

from litex.soc.integration.soc import SoCRegion

# Helpers ------------------------------------------------------------------------------------------

def burst_ctis(length, beat_cti=wishbone.CTI_BURST_INCREMENTING):
    assert length >= 1
    return [beat_cti] * (length - 1) + [wishbone.CTI_BURST_END]


def wishbone_write_burst(bus, addrs, values, beat_cti=wishbone.CTI_BURST_INCREMENTING, bte=0, sel=None):
    assert len(addrs) == len(values)
    ctis = burst_ctis(len(addrs), beat_cti)
    if sel is None:
        sel = (1 << len(bus.sel)) - 1

    yield bus.we.eq(1)
    yield bus.sel.eq(sel)
    yield bus.cyc.eq(1)
    yield bus.stb.eq(1)
    yield bus.bte.eq(bte)
    yield bus.adr.eq(addrs[0])
    yield bus.dat_w.eq(values[0])
    yield bus.cti.eq(ctis[0])
    while not (yield bus.ack):
        yield

    for adr, value, cti in zip(addrs[1:], values[1:], ctis[1:]):
        yield bus.adr.eq(adr)
        yield bus.dat_w.eq(value)
        yield bus.cti.eq(cti)
        yield
        while not (yield bus.ack):
            yield

    yield bus.cyc.eq(0)
    yield bus.stb.eq(0)
    yield bus.we.eq(0)
    yield bus.cti.eq(wishbone.CTI_BURST_NONE)
    yield bus.bte.eq(0)
    yield


def wishbone_read_burst(bus, addrs, beat_cti=wishbone.CTI_BURST_INCREMENTING, bte=0, sel=None):
    assert len(addrs) >= 1
    ctis = burst_ctis(len(addrs), beat_cti)
    if sel is None:
        sel = (1 << len(bus.sel)) - 1

    values = []

    yield bus.we.eq(0)
    yield bus.sel.eq(sel)
    yield bus.cyc.eq(1)
    yield bus.stb.eq(1)
    yield bus.bte.eq(bte)
    yield bus.adr.eq(addrs[0])
    yield bus.cti.eq(ctis[0])
    while not (yield bus.ack):
        yield
    values.append((yield bus.dat_r))

    for adr, cti in zip(addrs[1:], ctis[1:]):
        yield bus.adr.eq(adr)
        yield bus.cti.eq(cti)
        yield
        while not (yield bus.ack):
            yield
        values.append((yield bus.dat_r))

    yield bus.cyc.eq(0)
    yield bus.stb.eq(0)
    yield bus.cti.eq(wishbone.CTI_BURST_NONE)
    yield bus.bte.eq(0)
    yield
    return values

# TestWishbone -------------------------------------------------------------------------------------

class TestWishbone(unittest.TestCase):
    def test_interface_like_preserves_bursting(self):
        original = wishbone.Interface(data_width=32, address_width=32, addressing="word", bursting=True)
        clone    = wishbone.Interface.like(original)
        self.assertTrue(clone.bursting)

    def test_sram_existing_narrow_byte_memory(self):
        def generator(dut):
            yield from dut.wb.write(0x0000, 0x12345678)
            self.assertEqual((yield from dut.wb.read(0x0000)), 0x00345678)

            yield from dut.wb.write(0x0000, 0xff000000, sel=0b1000)
            self.assertEqual((yield from dut.wb.read(0x0000)), 0x00345678)

            yield from dut.wb.write(0x0000, 0x0000aa00, sel=0b0010)
            self.assertEqual((yield from dut.wb.read(0x0000)), 0x0034aa78)

        class DUT(LiteXModule):
            def __init__(self):
                self.wb  = wishbone.Interface(data_width=32, address_width=32, addressing="word")
                self.mem = Memory(24, 4)
                self.submodules.sram = wishbone.SRAM(self.mem, bus=self.wb)

        dut = DUT()
        run_simulation(dut, generator(dut))

    def test_sram_rejects_writable_non_byte_memory(self):
        wb = wishbone.Interface(data_width=32, address_width=32, addressing="word")
        with self.assertRaisesRegex(ValueError, "multiple of 8 bits"):
            wishbone.SRAM(Memory(20, 4), bus=wb)

    def test_sram_allows_read_only_non_byte_memory(self):
        wb = wishbone.Interface(data_width=32, address_width=32, addressing="word")
        wishbone.SRAM(Memory(20, 4), bus=wb, read_only=True)

    def test_upconverter_16_32(self):
        def generator(dut):
            yield from dut.wb16.write(0x0000, 0x1234)
            yield from dut.wb16.write(0x0001, 0x5678)
            yield from dut.wb16.write(0x0002, 0xdead)
            yield from dut.wb16.write(0x0003, 0xbeef)
            self.assertEqual((yield from dut.wb16.read(0x0000)), 0x1234)
            self.assertEqual((yield from dut.wb16.read(0x0001)), 0x5678)
            self.assertEqual((yield from dut.wb16.read(0x0002)), 0xdead)
            self.assertEqual((yield from dut.wb16.read(0x0003)), 0xbeef)

        class DUT(LiteXModule):
            def __init__(self):
                self.wb16 = wishbone.Interface(data_width=16, address_width=32, addressing="word")
                wb32      = wishbone.Interface(data_width=32, address_width=32, addressing="word")
                up_converter = wishbone.UpConverter(self.wb16, wb32)
                self.submodules += up_converter
                wishbone_mem = wishbone.SRAM(32, bus=wb32)
                self.submodules += wishbone_mem

        dut = DUT()
        run_simulation(dut, generator(dut))

    def test_wishbone2csr_32_8_aligned_byte_accesses(self):
        def read_csr_slot(dut, slot):
            values = yield from wishbone_read_burst(dut.wb, [slot], sel=0b0001)
            return values[0] & 0xff

        def write_csr_slot(dut, slot, value):
            yield from wishbone_write_burst(dut.wb, [slot], [value], sel=0b0001)

        def generator(dut):
            self.assertEqual((yield from read_csr_slot(dut, 0)), 0x11)
            self.assertEqual((yield from read_csr_slot(dut, 1)), 0x22)
            self.assertEqual((yield from read_csr_slot(dut, 2)), 0x33)
            self.assertEqual((yield from read_csr_slot(dut, 3)), 0x44)

            yield from write_csr_slot(dut, 1, 0xaa)
            self.assertEqual((yield from read_csr_slot(dut, 0)), 0x11)
            self.assertEqual((yield from read_csr_slot(dut, 1)), 0xaa)
            self.assertEqual((yield from read_csr_slot(dut, 2)), 0x33)
            self.assertEqual((yield from read_csr_slot(dut, 3)), 0x44)

        class DUT(LiteXModule):
            def __init__(self):
                self.wb  = wishbone.Interface(data_width=32, address_width=32, addressing="word")
                self.csr = csr_bus.Interface(data_width=8, address_width=14, alignment=32)
                self.submodules.bridge = wishbone.Wishbone2CSR(self.wb, self.csr)
                self.mem = Memory(8, 16, init=[0x11, 0x22, 0x33, 0x44])
                self.submodules.sram = csr_bus.SRAM(self.mem, 0, bus=self.csr)

        dut = DUT()
        run_simulation(dut, generator(dut))

    def test_wishbone2csr_8_8_aligned_byte_accesses(self):
        def read_csr_slot(dut, slot):
            values = yield from wishbone_read_burst(dut.wb, [4*slot], sel=0b1)
            return values[0]

        def write_csr_slot(dut, slot, value):
            yield from wishbone_write_burst(dut.wb, [4*slot], [value], sel=0b1)

        def generator(dut):
            self.assertEqual((yield from read_csr_slot(dut, 0)), 0x11)
            self.assertEqual((yield from read_csr_slot(dut, 1)), 0x22)

            yield from write_csr_slot(dut, 1, 0xaa)
            self.assertEqual((yield from read_csr_slot(dut, 0)), 0x11)
            self.assertEqual((yield from read_csr_slot(dut, 1)), 0xaa)
            self.assertEqual((yield from read_csr_slot(dut, 2)), 0x33)

        class DUT(LiteXModule):
            def __init__(self):
                self.wb  = wishbone.Interface(data_width=8, address_width=32, addressing="word")
                self.csr = csr_bus.Interface(data_width=8, address_width=14, alignment=32)
                self.submodules.bridge = wishbone.Wishbone2CSR(self.wb, self.csr)
                self.mem = Memory(8, 16, init=[0x11, 0x22, 0x33])
                self.submodules.sram = csr_bus.SRAM(self.mem, 0, bus=self.csr)

        dut = DUT()
        run_simulation(dut, generator(dut))

    def test_converter_32_64_32(self):
        def generator(dut):
            yield from dut.wb32.write(0x0000, 0x12345678)
            yield from dut.wb32.write(0x0001, 0xdeadbeef)
            self.assertEqual((yield from dut.wb32.read(0x0000)), 0x12345678)
            self.assertEqual((yield from dut.wb32.read(0x0001)), 0xdeadbeef)

        class DUT(LiteXModule):
            def __init__(self):
                self.wb32 = wishbone.Interface(data_width=32, address_width=32, addressing="word")
                wb64      = wishbone.Interface(data_width=64, address_width=32, addressing="word")
                wb32      = wishbone.Interface(data_width=32, address_width=32, addressing="word")
                up_converter   = wishbone.UpConverter(self.wb32, wb64)
                down_converter = wishbone.DownConverter(wb64, wb32)
                self.submodules += up_converter, down_converter
                wishbone_mem = wishbone.SRAM(32, bus=wb32)
                self.submodules += wishbone_mem

        dut = DUT()
        run_simulation(dut, generator(dut))

    def test_sram_burst_continuous(self):
        values = [0x01234567, 0x89abcdef, 0xdeadbeef, 0xc0ffee00]

        def generator(dut):
            addrs = list(range(len(values)))
            yield from wishbone_write_burst(dut.wb, addrs, values)
            self.assertEqual((yield from wishbone_read_burst(dut.wb, addrs)), values)

        class DUT(LiteXModule):
            def __init__(self):
                self.wb = wishbone.Interface(data_width=32, address_width=32, addressing="word", bursting=True)
                wishbone_mem = wishbone.SRAM(32, bus=self.wb)
                self.submodules += wishbone_mem

        dut = DUT()
        run_simulation(dut, generator(dut))

    def test_sram_burst(self):
        def generator(dut):
            yield from dut.wb.write(0x0000, 0x01234567, cti=wishbone.CTI_BURST_INCREMENTING)
            yield from dut.wb.write(0x0001, 0x89abcdef, cti=wishbone.CTI_BURST_INCREMENTING)
            yield from dut.wb.write(0x0002, 0xdeadbeef, cti=wishbone.CTI_BURST_INCREMENTING)
            yield from dut.wb.write(0x0003, 0xc0ffee00, cti=wishbone.CTI_BURST_END)
            self.assertEqual((yield from dut.wb.read(0x0000, cti=wishbone.CTI_BURST_INCREMENTING)), 0x01234567)
            self.assertEqual((yield from dut.wb.read(0x0001, cti=wishbone.CTI_BURST_INCREMENTING)), 0x89abcdef)
            self.assertEqual((yield from dut.wb.read(0x0002, cti=wishbone.CTI_BURST_INCREMENTING)), 0xdeadbeef)
            self.assertEqual((yield from dut.wb.read(0x0003, cti=wishbone.CTI_BURST_END)), 0xc0ffee00)

        class DUT(LiteXModule):
            def __init__(self):
                self.wb = wishbone.Interface(data_width=32, address_width=32, addressing="word", bursting=True)
                wishbone_mem = wishbone.SRAM(32, bus=self.wb)
                self.submodules += wishbone_mem

        dut = DUT()
        run_simulation(dut, generator(dut))

    def test_sram_burst_wrap_continuous(self):
        burst_cases = [
            (0b01, 1,  4),
            (0b10, 5,  8),
            (0b11, 13, 16),
        ]

        def generator(dut):
            for case_index, (bte, start, length) in enumerate(burst_cases):
                addrs  = [start] + [0] * (length - 2) + [((start + length - 1) % length)]
                values = [(0x100 * (case_index + 1)) + i for i in range(length)]
                yield from wishbone_write_burst(dut.wb, addrs, values, bte=bte)

                wrapped_addrs = list(range(start, length)) + list(range(start))
                for adr, expected in zip(wrapped_addrs, values):
                    self.assertEqual((yield from dut.wb.read(adr)), expected)
                yield

        class DUT(LiteXModule):
            def __init__(self):
                self.wb = wishbone.Interface(data_width=32, address_width=32, addressing="word", bursting=True)
                wishbone_mem = wishbone.SRAM(256, bus=self.wb)
                self.submodules += wishbone_mem

        dut = DUT()
        run_simulation(dut, generator(dut))

    def test_sram_burst_wrap(self):
        def generator(dut):
            bte = 0b01
            yield from dut.wb.write(0x0001, 0x01234567, cti=wishbone.CTI_BURST_INCREMENTING, bte=bte)
            yield from dut.wb.write(0x0002, 0x89abcdef, cti=wishbone.CTI_BURST_INCREMENTING, bte=bte)
            yield from dut.wb.write(0x0003, 0xdeadbeef, cti=wishbone.CTI_BURST_INCREMENTING, bte=bte)
            yield from dut.wb.write(0x0000, 0xc0ffee00, cti=wishbone.CTI_BURST_END, bte=bte)
            self.assertEqual((yield from dut.wb.read(0x0001, cti=wishbone.CTI_BURST_INCREMENTING, bte=bte)), 0x01234567)
            self.assertEqual((yield from dut.wb.read(0x0002, cti=wishbone.CTI_BURST_INCREMENTING, bte=bte)), 0x89abcdef)
            self.assertEqual((yield from dut.wb.read(0x0003, cti=wishbone.CTI_BURST_INCREMENTING, bte=bte)), 0xdeadbeef)
            self.assertEqual((yield from dut.wb.read(0x0000, cti=wishbone.CTI_BURST_END, bte=bte)), 0xc0ffee00)

        class DUT(LiteXModule):
            def __init__(self):
                self.wb = wishbone.Interface(data_width=32, address_width=32, addressing="word", bursting=True)
                wishbone_mem = wishbone.SRAM(32, bus=self.wb)
                self.submodules += wishbone_mem

        dut = DUT()
        run_simulation(dut, generator(dut))

    def test_upconverter_burst_continuous(self):
        values = [0x11111111, 0x22222222, 0x33333333, 0x44444444]

        def generator(dut):
            addrs = list(range(len(values)))
            yield from wishbone_write_burst(dut.wb32, addrs, values)
            self.assertEqual((yield from wishbone_read_burst(dut.wb32, addrs)), values)

        class DUT(LiteXModule):
            def __init__(self):
                self.wb32 = wishbone.Interface(data_width=32, address_width=32, addressing="word", bursting=True)
                self.wb64 = wishbone.Interface(data_width=64, address_width=32, addressing="word", bursting=True)
                self.submodules += wishbone.UpConverter(self.wb32, self.wb64)
                wishbone_mem = wishbone.SRAM(128, bus=self.wb64)
                self.submodules += wishbone_mem

        dut = DUT()
        run_simulation(dut, generator(dut))

    def test_downconverter_burst_continuous(self):
        values = [
            0x2222222211111111,
            0x4444444433333333,
            0x6666666655555555,
        ]

        def generator(dut):
            addrs = list(range(len(values)))
            yield from wishbone_write_burst(dut.wb64, addrs, values)
            self.assertEqual((yield from wishbone_read_burst(dut.wb64, addrs)), values)

        class DUT(LiteXModule):
            def __init__(self):
                self.wb64 = wishbone.Interface(data_width=64, address_width=32, addressing="word", bursting=True)
                self.wb32 = wishbone.Interface(data_width=32, address_width=32, addressing="word", bursting=True)
                self.submodules += wishbone.DownConverter(self.wb64, self.wb32)
                wishbone_mem = wishbone.SRAM(128, bus=self.wb32)
                self.submodules += wishbone_mem

        dut = DUT()
        run_simulation(dut, generator(dut))

    def test_sram_burst_constant(self):
        def generator(dut):
            yield from dut.wb.write(0x0001, 0x01234567, cti=wishbone.CTI_BURST_CONSTANT)
            yield from dut.wb.write(0x0002, 0x89abcdef, cti=wishbone.CTI_BURST_CONSTANT)
            yield from dut.wb.write(0x0003, 0xdeadbeef, cti=wishbone.CTI_BURST_CONSTANT)
            yield from dut.wb.write(0x0000, 0xc0ffee00, cti=wishbone.CTI_BURST_END)
            self.assertEqual((yield from dut.wb.read(0x0001, cti=wishbone.CTI_BURST_CONSTANT)), 0x01234567)
            self.assertEqual((yield from dut.wb.read(0x0002, cti=wishbone.CTI_BURST_CONSTANT)), 0x89abcdef)
            self.assertEqual((yield from dut.wb.read(0x0003, cti=wishbone.CTI_BURST_CONSTANT)), 0xdeadbeef)
            self.assertEqual((yield from dut.wb.read(0x0000, cti=wishbone.CTI_BURST_END)), 0xc0ffee00)

        class DUT(LiteXModule):
            def __init__(self):
                self.wb = wishbone.Interface(data_width=32, address_width=32, addressing="word", bursting=True)
                wishbone_mem = wishbone.SRAM(32, bus=self.wb)
                self.submodules += wishbone_mem

        dut = DUT()
        run_simulation(dut, generator(dut))

    def test_origin_remap_byte(self):
        def generator(dut):
            yield from dut.master.write(0x0000_0000, 0)
            yield from dut.master.write(0x0000_0004, 0)
            yield from dut.master.write(0x0000_0008, 0)
            yield from dut.master.write(0x0000_000c, 0)
            yield from dut.master.write(0x1000_0000, 0)
            yield from dut.master.write(0x1000_0004, 0)
            yield from dut.master.write(0x1000_0008, 0)
            yield from dut.master.write(0x1000_000c, 0)

        def checker(dut):
            yield dut.slave.ack.eq(1)
            while (yield dut.slave.stb) == 0:
                yield
            self.assertEqual((yield dut.slave.adr), 0x0001_0000)
            yield
            self.assertEqual((yield dut.slave.adr), 0x0001_0004)
            yield
            self.assertEqual((yield dut.slave.adr), 0x0001_0008)
            yield
            self.assertEqual((yield dut.slave.adr), 0x0001_000c)
            yield
            self.assertEqual((yield dut.slave.adr), 0x0001_0000)
            yield
            self.assertEqual((yield dut.slave.adr), 0x0001_0004)
            yield
            self.assertEqual((yield dut.slave.adr), 0x0001_0008)
            yield
            self.assertEqual((yield dut.slave.adr), 0x0001_000c)

        class DUT(LiteXModule):
            def __init__(self):
                self.master    = wishbone.Interface(data_width=32, address_width=32, addressing="byte")
                self.slave     = wishbone.Interface(data_width=32, address_width=32, addressing="byte")
                self.remapper  = wishbone.Remapper(self.master, self.slave,
                    origin = 0x0001_0000,
                    size   = 0x1000_0000,
                )
        dut = DUT()
        run_simulation(dut, [generator(dut), checker(dut)])


    def origin_remap_test(self, addressing="byte"):
        adr_div = {
            "byte": 1,
            "word": 4,
        }[addressing]
        def generator(dut):
            yield from dut.master.write(0x0000_0000//adr_div, 0)
            yield from dut.master.write(0x0000_0004//adr_div, 0)
            yield from dut.master.write(0x0000_0008//adr_div, 0)
            yield from dut.master.write(0x0000_000c//adr_div, 0)
            yield from dut.master.write(0x1000_0000//adr_div, 0)
            yield from dut.master.write(0x1000_0004//adr_div, 0)
            yield from dut.master.write(0x1000_0008//adr_div, 0)
            yield from dut.master.write(0x1000_000c//adr_div, 0)

        def checker(dut):
            yield dut.slave.ack.eq(1)
            while (yield dut.slave.stb) == 0:
                yield
            self.assertEqual((yield dut.slave.adr), 0x0001_0000//adr_div)
            yield
            self.assertEqual((yield dut.slave.adr), 0x0001_0004//adr_div)
            yield
            self.assertEqual((yield dut.slave.adr), 0x0001_0008//adr_div)
            yield
            self.assertEqual((yield dut.slave.adr), 0x0001_000c//adr_div)
            yield
            self.assertEqual((yield dut.slave.adr), 0x0001_0000//adr_div)
            yield
            self.assertEqual((yield dut.slave.adr), 0x0001_0004//adr_div)
            yield
            self.assertEqual((yield dut.slave.adr), 0x0001_0008//adr_div)
            yield
            self.assertEqual((yield dut.slave.adr), 0x0001_000c//adr_div)

        class DUT(LiteXModule):
            def __init__(self):
                self.master    = wishbone.Interface(data_width=32, address_width=32, addressing=addressing)
                self.slave     = wishbone.Interface(data_width=32, address_width=32, addressing=addressing)
                self.remapper  = wishbone.Remapper(self.master, self.slave,
                    origin = 0x0001_0000,
                    size   = 0x1000_0000,
                )
        dut = DUT()
        run_simulation(dut, [generator(dut), checker(dut)])

    def test_origin_remap_byte(self):
        self.origin_remap_test(addressing="byte")

    def test_origin_remap_word(self):
        self.origin_remap_test(addressing="word")

    def region_remap_test(self, addressing="byte"):
        adr_div = {
            "byte": 1,
            "word": 4,
        }[addressing]
        def generator(dut):
            yield from dut.master.write(0x0000_0000//adr_div, 0)
            yield from dut.master.write(0x0001_0004//adr_div, 0)
            yield from dut.master.write(0x0002_0008//adr_div, 0)
            yield from dut.master.write(0x0003_000c//adr_div, 0)

        def checker(dut):
            yield dut.slave.ack.eq(1)
            while (yield dut.slave.stb) == 0:
                yield
            self.assertEqual((yield dut.slave.adr), 0x0000_0000//adr_div)
            yield
            self.assertEqual((yield dut.slave.adr), 0x1000_0004//adr_div)
            yield
            self.assertEqual((yield dut.slave.adr), 0x2000_0008//adr_div)
            yield
            self.assertEqual((yield dut.slave.adr), 0x3000_000c//adr_div)
            yield

        class DUT(LiteXModule):
            def __init__(self):
                self.master    = wishbone.Interface(data_width=32, address_width=32, addressing=addressing)
                self.slave     = wishbone.Interface(data_width=32, address_width=32, addressing=addressing)
                self.remapper  = wishbone.Remapper(self.master, self.slave,
                    src_regions = [
                        SoCRegion(origin=0x0000_0000, size=0x1000),
                        SoCRegion(origin=0x0001_0000, size=0x1000),
                        SoCRegion(origin=0x0002_0000, size=0x1000),
                        SoCRegion(origin=0x0003_0000, size=0x1000),
                    ],
                    dst_regions = [
                        SoCRegion(origin=0x0000_0000, size=0x1000),
                        SoCRegion(origin=0x1000_0000, size=0x1000),
                        SoCRegion(origin=0x2000_0000, size=0x1000),
                        SoCRegion(origin=0x3000_0000, size=0x1000),
                    ]
                )
        dut = DUT()
        run_simulation(dut, [generator(dut), checker(dut)])

    def test_region_remap_byte(self):
        self.region_remap_test(addressing="byte")

    def test_region_remap_word(self):
        self.region_remap_test(addressing="word")

    def origin_region_remap_test(self, addressing="byte"):
        adr_div = {
            "byte": 1,
            "word": 4,
        }[addressing]
        def generator(dut):
            yield from dut.master.write(0x6000_0000//adr_div, 0)
            yield from dut.master.write(0x6001_0000//adr_div, 0)
            yield from dut.master.write(0x6001_0040//adr_div, 0)

        def checker(dut):
            yield dut.slave.ack.eq(1)
            while (yield dut.slave.stb) == 0:
                yield
            self.assertEqual((yield dut.slave.adr), 0xf000_0000//adr_div)
            yield
            self.assertEqual((yield dut.slave.adr), 0x8100_0000//adr_div)
            yield
            self.assertEqual((yield dut.slave.adr), 0x2000_0000//adr_div)
            yield
            for i in range(128):
                yield

        class DUT(LiteXModule):
            def __init__(self):
                self.master    = wishbone.Interface(data_width=32, address_width=32, addressing=addressing)
                self.slave     = wishbone.Interface(data_width=32, address_width=32, addressing=addressing)
                self.remapper  = wishbone.Remapper(self.master, self.slave,
                    origin = 0x0000_0000,
                    size   = 0x2000_0000,
                    src_regions = [
                        SoCRegion(origin=0x0000_0000, size=65536),
                        SoCRegion(origin=0x0001_0000, size=64),
                        SoCRegion(origin=0x0001_0040, size=8),
                    ],
                    dst_regions = [
                        SoCRegion(origin=0xf000_0000, size=65536),
                        SoCRegion(origin=0x8100_0000,  size=64),
                        SoCRegion(origin=0x2000_0000,  size=8),
                    ]
                )
        dut = DUT()
        run_simulation(dut, [generator(dut), checker(dut)])

    def test_origin_region_remap_byte(self):
        self.origin_region_remap_test(addressing="byte")

    def test_origin_region_remap_word(self):
        self.origin_region_remap_test(addressing="word")


# Arbiter ------------------------------------------------------------------------------------------

class TestWishboneArbiter(unittest.TestCase):
    def grant_after_termination_test(self, mode, termination, expected_grant):
        class DUT(LiteXModule):
            def __init__(self):
                self.m0     = wishbone.Interface(data_width=32, address_width=32, addressing="word")
                self.m1     = wishbone.Interface(data_width=32, address_width=32, addressing="word")
                self.target = wishbone.Interface(data_width=32, address_width=32, addressing="word")
                self.arbiter = wishbone.Arbiter(
                    masters = [self.m0, self.m1],
                    target  = self.target,
                    mode    = mode,
                )

        dut = DUT()

        def gen():
            yield dut.m0.cyc.eq(1)
            yield dut.m1.cyc.eq(1)
            yield
            self.assertEqual((yield dut.arbiter.rr.grant), 0)
            yield getattr(dut.target, termination).eq(1)
            yield
            yield
            self.assertEqual((yield dut.arbiter.rr.grant), expected_grant)

        run_simulation(dut, gen())

    def test_cycle_mode_keeps_grant_until_current_master_withdraws(self):
        self.grant_after_termination_test(
            mode           = "cycle",
            termination    = "ack",
            expected_grant = 0,
        )

    def test_transaction_mode_can_switch_after_ack(self):
        self.grant_after_termination_test(
            mode           = "transaction",
            termination    = "ack",
            expected_grant = 1,
        )

    def test_transaction_mode_can_switch_after_err(self):
        self.grant_after_termination_test(
            mode           = "transaction",
            termination    = "err",
            expected_grant = 1,
        )

    def test_two_masters_one_slave(self):
        # Two masters share a single SRAM slave via a round-robin Arbiter. Each master does a
        # write followed by a read at its own address and must see its own value.
        class DUT(LiteXModule):
            def __init__(self):
                self.m0     = wishbone.Interface(data_width=32, address_width=32, addressing="word")
                self.m1     = wishbone.Interface(data_width=32, address_width=32, addressing="word")
                self.target = wishbone.Interface(data_width=32, address_width=32, addressing="word")
                self.submodules.arbiter = wishbone.Arbiter(masters=[self.m0, self.m1], target=self.target)
                self.submodules.sram    = wishbone.SRAM(64, bus=self.target)

        dut = DUT()
        results = {}

        def master0():
            yield from dut.m0.write(0x00, 0xaaaa_0000)
            yield from dut.m0.write(0x01, 0xaaaa_0001)
            results["m0_0"] = yield from dut.m0.read(0x00)
            results["m0_1"] = yield from dut.m0.read(0x01)

        def master1():
            yield from dut.m1.write(0x08, 0xbbbb_0008)
            yield from dut.m1.write(0x09, 0xbbbb_0009)
            results["m1_0"] = yield from dut.m1.read(0x08)
            results["m1_1"] = yield from dut.m1.read(0x09)

        run_simulation(dut, [master0(), master1()])
        self.assertEqual(results["m0_0"], 0xaaaa_0000)
        self.assertEqual(results["m0_1"], 0xaaaa_0001)
        self.assertEqual(results["m1_0"], 0xbbbb_0008)
        self.assertEqual(results["m1_1"], 0xbbbb_0009)

    def test_arbitration_fairness(self):
        # Both masters continuously raise cyc; count how often each one is granted over a window
        # long enough to see both served.
        class DUT(LiteXModule):
            def __init__(self):
                self.m0     = wishbone.Interface(data_width=32, address_width=32, addressing="word")
                self.m1     = wishbone.Interface(data_width=32, address_width=32, addressing="word")
                self.target = wishbone.Interface(data_width=32, address_width=32, addressing="word")
                self.submodules.arbiter = wishbone.Arbiter(masters=[self.m0, self.m1], target=self.target)
                self.submodules.sram    = wishbone.SRAM(64, bus=self.target)

        dut = DUT()
        m0_served = 0
        m1_served = 0

        def master0():
            nonlocal m0_served
            for i in range(8):
                yield from dut.m0.write(i, 0xA0 + i)
                m0_served += 1

        def master1():
            nonlocal m1_served
            for i in range(8):
                yield from dut.m1.write(16 + i, 0xB0 + i)
                m1_served += 1

        run_simulation(dut, [master0(), master1()])
        # Round-robin must serve both masters.
        self.assertEqual(m0_served, 8)
        self.assertEqual(m1_served, 8)


# Decoder ------------------------------------------------------------------------------------------

class TestWishboneDecoder(unittest.TestCase):
    def test_routes_to_correct_slave(self):
        # One master routed to two SRAMs at different base regions via a Decoder.
        class DUT(LiteXModule):
            def __init__(self):
                self.master = wishbone.Interface(data_width=32, address_width=32, addressing="word")
                s0          = wishbone.Interface(data_width=32, address_width=32, addressing="word")
                s1          = wishbone.Interface(data_width=32, address_width=32, addressing="word")
                self.submodules.sram0 = wishbone.SRAM(32, bus=s0)
                self.submodules.sram1 = wishbone.SRAM(32, bus=s1)
                # Route low 4 word-addresses to sram0; higher ones to sram1.
                self.submodules.decoder = wishbone.Decoder(self.master, [
                    (lambda a: a[3] == 0, s0),
                    (lambda a: a[3] == 1, s1),
                ])

        dut = DUT()

        def gen():
            yield from dut.master.write(0x00, 0xDEAD_0000)  # → s0
            yield from dut.master.write(0x02, 0xDEAD_0002)  # → s0
            yield from dut.master.write(0x08, 0xBEEF_0008)  # → s1
            yield from dut.master.write(0x0A, 0xBEEF_000A)  # → s1

            self.assertEqual((yield from dut.master.read(0x00)), 0xDEAD_0000)
            self.assertEqual((yield from dut.master.read(0x02)), 0xDEAD_0002)
            self.assertEqual((yield from dut.master.read(0x08)), 0xBEEF_0008)
            self.assertEqual((yield from dut.master.read(0x0A)), 0xBEEF_000A)

        run_simulation(dut, gen())

    def test_no_crosstalk_between_slaves(self):
        # Writing to one region must not disturb the other region.
        class DUT(LiteXModule):
            def __init__(self):
                self.master = wishbone.Interface(data_width=32, address_width=32, addressing="word")
                s0          = wishbone.Interface(data_width=32, address_width=32, addressing="word")
                s1          = wishbone.Interface(data_width=32, address_width=32, addressing="word")
                self.submodules.sram0 = wishbone.SRAM(32, bus=s0)
                self.submodules.sram1 = wishbone.SRAM(32, bus=s1)
                self.submodules.decoder = wishbone.Decoder(self.master, [
                    (lambda a: a[3] == 0, s0),
                    (lambda a: a[3] == 1, s1),
                ])

        dut = DUT()

        def gen():
            yield from dut.master.write(0x00, 0x11111111)   # s0
            yield from dut.master.write(0x08, 0x22222222)   # s1
            self.assertEqual((yield from dut.master.read(0x00)), 0x11111111)
            self.assertEqual((yield from dut.master.read(0x08)), 0x22222222)
            # Reads from the unwritten address in each region must be 0, not the other slave's
            # data.
            self.assertEqual((yield from dut.master.read(0x01)), 0x00000000)
            self.assertEqual((yield from dut.master.read(0x09)), 0x00000000)

        run_simulation(dut, gen())


# InterconnectShared -------------------------------------------------------------------------------

class TestWishboneInterconnectShared(unittest.TestCase):
    class ControllableReadSlave(LiteXModule):
        def __init__(self, data, response_delay, use_error=False):
            self.bus = wishbone.Interface(data_width=32, address_width=32, addressing="word", mode="r")
            self.response_delay = response_delay
            self.use_error      = Signal(reset=1 if use_error else 0)
            self.remaining      = Signal(max=max(1, response_delay + 1))
            self.pending        = Signal()

            self.comb += [
                self.bus.dat_r.eq(data),
                self.bus.ack.eq(self.pending & (self.remaining == 0) & ~self.use_error),
                self.bus.err.eq(self.pending & (self.remaining == 0) & self.use_error),
            ]
            self.sync += [
                If(self.bus.cyc & self.bus.stb & ~self.pending,
                    self.pending.eq(1),
                    self.remaining.eq(response_delay),
                ).Elif(self.pending & (self.remaining != 0),
                    self.remaining.eq(self.remaining - 1),
                ).Else(
                    self.pending.eq(0),
                )
            ]

    class ImmediateReadSlave(LiteXModule):
        def __init__(self, data):
            self.bus = wishbone.Interface(data_width=32, address_width=32, addressing="word", mode="r")
            self.comb += [
                self.bus.dat_r.eq(data),
                self.bus.ack.eq(self.bus.cyc & self.bus.stb),
            ]

    class TimeoutRecoveryDUT(LiteXModule):
        def __init__(self, response_delay, use_error=False, register=False):
            self.m = wishbone.Interface(data_width=32, address_width=32, addressing="word", mode="r")
            self.delayed_slave = TestWishboneInterconnectShared.ControllableReadSlave(
                data           = 0x1234_5678,
                response_delay = response_delay,
                use_error      = use_error,
            )
            self.immediate_slave = TestWishboneInterconnectShared.ImmediateReadSlave(0x9abc_def0)
            self.submodules += self.delayed_slave, self.immediate_slave
            self.submodules.shared = wishbone.InterconnectShared(
                masters = [self.m],
                slaves  = [
                    (lambda a: a[3] == 0, self.delayed_slave.bus),
                    (lambda a: a[3] == 1, self.immediate_slave.bus),
                ],
                register       = register,
                timeout_cycles = 3,
            )

    def read_transaction(self, bus, address):
        yield bus.cyc.eq(1)
        yield bus.stb.eq(1)
        yield bus.we.eq(0)
        yield bus.adr.eq(address)
        yield
        cycle = 0
        while not (yield (bus.ack | bus.err)):
            yield
            cycle += 1
        response = (
            cycle,
            (yield bus.ack),
            (yield bus.err),
            (yield bus.dat_r),
        )
        yield bus.cyc.eq(0)
        yield bus.stb.eq(0)
        yield bus.adr.eq(0)
        yield
        return response

    def read_transaction_logged(self, bus, address, events, name):
        response = yield from self.read_transaction(bus, address)
        events.append((name, *response))
        return response

    def test_two_masters_route_to_two_slaves(self):
        # m0 and m1 both reach both s0 and s1 through one InterconnectShared.
        class DUT(LiteXModule):
            def __init__(self):
                self.m0 = wishbone.Interface(data_width=32, address_width=32, addressing="word")
                self.m1 = wishbone.Interface(data_width=32, address_width=32, addressing="word")
                s0      = wishbone.Interface(data_width=32, address_width=32, addressing="word")
                s1      = wishbone.Interface(data_width=32, address_width=32, addressing="word")
                self.submodules.sram0 = wishbone.SRAM(32, bus=s0)
                self.submodules.sram1 = wishbone.SRAM(32, bus=s1)
                self.submodules.shared = wishbone.InterconnectShared(
                    masters = [self.m0, self.m1],
                    slaves  = [
                        (lambda a: a[3] == 0, s0),
                        (lambda a: a[3] == 1, s1),
                    ],
                    timeout_cycles = 1024,
                )

        dut = DUT()

        def m0_workflow():
            yield from dut.m0.write(0x00, 0xAA00_AA00)  # s0
            yield from dut.m0.write(0x08, 0xAA11_AA11)  # s1
            self.assertEqual((yield from dut.m0.read(0x00)), 0xAA00_AA00)
            self.assertEqual((yield from dut.m0.read(0x08)), 0xAA11_AA11)

        def m1_workflow():
            yield from dut.m1.write(0x04, 0xBB00_BB00)  # s0
            yield from dut.m1.write(0x0C, 0xBB11_BB11)  # s1
            self.assertEqual((yield from dut.m1.read(0x04)), 0xBB00_BB00)
            self.assertEqual((yield from dut.m1.read(0x0C)), 0xBB11_BB11)

        run_simulation(dut, [m0_workflow(), m1_workflow()])

    def test_crossbar_full_n_by_m(self):
        # wishbone.Crossbar is distinct from InterconnectShared: it instantiates a Decoder per
        # master and an Arbiter per slave (so any master can independently reach any slave),
        # rather than funnelling through a single shared bus.
        class DUT(LiteXModule):
            def __init__(self):
                self.m0 = wishbone.Interface(data_width=32, address_width=32, addressing="word")
                self.m1 = wishbone.Interface(data_width=32, address_width=32, addressing="word")
                s0      = wishbone.Interface(data_width=32, address_width=32, addressing="word")
                s1      = wishbone.Interface(data_width=32, address_width=32, addressing="word")
                self.submodules.sram0 = wishbone.SRAM(32, bus=s0)
                self.submodules.sram1 = wishbone.SRAM(32, bus=s1)
                self.submodules.crossbar = wishbone.Crossbar(
                    masters = [self.m0, self.m1],
                    slaves  = [
                        (lambda a: a[3] == 0, s0),
                        (lambda a: a[3] == 1, s1),
                    ],
                )

        dut = DUT()

        def m0_workflow():
            yield from dut.m0.write(0x00, 0xAA00)  # → s0
            yield from dut.m0.write(0x09, 0xAA09)  # → s1
            self.assertEqual((yield from dut.m0.read(0x00)), 0xAA00)
            self.assertEqual((yield from dut.m0.read(0x09)), 0xAA09)

        def m1_workflow():
            yield from dut.m1.write(0x01, 0xBB01)  # → s0
            yield from dut.m1.write(0x0A, 0xBB0A)  # → s1
            self.assertEqual((yield from dut.m1.read(0x01)), 0xBB01)
            self.assertEqual((yield from dut.m1.read(0x0A)), 0xBB0A)

        run_simulation(dut, [m0_workflow(), m1_workflow()])

    def test_timeout_is_distinct_from_all_ones_read_data(self):
        class DUT(LiteXModule):
            def __init__(self):
                self.m  = wishbone.Interface(data_width=32, address_width=32, addressing="word")
                # A "dead" slave whose ack is never asserted (default reset).
                self.dead = wishbone.Interface(data_width=32, address_width=32, addressing="word")
                self.submodules.shared = wishbone.InterconnectShared(
                    masters = [self.m],
                    slaves  = [(lambda a: 1, self.dead)],   # always-match
                    timeout_cycles = 3,
                )

        dut = DUT()

        def gen():
            cycle, ack, error, value = yield from self.read_transaction(dut.m, 0x00)
            self.assertEqual(cycle, 2)
            self.assertEqual(ack, 0)
            self.assertEqual(error, 1)
            self.assertEqual(value, 0xFFFF_FFFF)
            self.assertEqual((yield dut.shared.timeout.error), 1)

        run_simulation(dut, gen())

    def test_all_ones_data_without_timeout_is_a_normal_read(self):
        class DUT(LiteXModule):
            def __init__(self):
                self.m = wishbone.Interface(data_width=32, address_width=32, addressing="word", mode="r")
                self.all_ones_slave = TestWishboneInterconnectShared.ImmediateReadSlave(0xFFFF_FFFF)
                self.submodules += self.all_ones_slave
                self.submodules.shared = wishbone.InterconnectShared(
                    masters       = [self.m],
                    slaves        = [(lambda a: 1, self.all_ones_slave.bus)],
                    timeout_cycles = 3,
                )

        dut = DUT()

        def gen():
            cycle, ack, error, value = yield from self.read_transaction(dut.m, 0x00)
            self.assertEqual((cycle, ack, error, value), (0, 1, 0, 0xFFFF_FFFF))
            self.assertEqual((yield dut.shared.timeout.error), 0)

        run_simulation(dut, gen())

    def test_timeout_makes_standard_read_helper_raise_bus_error(self):
        class DUT(LiteXModule):
            def __init__(self):
                self.m = wishbone.Interface(data_width=32, address_width=32, addressing="word")
                self.dead = wishbone.Interface(data_width=32, address_width=32, addressing="word")
                self.submodules.shared = wishbone.InterconnectShared(
                    masters        = [self.m],
                    slaves         = [(lambda a: 1, self.dead)],
                    timeout_cycles = 3,
                )

        dut = DUT()

        def gen():
            with self.assertRaisesRegex(ValueError, "bus error"):
                yield from dut.m.read(0x00)

        run_simulation(dut, gen())

    def test_timeout_recovery_sequences(self):
        rng = random.Random(42)
        cases = [
            (rng.randrange(1, 4), bool(rng.getrandbits(1)), bool(rng.getrandbits(1)))
            for _ in range(128)
        ]
        self.assertEqual(len(set(cases)), 12)

        def run_case(response_delay, use_error, same_slave, register):
            dut = self.TimeoutRecoveryDUT(response_delay, use_error, register=register)
            slave_events = []
            monitor_running = [True]

            def monitor():
                cycle = 0
                while monitor_running[0]:
                    if (yield dut.delayed_slave.bus.ack) or (yield dut.delayed_slave.bus.err):
                        slave_events.append((
                            cycle,
                            (yield dut.delayed_slave.bus.ack),
                            (yield dut.delayed_slave.bus.err),
                            (yield dut.delayed_slave.bus.dat_r),
                        ))
                    yield
                    cycle += 1

            def gen():
                events = []
                timeout_cycle_expected = 3 if register else 2
                timeout_cycle, timeout_ack, timeout_err, timeout_data = yield from self.read_transaction_logged(
                    dut.m, 0x00, events, "timeout")
                self.assertEqual((timeout_cycle, timeout_ack, timeout_err, timeout_data),
                    (timeout_cycle_expected, 0, 1, 0xFFFF_FFFF))

                recovery_address = 0x00 if same_slave else 0x08
                recovery_cycle, recovery_ack, recovery_err, recovery_data = yield from self.read_transaction_logged(
                    dut.m, recovery_address, events, "recovery")
                expected_data = 0x1234_5678 if same_slave else 0x9abc_def0
                expected_err = 1 if same_slave and use_error else 0
                expected_cycle = response_delay + 1 if same_slave else int(register)
                self.assertEqual((recovery_cycle, recovery_ack, recovery_err, recovery_data),
                    (expected_cycle, 1 - expected_err, expected_err, expected_data))
                self.assertEqual(events, [
                    ("timeout", timeout_cycle_expected, 0, 1, 0xFFFF_FFFF),
                    ("recovery", expected_cycle, 1 - expected_err, expected_err, expected_data),
                ])
                yield
                yield
                monitor_running[0] = False

            run_simulation(dut, [gen(), monitor()])
            stale_response = (
                timeout_cycle_expected + 1 + response_delay,
                0 if use_error else 1,
                1 if use_error else 0,
                0x1234_5678,
            )
            if not same_slave:
                self.assertEqual(slave_events, [stale_response])
            else:
                self.assertIn(stale_response, slave_events[:-1])
                self.assertEqual(slave_events[-1], (
                    timeout_cycle_expected + 4 + response_delay,
                    0 if use_error else 1,
                    1 if use_error else 0,
                    0x1234_5678,
                ))

        for response_delay, use_error, same_slave in cases:
            with self.subTest(response_delay=response_delay, use_error=use_error, same_slave=same_slave):
                run_case(response_delay, use_error, same_slave, False)

        for response_delay, use_error, same_slave in cases:
            with self.subTest(
                response_delay = response_delay,
                use_error      = use_error,
                same_slave     = same_slave,
                register       = True,
            ):
                run_case(response_delay, use_error, same_slave, True)

    def test_normal_reads_complete_within_one_bus_clock(self):
        class DUT(LiteXModule):
            def __init__(self):
                self.m = wishbone.Interface(data_width=32, address_width=32, addressing="word", mode="r")
                self.slave = TestWishboneInterconnectShared.ImmediateReadSlave(0x5a5a_a5a5)
                self.submodules += self.slave
                self.submodules.shared = wishbone.InterconnectShared(
                    masters       = [self.m],
                    slaves        = [(lambda a: 1, self.slave.bus)],
                    timeout_cycles = 16,
                )

        dut = DUT()

        def gen():
            for _ in range(8):
                cycle, ack, error, value = yield from self.read_transaction(dut.m, 0x00)
                self.assertEqual((cycle, ack, error, value), (0, 1, 0, 0x5a5a_a5a5))

        run_simulation(dut, gen())

    def test_registered_decoder_preserves_normal_read_completion(self):
        dut = self.TimeoutRecoveryDUT(response_delay=1, register=True)

        def gen():
            cycle, ack, error, value = yield from self.read_transaction(dut.m, 0x08)
            self.assertEqual((cycle, ack, error, value), (1, 1, 0, 0x9abc_def0))

        run_simulation(dut, gen())

    def test_stale_response_is_dropped_before_a_later_recovery(self):
        dut = self.TimeoutRecoveryDUT(response_delay=2, use_error=True)

        def gen():
            yield from self.read_transaction(dut.m, 0x00)
            # Let the original slave's error arrive inside the three-cycle response guard.
            for _ in range(2):
                yield
            cycle, ack, error, value = yield from self.read_transaction(dut.m, 0x00)
            self.assertEqual((cycle, ack, error, value), (3, 0, 1, 0x1234_5678))

        run_simulation(dut, gen())

    def test_back_to_back_single_beat_reads_are_one_transaction_per_cycle(self):
        class DUT(LiteXModule):
            def __init__(self):
                self.m = wishbone.Interface(data_width=32, address_width=32, addressing="word", mode="r")
                self.slave = TestWishboneInterconnectShared.ImmediateReadSlave(0x0f0f_f0f0)
                self.submodules += self.slave
                self.submodules.shared = wishbone.InterconnectShared(
                    masters       = [self.m],
                    slaves        = [(lambda a: 1, self.slave.bus)],
                    timeout_cycles = 16,
                )

        dut = DUT()

        def gen():
            yield dut.m.cyc.eq(1)
            yield dut.m.stb.eq(1)
            yield dut.m.we.eq(0)
            for address in range(8):
                yield dut.m.adr.eq(address)
                yield
                self.assertEqual(((yield dut.m.ack), (yield dut.m.err), (yield dut.m.dat_r)),
                    (1, 0, 0x0f0f_f0f0))
            yield dut.m.cyc.eq(0)
            yield dut.m.stb.eq(0)
            yield

        run_simulation(dut, gen())

    def test_timeout_recovery_generates_verilog_without_latches(self):
        dut = self.TimeoutRecoveryDUT(response_delay=2, use_error=True)
        generated = verilog.convert(dut, name="wishbone_timeout_recovery").main_source

        self.assertNotIn("always_latch", generated)
        blocks = re.findall(r"always @\(\*\) begin(.*?)\n\s*end", generated, flags=re.S)
        self.assertTrue(blocks)
        for block in blocks:
            targets = set(re.findall(r"^\s*([A-Za-z_][A-Za-z0-9_]*(?:\[[^\]]+\])?)\s*=", block, flags=re.M))
            for target in targets:
                assignments = re.findall(rf"(?m)^\s*{re.escape(target)}\s*=", block)
                self.assertGreater(len(assignments), 1)
