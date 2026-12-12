import os
import subprocess
import tempfile
import unittest

from migen import *
from migen.fhdl import verilog
from migen.fhdl.simplify import SplitMemory


WIDTH = 32
DEPTH = 19
GRANULARITY = 8


class _MemoryTB(Module):
    def __init__(self, depth=DEPTH, width=WIDTH, split=False,
                 granularity=GRANULARITY, mode=WRITE_FIRST):
        self.specials.mem = Memory(width, depth)
        self.wp = self.mem.get_port(write_capable=True, read_capable=False,
                                    we_granularity=granularity, mode=mode)
        self.rp = self.mem.get_port(write_capable=False, has_re=True,
                                    mode=mode)
        self.ios = {self.wp.adr, self.wp.dat_w, self.wp.we,
                    self.rp.adr, self.rp.re, self.rp.dat_r}
        self.split = split

    def get_fragment(self):
        fragment = super().get_fragment()
        if self.split:
            SplitMemory().transform_fragment(None, fragment)
        return fragment


def _write(port, address, data, we=None):
    yield port.adr.eq(address)
    yield port.dat_w.eq(data)
    if we is None:
        we = (1 << len(port.we)) - 1
    yield port.we.eq(we)
    yield
    yield
    yield port.we.eq(0)
    yield
    yield


def _read(port, address, re=1):
    yield port.adr.eq(address)
    yield port.re.eq(re)
    yield
    yield
    return (yield port.dat_r)


class _MemoryCase:
    split = False
    depth = DEPTH
    width = WIDTH

    def setUp(self):
        self.tb = _MemoryTB(self.depth, self.width, self.split)

    def test_to_verilog(self):
        verilog.convert(self.tb, self.tb.ios)

    def test_write_only_port_has_no_read_output(self):
        # a write-only port must not grow a (fabricated) read data signal
        self.assertIsNone(self.tb.wp.dat_r)

    def test_readback_after_write(self):
        def gen():
            yield from _write(self.tb.wp, 3, 0x11223344)
            yield self.tb.wp.we.eq(0)
            yield
            value = yield from _read(self.tb.rp, 3)
            self.assertEqual(value, 0x11223344)
            # before the first write the storage reads back as zero
            value = yield from _read(self.tb.rp, 7)
            self.assertEqual(value, 0)
        run_simulation(self.tb, gen())

    def test_same_address_write_and_read(self):
        def gen():
            yield self.tb.wp.adr.eq(5)
            yield self.tb.wp.dat_w.eq(0xdeadbeef)
            yield self.tb.wp.we.eq(0b1111)
            yield self.tb.rp.adr.eq(5)
            yield self.tb.rp.re.eq(1)
            yield
            yield
            yield self.tb.wp.we.eq(0)
            yield
            value = yield from _read(self.tb.rp, 5)
            self.assertEqual(value, 0xdeadbeef)
        run_simulation(self.tb, gen())

    def test_read_enable_hold(self):
        def gen():
            yield from _write(self.tb.wp, 2, 0x01020304)
            yield self.tb.wp.we.eq(0)
            yield
            locked = yield from _read(self.tb.rp, 2)
            self.assertEqual(locked, 0x01020304)
            # while re is low, the captured value must be kept even though
            # the address and memory contents change
            yield self.tb.wp.adr.eq(6)
            yield self.tb.wp.dat_w.eq(0x0a0b0c0d)
            yield self.tb.wp.we.eq(0b1111)
            yield self.tb.rp.adr.eq(6)
            yield self.tb.rp.re.eq(0)
            yield
            yield
            for _ in range(3):
                yield
                self.assertEqual((yield self.tb.rp.dat_r), locked)
            yield self.tb.wp.we.eq(0)
            yield
            yield
            value = yield from _read(self.tb.rp, 6)
            self.assertEqual(value, 0x0a0b0c0d)
        run_simulation(self.tb, gen())

    def test_byte_mask_write(self):
        def gen():
            yield from _write(self.tb.wp, 4, 0x00000000)
            yield from _write(self.tb.wp, 4, 0xaabbccdd, we=0b0101)
            yield self.tb.wp.we.eq(0)
            yield
            value = yield from _read(self.tb.rp, 4)
            self.assertEqual(value, 0x00bb00dd)
            yield from _write(self.tb.wp, 4, 0x11223344, we=0b1010)
            yield self.tb.wp.we.eq(0)
            yield
            value = yield from _read(self.tb.rp, 4)
            self.assertEqual(value, 0x11bb33dd)
        run_simulation(self.tb, gen())

    def test_boundary_ping_pong(self):
        first = 0
        last = self.depth - 1

        def gen():
            model = [0] * self.depth
            for i in range(6):
                address = first if i % 2 == 0 else last
                data = 0x1000 + i
                model[address] = data
                yield from _write(self.tb.wp, address, data)
                yield self.tb.wp.we.eq(0)
                yield
                value = yield from _read(self.tb.rp, address)
                self.assertEqual(value, data)
                other = last if address == first else first
                value = yield from _read(self.tb.rp, other)
                self.assertEqual(value, model[other])
        run_simulation(self.tb, gen())

    def test_512_byte_mask_writes(self):
        mask = (1 << (WIDTH // GRANULARITY)) - 1

        def gen():
            model = [0] * self.depth
            for cycle in range(512):
                address = cycle % self.depth
                data = (0x9e3779b9 * (cycle + 1)) & 0xffffffff
                byte_en = (cycle % mask) + 1
                yield from _write(self.tb.wp, address, data, we=byte_en)
                for byte in range(WIDTH // GRANULARITY):
                    if byte_en & (1 << byte):
                        shift = byte * GRANULARITY
                        keep = 0xffffffff ^ (0xff << shift)
                        model[address] = (model[address] & keep) \
                            | (data & (0xff << shift))
            yield self.tb.wp.we.eq(0)
            yield
            for address in range(self.depth):
                value = yield from _read(self.tb.rp, address)
                self.assertEqual(value, model[address])
        run_simulation(self.tb, gen())


class CompactMemoryCase(_MemoryCase, unittest.TestCase):
    split = True


class PowerOfTwoMemoryCase(_MemoryCase, unittest.TestCase):
    split = False
    depth = 16


class CompactDepthOnePartCase(unittest.TestCase):
    # depth 19 splits into 16 + 2 + 1; the depth-1 part used to assert
    def setUp(self):
        self.tb = _MemoryTB(depth=19, split=True)

    def test_simulation(self):
        def gen():
            yield from _write(self.tb.wp, 18, 0x55aa55aa)
            yield self.tb.wp.we.eq(0)
            yield
            self.assertEqual((yield from _read(self.tb.rp, 18)),
                             0x55aa55aa)
            self.assertEqual((yield from _read(self.tb.rp, 0)), 0)
        run_simulation(self.tb, gen())

    def test_storage_bits(self):
        fragment = self.tb.get_fragment()
        memories = [s for s in fragment.specials if isinstance(s, Memory)]
        self.assertEqual(sum(m.width * m.depth for m in memories), 608)
        self.assertEqual(sorted(m.depth for m in memories), [1, 2, 16])


class VerilogSynthesisCase(unittest.TestCase):
    def _convert(self, split, depth=DEPTH):
        tb = _MemoryTB(depth=depth, split=split)
        return verilog.convert(tb, tb.ios, name="dut").main_source

    def test_compact_and_power_of_two_compile(self):
        if subprocess.call(["which", "iverilog"],
                           stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL) != 0:
            self.skipTest("iverilog not available")
        for split, depth in ((True, DEPTH), (False, 16)):
            with self.subTest(split=split):
                source = self._convert(split, depth)
                with tempfile.TemporaryDirectory() as directory:
                    path = os.path.join(directory, "dut.v")
                    with open(path, "w") as f:
                        f.write(source)
                    status = subprocess.call(
                        ["iverilog", "-g2012", "-o",
                         os.path.join(directory, "dut.vvp"), path])
                self.assertEqual(status, 0)

    def test_no_implicit_latch_patterns(self):
        for split in (False, True):
            with self.subTest(split=split):
                source = self._convert(split)
                # every combinatorial process must drive all of its targets
                # before the first branch, which is the migen pattern that
                # prevents implicit latches
                for block in source.split("always @(*)")[1:]:
                    body = block.split("end", 1)[0]
                    assignments = [line for line in body.splitlines()
                                   if "<=" in line]
                    self.assertTrue(assignments)
                    first = assignments[0].strip()
                    self.assertFalse(first.startswith("if"))
                # a register selected through an array index on the LHS would
                # model a latch; memories are declared explicitly and only use
                # a part-select ("+:") for byte-granular writes
                for line in source.splitlines():
                    stripped = line.strip()
                    if "<=" in stripped and "+:" not in stripped:
                        lhs = stripped.split("<=", 1)[0]
                        self.assertNotIn("][", lhs)
                self.assertIn("always @(posedge", source)
