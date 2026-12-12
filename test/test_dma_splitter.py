#
# This file is part of LitePCIe.
#
# Copyright (c) 2026 Enjoy-Digital <enjoy-digital.fr>
# SPDX-License-Identifier: BSD-2-Clause

# LitePCIeDMADescriptorSplitter alone: splits must not cross 4KB boundaries nor exceed the
# configured max size, first/last/user_id marking, early termination, back-to-back delivery
# and output stability while waiting for ready.

import shutil
import subprocess
import unittest

import pytest

from migen import *

from litex.gen import *

from litex.gen.fhdl import verilog

from litepcie.frontend.dma import LitePCIeDMADescriptorSplitter

# Split Model --------------------------------------------------------------------------------------

def split_model(address, length, max_size):
    """Reference split of a descriptor: no split crosses a 4KB boundary, none exceeds max_size."""
    splits = []
    while True:
        max_length   = min(max_size, 0x1000 - (address & 0xfff))
        split_length = min(length, max_length)
        splits.append((address, split_length))
        address += split_length
        length  -= split_length
        if length == 0:
            return splits

# Check --------------------------------------------------------------------------------------------

def check_segments(testcase, segments, descriptors, max_sizes, first_user_id=0):
    """Check accepted splits against the model (addresses/lengths, first/last, user_id) and the
    4KB boundary / configured limit / full contiguous coverage properties on the actual splits."""
    if isinstance(max_sizes, int):
        max_sizes = [max_sizes]*len(descriptors)
    # Addresses/Lengths, first/last flags and user_id against the model.
    expected = []
    for user_id, ((address, length), max_size) in enumerate(zip(descriptors, max_sizes), first_user_id):
        splits = split_model(address, length, max_size)
        for i, (split_address, split_length) in enumerate(splits):
            expected.append((split_address, split_length, int(i == 0), int(i == len(splits) - 1), user_id))
    actual = [(address, length, first, last, user_id)
        for _, address, length, first, last, user_id in segments]
    testcase.assertEqual(actual, expected)
    # Properties on the actual splits, descriptor per descriptor.
    index = 0
    for user_id, ((address, length), max_size) in enumerate(zip(descriptors, max_sizes), first_user_id):
        covered = 0
        while index < len(segments) and segments[index][5] == user_id:
            _, split_address, split_length, first, last, _ = segments[index]
            testcase.assertEqual(first, int(covered == 0))
            # No 4KB boundary crossing, no split longer than the configured limit.
            testcase.assertLessEqual(split_length, max_size)
            testcase.assertEqual(split_address >> 12, (split_address + split_length - 1) >> 12)
            # Contiguous reconstruction of the original byte range.
            testcase.assertEqual(split_address, address + covered)
            covered += split_length
            index   += 1
        testcase.assertEqual(covered, length)

# DUT ----------------------------------------------------------------------------------------------

class DUT(LiteXModule):
    def __init__(self, max_size=128, address_width=64):
        self.max_size = Signal(16, reset=max_size) # Runtime-configurable, as from the PHYs.
        self.splitter = LitePCIeDMADescriptorSplitter(self.max_size, address_width)

        self.sink      = self.splitter.sink
        self.source    = self.splitter.source
        self.terminate = self.splitter.terminate

        self.cycle    = 0
        self.segments = [] # (cycle, address, length, first, last, user_id) per accepted split.

    @passive
    def monitor(self):
        while True:
            yield
            self.cycle += 1
            if (yield self.source.valid) and (yield self.source.ready):
                self.segments.append((
                    self.cycle,
                    (yield self.source.address),
                    (yield self.source.length),
                    (yield self.source.first),
                    (yield self.source.last),
                    (yield self.source.user_id),
                ))

    def descriptor(self, address, length):
        sink = self.sink
        yield sink.address.eq(address)
        yield sink.length.eq(length)
        yield sink.valid.eq(1)
        yield
        cycles = 0
        while not (yield sink.ready):
            yield
            cycles += 1
            if cycles > 20000:
                raise TimeoutError
        yield sink.valid.eq(0)

    def run(self, generator):
        run_simulation(self, [generator, self.monitor()])

# Tests --------------------------------------------------------------------------------------------

class TestDMADescriptorSplitter(unittest.TestCase):
    def test_first_split_limited_to_page_end(self):
        # 48 bytes left to the next 4KB boundary: the first split must be 48 bytes, not max_size.
        dut         = DUT(max_size=128)
        descriptors = [(0xfd0, 48 + 3*128 + 32)]

        def generator():
            yield dut.source.ready.eq(1)
            yield from dut.descriptor(*descriptors[0])
            for _ in range(20):
                yield

        dut.run(generator())
        self.assertEqual(
            [(address, length) for _, address, length, *_ in dut.segments],
            [(0xfd0, 48), (0x1000, 128), (0x1080, 128), (0x1100, 128), (0x1180, 32)],
        )
        check_segments(self, dut.segments, descriptors, 128)

    def test_max_size_exactly_to_page_end(self):
        # A max_size split landing exactly on the 4KB boundary is emitted as-is, the next one
        # starts on the boundary.
        dut         = DUT(max_size=128)
        descriptors = [(0xf80, 3*128 + 64)]

        def generator():
            yield dut.source.ready.eq(1)
            yield from dut.descriptor(*descriptors[0])
            for _ in range(20):
                yield

        dut.run(generator())
        self.assertEqual(
            [(address, length) for _, address, length, *_ in dut.segments],
            [(0xf80, 128), (0x1000, 128), (0x1080, 128), (0x1100, 64)],
        )
        check_segments(self, dut.segments, descriptors, 128)

    def test_interleaved_offsets_128_descriptors(self):
        # 128 descriptors with interleaved start offsets, each crossing a 4KB boundary once.
        dut = DUT(max_size=128)
        descriptors = [
            ((i + 1)*0x1000 + (0x1000 - (8*((i*7) % 16) + 8)), (8*((i*7) % 16) + 8) + 64)
            for i in range(128)
        ]

        def generator():
            yield dut.source.ready.eq(1)
            for descriptor in descriptors:
                yield from dut.descriptor(*descriptor)
            for _ in range(20):
                yield

        dut.run(generator())
        check_segments(self, dut.segments, descriptors, 128)
        # Back-to-back delivery: the adjacent splits of a descriptor are accepted on consecutive
        # cycles, with no extra cycle inserted at 4KB boundaries.
        cycles = {}
        for cycle, *_, user_id in dut.segments:
            cycles.setdefault(user_id, []).append(cycle)
        self.assertEqual(sorted(cycles), list(range(len(descriptors))))
        for descriptor_cycles in cycles.values():
            first = descriptor_cycles[0]
            self.assertEqual(descriptor_cycles, list(range(first, first + len(descriptor_cycles))))

    def test_outputs_stable_while_waiting_ready(self):
        # While stalled on ready, all output fields must remain stable.
        dut         = DUT(max_size=128)
        descriptors = [(0xfd0, 48 + 2*128)]

        def generator():
            sink, source = dut.sink, dut.source
            yield source.ready.eq(0)
            yield sink.address.eq(descriptors[0][0])
            yield sink.length.eq(descriptors[0][1])
            yield sink.valid.eq(1)
            # Wait for the first split to be presented.
            while not (yield source.valid):
                yield
            # Stall on the first two splits, checking stability on each.
            for _ in range(2):
                previous = None
                for _ in range(16):
                    current = (
                        (yield source.valid),
                        (yield source.address),
                        (yield source.length),
                        (yield source.first),
                        (yield source.last),
                        (yield source.user_id),
                    )
                    self.assertEqual(current[0], 1)
                    if previous is not None:
                        self.assertEqual(current, previous)
                    previous = current
                    yield
                # Accept one split and stall again on the next one.
                yield source.ready.eq(1)
                yield source.ready.eq(0)
                yield
            # Drain the last split.
            yield source.ready.eq(1)
            while len(dut.segments) < 3:
                yield
            yield sink.valid.eq(0)
            for _ in range(20):
                yield

        dut.run(generator())
        check_segments(self, dut.segments, descriptors, 128)

    def test_terminate_then_next_descriptor(self):
        # Early termination drops the remaining range of the descriptor; the next descriptor
        # follows right after with the next user_id.
        dut = DUT(max_size=128)

        def generator():
            sink, source = dut.sink, dut.source
            yield source.ready.eq(0)
            yield sink.address.eq(0xfd0)
            yield sink.length.eq(48 + 4*128)
            yield sink.valid.eq(1)
            while not (yield source.valid):
                yield
            # Accept exactly one split, then terminate the descriptor while stalled.
            yield source.ready.eq(1)
            yield source.ready.eq(0)
            yield dut.terminate.eq(1)
            for _ in range(4):
                yield
            # Accept the terminating split: the descriptor is retired, its remaining range dropped.
            yield source.ready.eq(1)
            yield sink.valid.eq(0)
            yield dut.terminate.eq(0)
            # Next descriptor right after.
            yield from dut.descriptor(0x2000, 2*128)
            for _ in range(20):
                yield

        dut.run(generator())
        # Descriptor 0: only its first two splits (the second one accepted with terminate).
        self.assertEqual(
            [(address, length) for _, address, length, *_ in dut.segments[:2]],
            split_model(0xfd0, 48 + 4*128, 128)[:2],
        )
        # Descriptor 1: complete, with the next user_id.
        check_segments(self, dut.segments[2:], [(0x2000, 2*128)], 128, first_user_id=1)

    def test_configured_limit_sampled_per_descriptor(self):
        # The configured max size is sampled when each descriptor is accepted.
        dut = DUT(max_size=128)

        def generator():
            yield dut.source.ready.eq(1)
            yield from dut.descriptor(0x1000, 2*128)
            yield dut.max_size.eq(256)
            yield from dut.descriptor(0x2000, 2*256)
            yield dut.max_size.eq(64)
            yield from dut.descriptor(0x4000, 3*64)
            for _ in range(20):
                yield

        dut.run(generator())
        check_segments(self, dut.segments,
            descriptors = [(0x1000, 2*128), (0x2000, 2*256), (0x4000, 3*64)],
            max_sizes   = [128, 256, 64],
        )

# Verilog Test -------------------------------------------------------------------------------------

def test_verilog_generated_splitter(tmp_path):
    # Directed check of the generated Verilog (latch-free synthesis) with Icarus: the 48-byte
    # to page-end case and a second descriptor for the user_id, splits checked on the RTL outputs.
    if not shutil.which("iverilog") or not shutil.which("vvp"):
        pytest.skip("Icarus Verilog is required (installed in CI)")
    max_size    = 128
    descriptors = [(0xfd0, 48 + 3*128 + 32), (0xf80, 2*128)]

    dut = Module()
    dut.clock_domains.cd_sys = ClockDomain("sys")
    dut.submodules.splitter = splitter = LitePCIeDMADescriptorSplitter(max_size, address_width=64)
    ports = dict(
        clk            = dut.cd_sys.clk,
        rst            = dut.cd_sys.rst,
        sink_valid     = splitter.sink.valid,
        sink_ready     = splitter.sink.ready,
        sink_address   = splitter.sink.address,
        sink_length    = splitter.sink.length,
        source_valid   = splitter.source.valid,
        source_ready   = splitter.source.ready,
        source_address = splitter.source.address,
        source_length  = splitter.source.length,
        source_first   = splitter.source.first,
        source_last    = splitter.source.last,
        source_user_id = splitter.source.user_id,
        terminate      = splitter.terminate,
    )
    for name, signal in ports.items():
        signal.name_override = name
    verilog.convert(dut, ios=set(ports.values()), name="dma_splitter").write(str(tmp_path/"splitter.v"))

    expected = []
    for user_id, (address, length) in enumerate(descriptors):
        splits = split_model(address, length, max_size)
        for i, (split_address, split_length) in enumerate(splits):
            expected.append((split_address, split_length, int(i == 0), int(i == len(splits) - 1), user_id))

    bench = """`timescale 1ns/1ps
module tb;
reg clk=0; always #2 clk=~clk;
reg rst=1;
reg sink_valid=0; wire sink_ready;
reg [63:0] sink_address=0; reg [23:0] sink_length=0;
wire source_valid; reg source_ready=1;
wire [63:0] source_address; wire [23:0] source_length;
wire source_first, source_last; wire [7:0] source_user_id;
reg terminate=0;
dma_splitter dut(.*);
always @(posedge clk) begin
    if (source_valid && source_ready)
        $display("SPLIT %h %h %h %h %h", source_address, source_length, source_first, source_last, source_user_id);
end
task descriptor(input [63:0] address, input [23:0] length);
begin
    sink_address=address; sink_length=length; sink_valid=1;
    @(negedge clk);
    while (!sink_ready) @(negedge clk);
    @(negedge clk);
    sink_valid=0;
end
endtask
initial begin
    repeat(4) @(negedge clk);
    rst=0;
    repeat(2) @(negedge clk);
"""
    for address, length in descriptors:
        bench += f"    descriptor(64'h{address:x}, 24'd{length});" + chr(10)
    bench += "    repeat(10) @(negedge clk);" + chr(10)
    bench += '    $display("TEST DONE");' + chr(10)
    bench += "    $finish;" + chr(10) + "end" + chr(10) + "endmodule" + chr(10)
    (tmp_path/"tb.v").write_text(bench)
    compiled = subprocess.run(["iverilog", "-g2012", "-s", "tb", "-o", "sim", "splitter.v", "tb.v"],
        cwd=tmp_path, capture_output=True, text=True)
    assert compiled.returncode == 0, compiled.stdout + compiled.stderr
    result = subprocess.run(["vvp", "sim"], cwd=tmp_path, capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "TEST DONE" in result.stdout
    actual = [tuple(int(value, 16) for value in line.split()[1:])
        for line in result.stdout.splitlines() if line.startswith("SPLIT ")]
    assert actual == expected

if __name__ == "__main__":
    unittest.main()
