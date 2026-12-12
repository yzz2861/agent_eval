#!/usr/bin/env python3

#
# This file is part of LiteICLink.
#
# Copyright (c) 2026 Florent Kermarrec <florent@enjoy-digital.fr>
# SPDX-License-Identifier: BSD-2-Clause

import unittest

from migen import *

from litex.gen import *
from litex.gen.sim import run_simulation
from litex.gen.fhdl.verilog import convert

from liteiclink.serwb.datapath import RXAligner
from liteiclink.serwb.genphy import SERWBPHY as GenericSERWBPHY

# DUT ------------------------------------------------------------------------------------

class DUT(LiteXModule):
    def __init__(self):
        self.cd_sys    = ClockDomain()
        self.aligner   = RXAligner(16)
        self.sink      = self.aligner.sink
        self.source    = self.aligner.source
        self.shift_inc = self.aligner.shift_inc
        self.training  = self.aligner.training

MAX_PENDING = 8

# Helpers --------------------------------------------------------------------------------

class RXAlignerHarness:
    def __init__(self):
        self.dut           = DUT()
        self.waveform      = []
        self.outputs       = []
        self.removed       = []
        self._next_input  = None
        self._next_ready  = None
        self._next_request = None
        self._next_training = None

    def drive(self, input_word=None, ready=0, request=0, training=1):
        self._next_input    = input_word
        self._next_ready    = ready
        self._next_request  = request
        self._next_training = training

    def step(self):
        sink      = self.dut.sink
        source    = self.dut.source
        shift_inc = self.dut.shift_inc
        training  = self.dut.training

        yield sink.valid.eq(self._next_input is not None)
        yield sink.data.eq(0 if self._next_input is None else self._next_input)
        yield source.ready.eq(self._next_ready)
        yield shift_inc.eq(self._next_request)
        yield training.eq(self._next_training)

        accepted = bool((yield sink.valid) and (yield sink.ready))
        emitted  = bool((yield source.valid) and (yield source.ready))
        cycle = {
            "input_valid": (yield sink.valid),
            "input_data":  (yield sink.data),
            "sink_ready":  (yield sink.ready),
            "output_valid": (yield source.valid),
            "output_data":  (yield source.data),
            "output_ready": (yield source.ready),
            "request":      (yield shift_inc),
            "training":     (yield training),
            "accepted":     accepted,
            "emitted":      emitted,
        }
        if accepted and not emitted:
            self.removed.append((yield sink.data))
        if emitted:
            self.outputs.append((yield source.data))
        yield
        cycle["pending"] = int((yield self.dut.aligner.pending))
        self.waveform.append(cycle)

    def run(self, steps):
        for controls in steps:
            self.drive(**controls)
            yield from self.step()

    @property
    def pending(self):
        return int(self.waveform[-1]["pending"])

def word(value):
    return {"input_word": value}

def bubble(**kwargs):
    controls = {"input_word": None}
    controls.update(kwargs)
    return controls

# Test RX Aligner ------------------------------------------------------------------------

class TestRXAligner(unittest.TestCase):
    def simulate(self, steps):
        harness = RXAlignerHarness()
        run_simulation(harness.dut, harness.run(steps), clocks={"sys": 10})
        return harness

    def test_four_requests_before_first_word(self):
        harness = self.simulate([
            bubble(request=1), bubble(), bubble(request=1), bubble(),
            bubble(request=1), bubble(), bubble(request=1), bubble(),
            word(0x1000), word(0x1001), word(0x1002), word(0x1003),
            word(0x2000, ready=1), word(0x2001, ready=1),
        ])

        self.assertEqual(
            [cycle["pending"] for cycle in harness.waveform[:8]],
            [1, 1, 2, 2, 3, 3, 4, 4],
        )
        self.assertEqual(harness.removed, [0x1000, 0x1001, 0x1002, 0x1003])
        self.assertEqual(harness.outputs, [0x2000, 0x2001])
        self.assertEqual(harness.pending, 0)

    def test_request_and_consume_same_cycle(self):
        harness = self.simulate([
            bubble(request=1),
            word(0x1000, request=1),
            word(0x1001),
            word(0x2000, ready=1),
        ])

        self.assertEqual(harness.removed, [0x1000, 0x1001])
        self.assertEqual(harness.outputs, [0x2000])
        self.assertEqual(harness.pending, 0)

    def test_input_bubbles_and_read_backpressure(self):
        harness = self.simulate([
            bubble(request=1),
            word(0x1000),
            bubble(request=1),
            bubble(),
            word(0x1001),
            word(0x2000),
            word(0x2001),
            word(0x2001),
            word(0x2002, ready=1),
            bubble(ready=1),
            word(0x2003, ready=1),
        ])

        self.assertEqual(harness.removed, [0x1000, 0x1001])
        self.assertEqual(harness.outputs, [0x2002, 0x2003])
        bubble_cycle = harness.waveform[3]
        self.assertEqual(
            (
                bubble_cycle["input_valid"],
                bubble_cycle["request"],
                bubble_cycle["pending"],
            ),
            (0, 0, 1),
        )
        blocked_cycles = harness.waveform[6:8]
        self.assertTrue(all(
            (cycle["output_valid"], cycle["output_ready"], cycle["emitted"]) ==
            (1, 0, False)
            for cycle in blocked_cycles
        ))
        self.assertEqual(
            [cycle["output_data"] for cycle in blocked_cycles],
            [0x2001, 0x2001],
        )

    def test_retraining_clears_previous_requests(self):
        harness = self.simulate([
            bubble(request=1), bubble(request=1),
            word(0x1000),
            bubble(training=0),
            bubble(training=0, request=1),
            word(0x1001, training=0, ready=1),
            bubble(training=1),
            word(0x2000),
            word(0x2001, ready=1),
            word(0x2002, ready=1),
        ])

        self.assertEqual(harness.removed, [0x1000])
        self.assertEqual(harness.outputs, [0x1001, 0x2001, 0x2002])
        self.assertEqual(harness.pending, 0)

    def test_last_training_word_to_first_normal_word(self):
        harness = self.simulate([
            bubble(request=1),
            word(0x1000),
            word(0x2000, ready=1),
            word(0x2001, ready=1),
        ])

        self.assertEqual(harness.removed, [0x1000])
        self.assertEqual(harness.outputs, [0x2000, 0x2001])
        boundary = harness.waveform[2]
        self.assertEqual(
            (boundary["input_data"], boundary["output_valid"], boundary["pending"]),
            (0x2000, 1, 0),
        )

    def test_eight_pending_requests_and_one_word_per_cycle(self):
        steps = [bubble(request=1) if i % 2 == 0 else bubble() for i in range(8)]
        steps += [word(0x1000 + i) for i in range(8)]
        steps += [word(0x2000 + i, ready=1) for i in range(8)]
        harness = self.simulate(steps)

        self.assertEqual(
            max(cycle["pending"] for cycle in harness.waveform[:8]),
            MAX_PENDING,
        )
        self.assertEqual(harness.removed, [0x1000 + i for i in range(8)])
        normal_cycles = [
            cycle for cycle in harness.waveform[16:24] if cycle["input_valid"]
        ]
        self.assertTrue(all(cycle["emitted"] for cycle in normal_cycles))
        self.assertEqual(harness.outputs, [0x2000 + i for i in range(8)])

    def test_pending_requests_saturate_at_eight(self):
        harness = self.simulate([bubble(request=1) for _ in range(MAX_PENDING + 1)])

        self.assertEqual(harness.pending, MAX_PENDING)

    def test_verilog(self):
        dut = DUT()
        verilog = str(convert(dut, ios={
            dut.cd_sys.clk,
            dut.cd_sys.rst,
            dut.sink.valid,
            dut.sink.data,
            dut.sink.ready,
            dut.source.valid,
            dut.source.data,
            dut.source.ready,
            dut.shift_inc,
            dut.training,
        }))
        self.assertIn("module top", verilog)
        self.assertIn("pending", verilog)

    def test_generic_phy_training_connection(self):
        pads = Record([(name, 1) for name in ["tx", "rx"]])
        phy  = GenericSERWBPHY("sim", pads, mode="master")

        self.assertIs(phy.serdes.rx.datapath.aligner.training, phy.training)

if __name__ == "__main__":
    unittest.main()
