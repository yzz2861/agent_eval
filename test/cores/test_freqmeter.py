#
# This file is part of LiteX.
#
# Copyright (c) 2026 Florent Kermarrec <florent@enjoy-digital.fr>
# SPDX-License-Identifier: BSD-2-Clause

import unittest

from migen import *

from litex.gen.fhdl.verilog import convert
from litex.soc.cores.freqmeter import FreqMeter, _Sampler


def run_modulo_counter_windows(width, deltas, window_lengths):
    dut     = _Sampler(width=width)
    mask    = (1 << width) - 1
    value   = 0
    total   = 0
    seen    = []
    cycle   = 0

    def gen():
        nonlocal value, total, cycle
        yield dut.i.eq(0)
        yield

        for length in window_lengths:
            for _ in range(length):
                delta = deltas[cycle % len(deltas)]
                value = (value + delta) & mask
                total += delta
                yield dut.i.eq(value)
                yield
                cycle += 1
            yield dut.latch.eq(1)
            yield
            yield dut.latch.eq(0)
            yield
            seen.append((yield dut.o))

    run_simulation(dut, gen())
    return seen, total


class TestFreqMeterSampler(unittest.TestCase):
    """The _Sampler carries the arithmetic of the FreqMeter: it tracks a (possibly wrapping)
    event counter, accumulates per-cycle deltas into a 32-bit counter, and latches the total
    into the output register each time `latch` pulses. The surrounding FreqMeter is mostly CDC
    plumbing."""

    def test_linear_counter_accumulates(self):
        dut = _Sampler(width=8)
        nticks = 50

        def gen():
            # Advance `i` by one each cycle → inc should be 1 each cycle.
            for n in range(nticks):
                yield dut.i.eq((n + 1) & 0xff)
                yield
            # Latch includes the delta on the latch edge; the new value is visible on the next
            # cycle.
            yield dut.latch.eq(1)
            yield
            yield dut.latch.eq(0)
            yield
            self.assertEqual((yield dut.o), nticks)
            # After latch, count is 0; feeding the same i for one more cycle keeps inc = 0.
            yield dut.i.eq((nticks + 1) & 0xff)
            yield
            yield dut.latch.eq(1)
            yield
            yield dut.latch.eq(0)
            yield
            self.assertEqual((yield dut.o), 1)
        run_simulation(dut, gen())

    def test_counter_wraps(self):
        # _Sampler exploits 2's-complement wrap: inc = i - i_d must behave correctly when
        # i wraps past 2**width.
        width = 6
        dut   = _Sampler(width=width)
        nticks = 200  # > 2**width so we wrap multiple times

        def gen():
            for n in range(nticks):
                yield dut.i.eq((n + 1) & ((1 << width) - 1))
                yield
            yield dut.latch.eq(1)
            yield
            yield dut.latch.eq(0)
            yield
            self.assertEqual((yield dut.o), nticks)
        run_simulation(dut, gen())

    def test_stride_greater_than_one(self):
        # Cover delta=3 per cycle to catch a hypothetical "+1 per cycle" hard-code.
        dut    = _Sampler(width=8)
        stride = 3
        nticks = 20

        def gen():
            for n in range(nticks):
                yield dut.i.eq(((n + 1)*stride) & 0xff)
                yield
            yield dut.latch.eq(1)
            yield
            yield dut.latch.eq(0)
            yield
            self.assertEqual((yield dut.o), nticks*stride)
        run_simulation(dut, gen())

    def test_periodic_latch(self):
        # Pulse `latch` repeatedly with a known number of ticks between pulses; each latch
        # window must report the count of increments in that window (and reset to 0 for the
        # next window).
        dut          = _Sampler(width=8)
        per_window   = 12
        nwindows     = 4
        seen         = []

        def gen():
            tick = 0
            for w in range(nwindows):
                for _ in range(per_window):
                    tick = (tick + 1) & 0xff
                    yield dut.i.eq(tick)
                    yield
                # Latch and read back.
                yield dut.latch.eq(1)
                yield
                yield dut.latch.eq(0)
                yield
                seen.append((yield dut.o))
        run_simulation(dut, gen())

        # Each window must report exactly `per_window` ticks.
        self.assertEqual(seen, [per_window]*nwindows)

    def test_four_cycle_windows_account_for_latch_edge_events(self):
        deltas = [1, 2, 3, 2]
        seen, total = run_modulo_counter_windows(6, deltas, [4]*384)

        self.assertEqual(total, 3072)
        self.assertEqual(seen, [8]*384)
        self.assertEqual(sum(seen), total)

    def test_wrapping_event_on_latch_edge(self):
        width  = 4
        dut    = _Sampler(width=width)
        mask   = (1 << width) - 1
        value  = mask - 1
        deltas = [2, 0, 1, 3]
        seen   = []

        def gen():
            nonlocal value
            yield dut.i.eq(value)
            yield
            for _ in range(6):
                for delta in deltas:
                    value = (value + delta) & mask
                    yield dut.i.eq(value)
                    yield
                yield dut.latch.eq(1)
                yield
                yield dut.latch.eq(0)
                yield
                seen.append((yield dut.o))

        run_simulation(dut, gen())
        self.assertEqual(seen, [6]*6)
        self.assertEqual(sum(seen), 36)

    def test_pause_resume_and_window_length_update(self):
        deltas  = [1, 2, 3]
        lengths = [4, 2, 6, 3]
        seen, total = run_modulo_counter_windows(5, deltas, lengths)

        self.assertEqual(seen, [7, 5, 12, 6])
        self.assertEqual(sum(seen), total)

        dut         = _Sampler(width=5)
        value       = 0
        event_total = 0
        mask        = (1 << 5) - 1

        def gen():
            nonlocal value, event_total
            yield dut.i.eq(0)
            yield
            for delta in [2, 1, 3]:
                value = (value + delta) & mask
                event_total += delta
                yield dut.i.eq(value)
                yield
            for _ in range(5):
                yield
            for delta in [1, 0, 2, 3]:
                value = (value + delta) & mask
                event_total += delta
                yield dut.i.eq(value)
                yield
            yield dut.latch.eq(1)
            yield
            yield dut.latch.eq(0)
            yield
            self.assertEqual((yield dut.o), event_total)

        run_simulation(dut, gen())

    def test_generated_rtl_has_no_latches(self):
        dut     = _Sampler(width=6)
        verilog = str(convert(dut, ios={dut.latch, dut.i, dut.o}, name="sampler"))

        self.assertNotIn("always_latch", verilog)


class TestFreqMeter(unittest.TestCase):
    def test_instantiation(self):
        # Smoke test: the full FreqMeter builds cleanly. End-to-end CDC behavior is covered by
        # the simulation and generation tests below.
        dut = FreqMeter(period=100, width=6)
        self.assertEqual(len(dut.value.status), 32)

    def test_four_cycle_wrapping_window_update_reconciles_events(self):
        period = Signal(32, reset=4)
        dut    = FreqMeter(period=period, width=2)
        values = []

        def sys_gen():
            for _ in range(23):
                yield
            yield period.eq(8)
            for _ in range(13):
                yield

        def fmeter_gen():
            for _ in range(23):
                yield
            for _ in range(4):
                yield
            values.append((yield dut.value.status))
            for _ in range(8):
                yield
            values.append((yield dut.value.status))
            yield

        run_simulation(dut, {
            "sys"   : sys_gen(),
            "fmeter": fmeter_gen(),
        }, clocks={
            "sys"   : 10,
            "fmeter": 10,
        })
        self.assertEqual(values, [4, 8])
        self.assertEqual(sum(values), 12)

    def test_generated_rtl_has_fixed_width_state(self):
        dut     = FreqMeter(period=4, width=6)
        verilog = str(convert(dut, ios={dut.clk, dut.value.status}, name="freqmeter"))

        self.assertNotIn("always_latch", verilog)
        self.assertNotIn("reg [63:", verilog)
        self.assertNotIn("reg [95:", verilog)


if __name__ == "__main__":
    unittest.main()
