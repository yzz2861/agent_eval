import random
import unittest

from amaranth import *
from amaranth.lib.wiring import In, Out
from amaranth.sim import *

from ..gateware.alsru import ALSRU
from ..gateware.core import ShiftSequencer


class ShiftHarness(wiring.Component):
    def __init__(self, width=8):
        self.sequencer = ShiftSequencer()
        self.alsru = ALSRU(width)

        super().__init__({
            "i_data":    In(width),
            "i_shamt":   In(4),
            "i_dir":     In(ALSRU.Dir),
            "i_rotate":  In(1),
            "c_en":      In(1),
            "c_load":    In(1),
            "c_cancel":  In(1),
            "o_data":    Out(width),
        })

    def elaborate(self, platform):
        m = Module()
        m.submodules.sequencer = sequencer = self.sequencer
        m.submodules.alsru = alsru = self.alsru

        m.d.comb += [
            sequencer.i_shamt.eq(self.i_shamt),
            sequencer.c_en.eq(self.c_en),
            sequencer.c_load.eq(self.c_load),
            sequencer.c_cancel.eq(self.c_cancel),

            alsru.i_a.eq(self.i_data),
            alsru.i_b.eq(0),
            alsru.i_c.eq(0),
            alsru.c_dir.eq(self.i_dir),
            alsru.c_op.eq(Mux(sequencer.o_arm, ALSRU.Op.A, ALSRU.Op.SLR)),
            alsru.c_en.eq(sequencer.o_arm | sequencer.o_step),
            alsru.i_h.eq(Mux(
                self.i_rotate,
                Mux(self.i_dir == ALSRU.Dir.L,
                    alsru.r_o[-1], alsru.r_o[0]),
                0)),
            self.o_data.eq(alsru.r_o),
        ]
        return m


class ShiftSequencerTestCase(unittest.TestCase):
    def simulate(self, dut, process):
        sim = Simulator(dut)
        sim.add_clock(1e-6)
        sim.add_sync_process(process)
        sim.run()

    def expected_step(self, value, direction, rotate, width):
        mask = (1 << width) - 1
        if direction == ALSRU.Dir.L:
            result = (value << 1) & mask
            if rotate:
                result |= value >> (width - 1)
        else:
            result = value >> 1
            if rotate:
                result |= (value & 1) << (width - 1)
        return result

    def test_all_four_bit_counts_with_interleaved_inputs(self):
        random.seed(0x5eed)
        dut = ShiftHarness()
        width = 8

        def process():
            for amount in range(16):
                completed = 0
                while completed < 128:
                    initial = random.randrange(1 << width)
                    direction = random.choice([ALSRU.Dir.L, ALSRU.Dir.R])
                    rotate = random.randrange(2)
                    cancel_at = None
                    if amount != 0 and random.random() < 0.25:
                        cancel_at = random.randrange(amount)
                    if amount == 0:
                        paused = set()
                    else:
                        paused = set(random.sample(
                            range(amount),
                            random.randrange(min(3, amount) + 1)))

                    yield dut.i_data.eq(initial)
                    yield dut.i_shamt.eq(amount)
                    yield dut.i_dir.eq(direction)
                    yield dut.i_rotate.eq(rotate)
                    yield dut.c_load.eq(1)
                    yield dut.c_en.eq(1)
                    yield dut.c_cancel.eq(0)
                    yield Settle()

                    self.assertEqual((yield dut.sequencer.o_ready), 1)
                    self.assertEqual((yield dut.sequencer.o_arm), 1)
                    self.assertEqual((yield dut.sequencer.o_step), 0)
                    self.assertEqual((yield dut.sequencer.o_done), 0)

                    yield
                    yield Settle()

                    if amount == 0:
                        self.assertEqual((yield dut.sequencer.o_done), 1)
                        self.assertEqual((yield dut.sequencer.o_active), 0)
                        self.assertEqual((yield dut.sequencer.r_remaining), 0)
                        self.assertEqual((yield dut.sequencer.r_shamt), 0)
                        self.assertEqual((yield dut.sequencer.r_used), 0)
                        self.assertEqual((yield dut.o_data), initial)

                        yield dut.c_load.eq(0)
                        yield Settle()
                        self.assertEqual((yield dut.sequencer.o_done), 1)
                        yield
                        yield Settle()
                        self.assertEqual((yield dut.sequencer.o_done), 0)
                        completed += 1
                        continue

                    self.assertEqual((yield dut.sequencer.o_active), 1)
                    self.assertEqual((yield dut.sequencer.r_remaining), amount)
                    self.assertEqual((yield dut.sequencer.r_used), 0)
                    self.assertEqual((yield dut.o_data), initial)

                    current = initial
                    used = 0
                    canceled = False
                    saw_done = False

                    while True:
                        will_cancel = used == cancel_at
                        will_pause = used in paused and not will_cancel
                        yield dut.c_load.eq(0)
                        yield dut.c_cancel.eq(1 if will_cancel else 0)
                        yield dut.c_en.eq(0 if will_pause else 1)
                        yield Settle()

                        step = yield dut.sequencer.o_step
                        done = yield dut.sequencer.o_done
                        self.assertEqual(step, 0 if will_pause or will_cancel else 1)

                        if will_cancel:
                            self.assertEqual(done, 0)
                            yield
                            yield Settle()
                            self.assertEqual((yield dut.sequencer.o_active), 0)
                            self.assertEqual((yield dut.sequencer.r_remaining), 0)
                            self.assertEqual((yield dut.sequencer.r_used), 0)
                            self.assertEqual((yield dut.o_data), current)
                            canceled = True
                            break

                        if will_pause:
                            self.assertEqual(done, 0)
                            self.assertEqual((yield dut.sequencer.o_remaining),
                                             amount - used)
                            self.assertEqual((yield dut.sequencer.o_used), used)
                            yield
                            yield Settle()
                            self.assertEqual((yield dut.sequencer.o_active), 1)
                            self.assertEqual((yield dut.sequencer.r_remaining),
                                             amount - used)
                            self.assertEqual((yield dut.sequencer.r_shamt),
                                             amount - used)
                            self.assertEqual((yield dut.sequencer.r_used), used)
                            self.assertEqual((yield dut.o_data), current)
                            continue

                        next_value = self.expected_step(
                            current, direction, rotate, width)
                        self.assertEqual((yield dut.sequencer.o_remaining),
                                         amount - used - 1)
                        self.assertEqual((yield dut.sequencer.o_used), used + 1)
                        final = used + 1 == amount
                        self.assertEqual(done, 1 if final else 0)
                        saw_done = saw_done or final

                        yield
                        yield Settle()

                        current = next_value
                        used += 1
                        self.assertEqual((yield dut.o_data), current)
                        self.assertEqual((yield dut.sequencer.r_used), used)
                        self.assertEqual((yield dut.sequencer.r_remaining),
                                         amount - used)
                        self.assertEqual((yield dut.sequencer.r_shamt),
                                         amount - used)
                        if used == amount:
                            self.assertEqual((yield dut.sequencer.o_active), 0)
                            self.assertTrue(saw_done)
                            break
                        self.assertEqual((yield dut.sequencer.o_active), 1)

                    if not canceled:
                        completed += 1

        self.simulate(dut, process)

    def test_zero_request_completes_on_next_cycle_once(self):
        dut = ShiftSequencer()

        def process():
            yield dut.i_shamt.eq(0)
            yield dut.c_en.eq(1)
            yield dut.c_cancel.eq(0)
            yield dut.c_load.eq(1)
            yield Settle()
            self.assertEqual((yield dut.o_done), 0)

            yield
            yield Settle()
            self.assertEqual((yield dut.o_done), 1)

            yield dut.c_load.eq(0)
            yield Settle()
            self.assertEqual((yield dut.o_done), 1)
            yield
            yield Settle()
            self.assertEqual((yield dut.o_done), 0)

        self.simulate(dut, process)

    def test_pause_after_completion_does_not_restart_old_request(self):
        dut = ShiftSequencer()

        def process():
            yield dut.i_shamt.eq(2)
            yield dut.c_en.eq(1)
            yield dut.c_cancel.eq(0)
            yield dut.c_load.eq(1)
            yield
            yield Settle()

            yield dut.c_load.eq(0)
            for expected_remaining in (1, 0):
                yield Settle()
                self.assertEqual((yield dut.o_step), 1)
                self.assertEqual((yield dut.o_remaining), expected_remaining)
                yield
                yield Settle()
                self.assertEqual((yield dut.r_shamt), expected_remaining)

            self.assertEqual((yield dut.o_active), 0)
            self.assertEqual((yield dut.o_done), 0)
            yield dut.c_en.eq(0)
            yield Settle()
            self.assertEqual((yield dut.o_step), 0)
            self.assertEqual((yield dut.o_done), 0)
            yield
            yield Settle()
            self.assertEqual((yield dut.r_shamt), 0)
            self.assertEqual((yield dut.r_used), 2)

            yield dut.c_en.eq(1)
            yield Settle()
            self.assertEqual((yield dut.o_step), 0)
            self.assertEqual((yield dut.o_done), 0)
            yield
            yield Settle()
            self.assertEqual((yield dut.r_shamt), 0)
            self.assertEqual((yield dut.r_used), 2)

        self.simulate(dut, process)

    def test_repeated_zero_requests_each_complete_once(self):
        dut = ShiftSequencer()

        def process():
            yield dut.i_shamt.eq(0)
            yield dut.c_en.eq(1)
            yield dut.c_cancel.eq(0)

            yield dut.c_load.eq(1)
            yield
            yield Settle()
            self.assertEqual((yield dut.o_done), 1)

            yield
            yield Settle()
            self.assertEqual((yield dut.o_done), 1)

            yield dut.c_load.eq(0)
            yield Settle()
            self.assertEqual((yield dut.o_done), 1)
            yield
            yield Settle()
            self.assertEqual((yield dut.o_done), 0)

        self.simulate(dut, process)

    def test_repeated_equal_requests_complete_separately(self):
        dut = ShiftSequencer()

        def process():
            yield dut.i_shamt.eq(2)
            yield dut.c_en.eq(1)
            yield dut.c_cancel.eq(0)
            done_count = 0

            for request in range(2):
                yield dut.c_load.eq(1)
                yield Settle()
                self.assertEqual((yield dut.o_arm), 1)
                yield
                yield Settle()

                for step in range(2):
                    yield dut.c_load.eq(
                        1 if request == 0 and step == 1 else 0)
                    yield Settle()
                    if (yield dut.o_done):
                        done_count += 1
                    yield
                    yield Settle()

                self.assertEqual((yield dut.r_used), 2)
                self.assertEqual((yield dut.r_remaining), 0)
                self.assertEqual((yield dut.o_active), 0)

            self.assertEqual(done_count, 2)

        self.simulate(dut, process)


if __name__ == "__main__":
    unittest.main()
