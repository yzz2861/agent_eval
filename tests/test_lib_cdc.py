# amaranth: UnusedElaboratable=no

from amaranth.hdl import *
from amaranth.sim import *
from amaranth.lib.cdc import *
from amaranth.back import rtlil

from .utils import *


class FFSynchronizerTestCase(FHDLTestCase):
    def test_stages_wrong(self):
        with self.assertRaisesRegex(TypeError,
                r"^Synchronization stage count must be a positive integer, not 0$"):
            FFSynchronizer(Signal(), Signal(), stages=0)
        with self.assertRaisesRegex(ValueError,
                r"^Synchronization stage count may not safely be less than 2$"):
            FFSynchronizer(Signal(), Signal(), stages=1)

    def test_basic(self):
        i = Signal()
        o = Signal()
        frag = FFSynchronizer(i, o)

        sim = Simulator(frag)
        sim.add_clock(Period(MHz=1))
        async def testbench(ctx):
            self.assertEqual(ctx.get(o), 0)
            ctx.set(i, 1)
            await ctx.tick()
            self.assertEqual(ctx.get(o), 0)
            await ctx.tick()
            self.assertEqual(ctx.get(o), 1)
        sim.add_testbench(testbench)
        sim.run()

    def test_init_value(self):
        i = Signal(init=1)
        o = Signal()
        frag = FFSynchronizer(i, o, init=1)

        sim = Simulator(frag)
        sim.add_clock(Period(MHz=1))
        async def testbench(ctx):
            self.assertEqual(ctx.get(o), 1)
            ctx.set(i, 0)
            await ctx.tick()
            self.assertEqual(ctx.get(o), 1)
            await ctx.tick()
            self.assertEqual(ctx.get(o), 0)
        sim.add_testbench(testbench)
        sim.run()

    def test_reset_value(self):
        i = Signal(init=1)
        o = Signal()
        with self.assertWarnsRegex(DeprecationWarning,
                r"^`reset=` is deprecated, use `init=` instead$"):
            frag = FFSynchronizer(i, o, reset=1)

        sim = Simulator(frag)
        sim.add_clock(Period(MHz=1))
        async def testbench(ctx):
            self.assertEqual(ctx.get(o), 1)
            ctx.set(i, 0)
            await ctx.tick()
            self.assertEqual(ctx.get(o), 1)
            await ctx.tick()
            self.assertEqual(ctx.get(o), 0)
        sim.add_testbench(testbench)
        sim.run()

    def test_reset_wrong(self):
        i = Signal(init=1)
        o = Signal()
        with self.assertRaisesRegex(ValueError,
                r"^Cannot specify both `reset` and `init`$"):
            FFSynchronizer(i, o, reset=1, init=1)


class AsyncFFSynchronizerTestCase(FHDLTestCase):
    def test_stages_wrong(self):
        with self.assertRaisesRegex(TypeError,
                r"^Synchronization stage count must be a positive integer, not 0$"):
            ResetSynchronizer(Signal(), stages=0)
        with self.assertRaisesRegex(ValueError,
                r"^Synchronization stage count may not safely be less than 2$"):
            ResetSynchronizer(Signal(), stages=1)

    def test_edge_wrong(self):
        with self.assertRaisesRegex(ValueError,
                r"^AsyncFFSynchronizer async edge must be one of 'pos' or 'neg', not 'xxx'$"):
            AsyncFFSynchronizer(Signal(), Signal(), o_domain="sync", async_edge="xxx")

    def test_width_wrong(self):
        with self.assertRaisesRegex(ValueError,
                r"^AsyncFFSynchronizer input width must be 1, not 2$"):
            AsyncFFSynchronizer(Signal(2), Signal(), o_domain="sync")
        with self.assertRaisesRegex(ValueError,
                r"^AsyncFFSynchronizer output width must be 1, not 2$"):
            AsyncFFSynchronizer(Signal(), Signal(2), o_domain="sync")

    def test_pos_edge(self):
        i = Signal()
        o = Signal()
        m = Module()
        m.domains += ClockDomain("sync")
        m.submodules += AsyncFFSynchronizer(i, o)

        sim = Simulator(m)
        sim.add_clock(Period(MHz=1))
        async def testbench(ctx):
            # initial reset
            self.assertEqual(ctx.get(i), 0)
            self.assertEqual(ctx.get(o), 1)
            await ctx.tick()
            self.assertEqual(ctx.get(o), 1)
            await ctx.tick()
            self.assertEqual(ctx.get(o), 0)
            await ctx.tick()
            self.assertEqual(ctx.get(o), 0)
            await ctx.tick()

            ctx.set(i, 1)
            self.assertEqual(ctx.get(o), 1)
            await ctx.tick()
            self.assertEqual(ctx.get(o), 1)
            ctx.set(i, 0)
            await ctx.tick()
            self.assertEqual(ctx.get(o), 1)
            await ctx.tick()
            self.assertEqual(ctx.get(o), 0)
            await ctx.tick()
            self.assertEqual(ctx.get(o), 0)
            await ctx.tick()
        sim.add_testbench(testbench)
        with sim.write_vcd("test.vcd"):
            sim.run()

    def test_neg_edge(self):
        i = Signal(init=1)
        o = Signal()
        m = Module()
        m.domains += ClockDomain("sync")
        m.submodules += AsyncFFSynchronizer(i, o, async_edge="neg")

        sim = Simulator(m)
        sim.add_clock(Period(MHz=1))
        async def testbench(ctx):
            # initial reset
            self.assertEqual(ctx.get(i), 1)
            self.assertEqual(ctx.get(o), 1)
            await ctx.tick()
            self.assertEqual(ctx.get(o), 1)
            await ctx.tick()
            self.assertEqual(ctx.get(o), 0)
            await ctx.tick()
            self.assertEqual(ctx.get(o), 0)
            await ctx.tick()

            ctx.set(i, 0)
            self.assertEqual(ctx.get(o), 1)
            await ctx.tick()
            self.assertEqual(ctx.get(o), 1)
            ctx.set(i, 1)
            await ctx.tick()
            self.assertEqual(ctx.get(o), 1)
            await ctx.tick()
            self.assertEqual(ctx.get(o), 0)
            await ctx.tick()
            self.assertEqual(ctx.get(o), 0)
            await ctx.tick()
        sim.add_testbench(testbench)
        with sim.write_vcd("test.vcd"):
            sim.run()


class ResetSynchronizerTestCase(FHDLTestCase):
    def test_stages_wrong(self):
        with self.assertRaisesRegex(TypeError,
                r"^Synchronization stage count must be a positive integer, not 0$"):
            ResetSynchronizer(Signal(), stages=0)
        with self.assertRaisesRegex(ValueError,
                r"^Synchronization stage count may not safely be less than 2$"):
            ResetSynchronizer(Signal(), stages=1)

    def test_basic(self):
        arst = Signal()
        m = Module()
        m.domains += ClockDomain("sync")
        m.submodules += ResetSynchronizer(arst)
        s = Signal(init=1)
        m.d.sync += s.eq(0)

        sim = Simulator(m)
        sim.add_clock(Period(MHz=1))
        async def testbench(ctx):
            # initial reset
            self.assertEqual(ctx.get(s), 1)
            await ctx.tick()
            self.assertEqual(ctx.get(s), 1)
            await ctx.tick()
            self.assertEqual(ctx.get(s), 1)
            await ctx.tick()
            self.assertEqual(ctx.get(s), 0)
            await ctx.tick()

            ctx.set(arst, 1)
            self.assertEqual(ctx.get(s), 0)
            await ctx.tick()
            self.assertEqual(ctx.get(s), 1)
            ctx.set(arst, 0)
            await ctx.tick()
            self.assertEqual(ctx.get(s), 1)
            await ctx.tick()
            self.assertEqual(ctx.get(s), 1)
            await ctx.tick()
            self.assertEqual(ctx.get(s), 0)
            await ctx.tick()
        sim.add_testbench(testbench)
        with sim.write_vcd("test.vcd"):
            sim.run()


# TODO: test with distinct clocks
class PulseSynchronizerTestCase(FHDLTestCase):
    def test_stages_wrong(self):
        with self.assertRaisesRegex(TypeError,
                r"^Synchronization stage count must be a positive integer, not 0$"):
            PulseSynchronizer("w", "r", stages=0)
        with self.assertRaisesRegex(ValueError,
                r"^Synchronization stage count may not safely be less than 2$"):
            PulseSynchronizer("w", "r", stages=1)

    def test_depth_wrong(self):
        with self.assertRaisesRegex(TypeError,
                r"^Event queue depth must be a positive integer, not 0$"):
            PulseSynchronizer("w", "r", depth=0)
        with self.assertRaisesRegex(ValueError,
                r"^Event queue depth must be a power of two, not 3$"):
            PulseSynchronizer("w", "r", depth=3)

    def test_smoke(self):
        m = Module()
        m.domains += ClockDomain("sync")
        ps = m.submodules.dut = PulseSynchronizer("sync", "sync")

        sim = Simulator(m)
        sim.add_clock(Period(MHz=1))
        async def testbench(ctx):
            ctx.set(ps.i, 0)
            # TODO: think about reset
            for n in range(5):
                await ctx.tick()
            # Make sure no pulses are generated in quiescent state
            for n in range(3):
                await ctx.tick()
                self.assertEqual(ctx.get(ps.o), 0)
            # Check conservation of pulses
            accum = 0
            for n in range(10):
                ctx.set(ps.i, 1 if n < 4 else 0)
                await ctx.tick()
                accum += ctx.get(ps.o)
            self.assertEqual(accum, 4)
        sim.add_testbench(testbench)
        sim.run()

    def test_phase_sweep(self):
        for phase_fs in range(0, 10_000, 2_500):
            m = Module()
            m.domains += [ClockDomain("fast"), ClockDomain("slow")]
            ps = m.submodules.dut = PulseSynchronizer("fast", "slow")

            sim = Simulator(m)
            sim.add_clock(Period(MHz=100), phase=Period(fs=phase_fs), domain="fast")
            sim.add_clock(Period(MHz=27), domain="slow")
            async def testbench(ctx):
                ctx.set(ps.i, 0)
                await ctx.delay(Period(ns=100))
                for _ in range(3):
                    self.assertEqual(ctx.get(ps.i_ready), 1)
                    ctx.set(ps.i, 1)
                    await ctx.tick("fast")
                    ctx.set(ps.i, 0)
                    await ctx.delay(Period(ns=1))

                outputs = []
                for _ in range(8):
                    await ctx.tick("slow")
                    outputs.append(ctx.get(ps.o))
                self.assertEqual(sum(outputs), 3)
            sim.add_testbench(testbench)
            sim.run()

    def test_pause_resume_and_reset(self):
        fast_rst = Signal()
        slow_rst = Signal()
        slow_clk = Signal()
        slow_enable = Signal()

        m = Module()
        m.domains += [ClockDomain("fast"), ClockDomain("slow")]
        m.d.comb += [
            ClockSignal("slow").eq(slow_clk),
            ResetSignal("fast").eq(fast_rst),
            ResetSignal("slow").eq(slow_rst),
        ]
        ps = m.submodules.dut = PulseSynchronizer("fast", "slow")

        sim = Simulator(m)
        sim.add_clock(Period(MHz=100), domain="fast")

        async def slow_clock(ctx):
            while True:
                ctx.set(slow_clk, 0)
                await ctx.delay(Period(ns=18))
                ctx.set(slow_clk, 1 if ctx.get(slow_enable) else 0)
                await ctx.delay(Period(ns=19))

        async def testbench(ctx):
            ctx.set(ps.i, 0)
            ctx.set(slow_enable, 1)

            async def reset():
                ctx.set(fast_rst, 1)
                ctx.set(slow_rst, 1)
                await ctx.tick("fast")
                await ctx.tick("slow")
                ctx.set(fast_rst, 0)
                ctx.set(slow_rst, 0)
                await ctx.delay(Period(ns=100))

            async def burst_with_slow_paused():
                ctx.set(slow_enable, 0)
                await ctx.delay(Period(ns=100))

                accepted = 0
                rejected = 0
                for _ in range(6):
                    ready = ctx.get(ps.i_ready)
                    ctx.set(ps.i, 1)
                    await ctx.tick("fast")
                    if ready:
                        accepted += 1
                        self.assertEqual(ctx.get(ps.i_overflow), 0)
                    else:
                        rejected += 1
                        self.assertEqual(ctx.get(ps.i_overflow), 1)
                    ctx.set(ps.i, 0)
                    await ctx.delay(Period(ns=1))
                self.assertEqual((accepted, rejected), (4, 2))

                await ctx.delay(Period(ns=400))
                self.assertEqual(ctx.get(ps.o), 0)
                self.assertEqual(ctx.get(ps.i_ready), 0)
                self.assertEqual(ctx.get(ps.i_level), 4)

                ctx.set(slow_enable, 1)
                outputs = []
                for _ in range(8):
                    await ctx.tick("slow")
                    outputs.append(ctx.get(ps.o))
                self.assertEqual(sum(outputs), 4)

                for _ in range(4):
                    await ctx.tick("slow")
                self.assertEqual(ctx.get(ps.i_ready), 1)
                self.assertEqual(ctx.get(ps.i_level), 0)

            await reset()
            await burst_with_slow_paused()
            await burst_with_slow_paused()
            await reset()
            await burst_with_slow_paused()

        sim.add_testbench(slow_clock, background=True)
        sim.add_testbench(testbench)
        sim.run()

    def test_no_latches(self):
        for dut in (PulseSynchronizer("fast", "slow"),
                    EventSynchronizer("fast", "slow")):
            m = Module()
            m.domains += [ClockDomain("fast"), ClockDomain("slow")]
            m.submodules.dut = dut
            ports = [dut.i, dut.o, dut.i_ready, dut.i_overflow]
            if isinstance(dut, EventSynchronizer):
                ports.append(dut.o_ready)
            self.assertNotIn("$dlatch", rtlil.convert(m, ports=ports))
