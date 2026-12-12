# Copyright (C) 2021 Hans Baier hansfbaier@gmail.com
#
# SPDX-License-Identifier: Apache-2.0

from amaranth import *
from amaranth.utils import bits_for
from amaranth.build import Platform

from ..test import GatewareTestCase, sync_test_case

WS2812_BIT_RATE_HZ = 800_000
WS2812_RESET_MIN_US = 50
WS2812_BITS_PER_LED = 24


class WS2812(Elaboratable):
    """WS2812-compatible GRB transmitter with clock-independent timing.

    All pulse and reset lengths are calculated in sync clock cycles from
    sys_clock_freq. Each frame sends no_leds 24-bit words in GRB order,
    most significant bit first, followed by a reset low interval of at
    least 50 microseconds.
    """

    def __init__(self, *, sys_clock_freq, no_leds, reset_min_us=WS2812_RESET_MIN_US):
        if no_leds < 1:
            raise ValueError("no_leds must be at least one")

        self.sys_clock_freq = int(sys_clock_freq)
        self.no_leds = int(no_leds)

        self.bit_cycles = self.sys_clock_freq // WS2812_BIT_RATE_HZ
        self.reset_cycles = (
            self.sys_clock_freq * int(reset_min_us) + 999_999
        ) // 1_000_000
        self.zero_high_cycles = (self.bit_cycles * 32) // 100
        self.one_high_cycles = (self.bit_cycles * 64) // 100

        if self.bit_cycles < 6:
            raise ValueError("sys_clock_freq is too low for WS2812 timing")
        if not 0 < self.zero_high_cycles < self.bit_cycles:
            raise ValueError("invalid zero-bit high duration")
        if not 0 < self.one_high_cycles < self.bit_cycles:
            raise ValueError("invalid one-bit high duration")
        if self.reset_cycles < 1:
            raise ValueError("reset duration is too short")

        self.full_cycle_length = self.bit_cycles

        self.mem = Memory(width=24, depth=self.no_leds, name="led_memory")

        self.red_in          = Signal(8)
        self.green_in        = Signal(8)
        self.blue_in         = Signal(8)
        self.led_address_in  = Signal(range(self.no_leds))
        self.write_enable_in = Signal()

        self.data_out = Signal()
        self.start_in = Signal()
        self.done_out = Signal()

    def elaborate(self, platform: Platform) -> Module:
        m = Module()

        m.submodules.read_port  = mem_read_port  = self.mem.read_port()
        m.submodules.write_port = mem_write_port = self.mem.write_port()

        grb = Signal(WS2812_BITS_PER_LED, name="grb")
        led_counter = Signal(range(self.no_leds + 1), name="led_counter")
        bit_counter = Signal(5, name="bit_counter")
        cycle_counter = Signal(
            bits_for(max(self.reset_cycles, self.bit_cycles)),
            name="cycle_counter",
        )

        current_high_cycles = Mux(
            grb[WS2812_BITS_PER_LED - 1],
            self.one_high_cycles,
            self.zero_high_cycles,
        )
        transmit_level = cycle_counter < current_high_cycles

        m.d.comb += [
            mem_write_port.addr.eq(self.led_address_in),
            mem_write_port.data.eq(Cat(self.blue_in, self.red_in, self.green_in)),
            mem_write_port.en.eq(self.write_enable_in),
            mem_read_port.addr.eq(led_counter),
        ]

        with m.FSM(reset="IDLE") as fsm:
            m.d.comb += self.data_out.eq(
                Mux(fsm.ongoing("TRANSMIT"), transmit_level, 0)
            )

            with m.State("IDLE"):
                m.d.sync += self.done_out.eq(0)

                with m.If(self.start_in):
                    m.d.sync += [
                        led_counter.eq(0),
                        bit_counter.eq(0),
                        cycle_counter.eq(0),
                    ]
                    m.next = "PRE_RESET"

            with m.State("PRE_RESET"):
                with m.If(cycle_counter == self.reset_cycles - 1):
                    m.d.sync += [
                        cycle_counter.eq(0),
                        grb.eq(mem_read_port.data),
                        led_counter.eq(1),
                    ]
                    m.next = "TRANSMIT"
                with m.Else():
                    m.d.sync += cycle_counter.eq(cycle_counter + 1)

            with m.State("TRANSMIT"):
                with m.If(cycle_counter == self.bit_cycles - 1):
                    m.d.sync += cycle_counter.eq(0)

                    with m.If(bit_counter < WS2812_BITS_PER_LED - 1):
                        m.d.sync += [
                            grb.eq(grb << 1),
                            bit_counter.eq(bit_counter + 1),
                        ]
                    with m.Else():
                        m.d.sync += bit_counter.eq(0)

                        with m.If(led_counter < self.no_leds):
                            m.d.sync += [
                                led_counter.eq(led_counter + 1),
                                grb.eq(mem_read_port.data),
                            ]
                        with m.Else():
                            m.d.sync += led_counter.eq(0)
                            m.next = "POST_RESET"
                with m.Else():
                    m.d.sync += cycle_counter.eq(cycle_counter + 1)

            with m.State("POST_RESET"):
                with m.If(cycle_counter == self.reset_cycles - 1):
                    m.d.sync += [
                        cycle_counter.eq(0),
                        bit_counter.eq(0),
                        led_counter.eq(0),
                        self.done_out.eq(1),
                    ]
                    m.next = "IDLE"
                with m.Else():
                    m.d.sync += cycle_counter.eq(cycle_counter + 1)

        return m


class CycleRecorder:
    def __init__(self, cycle_limit=12000):
        self.cycle_limit = cycle_limit
        self.samples = []

    def process(self, dut):
        for cycle in range(self.cycle_limit):
            data_level = yield dut.data_out
            done_level = yield dut.done_out
            start_level = yield dut.start_in
            self.samples.append((cycle, int(data_level), int(done_level), int(start_level)))
            yield


def level_runs(samples, channel):
    if not samples:
        return []

    runs = []
    begin = 0
    level = samples[0][channel]

    for position, sample in enumerate(samples[1:], start=1):
        current = sample[channel]
        if current != level:
            runs.append((level, position - begin, begin, position))
            begin = position
            level = current

    runs.append((level, len(samples) - begin, begin, len(samples)))
    return runs


def high_runs(samples):
    return [run for run in level_runs(samples, channel=1) if run[0] == 1]


def done_runs(samples):
    return [run for run in level_runs(samples, channel=2) if run[0] == 1]


def start_runs(samples):
    return [run for run in level_runs(samples, channel=3) if run[0] == 1]


def decode_grb(measurements, dut):
    words = []
    bits = []

    for high_run in measurements:
        high_length = high_run[1]
        zero_distance = abs(high_length - dut.zero_high_cycles)
        one_distance = abs(high_length - dut.one_high_cycles)
        bits.append(1 if one_distance < zero_distance else 0)

    for offset in range(0, len(bits), WS2812_BITS_PER_LED):
        value = 0
        for bit in bits[offset:offset + WS2812_BITS_PER_LED]:
            value = (value << 1) | bit

        green = (value >> 16) & 0xFF
        red = (value >> 8) & 0xFF
        blue = value & 0xFF
        words.append((red, green, blue))

    return words


class WS2812TimingTestCase(GatewareTestCase):
    FRAGMENT_UNDER_TEST = WS2812
    CLOCK_FREQUENCY = 8_000_000
    SYNC_CLOCK_FREQUENCY = CLOCK_FREQUENCY
    __test__ = False

    def setUp(self):
        self.FRAGMENT_ARGUMENTS = dict(
            sys_clock_freq=self.CLOCK_FREQUENCY,
            no_leds=2,
        )
        super().setUp()
        self.recorder = CycleRecorder()
        self.sim.add_sync_process(self.recorder.process(self.dut), domain="sync")

    @staticmethod
    def write_led_color(dut, led_number, red, green, blue):
        yield dut.red_in.eq(red)
        yield dut.green_in.eq(green)
        yield dut.blue_in.eq(blue)
        yield dut.led_address_in.eq(led_number)
        yield from GatewareTestCase.pulse(dut.write_enable_in)
        yield

    def expected_two_color_widths(self, dut):
        return (
            [dut.zero_high_cycles] * 8
            + [dut.one_high_cycles] * 8
            + [dut.zero_high_cycles] * 8
            + [dut.zero_high_cycles] * 8
            + [dut.zero_high_cycles] * 8
            + [dut.one_high_cycles] * 8
        )

    def assert_reset_timing(self, dut, reset_start_sample, reset_end_sample):
        measured_cycles = reset_end_sample - reset_start_sample
        self.assertGreaterEqual(measured_cycles, dut.reset_cycles - 2)
        self.assertLessEqual(measured_cycles, dut.reset_cycles + 2)
        self.assertGreaterEqual(
            measured_cycles / self.SYNC_CLOCK_FREQUENCY,
            WS2812_RESET_MIN_US * 1e-6 - 2 / self.SYNC_CLOCK_FREQUENCY,
        )

    @sync_test_case
    def test_two_colors_direct_high_low_timing(self):
        dut = self.dut

        yield from self.write_led_color(dut, 0, 0xFF, 0x00, 0x00)
        yield from self.write_led_color(dut, 1, 0x00, 0x00, 0xFF)
        yield from self.advance_cycles(4)
        yield from self.pulse(dut.start_in)
        yield from self.wait_until(dut.done_out, timeout=30000)
        yield from self.advance_cycles(4)

        samples = self.recorder.samples
        measurements = high_runs(samples)
        expected_widths = self.expected_two_color_widths(dut)

        self.assertEqual(len(measurements), 48)
        self.assertEqual(len(done_runs(samples)), 1)

        for index, (high_run, expected_high) in enumerate(zip(measurements, expected_widths)):
            self.assertLessEqual(
                abs(high_run[1] - expected_high), 1,
                msg=f"bit {index} high length {high_run[1]} != {expected_high}",
            )

        starts = [high_run[2] for high_run in measurements]
        for index in range(47):
            low_length = starts[index + 1] - starts[index] - measurements[index][1]
            expected_low = dut.bit_cycles - expected_widths[index]
            self.assertLessEqual(
                abs(low_length - expected_low), 1,
                msg=f"bit {index} low length {low_length} != {expected_low}",
            )
            self.assertLessEqual(
                abs(starts[index + 1] - starts[index] - dut.bit_cycles), 1,
                msg=f"bit {index} period is not {dut.bit_cycles} cycles",
            )

        span_cycles = (starts[-1] - starts[0]) + dut.bit_cycles
        average_bit_rate = 48 * self.SYNC_CLOCK_FREQUENCY / span_cycles
        rate_error = abs(average_bit_rate - WS2812_BIT_RATE_HZ) / WS2812_BIT_RATE_HZ
        self.assertLess(rate_error, 0.02)

        done = done_runs(samples)[0]
        final_bit_end = measurements[-1][2] + dut.bit_cycles
        self.assert_reset_timing(dut, final_bit_end, done[2])

        starts_input = start_runs(samples)
        self.assertTrue(starts_input)
        self.assert_reset_timing(dut, starts_input[0][2], measurements[0][2])

        decoded = decode_grb(measurements, dut)
        self.assertEqual(decoded, [(0xFF, 0x00, 0x00), (0x00, 0x00, 0xFF)])

    @sync_test_case
    def test_busy_request_consecutive_frames_and_write_reuse(self):
        dut = self.dut
        first_colors = [(0xFF, 0x00, 0x00), (0x00, 0x00, 0xFF)]
        second_colors = [(0x12, 0x34, 0x56), (0x9A, 0xBB, 0xCC)]

        yield from self.write_led_color(dut, 0, *first_colors[0])
        yield from self.write_led_color(dut, 1, *first_colors[1])
        yield from self.pulse(dut.start_in)

        yield from self.advance_cycles(dut.reset_cycles + 24)
        yield from self.pulse(dut.start_in)

        yield from self.wait_until(dut.done_out, timeout=30000)
        yield from self.advance_cycles(8)
        self.assertEqual(len(high_runs(self.recorder.samples)), 48)

        for led_number, color in enumerate(second_colors):
            yield from self.write_led_color(dut, led_number, *color)

        yield from self.pulse(dut.start_in)
        yield from self.wait_until(dut.done_out, timeout=40000)
        yield from self.advance_cycles(8)

        measurements = high_runs(self.recorder.samples)
        self.assertEqual(len(measurements), 96)
        self.assertEqual(len(done_runs(self.recorder.samples)), 2)
        self.assertEqual(decode_grb(measurements[48:], dut), second_colors)


class WS2812Timing8MHzTest(WS2812TimingTestCase):
    CLOCK_FREQUENCY = 8_000_000
    SYNC_CLOCK_FREQUENCY = 8_000_000
    __test__ = True


class WS2812Timing12MHzTest(WS2812TimingTestCase):
    CLOCK_FREQUENCY = 12_000_000
    SYNC_CLOCK_FREQUENCY = 12_000_000
    __test__ = True


class WS2812Test(WS2812Timing8MHzTest):
    pass
    __test__ = True
