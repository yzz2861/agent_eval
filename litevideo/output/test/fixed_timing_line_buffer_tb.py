from migen import *

from litex.soc.interconnect.stream import Endpoint, run_simulation

from litevideo.output.common import frame_timing_layout, hbits, vbits
from litevideo.output.core import FixedTimingLineBuffer


HRES = 30
HSCAN = 30
VRES = 13
VSCAN = 13
FRAMES = 64
FILL = 0
TOTAL = FRAMES * HSCAN * VSCAN


class TimingDriver(Module):
    def __init__(self):
        self.source = Endpoint(frame_timing_layout)

        hcounter = Signal(hbits)
        vcounter = Signal(vbits)

        self.comb += [
            self.source.valid.eq(1),
            self.source.de.eq(hcounter < HRES),
            self.source.hsync.eq(hcounter == (HSCAN - 1)),
            self.source.vsync.eq((hcounter == (HSCAN - 1)) &
                                 (vcounter == (VSCAN - 1))),
            self.source.last.eq((hcounter == (HSCAN - 1)) &
                                (vcounter == (VSCAN - 1)))
        ]

        self.sync += [
            hcounter.eq(hcounter + 1),
            If(hcounter == (HSCAN - 1),
                hcounter.eq(0),
                vcounter.eq(vcounter + 1),
                If(vcounter == (VSCAN - 1),
                    vcounter.eq(0)
                )
            )
        ]


class TB(Module):
    def __init__(self):
        self.submodules.timing = TimingDriver()
        self.submodules.dut = FixedTimingLineBuffer(32, HRES, FILL)
        self.sink = self.dut.sink
        self.comb += [
            self.timing.source.connect(self.dut.timing_sink),
            self.dut.source.ready.eq(1)
        ]


def is_stall(cycle):
    starts = [
        HRES,
        2 * HSCAN * HSCAN + 2 * HSCAN + HRES - 5,
        4 * HSCAN * VSCAN - 5,
    ]
    return any(start <= cycle < start + 5 for start in starts)


def input_generator(dut):
    cycle = 0
    pixel = 0
    while True:
        yield dut.sink.valid.eq(0)
        if (yield dut.dut.timing_sink.valid) and (yield dut.dut.timing_sink.de):
            if not is_stall(cycle):
                pixel += 1
                yield dut.sink.valid.eq(1)
                yield dut.sink.data.eq(pixel)
        yield
        cycle += 1


def main_generator(dut):
    hsync_edges = []
    vsync_edges = []
    active_positions = []
    underflows = 0
    fill_outputs = 0
    data_outputs = 0
    expected_pixel = 0

    for output_cycle in range(1, TOTAL + 1):
        source_cycle = output_cycle - 1
        frame = source_cycle // (HSCAN * VSCAN)
        row = (source_cycle % (HSCAN * VSCAN)) // HSCAN
        column = source_cycle % HSCAN

        hsync = yield dut.dut.source.hsync
        vsync = yield dut.dut.source.vsync
        de = yield dut.dut.source.de
        valid = yield dut.dut.source.valid
        ready = yield dut.dut.source.ready
        data = yield dut.dut.source.data

        assert valid
        assert ready

        if hsync:
            hsync_edges.append(output_cycle)
        if vsync:
            vsync_edges.append(output_cycle)
        if de:
            active_positions.append((frame, row, column))
            if is_stall(source_cycle):
                fill_outputs += 1
                assert data == FILL
            else:
                expected_pixel += 1
                data_outputs += 1
                assert data == expected_pixel

        if (yield dut.dut.underflow):
            underflows += 1
        yield

    expected_hsync = [
        (row + 1) * HSCAN + frame * HSCAN * VSCAN
        for frame in range(FRAMES)
        for row in range(VRES)
    ]
    expected_vsync = [
        (frame + 1) * HSCAN * VSCAN
        for frame in range(FRAMES)
    ]
    expected_positions = [
        (frame, row, column)
        for frame in range(FRAMES)
        for row in range(VRES)
        for column in range(HRES)
    ]

    assert hsync_edges == expected_hsync
    assert vsync_edges == expected_vsync
    assert active_positions == expected_positions
    assert underflows == 15
    assert fill_outputs == 15
    assert data_outputs == TOTAL - 15


if __name__ == "__main__":
    tb = TB()
    run_simulation(tb, [input_generator(tb), main_generator(tb)],
                   clocks={"sys": 10}, vcd_name="fixed_timing_line_buffer.vcd")
