from migen import *
from migen.genlib.cdc import MultiReg, PulseSynchronizer

from litex.soc.interconnect import stream
from litex.soc.interconnect.csr import *

from litedram.frontend.dma import LiteDRAMDMAReader

from litevideo.output.common import *
from litevideo.output.hdmi.s6 import S6HDMIOutClocking, S6HDMIOutPHY
from litevideo.output.hdmi.s7 import S7HDMIOutClocking, S7HDMIOutPHY


class Initiator(Module, AutoCSR):
    """Initiator

    Generates the H/V and DMA parameters of a frame.

    CSR -> local clock domain via 4-deep FIFO. The FIFO is only read when the timing generator "pulls" it
    which I think allows for "intelligent" queueing of new values coming in (e.g. no mid-frame timing changes)
    """
    def __init__(self, cd): # CD is the clock domain of the dram port
        self.source = stream.Endpoint(frame_parameter_layout +
                                      frame_dma_layout)  # outputs are a cd-synchronized set of parameter from CSRs

        # # #

        cdc = stream.AsyncFIFO(self.source.description, 4)
        cdc = ClockDomainsRenamer({"write": "sys",
                                   "read": cd})(cdc)
        self.submodules += cdc

        self.enable = CSRStorage()
        for name, width in frame_parameter_layout + frame_dma_layout:
            setattr(self, name, CSRStorage(width, name=name, atomic_write=True))  # builds the CSR list
            self.comb += getattr(cdc.sink, name).eq(getattr(self, name).storage)  # assigns them to the sink
        self.comb += cdc.sink.valid.eq(self.enable.storage)  # I don't quite get this line, seems source.valid should be assigned here??
        self.comb += cdc.source.connect(self.source)   # FIFO's output ("source") is now our output


class DMAReader(Module, AutoCSR):
    """DMA reader

    Generates the data stream of a frame.
    """
    def __init__(self, dram_port, fifo_depth=512, genlock_stream=None):
        self.sink = sink = stream.Endpoint(frame_dma_layout)  # "inputs" are the DMA frame parameters
        self.source = source = stream.Endpoint([("data", dram_port.dw)])  # "output" is the data stream

        # # #

        self.submodules.dma = LiteDRAMDMAReader(dram_port, fifo_depth, True)
        self.submodules.fsm = fsm = FSM(reset_state="IDLE")

        shift = log2_int(dram_port.dw//8)
        base = Signal(dram_port.aw)
        length = Signal(dram_port.aw)
        offset = Signal(dram_port.aw)
        self.delay_base = CSRStorage(32)
        self.comb += [
            base.eq(sink.base[shift:]),   # ignore the lower bits of the base + length to match the DMA's expectations
            length.eq(sink.length[shift:]), # need to noodle on what that expectation is, exactly...
        ]

        if genlock_stream != None:
            self.v = Signal()
            self.v_r = Signal()
            self.sof = Signal()
            self.sync += [
                self.v.eq(genlock_stream.vsync),
                self.v_r.eq(self.v),
                self.sof.eq(self.v & ~self.v_r),
            ]

        if genlock_stream == None:
            fsm.act("IDLE",
                NextValue(offset, 0),
                If(sink.valid,  # if our parameters are valid, start reading
                       NextState("READ")
                    ).Else(
                        dram_port.flush.eq(1),
                    )
                )
            fsm.act("READ",
                self.dma.sink.valid.eq(1),  # tell the DMA reader that we've got a valid address for it
                If(self.dma.sink.ready, # if the LiteDRAMDMAReader shows it's ready for an address (e.g. taken the current address)
                    NextValue(offset, offset + 1), # increment the offset
                    If(offset == (length - 1),  # at the end...
                        self.sink.ready.eq(1),  # indicate we're ready for more parameters
                        NextState("IDLE")
                    )
                )
            )
        else:
            fsm.act("IDLE",
                NextValue(offset, self.delay_base.storage),
                If(sink.valid,  # if our parameters are valid, start reading
                       NextState("READ")
                    ).Else(
                        dram_port.flush.eq(1),
                    )
                )
            fsm.act("READ",
                self.dma.sink.valid.eq(1),  # tell the DMA reader that we've got a valid address for it
                If(self.dma.sink.ready, # if the LiteDRAMDMAReader shows it's ready for an address (e.g. taken the current address)
                    NextValue(offset, offset + 1), # increment the offset
                    If(offset == (length - 1),  # at the end...
                        self.sink.ready.eq(1),  # indicate we're ready for more parameters
                        NextState("WAIT_SOF")
                    )
                )
            )
            fsm.act("WAIT_SOF",  # wait till vsync/start of frame
                If(self.sof,
                   NextState("IDLE")
                )
            )

        self.comb += [
            self.dma.sink.address.eq(base + offset),  # input to the DMA is an address of base + offset
            self.dma.source.connect(self.source)      # connect the DMA's output to the output of this module
        ]


class TimingGenerator(Module):
    """Timing Generator

    Generates the H/V timings of a frame.
    """
    def __init__(self, genlock_stream=None):
        self.sink = sink = stream.Endpoint(frame_parameter_layout + frame_dma_layout)
        self.source = source = stream.Endpoint(frame_timing_layout)  # "outputs" are a frame timing layout

        # # #
        if genlock_stream == None:
            hactive = Signal()
            vactive = Signal()
            active = Signal()

            hcounter = Signal(hbits)
            vcounter = Signal(vbits)
            parameters = Record(frame_parameter_layout + frame_dma_layout)
            frame_end = Signal()
            parameters_valid = Signal()

            # New mode parameters are committed only at a frame boundary.
            self.comb += frame_end.eq(sink.valid & (
                ~parameters_valid |
                ((vcounter == parameters.vscan) &
                 (hcounter == parameters.hscan))))

            self.comb += [
                If(sink.valid,  # if the frame parameters are valid...
                    active.eq(hactive & vactive),  # go ahead and let the logic update for active, valid
                    source.valid.eq(1),
                    If(active,
                        source.de.eq(1),
                    )
                ), ### but else...what? they don't revert to 0, so they stay "stuck" on when sink is invalid???
                sink.ready.eq(frame_end)
            ]

            self.sync += [
                If(frame_end,
                    parameters_valid.eq(1),
                    [getattr(parameters, name).eq(getattr(sink, name))
                     for name, _ in frame_parameter_layout],
                    parameters.base.eq(sink.base),
                    parameters.length.eq(sink.length)
                )
            ]

            self.sync += \
                If(~sink.valid,  # if our parameters aren't valid, reset everything
                    hactive.eq(0),
                    vactive.eq(0),
                    hcounter.eq(0),
                    vcounter.eq(0),
                    parameters_valid.eq(0)
                ).Else(
                    source.last.eq(0),  # self.sync is blocking, so this will get over-ridden later as needed
                    hcounter.eq(hcounter + 1),

                    If(hcounter == 0, hactive.eq(1)),
                    If(hcounter == parameters.hres, hactive.eq(0)),
                    If(hcounter == parameters.hsync_start, source.hsync.eq(1)),
                    If(hcounter == parameters.hsync_end, source.hsync.eq(0)),
                    If(hcounter == parameters.hscan,
                        hcounter.eq(0),  # reset the counter, overriding the +1 earlier coz this is a "blocking" syntax
                        If(vcounter == parameters.vscan,
                            vcounter.eq(0),
                            source.last.eq(1)
                        ).Else(
                            vcounter.eq(vcounter + 1)
                        )
                    ),

                    If(vcounter == 0, vactive.eq(1)),
                    If(vcounter == parameters.vres, vactive.eq(0)),
                    If(vcounter == parameters.vsync_start, source.vsync.eq(1)),
                    If(vcounter == parameters.vsync_end, source.vsync.eq(0))
                )
        else:
            self.comb += genlock_stream.connect(self.source)



class FixedTimingLineBuffer(Module):
    """Map pixels to their active coordinate while keeping display timing fixed."""
    def __init__(self, dw, hres, fill_data=0):
        self.sink = sink = stream.Endpoint([("data", dw)])
        self.timing_sink = timing_sink = stream.Endpoint(frame_timing_layout)
        self.source = source = stream.Endpoint(video_out_layout(dw))

        # # #

        storage = Memory(dw, 2**hbits)  # One active line; only hres entries are addressed.
        self.specials += storage
        write_port = storage.get_port(write_capable=True)
        read_port = storage.get_port(async_read=True)
        self.specials += write_port, read_port

        write_slot = Signal(hbits)
        read_slot = Signal(hbits)
        read_pixels = Signal(hbits)
        timing_de = Signal()
        timing_hsync = Signal()
        timing_vsync = Signal()
        timing_last = Signal()
        write_data = Signal(dw)
        underflow = Signal()
        write_active = timing_sink.valid & timing_sink.de
        read_active = timing_sink.valid & timing_de
        line_last = read_pixels == (hres - 1)

        self.comb += [
            underflow.eq(write_active & ~sink.valid),
            sink.ready.eq(write_active),
            timing_sink.ready.eq(1),
            write_data.eq(fill_data),
            If(sink.valid,
                write_data.eq(sink.data)
            ),
            write_port.adr.eq(write_slot),
            write_port.dat_w.eq(write_data),
            write_port.we.eq(write_active),
            read_port.adr.eq(read_slot),

            source.valid.eq(timing_sink.valid),
            source.de.eq(timing_de),
            source.hsync.eq(timing_hsync),
            source.vsync.eq(timing_vsync),
            source.last.eq(timing_last),
            source.data.eq(read_port.dat_r)
        ]

        self.sync += [
            timing_de.eq(timing_sink.de),
            timing_hsync.eq(timing_sink.hsync),
            timing_vsync.eq(timing_sink.vsync),
            timing_last.eq(timing_sink.last)
        ]

        self.sync += \
            If(~timing_sink.valid,
                write_slot.eq(0),
                read_slot.eq(0),
                read_pixels.eq(0)
            ).Else(
                If(write_active,
                    If(write_slot == (hres - 1),
                        write_slot.eq(0)
                    ).Else(
                        write_slot.eq(write_slot + 1)
                    )
                ),

                If(read_active,
                    If(line_last,
                        read_pixels.eq(0),
                        read_slot.eq(0)
                    ).Else(
                        read_pixels.eq(read_pixels + 1),
                        read_slot.eq(read_slot + 1)
                    )
                )
            )


modes_dw = {
    "raw":      32,
    "rgb":      24,
    "ycbcr422": 16
}


class VideoOutCore(Module, AutoCSR):
    """Video out core

    Generates a video stream from memory.
    """
    def __init__(self, dram_port, mode="rgb", fifo_depth=512, genlock_stream=None):
        try:
            dw = modes_dw[mode]
        except:
            raise ValueError("Unsupported {} video mode".format(mode))
        assert dram_port.dw >= dw
        assert dram_port.dw == 2**log2_int(dw, need_pow2=False)
        self.source = source = stream.Endpoint(video_out_layout(dw))  # "output" is a video layout that's dw wide

        self.underflow_enable = CSRStorage()
        self.underflow_update = CSR()
        self.underflow_counter = CSRStatus(32)

        # # #

        cd = dram_port.cd

        self.submodules.initiator = initiator = Initiator(cd)
        if genlock_stream == None:
            self.submodules.timing = timing = ClockDomainsRenamer(cd)(TimingGenerator())
            self.submodules.dma = dma = ClockDomainsRenamer(cd)(DMAReader(dram_port, fifo_depth))
        else:
            self.submodules.timing = timing = ClockDomainsRenamer(cd)(TimingGenerator(genlock_stream))
            self.submodules.dma = dma = ClockDomainsRenamer(cd)(DMAReader(dram_port, fifo_depth, genlock_stream))
        if genlock_stream == None:
            self.submodules.line_buffer = line_buffer = ClockDomainsRenamer(cd)(
                FixedTimingLineBuffer(dram_port.dw, timing.parameters.hres))

        # ctrl path
        self.comb += [
            timing.sink.valid.eq(initiator.source.valid),
            dma.sink.valid.eq(timing.parameters_valid),
            initiator.source.ready.eq(timing.sink.ready)
        ]

        # data path
        self.comb += [
            initiator.source.connect(timing.sink),
            dma.sink.base.eq(timing.parameters.base),
            dma.sink.length.eq(timing.parameters.length)
        ]

        if genlock_stream == None:
            self.comb += [
                dma.source.connect(line_buffer.sink),
                timing.source.connect(line_buffer.timing_sink),
                line_buffer.source.connect(source)
            ]
        else:
            self.comb += [
                timing.source.ready.eq(1),
                dma.source.ready.eq(timing.source.de | (mode == "raw")),
                source.valid.eq(timing.source.valid & (~timing.source.de | dma.source.valid)),
                source.de.eq(timing.source.de),
                source.hsync.eq(timing.source.hsync),
                source.vsync.eq(timing.source.vsync),
                source.data.eq(dma.source.data)
            ]

        # underflow detection
        underflow_enable = Signal()
        underflow_update = Signal()
        underflow_event = Signal()
        underflow_counter = Signal(32)
        self.specials += MultiReg(self.underflow_enable.storage, underflow_enable)
        underflow_update_synchronizer = PulseSynchronizer("sys", cd)
        self.submodules += underflow_update_synchronizer
        self.comb += [
            underflow_update_synchronizer.i.eq(self.underflow_update.re),
            underflow_update.eq(underflow_update_synchronizer.o)
        ]
        if genlock_stream == None:
            self.comb += underflow_event.eq(line_buffer.underflow)
        else:
            self.comb += underflow_event.eq(~source.valid)
        sync = getattr(self.sync, cd)
        sync += [
            If(underflow_enable,
                If(underflow_event,
                    underflow_counter.eq(underflow_counter + 1)
                )
            ).Else(
                underflow_counter.eq(0)
            ),
            If(underflow_update,
                self.underflow_counter.status.eq(underflow_counter)
            )
        ]
