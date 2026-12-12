#
# This file is part of LiteDRAM.
#
# Copyright (c) 2018-2019 Florent Kermarrec <florent@enjoy-digital.fr>
# SPDX-License-Identifier: BSD-2-Clause

"""
ECC frontend for LiteDRAM

Adds ECC support to Native ports.

Features:
- Single Error Correction.
- Double Error Detection.
- Byte-enabled writes (read-modify-write for partial ECC words).
- Errors injection.
- Errors reporting.

Limitations:
- A partial write costs one additional read of the old codeword.
"""

from migen import *

from litex.soc.interconnect.csr import *
from litex.soc.interconnect import stream
from litex.soc.interconnect.stream import *
from litex.soc.cores.ecc import *

from litedram.common import cmd_description, wdata_description, rdata_description


# LiteDRAMNativePortECCW ---------------------------------------------------------------------------

class LiteDRAMNativePortECCW(Module):
    def __init__(self, data_width_from, data_width_to, burst_cycles=8):
        self.sink     = sink   = Endpoint(wdata_description(data_width_from))
        self.source   = source = Endpoint(wdata_description(data_width_to))
        self.we_error = Signal()

        # # #

        # Control (ECC encoding is combinatorial).
        self.comb += sink.connect(source, omit={"data", "we"}),

        # Data Path.
        we_error = 0
        for i in range(burst_cycles):
            ecc_width_from = data_width_from // burst_cycles
            ecc_width_to   = data_width_to   // burst_cycles

            # Byte enables of this ECC word: the slices are (i*width)//8 wide so that they tile the
            # full byte enable vector even when the ECC word is not a multiple of 8 bits.
            we_from = sink.we[i*ecc_width_from//8:(i+1)*ecc_width_from//8]
            we_to   = source.we[i*ecc_width_to//8:(i+1)*ecc_width_to//8]

            # Encoder.
            self.submodules.encoder = encoder = ECCEncoder(ecc_width_from)
            self.comb += [
                # Input.
                encoder.i.eq(sink.data[i*ecc_width_from:(i+1)*ecc_width_from]),
                # Output.
                # We always have to store the full ECC-Word so byte enable is not supported within
                # an ECC word. If any of the byte enable is set, the full ECC-Word is written.
                we_to.eq(Mux(we_from != 0, 2**len(we_to)-1, 0)),
                source.data[i*ecc_width_to:(i+1)*ecc_width_to].eq(encoder.o),
            ]
            # Byte enable granularity error detection.
            we_error = we_error | (sink.valid & (we_from != (2**len(we_from)-1)))
        self.comb += self.we_error.eq(we_error)

# LiteDRAMNativePortECCR ---------------------------------------------------------------------------

class LiteDRAMNativePortECCR(Module):
    def __init__(self, data_width_from, data_width_to, burst_cycles=8):
        self.sink   = sink   = Endpoint(rdata_description(data_width_to))
        self.source = source = Endpoint(rdata_description(data_width_from))
        self.enable = Signal()
        self.sec    = Signal(burst_cycles)
        self.ded    = Signal(burst_cycles)

        # # #

        # Control Path (ECC decoding is combinatorial).
        self.comb +=  sink.connect(source, omit={"data"})

        # Data Path.
        for i in range(burst_cycles):
            ecc_width_to   = data_width_to   // burst_cycles
            ecc_width_from = data_width_from // burst_cycles

            # Decoder.
            self.submodules.decoder = decoder = ECCDecoder(ecc_width_from)
            self.comb += [
                # Enable.
                decoder.enable.eq(self.enable),
                # Input.
                decoder.i.eq(sink.data[i*ecc_width_to:(i+1)*ecc_width_to]),
                # Output.
                source.data[i*ecc_width_from:(i+1)*ecc_width_from].eq(decoder.o),
                # Bitflip/Error reporting.
                self.sec[i].eq(Mux(source.valid, decoder.sec, 0)),
                self.ded[i].eq(Mux(source.valid, decoder.ded, 0)),
            ]

# LiteDRAMNativePortECC ----------------------------------------------------------------------------

class LiteDRAMNativePortECC(Module, AutoCSR):
    def __init__(self, port_from, port_to, burst_cycles=8, with_error_injection=False,
                 with_we_error_detection=False, with_read_modify_write=True):
        _ , n = compute_m_n(port_from.data_width//burst_cycles)
        assert port_to.data_width >= (n + 1)*burst_cycles

        self.enable     = CSRStorage(reset=1)
        self.clear      = CSR()
        self.sec_errors = CSRStatus(32)
        self.ded_errors = CSRStatus(32)
        self.sec_detected = sec_detected = Signal()
        self.ded_detected = ded_detected = Signal()
        if with_error_injection:
            self.flip = CSRStorage(8)
        if with_we_error_detection:
            self.we_errors = CSRStatus(32)

        # Partial-write status. `done` pulses for every completed write command (including a
        # failed read-modify-write), `rmw_done` on a successful read-modify-write and `rmw_error`
        # when the old codeword was uncorrectable (DED) and the write was aborted.
        self.done      = Signal()
        self.rmw_done  = Signal()
        self.rmw_error = Signal()
        self.error     = self.rmw_error
        self.busy      = Signal()

        # # #

        # Input/Output FIFOs -----------------------------------------------------------------------
        # Commands and write data are independent streams on a native port. Buffer them so that a
        # partial write can wait for its read-modify-write sequence without stalling the user port
        # and, above all, without losing the command/data association. The FIFOs are fall-through
        # enough for back-to-back full writes: their sink ready stays high while the datapath
        # below accepts one command and one data word per cycle.
        cmd_fifo   = stream.SyncFIFO(cmd_description(port_from.address_width), depth=8)
        wdata_fifo = stream.SyncFIFO(wdata_description(port_from.data_width),   depth=8)
        rdata_fifo = stream.SyncFIFO(rdata_description(port_from.data_width),   depth=8)
        self.submodules += cmd_fifo, wdata_fifo, rdata_fifo
        self.comb += [
            port_from.cmd.connect(cmd_fifo.sink),
            port_from.wdata.connect(wdata_fifo.sink),
            rdata_fifo.source.connect(port_from.rdata),
        ]

        # Wdata (ECC) encoding) --------------------------------------------------------------------
        ecc_wdata = LiteDRAMNativePortECCW(port_from.data_width, port_to.data_width, burst_cycles)
        self.submodules += ecc_wdata

        # The encoder output is registered by the RMW datapath, not by a stream buffer: partial
        # writes need to feed it the merged word and full writes must keep the one-word-per-cycle
        # path. Optional error injection stays on the low codeword bits, as before.
        wdata_to = Signal(port_to.data_width)
        if with_error_injection:
            self.comb += wdata_to.eq(Cat(
                ecc_wdata.source.data[:8] ^ self.flip.storage,
                ecc_wdata.source.data[8:]))
        else:
            self.comb += wdata_to.eq(ecc_wdata.source.data)

        # Rdata (ECC decoding) ---------------------------------------------------------------------
        ecc_rdata = LiteDRAMNativePortECCR(port_from.data_width, port_to.data_width, burst_cycles)
        self.submodules += ecc_rdata
        self.comb += [
            ecc_rdata.enable.eq(self.enable.storage),
            ecc_rdata.sink.data.eq(port_to.rdata.data),
            ecc_rdata.sink.valid.eq(port_to.rdata.valid),
        ]

        # Read-Modify-Write ------------------------------------------------------------------------
        # A partial write reads its old codeword once, decodes/corrects it, merges only the enabled
        # data bytes, re-encodes the complete codeword and writes it back whole. Reads and writes
        # of the same codeword are serialized by the FSM, so a concurrent read observes either the
        # complete old word or the complete new word according to command order.
        op_addr    = Signal(port_from.address_width)
        op_data    = Signal(port_from.data_width)
        op_we      = Signal(port_from.data_width//8)
        rmw_merged = Signal(port_from.data_width)
        cmd_sent   = Signal()
        data_sent  = Signal()

        merge_mask = Signal(port_from.data_width)
        merged     = Signal(port_from.data_width)
        self.comb += [
            merge_mask.eq(Cat(*[Replicate(op_we[i], 8) for i in range(port_from.data_width//8)])),
            merged.eq((ecc_rdata.source.data & ~merge_mask) | (op_data & merge_mask)),
        ]

        # A read is only needed when at least one ECC word has some, but not all, of its data
        # bytes enabled. A write that enables whole ECC words (or none) can go straight through:
        # the encoder writes the enabled words and leaves the others untouched.
        we_from_bytes = (port_from.data_width//burst_cycles)//8
        we_from_full  = 2**we_from_bytes - 1
        partial_we    = 0
        for i in range(burst_cycles):
            we_i = wdata_fifo.source.we[i*we_from_bytes:(i+1)*we_from_bytes]
            partial_we = partial_we | ((we_i != 0) & (we_i != we_from_full))

        we_nonzero = wdata_fifo.source.we != 0
        idle_read  = cmd_fifo.source.valid & ~cmd_fifo.source.we
        idle_write = cmd_fifo.source.valid & cmd_fifo.source.we & wdata_fifo.source.valid
        idle_zero  = idle_write & ~we_nonzero
        if with_read_modify_write:
            idle_rmw    = idle_write & we_nonzero & partial_we
            idle_direct = idle_write & we_nonzero & ~partial_we
        else:
            # Legacy mode: partial writes rewrite the whole ECC word (only useful when the
            # master always writes complete words and the byte enables are informative).
            idle_rmw    = 0
            idle_direct = idle_write & we_nonzero

        # Default every FSM output in every state, so that the generated RTL has no latches.
        def drive(p_cmd_valid=0, p_cmd_we=0, p_cmd_addr=0, p_wdata_valid=0,
                  cmd_ready=0, wdata_ready=0, rdata_ready=0,
                  rdata_valid=0, rdata_data=0,
                  enc_valid=0, enc_data=0, enc_we=0,
                  done=0, rmw_done=0, rmw_error=0, busy=0):
            return [
                port_to.cmd.valid.eq(p_cmd_valid),
                port_to.cmd.we.eq(p_cmd_we),
                port_to.cmd.addr.eq(p_cmd_addr),
                port_to.wdata.valid.eq(p_wdata_valid),
                port_to.wdata.data.eq(wdata_to),
                port_to.wdata.we.eq(ecc_wdata.source.we),
                cmd_fifo.source.ready.eq(cmd_ready),
                wdata_fifo.source.ready.eq(wdata_ready),
                port_to.rdata.ready.eq(rdata_ready),
                rdata_fifo.sink.valid.eq(rdata_valid),
                rdata_fifo.sink.data.eq(rdata_data),
                ecc_wdata.sink.valid.eq(enc_valid),
                ecc_wdata.sink.data.eq(enc_data),
                ecc_wdata.sink.we.eq(enc_we),
                self.done.eq(done),
                self.rmw_done.eq(rmw_done),
                self.rmw_error.eq(rmw_error),
                self.busy.eq(busy),
            ]

        fsm = FSM(reset_state="IDLE")
        self.submodules.fsm = fsm

        fsm.act("IDLE",
            *drive(
                p_cmd_valid  = idle_read | idle_rmw | idle_direct,
                p_cmd_we     = idle_direct,
                p_cmd_addr   = cmd_fifo.source.addr,
                p_wdata_valid = idle_direct,
                cmd_ready    = idle_zero | ((idle_read | idle_rmw | idle_direct) & port_to.cmd.ready),
                wdata_ready  = (idle_direct & port_to.wdata.ready) | idle_zero,
                enc_valid    = idle_direct & port_to.wdata.ready,
                enc_data     = wdata_fifo.source.data,
                enc_we       = wdata_fifo.source.we,
                done         = idle_zero |
                    (idle_direct & port_to.cmd.ready & port_to.wdata.ready),
            ),
            If(idle_read & port_to.cmd.ready,
                NextValue(op_addr, cmd_fifo.source.addr),
                NextState("READ"),
            ).Elif(idle_rmw & port_to.cmd.ready,
                NextValue(op_addr, cmd_fifo.source.addr),
                NextValue(op_data, wdata_fifo.source.data),
                NextValue(op_we,   wdata_fifo.source.we),
                NextValue(cmd_sent, 0),
                NextValue(data_sent, 0),
                NextState("RMW_READ"),
            ).Elif(idle_direct,
                NextValue(op_addr, cmd_fifo.source.addr),
                NextValue(op_data, wdata_fifo.source.data),
                NextValue(op_we,   wdata_fifo.source.we),
                If(~(port_to.cmd.ready & port_to.wdata.ready),
                    NextValue(cmd_sent,  port_to.cmd.ready),
                    NextValue(data_sent, port_to.wdata.ready),
                    NextState("FULL_WRITE"),
                ),
            ),
        )

        fsm.act("READ",
            *drive(
                rdata_ready = rdata_fifo.sink.ready,
                rdata_valid = port_to.rdata.valid,
                rdata_data  = ecc_rdata.source.data,
                busy        = 1,
            ),
            If(port_to.rdata.valid & rdata_fifo.sink.ready,
                NextState("IDLE"),
            ),
        )

        fsm.act("FULL_WRITE",
            *drive(
                p_cmd_valid   = ~cmd_sent,
                p_cmd_we      = 1,
                p_cmd_addr    = op_addr,
                p_wdata_valid = ~data_sent,
                cmd_ready     = ~cmd_sent & port_to.cmd.ready,
                wdata_ready   = ~data_sent & port_to.wdata.ready,
                enc_valid     = ~data_sent & port_to.wdata.ready,
                enc_data      = op_data,
                enc_we        = op_we,
                done          = (cmd_sent | port_to.cmd.ready) & (data_sent | port_to.wdata.ready),
                busy          = 1,
            ),
            If((cmd_sent | port_to.cmd.ready) & (data_sent | port_to.wdata.ready),
                NextValue(cmd_sent, 0),
                NextValue(data_sent, 0),
                NextState("IDLE"),
            ).Else(
                If(~cmd_sent & port_to.cmd.ready,
                    NextValue(cmd_sent, 1),
                ),
                If(~data_sent & port_to.wdata.ready,
                    NextValue(data_sent, 1),
                ),
            ),
        )

        fsm.act("RMW_READ",
            *drive(
                rdata_ready = 1,
                wdata_ready = port_to.rdata.valid & (ecc_rdata.ded != 0),
                done        = port_to.rdata.valid & (ecc_rdata.ded != 0),
                rmw_error   = port_to.rdata.valid & (ecc_rdata.ded != 0),
                busy        = 1,
            ),
            If(port_to.rdata.valid & (ecc_rdata.ded != 0),
                NextState("IDLE"),
            ).Elif(port_to.rdata.valid,
                NextValue(rmw_merged, merged),
                NextValue(cmd_sent, 0),
                NextValue(data_sent, 0),
                NextState("RMW_WRITE"),
            ),
        )

        fsm.act("RMW_WRITE",
            *drive(
                p_cmd_valid   = ~cmd_sent,
                p_cmd_we      = 1,
                p_cmd_addr    = op_addr,
                p_wdata_valid = ~data_sent,
                wdata_ready   = ~data_sent & port_to.wdata.ready,
                # Gate the encoder valid with the data handshake: `we_error` counts cycles, so a
                # partial write must flag once per written word, not once per stalled cycle.
                enc_valid     = ~data_sent & port_to.wdata.ready,
                enc_data      = rmw_merged,
                enc_we        = op_we,
                done          = (cmd_sent | port_to.cmd.ready) & (data_sent | port_to.wdata.ready),
                rmw_done      = (cmd_sent | port_to.cmd.ready) & (data_sent | port_to.wdata.ready),
                busy          = 1,
            ),
            If((cmd_sent | port_to.cmd.ready) & (data_sent | port_to.wdata.ready),
                NextValue(cmd_sent, 0),
                NextValue(data_sent, 0),
                NextState("IDLE"),
            ).Else(
                If(~cmd_sent & port_to.cmd.ready,
                    NextValue(cmd_sent, 1),
                ),
                If(~data_sent & port_to.wdata.ready,
                    NextValue(data_sent, 1),
                ),
            ),
        )

        # Errors count -----------------------------------------------------------------------------
        sec_errors = self.sec_errors.status
        ded_errors = self.ded_errors.status
        rdata_done = port_to.rdata.valid & port_to.rdata.ready
        self.sync += [
            If(self.clear.wr_stb,
                sec_errors.eq(0),
                ded_errors.eq(0),
                sec_detected.eq(0),
                ded_detected.eq(0),
            ).Else(
                If(sec_errors != (2**len(sec_errors) - 1),
                    If(rdata_done & (ecc_rdata.sec != 0),
                        sec_detected.eq(1),
                        sec_errors.eq(sec_errors + 1)
                    )
                ),
                If(ded_errors != (2**len(ded_errors) - 1),
                    If(rdata_done & (ecc_rdata.ded != 0),
                        ded_detected.eq(1),
                        ded_errors.eq(ded_errors + 1)
                    )
                )
            )
        ]
        if with_we_error_detection:
            we_errors = self.we_errors.status
            self.sync += [
                If(self.clear.wr_stb,
                    we_errors.eq(0),
                ).Else(
                    If(we_errors != (2**len(we_errors) - 1),
                        If(ecc_wdata.we_error,
                            we_errors.eq(we_errors + 1)
                        )
                    )
                )
            ]
