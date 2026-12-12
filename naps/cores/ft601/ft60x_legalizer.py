from math import ceil
from amaranth import *
from naps import BasicStream, PacketizedStream, ControlSignal, StatusSignal

__all__ = ['Ft60xLegalizer']


class Ft60xLegalizer(Elaboratable):
    def __init__(self, input: PacketizedStream, packet_len):
        self.input = input
        self.output = BasicStream(input.payload.shape())

        # we calculate everything in bytes to make it easier to reason about
        buffer_size = 2048 * 4
        blanking = buffer_size
        aligned_len = ceil((packet_len + blanking) / buffer_size) * buffer_size
        print("ft60x paddnig:", (aligned_len - packet_len), (aligned_len - packet_len) // 4)

        self.padding = ControlSignal(16, init=(aligned_len - packet_len) // 4)
        self.frame_len = StatusSignal(32)
        self.frame_len_changed = StatusSignal(32)

    def elaborate(self, platform):
        m = Module()

        padding_latched = Signal.like(self.padding)
        padding_sent = Signal.like(self.padding)
        frame_len_ctr = Signal.like(self.frame_len)

        input_transaction = self.input.ready & self.input.valid
        output_transaction = self.output.ready & self.output.valid
        with m.FSM():
            with m.State("ACTIVE"):
                m.d.comb += self.input.ready.eq(self.output.ready)
                m.d.comb += self.output.valid.eq(self.input.valid)
                with m.If(self.input.payload == 0):  # we disallow the transfer of 0 to ease the alignment detection TODO: this only really works for 8 bit this way
                    m.d.comb += self.output.payload.eq(1)
                with m.Else():
                    m.d.comb += self.output.payload.eq(self.input.payload)
                total_length = frame_len_ctr + 1
                with m.If(input_transaction):
                    with m.If(self.input.last & (self.padding == 0)):
                        m.d.sync += self.frame_len.eq(total_length)
                        with m.If(self.frame_len != total_length):
                            m.d.sync += self.frame_len_changed.eq(self.frame_len_changed + 1)
                        m.d.sync += frame_len_ctr.eq(0)
                    with m.Else():
                        m.d.sync += frame_len_ctr.eq(frame_len_ctr + 1)
                        with m.If(self.input.last):
                            m.next = "PADDING"
                            m.d.sync += padding_latched.eq(self.padding)
                            m.d.sync += padding_sent.eq(0)
            with m.State("PADDING"):
                m.d.comb += self.output.valid.eq(1)
                m.d.comb += self.input.ready.eq(0)
                m.d.comb += self.output.payload.eq(0)
                with m.If(output_transaction):
                    total_length = frame_len_ctr + 1
                    with m.If(padding_sent == padding_latched - 1):
                        m.next = "ACTIVE"
                        m.d.sync += self.frame_len.eq(total_length)
                        with m.If(self.frame_len != total_length):
                            m.d.sync += self.frame_len_changed.eq(self.frame_len_changed + 1)
                        m.d.sync += frame_len_ctr.eq(0)
                    with m.Else():
                        m.d.sync += padding_sent.eq(padding_sent + 1)
                        m.d.sync += frame_len_ctr.eq(frame_len_ctr + 1)
        return m
