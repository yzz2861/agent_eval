from amaranth import *
from naps import PacketizedStream, DOWNWARDS

__all__ = ["VariableWidthStream", "BitStuffer"]


class VariableWidthStream(PacketizedStream):
    """
    A stream that can indicate that only n bits of the payload are relevant.
    """

    def __init__(self, payload_shape, name=None, init_width=0, src_loc_at=1):
        super().__init__(payload_shape, name, src_loc_at=1 + src_loc_at)
        self.current_width = Signal(range(len(self.payload)), init=init_width) @ DOWNWARDS


class BitStuffer(Elaboratable):
    """stuffs bits from a VariableWidthStream into a dense Stream"""

    def __init__(self, input: VariableWidthStream, output_width):
        self.input = input
        self.output = PacketizedStream(output_width, name="bit_stuffer_output")

    def elaborate(self, platform):
        m = Module()

        output_width = len(self.output.payload)

        shift_register = Signal(output_width)
        current_bits_in_shift_register = Signal(range(output_width + 1))
        short_last_pending = Signal()
        fifo_payload = Array(Signal(output_width, name=f"fifo_payload_{i}") for i in range(2))
        fifo_last = Array(Signal(name=f"fifo_last_{i}") for i in range(2))
        fifo_write_pointer = Signal()
        fifo_read_pointer = Signal()
        fifo_level = Signal(range(3))

        input_width = len(self.input.payload)
        input_mask = Signal(input_width)
        m.d.comb += input_mask.eq(
            ((1 << input_width) - 1) >> (input_width - self.input.current_width)
        )
        input_payload = Signal(input_width)
        m.d.comb += input_payload.eq(self.input.payload & input_mask)

        next_bits = current_bits_in_shift_register + self.input.current_width
        output_word = (shift_register | (input_payload << current_bits_in_shift_register))[:output_width]
        fifo_full = fifo_level == 2
        output_write = self.output.valid & self.output.ready
        input_read = self.input.valid & self.input.ready
        produces_full_word = input_read & (next_bits >= output_width)
        produces_short_last = input_read & self.input.last & (next_bits < output_width)
        flushes_short_last = short_last_pending & ~input_read & (~fifo_full | output_write)
        produces_output_word = produces_full_word | produces_short_last | flushes_short_last

        m.d.comb += self.output.valid.eq(fifo_level != 0)
        m.d.comb += self.output.payload.eq(fifo_payload[fifo_read_pointer])
        m.d.comb += self.output.last.eq(fifo_last[fifo_read_pointer])
        m.d.comb += self.input.ready.eq((~fifo_full | output_write) & ~short_last_pending)

        with m.If(produces_full_word | produces_short_last):
            m.d.sync += fifo_payload[fifo_write_pointer].eq(output_word)
            m.d.sync += fifo_last[fifo_write_pointer].eq(produces_short_last)
            m.d.sync += fifo_write_pointer.eq(~fifo_write_pointer)
            with m.If(produces_short_last):
                m.d.sync += current_bits_in_shift_register.eq(0)
                m.d.sync += shift_register.eq(0)
                m.d.sync += short_last_pending.eq(0)
            with m.Else():
                m.d.sync += current_bits_in_shift_register.eq(next_bits - output_width)
                with m.If(current_bits_in_shift_register == 0):
                    m.d.sync += shift_register.eq(input_payload[:output_width])
                with m.Else():
                    m.d.sync += shift_register.eq(
                        (input_payload >> (output_width - current_bits_in_shift_register))
                        | (shift_register >> output_width)
                    )
                m.d.sync += short_last_pending.eq(self.input.last)
        with m.Elif(flushes_short_last):
            m.d.sync += fifo_payload[fifo_write_pointer].eq(shift_register)
            m.d.sync += fifo_last[fifo_write_pointer].eq(1)
            m.d.sync += fifo_write_pointer.eq(~fifo_write_pointer)
            m.d.sync += current_bits_in_shift_register.eq(0)
            m.d.sync += shift_register.eq(0)
            m.d.sync += short_last_pending.eq(0)
        with m.Elif(input_read):
            m.d.sync += current_bits_in_shift_register.eq(next_bits)
            m.d.sync += shift_register.eq(
                (input_payload << current_bits_in_shift_register) | shift_register
            )

        with m.If(produces_output_word & ~output_write):
            m.d.sync += fifo_level.eq(fifo_level + 1)
        with m.Elif(~produces_output_word & output_write):
            m.d.sync += fifo_level.eq(fifo_level - 1)
            m.d.sync += fifo_read_pointer.eq(~fifo_read_pointer)
        with m.Elif(produces_output_word & output_write):
            m.d.sync += fifo_read_pointer.eq(~fifo_read_pointer)

        return m
