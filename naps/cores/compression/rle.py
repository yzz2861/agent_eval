from amaranth import *
from naps.stream import PacketizedStream
from .encoding_space import EncodingSpace

__all__ = ["RleEncodingSpace", "ZeroRleEncoder"]


class RleEncodingSpace(EncodingSpace):
    def __init__(self, input_range: range, possible_run_lengths_list, zero_value):
        self.zero_value = zero_value
        self.input_range = input_range
        self.possible_run_lengths_list = list(possible_run_lengths_list)
        self.max_run_length = int(max(self.possible_run_lengths_list))

        lower = self.input_range.start
        upper = self.input_range.stop - 1
        if lower < 0:
            signed_bits = max(upper.bit_length(), (~lower).bit_length()) + 1
            self._code_start = 1 << signed_bits
        else:
            self._code_start = 1 << max(upper, 0).bit_length()

    @property
    def numeric_range(self):
        return range(
            self.input_range.start,
            max(self.input_range.stop, self._code_start) + len(self.possible_run_lengths_list),
        )


class ZeroRleEncoder(Elaboratable):
    """
    Converts a stream of numbers into a stream of numbers (with identity mapping) and numbers for different
    run lengths of zeroes (with a dict of possible run lengths).
    """

    def __init__(self, input: PacketizedStream, encoding_space: RleEncodingSpace):
        self.encoding_space = encoding_space
        self.input = input

        self._code_start = 1 << len(input.payload)
        self.encoding_space._code_start = max(self.encoding_space._code_start, self._code_start)
        self._run_length_limit = max(1024, encoding_space.max_run_length + 32)
        self._build_run_table()

        self.output = PacketizedStream(range(
            min(encoding_space.input_range.start, 0),
            max(encoding_space.input_range.stop, self._code_start) + len(encoding_space.possible_run_lengths_list),
        ))

    def _build_run_table(self):
        run_lengths = sorted({1, *(int(x) for x in self.encoding_space.possible_run_lengths_list if int(x) >= 1)})
        limit = self._run_length_limit
        infinity = limit + 1

        best_count = [0] + [infinity] * limit
        best_choice = [0] * (limit + 1)
        for total in range(1, limit + 1):
            for run_length in run_lengths:
                if run_length > total:
                    break
                candidate = best_count[total - run_length] + 1
                if candidate < best_count[total]:
                    best_count[total] = candidate
                    best_choice[total] = run_length

        first_index = {}
        for index, run_length in enumerate(self.encoding_space.possible_run_lengths_list):
            first_index.setdefault(run_length, index)

        codeword_for_length = {1: self.encoding_space.zero_value}
        for run_length, index in first_index.items():
            if run_length >= 1:
                codeword_for_length.setdefault(run_length, self._code_start + index)

        self._best_choice = best_choice
        self._best_count = best_count
        self._payload_for_run = [0] * (limit + 1)
        for total in range(1, limit + 1):
            self._payload_for_run[total] = codeword_for_length[best_choice[total]]

        max_run_length = self.encoding_space.max_run_length
        self._max_run_length = max_run_length
        self._max_run_codeword = codeword_for_length[max_run_length]

        self._best_remainder = [0] * max_run_length
        self._best_remainder_score = [None] * max_run_length
        for remainder in range(limit + 1):
            residue = remainder % max_run_length
            score = best_count[remainder] * max_run_length - remainder
            if self._best_remainder_score[residue] is None or score < self._best_remainder_score[residue]:
                self._best_remainder_score[residue] = score
                self._best_remainder[residue] = remainder

    def elaborate(self, platform):
        m = Module()

        run_length = Signal(32)
        pending_last = Signal()
        periodic_target = Signal(range(self._run_length_limit + 1))

        chosen_run = Signal(range(self._run_length_limit + 1))

        with m.FSM():
            with m.State("NONZERO"):
                with m.If(self.input.valid):
                    with m.If(self.input.payload == self.encoding_space.zero_value):
                        m.d.comb += self.input.ready.eq(1)
                        m.d.sync += run_length.eq(1)
                        with m.If(self.input.last):
                            m.d.sync += pending_last.eq(1)
                            m.next = "EMIT_END"
                        with m.Else():
                            m.next = "COUNT"
                    with m.Else():
                        m.d.comb += self.output.connect_upstream(self.input)
                        m.d.sync += run_length.eq(0)

            with m.State("COUNT"):
                with m.If(self.input.valid):
                    with m.If(self.input.payload == self.encoding_space.zero_value):
                        m.d.comb += self.input.ready.eq(1)
                        m.d.sync += run_length.eq(run_length + 1)
                        with m.If(self.input.last):
                            m.d.sync += pending_last.eq(1)
                            with m.If(run_length + 1 <= self._run_length_limit):
                                m.next = "EMIT_END"
                            with m.Else():
                                remainder = (run_length + 1) % self._max_run_length
                                m.d.sync += periodic_target.eq(Array(self._best_remainder)[remainder])
                                m.next = "EMIT_PERIODIC"
                    with m.Else():
                        with m.If(run_length != 0):
                            with m.If(run_length <= self._run_length_limit):
                                m.next = "EMIT_END"
                            with m.Else():
                                remainder = run_length % self._max_run_length
                                m.d.sync += periodic_target.eq(Array(self._best_remainder)[remainder])
                                m.next = "EMIT_PERIODIC"
                        with m.Else():
                            m.next = "NONZERO"

            with m.State("EMIT_PERIODIC"):
                m.d.comb += self.output.payload.eq(self._max_run_codeword)
                m.d.comb += self.output.valid.eq(run_length > periodic_target)
                m.d.comb += self.output.last.eq(pending_last & (periodic_target == 0) & (run_length == self._max_run_length))
                with m.If(self.output.ready & (run_length > periodic_target)):
                    m.d.sync += run_length.eq(run_length - self._max_run_length)
                    with m.If(run_length - self._max_run_length == periodic_target):
                        with m.If(periodic_target == 0):
                            m.d.sync += pending_last.eq(0)
                            m.next = "NONZERO"
                        with m.Else():
                            m.next = "EMIT_END"

            with m.State("EMIT_END"):
                m.d.comb += chosen_run.eq(Array(self._best_choice)[run_length])
                m.d.comb += self.output.payload.eq(Array(self._payload_for_run)[run_length])
                m.d.comb += self.output.valid.eq(run_length != 0)
                m.d.comb += self.output.last.eq(pending_last & (run_length == chosen_run))
                with m.If(self.output.ready):
                    m.d.sync += run_length.eq(run_length - chosen_run)
                    with m.If(run_length == chosen_run):
                        m.d.sync += pending_last.eq(0)
                        m.next = "NONZERO"

        return m
