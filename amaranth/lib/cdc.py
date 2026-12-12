import warnings

from .. import *
from ..hdl._ir import RequirePosedge


__all__ = ["FFSynchronizer", "AsyncFFSynchronizer", "ResetSynchronizer", "PulseSynchronizer",
           "EventSynchronizer"]


def _check_stages(stages):
    if not isinstance(stages, int) or stages < 1:
        raise TypeError("Synchronization stage count must be a positive integer, not {!r}"
                        .format(stages))
    if stages < 2:
        raise ValueError("Synchronization stage count may not safely be less than 2")


def _check_depth(depth):
    if not isinstance(depth, int) or depth < 1:
        raise TypeError("Event queue depth must be a positive integer, not {!r}"
                        .format(depth))
    if depth & (depth - 1):
        raise ValueError("Event queue depth must be a power of two, not {!r}"
                         .format(depth))


class FFSynchronizer(Elaboratable):
    """Resynchronise a signal to a different clock domain.

    Consists of a chain of flip-flops. Eliminates metastabilities at the output, but provides
    no other guarantee as to the safe domain-crossing of a signal.

    Parameters
    ----------
    i : Signal(n), in
        Signal to be resynchronised.
    o : Signal(n), out
        Signal connected to synchroniser output.
    o_domain : str
        Name of output clock domain.
    init : int
        Initial and reset value of the flip-flops. On FPGAs, even if ``reset_less`` is ``True``,
        the :class:`FFSynchronizer` is still set to this value during initialization.
    reset_less : bool
        If ``True`` (the default), this :class:`FFSynchronizer` is unaffected by ``o_domain``
        reset. See the note below for details.
    stages : int, >=2
        Number of synchronization stages between input and output. The lowest safe number is 2,
        with higher numbers reducing MTBF further, at the cost of increased latency.
    max_input_delay : None or float
        Maximum delay from the input signal's clock to the first synchronization stage, in seconds.
        If specified and the platform does not support it, elaboration will fail.


    .. note::

        :class:`FFSynchronizer` is non-resettable by default. Usually this is the safest option;
        on FPGAs the :class:`FFSynchronizer` will still be initialized to its ``reset`` value when
        the FPGA loads its configuration.

        However, in designs where the value of the :class:`FFSynchronizer` must be valid immediately
        after reset, consider setting ``reset_less`` to ``False`` if any of the following is true:

        - You are targeting an ASIC, or an FPGA that does not allow arbitrary initial flip-flop states;
        - Your design features warm (non-power-on) resets of ``o_domain``, so the one-time
          initialization at power on is insufficient;
        - Your design features a sequenced reset, and the :class:`FFSynchronizer` must maintain
          its reset value until ``o_domain`` reset specifically is deasserted.

        :class:`FFSynchronizer` is reset by the ``o_domain`` reset only.

    Platform overrides
    ------------------
    Define the ``get_ff_sync`` platform method to override the implementation of
    :class:`FFSynchronizer`, e.g. to instantiate library cells directly.
    """
    def __init__(self, i, o, *, o_domain="sync", init=None, reset=None, reset_less=True, stages=2,
                 max_input_delay=None):
        _check_stages(stages)

        self.i = i
        self.o = o

        # TODO(amaranth-0.7): remove
        if reset is not None:
            if init is not None:
                raise ValueError("Cannot specify both `reset` and `init`")
            warnings.warn("`reset=` is deprecated, use `init=` instead",
                          DeprecationWarning, stacklevel=2)
            init = reset
        if init is None:
            init = 0

        self._init       = init
        self._reset_less = reset_less
        self._o_domain   = o_domain
        self._stages     = stages

        self._max_input_delay = max_input_delay

    def elaborate(self, platform):
        if hasattr(platform, "get_ff_sync"):
            return platform.get_ff_sync(self)

        if self._max_input_delay is not None:
            raise NotImplementedError("Platform '{}' does not support constraining input delay "
                                      "for FFSynchronizer"
                                      .format(type(platform).__qualname__))

        m = Module()
        flops = [Signal(self.i.shape(), name=f"stage{index}",
                        init=self._init, reset_less=self._reset_less)
                 for index in range(self._stages)]
        for i, o in zip((self.i, *flops), flops):
            m.d[self._o_domain] += o.eq(i)
        m.d.comb += self.o.eq(flops[-1])
        return m


class AsyncFFSynchronizer(Elaboratable):
    """Synchronize deassertion of an asynchronous signal.

    The signal driven by the :class:`AsyncFFSynchronizer` is asserted asynchronously and deasserted
    synchronously, eliminating metastability during deassertion.

    This synchronizer is primarily useful for resets and reset-like signals.

    Parameters
    ----------
    i : Signal(1), in
        Asynchronous input signal, to be synchronized.
    o : Signal(1), out
        Synchronously released output signal.
    o_domain : str
        Name of clock domain to synchronize to.
    stages : int, >=2
        Number of synchronization stages between input and output. The lowest safe number is 2,
        with higher numbers reducing MTBF further, at the cost of increased deassertion latency.
    async_edge : str
        The edge of the input signal which causes the output to be set. Must be one of "pos" or "neg".
    max_input_delay : None or float
        Maximum delay from the input signal's clock to the first synchronization stage, in seconds.
        If specified and the platform does not support it, elaboration will fail.

    Platform overrides
    ------------------
    Define the ``get_async_ff_sync`` platform method to override the implementation of
    :class:`AsyncFFSynchronizer`, e.g. to instantiate library cells directly.
    """
    def __init__(self, i, o, *, o_domain="sync", stages=2, async_edge="pos", max_input_delay=None):
        _check_stages(stages)

        if len(i) != 1:
            raise ValueError("AsyncFFSynchronizer input width must be 1, not {}"
                             .format(len(i)))
        if len(o) != 1:
            raise ValueError("AsyncFFSynchronizer output width must be 1, not {}"
                             .format(len(o)))

        if async_edge not in ("pos", "neg"):
            raise ValueError("AsyncFFSynchronizer async edge must be one of 'pos' or 'neg', "
                             "not {!r}"
                             .format(async_edge))

        self.i = i
        self.o = o

        self._o_domain = o_domain
        self._stages = stages

        self._edge = async_edge

        self._max_input_delay = max_input_delay

    def elaborate(self, platform):
        if hasattr(platform, "get_async_ff_sync"):
            return platform.get_async_ff_sync(self)

        if self._max_input_delay is not None:
            raise NotImplementedError("Platform '{}' does not support constraining input delay "
                                      "for AsyncFFSynchronizer"
                                      .format(type(platform).__qualname__))

        m = Module()
        m.domains += ClockDomain("async_ff", async_reset=True)
        flops = [Signal(1, name=f"stage{index}", init=1)
                 for index in range(self._stages)]
        for i, o in zip((0, *flops), flops):
            m.d.async_ff += o.eq(i)

        if self._edge == "pos":
            m.d.comb += ResetSignal("async_ff").eq(self.i)
        else:
            m.d.comb += ResetSignal("async_ff").eq(~self.i)

        m.d.comb += [
            ClockSignal("async_ff").eq(ClockSignal(self._o_domain)),
            self.o.eq(flops[-1])
        ]
        m.submodules += RequirePosedge(self._o_domain)

        return m


class ResetSynchronizer(Elaboratable):
    """Synchronize deassertion of a clock domain reset.

    The reset of the clock domain driven by the :class:`ResetSynchronizer` is asserted
    asynchronously and deasserted synchronously, eliminating metastability during deassertion.

    The driven clock domain could use a reset that is asserted either synchronously or
    asynchronously; a reset is always deasserted synchronously. A domain with an asynchronously
    asserted reset is useful if the clock of the domain may be gated, yet the domain still
    needs to be reset promptly; otherwise, synchronously asserted reset (the default) should
    be used.

    Parameters
    ----------
    arst : Signal(1), in
        Asynchronous reset signal, to be synchronized.
    domain : str
        Name of clock domain to reset.
    stages : int, >=2
        Number of synchronization stages between input and output. The lowest safe number is 2,
        with higher numbers reducing MTBF further, at the cost of increased deassertion latency.
    max_input_delay : None or float
        Maximum delay from the input signal's clock to the first synchronization stage, in seconds.
        If specified and the platform does not support it, elaboration will fail.

    Platform overrides
    ------------------
    This uses :class:`AsyncFFSynchronizer` internally and can be overridden
    with ``get_async_ff_sync``.
    """
    def __init__(self, arst, *, domain="sync", stages=2, max_input_delay=None):
        _check_stages(stages)

        self.arst = arst

        self._domain = domain
        self._stages = stages

        self._max_input_delay = max_input_delay

    def elaborate(self, platform):
        return AsyncFFSynchronizer(self.arst, ResetSignal(self._domain), o_domain=self._domain,
                stages=self._stages, max_input_delay=self._max_input_delay)


def _gray_encode(value):
    return value ^ value[1:]


def _gray_decode(value):
    rhs = Const(0)
    out = [None] * len(value)
    for i in reversed(range(len(value))):
        rhs = rhs ^ value[i]
        out[i] = rhs
    return Cat(*out)


class _EventFIFO(Elaboratable):
    """Bounded queue of unit events, with Gray-coded pointers crossing the domains."""
    def __init__(self, *, i_domain, o_domain, depth, stages):
        self._i_domain = i_domain
        self._o_domain = o_domain
        self._depth = depth
        self._stages = stages

        self.w_en = Signal()
        self.w_rdy = Signal()
        self.r_en = Signal()
        self.r_rdy = Signal()
        self.w_level = Signal(range(depth + 1))
        self.r_level = Signal(range(depth + 1))

    def elaborate(self, platform):
        m = Module()
        ctr_bits = self._depth.bit_length()

        do_write = self.w_en & self.w_rdy
        do_read = self.r_en & self.r_rdy

        produce_w_bin = Signal(ctr_bits)
        produce_w_nxt = Signal(ctr_bits)
        # The counters have one bit more than the address. They wrap at ``2 * depth``, while
        # the full condition compares the wrap bit (and the Gray-coded pointer below).
        m.d.comb += produce_w_nxt.eq(Mux(do_write, produce_w_bin + 1, produce_w_bin))
        m.d[self._i_domain] += produce_w_bin.eq(produce_w_nxt)

        # The read-side counters are reset through the write-domain reset path below, just as
        # in AsyncFIFO, so that a write-domain reset cannot resurrect stale entries.
        consume_r_bin = Signal(ctr_bits, reset_less=True)
        consume_r_nxt = Signal(ctr_bits)
        m.d.comb += consume_r_nxt.eq(Mux(do_read, consume_r_bin + 1, consume_r_bin))
        m.d[self._o_domain] += consume_r_bin.eq(consume_r_nxt)

        produce_w_gry = Signal(ctr_bits)
        produce_r_gry = Signal(ctr_bits)
        m.submodules.produce_cdc = FFSynchronizer(
            produce_w_gry, produce_r_gry, o_domain=self._o_domain, stages=self._stages)
        m.d[self._i_domain] += produce_w_gry.eq(_gray_encode(produce_w_nxt))

        consume_r_gry = Signal(ctr_bits, reset_less=True)
        consume_w_gry = Signal(ctr_bits)
        m.submodules.consume_cdc = FFSynchronizer(
            consume_r_gry, consume_w_gry, o_domain=self._i_domain, stages=self._stages)
        m.d[self._o_domain] += consume_r_gry.eq(_gray_encode(consume_r_nxt))

        consume_w_bin = Signal(ctr_bits)
        m.d[self._i_domain] += consume_w_bin.eq(_gray_decode(consume_w_gry))
        produce_r_bin = _gray_decode(produce_r_gry)

        w_full = Signal()
        r_empty = Signal()
        if self._depth == 1:
            m.d.comb += w_full.eq(produce_w_bin != consume_w_bin)
        else:
            m.d.comb += w_full.eq(
                (produce_w_gry[-1]  != consume_w_gry[-1]) &
                (produce_w_gry[-2]  != consume_w_gry[-2]) &
                (produce_w_gry[:-2] == consume_w_gry[:-2]))
        m.d.comb += r_empty.eq(consume_r_gry == produce_r_gry)

        m.d.comb += [
            self.w_rdy.eq(~w_full),
            self.r_rdy.eq(~r_empty),
            self.w_level.eq(produce_w_bin - consume_w_bin),
            self.r_level.eq(produce_r_bin - consume_r_bin),
        ]

        w_rst = ResetSignal(self._i_domain, allow_reset_less=True)
        r_rst = Signal()
        m.submodules.rst_cdc = AsyncFFSynchronizer(
            w_rst, r_rst, o_domain=self._o_domain)

        with m.If(r_rst):
            m.d.comb += r_empty.eq(1)
            m.d[self._o_domain] += consume_r_gry.eq(produce_r_gry)
            m.d[self._o_domain] += consume_r_bin.eq(_gray_decode(produce_r_gry))

        return m


class PulseSynchronizer(Elaboratable):
    """Transfer events between clock domains, preserving bursts in order.

    Each input clock where ``i`` is asserted enqueues one event. Each event produces one output
    clock where ``o`` is asserted. Up to ``depth`` events may be pending; when the queue is full,
    ``i_ready`` is deasserted and an event asserted at ``i`` is rejected, which is reported by
    ``i_overflow``. Rejected events are never delivered at ``o``.

    The output clock may be stopped while events gather in the queue. Once it resumes, the queued
    events are delivered one per output clock. The input and output clock frequencies need not
    have any particular ratio.

    Parameters
    ----------
    i_domain : str
        Name of input clock domain.
    o_domain : str
        Name of output clock domain.
    stages : int, >=2
        Number of synchronization stages between input and output. The lowest safe number is 2,
        with higher numbers reducing MTBF further, at the cost of increased latency.
    depth : int, power of two, >=1
        Maximum number of pending events. The default of 4 is sufficient for a burst of four
        events while the output clock is stopped.

    Attributes
    ----------
    i : Signal(1), in
        Event input. Assert for one input clock to enqueue an event.
    o : Signal(1), out
        Event output. Asserted for one output clock per delivered event.
    i_ready : Signal(1), out
        Asserted when an event can be accepted on this input clock. This is also available as
        ``ready``.
    i_overflow : Signal(1), out
        Asserted for one input clock after ``i`` is high while ``i_ready`` is low. The event is
        discarded. This is also available as ``overflow``.
    full : Signal(1), out
        Asserted when no more events can be accepted.
    i_level : Signal(range(depth + 1)), out
        Number of events queued as seen from the input domain.
    """
    def __init__(self, i_domain, o_domain, *, stages=2, depth=4):
        _check_stages(stages)
        _check_depth(depth)

        self.i = Signal()
        self.o = Signal()
        self.i_ready = Signal()
        self.i_overflow = Signal()
        self.i_level = Signal(range(depth + 1))
        self.full = Signal()

        # Common spellings used by FIFO- and stream-facing code.
        self.ready = self.i_ready
        self.overflow = self.i_overflow
        self.o_overflow = self.i_overflow
        self.level = self.i_level

        self.depth = depth
        self._i_domain = i_domain
        self._o_domain = o_domain
        self._stages = stages

    def elaborate(self, platform):
        m = Module()
        fifo = m.submodules.fifo = _EventFIFO(
            i_domain=self._i_domain, o_domain=self._o_domain,
            depth=self.depth, stages=self._stages)

        m.d.comb += [
            fifo.w_en.eq(self.i),
            self.i_ready.eq(fifo.w_rdy),
            self.i_level.eq(fifo.w_level),
            self.full.eq(~fifo.w_rdy),
            fifo.r_en.eq(1),
        ]
        m.d[self._o_domain] += self.o.eq(fifo.r_rdy)
        m.d[self._i_domain] += self.i_overflow.eq(self.i & ~fifo.w_rdy)
        return m


class EventSynchronizer(Elaboratable):
    """Transfer events between clock domains with ready/valid flow control.

    This is a variant of :class:`PulseSynchronizer` whose output can be stalled. ``o`` remains
    asserted until the event is accepted by asserting ``o_ready``. At most ``depth`` events are
    buffered, and an event presented while ``i_ready`` is low is rejected and reported on
    ``i_overflow``.

    Parameters are the same as for :class:`PulseSynchronizer`. ``o_ready`` initializes high so
    that a consumer which does not need flow control can leave it unconnected in simulation.

    Attributes
    ----------
    i, i_valid : Signal(1), in
        Event input valid.
    i_ready : Signal(1), out
        Asserted when an event can be accepted.
    i_overflow : Signal(1), out
        Asserted for one input clock after an event is presented while ``i_ready`` is low.
    full : Signal(1), out
        Asserted when no more events can be accepted.
    i_level : Signal(range(depth + 1)), out
        Number of queued events as seen from the input domain.
    o, o_valid : Signal(1), out
        Event output valid.
    o_ready : Signal(1), in
        Event output accepted.
    o_level : Signal(range(depth + 1)), out
        Number of queued events as seen from the output domain.
    """
    def __init__(self, i_domain, o_domain, *, stages=2, depth=4):
        _check_stages(stages)
        _check_depth(depth)

        self.i = Signal()
        self.o = Signal()
        self.i_ready = Signal()
        self.i_overflow = Signal()
        self.i_level = Signal(range(depth + 1))
        self.full = Signal()
        self.o_ready = Signal(init=1)
        self.o_level = Signal(range(depth + 1))

        self.i_valid = self.i
        self.o_valid = self.o
        self.i_rdy = self.i_ready
        self.ready = self.i_ready
        self.overflow = self.i_overflow

        self.depth = depth
        self._i_domain = i_domain
        self._o_domain = o_domain
        self._stages = stages

    def elaborate(self, platform):
        m = Module()
        fifo = m.submodules.fifo = _EventFIFO(
            i_domain=self._i_domain, o_domain=self._o_domain,
            depth=self.depth, stages=self._stages)

        m.d.comb += [
            fifo.w_en.eq(self.i),
            self.i_ready.eq(fifo.w_rdy),
            self.i_level.eq(fifo.w_level),
            self.full.eq(~fifo.w_rdy),
            fifo.r_en.eq(fifo.r_rdy & self.o_ready),
            self.o.eq(fifo.r_rdy),
            self.o_level.eq(fifo.r_level),
        ]
        m.d[self._i_domain] += self.i_overflow.eq(self.i & ~fifo.w_rdy)
        return m
