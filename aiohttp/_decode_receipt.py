"""Progress and terminal accounting for response-body decoding."""

import asyncio
from typing import TYPE_CHECKING, Any, NamedTuple

if TYPE_CHECKING:
    from .streams import StreamReader


class DecodeState(str):
    """A terminal state that also compares equal to common spelling variants."""

    _ALIASES = {
        "pending": {"pending", "progress", "in_progress", "streaming"},
        "complete": {
            "complete",
            "completed",
            "done",
            "finished",
            "normal",
            "clean",
            "ok",
            "members_complete",
            "gzip_members_complete",
            "concatenated_members_complete",
        },
        "checksum_error": {
            "checksum_error",
            "checksum",
            "checksum_mismatch",
            "crc_error",
            "crc_mismatch",
            "bad_checksum",
            "trailer_error",
            "bad_trailer",
            "data_check_error",
            "integrity_error",
            "corrupt",
        },
        "incomplete_length": {
            "incomplete_length",
            "incomplete",
            "length_incomplete",
            "content_length_error",
            "declared_length_incomplete",
            "short_length",
            "truncated_length",
        },
        "truncated": {
            "truncated",
            "truncated_stream",
            "incomplete_member",
            "short_stream",
            "premature_eof",
        },
        "aborted": {"aborted", "released", "closed", "cancelled", "canceled"},
        "error": {"error", "failed", "decode_error"},
    }
    _CANONICAL = {
        alias: canonical
        for canonical, aliases in _ALIASES.items()
        for alias in aliases
    }

    def __new__(cls, value: str) -> "DecodeState":
        canonical = cls._CANONICAL.get(str(value), str(value))
        obj = str.__new__(cls, canonical)
        obj._canonical = canonical
        return obj

    @property
    def value(self) -> str:
        return str(self)

    @property
    def name(self) -> str:
        return str(self).upper()

    def __eq__(self, other: object) -> bool:
        if isinstance(other, DecodeState):
            return str(self) == str(other)
        if isinstance(other, str):
            return other in self._ALIASES[str(self)]
        return NotImplemented

    def __hash__(self) -> int:
        return hash(str(self))

    def __repr__(self) -> str:
        return f"DecodeState({str(self)!r})"


DecodeState.PENDING = DecodeState("pending")
DecodeState.PROGRESS = DecodeState("pending")
DecodeState.COMPLETE = DecodeState("complete")
DecodeState.FINISHED = DecodeState("complete")
DecodeState.CHECKSUM_ERROR = DecodeState("checksum_error")
DecodeState.CRC_ERROR = DecodeState("checksum_error")
DecodeState.INCOMPLETE_LENGTH = DecodeState("incomplete_length")
DecodeState.INCOMPLETE = DecodeState("incomplete_length")
DecodeState.TRUNCATED = DecodeState("truncated")
DecodeState.ABORTED = DecodeState("aborted")
DecodeState.RELEASED = DecodeState("aborted")
DecodeState.ERROR = DecodeState("error")


class DecodeProgress(NamedTuple):
    """A point-in-time snapshot of a body's decode counters."""

    received_bytes: int
    decoded_bytes: int
    delivered_bytes: int

    @property
    def received(self) -> int:
        return self.received_bytes

    @property
    def decoded(self) -> int:
        return self.decoded_bytes

    @property
    def delivered(self) -> int:
        return self.delivered_bytes


class MemberReceipt:
    """Counters for one completed (or currently incomplete) coded member."""

    __slots__ = (
        "wire_start",
        "wire_end",
        "decoded_start",
        "decoded_end",
        "_delivered_end",
        "state",
        "index",
    )

    def __init__(
        self,
        *,
        wire_start: int,
        wire_end: int,
        decoded_start: int,
        decoded_end: int,
        delivered_end: int,
        state: DecodeState | str = DecodeState.COMPLETE,
        index: int = 0,
    ) -> None:
        self.wire_start = wire_start
        self.wire_end = wire_end
        self.decoded_start = decoded_start
        self.decoded_end = decoded_end
        self._delivered_end = delivered_end
        self.state = DecodeState(state)
        self.index = index

    @property
    def received_bytes(self) -> int:
        return max(0, self.wire_end - self.wire_start)

    @property
    def received(self) -> int:
        return self.received_bytes

    @property
    def wire_bytes(self) -> int:
        return self.received_bytes

    @property
    def decoded_bytes(self) -> int:
        return max(0, self.decoded_end - self.decoded_start)

    @property
    def decoded(self) -> int:
        return self.decoded_bytes

    @property
    def delivered_bytes(self) -> int:
        # Delivery follows decoded order, so a member's delivered prefix is
        # whatever the caller has consumed past this member's decoded start.
        return max(0, min(self._delivered_end - self.decoded_start, self.decoded_bytes))

    @property
    def delivered(self) -> int:
        return self.delivered_bytes

    @property
    def transport_start(self) -> int:
        return self.wire_start

    @property
    def transport_end(self) -> int:
        return self.wire_end

    @property
    def compressed_start(self) -> int:
        return self.wire_start

    @property
    def compressed_end(self) -> int:
        return self.wire_end

    @property
    def complete(self) -> bool:
        return self.state == DecodeState.COMPLETE

    @property
    def incomplete(self) -> bool:
        return not self.complete

    def __repr__(self) -> str:
        return (
            f"<MemberReceipt index={self.index} wire={self.wire_start}:{self.wire_end} "
            f"decoded={self.decoded_start}:{self.decoded_end} state={self.state!s}>"
        )


class DecodeReceiptSnapshot:
    """Immutable copy of a receipt, safe to keep after the response is gone."""

    __slots__ = (
        "received_bytes",
        "decoded_bytes",
        "delivered_bytes",
        "state",
        "error",
        "content_length",
        "members",
        "incomplete_member",
    )

    def __init__(
        self,
        *,
        received_bytes: int,
        decoded_bytes: int,
        delivered_bytes: int,
        state: DecodeState | None,
        error: BaseException | None,
        content_length: int | None,
        members: tuple[MemberReceipt, ...],
        incomplete_member: MemberReceipt | None,
    ) -> None:
        self.received_bytes = received_bytes
        self.decoded_bytes = decoded_bytes
        self.delivered_bytes = delivered_bytes
        self.state = state
        self.error = error
        self.content_length = content_length
        self.members = members
        self.incomplete_member = incomplete_member

    received = property(lambda self: self.received_bytes)
    decoded = property(lambda self: self.decoded_bytes)
    delivered = property(lambda self: self.delivered_bytes)
    terminal = property(lambda self: self.state is not None)
    finalized = terminal
    finished = terminal
    complete = property(lambda self: self.state == DecodeState.COMPLETE)
    checksum_error = property(lambda self: self.state == DecodeState.CHECKSUM_ERROR)
    incomplete_length = property(
        lambda self: self.state == DecodeState.INCOMPLETE_LENGTH
    )
    truncated = property(lambda self: self.state == DecodeState.TRUNCATED)
    aborted = property(lambda self: self.state == DecodeState.ABORTED)


def _exception_chain(exc: BaseException) -> list[str]:
    parts: list[str] = []
    seen: set[int] = set()
    cur: BaseException | None = exc
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        parts.append(type(cur).__name__)
        parts.append(str(cur))
        cur = cur.__cause__ or cur.__context__
    return parts


def classify_final_state(error: BaseException | None) -> DecodeState:
    """Map an exception (including its context chain) to a terminal state."""
    if error is None:
        return DecodeState.COMPLETE

    text = " | ".join(_exception_chain(error)).lower()
    name = type(error).__name__
    if "contentlengtherror" in text or "content length header" in text:
        return DecodeState.INCOMPLETE_LENGTH
    if (
        "incorrect data check" in text
        or "incorrect length check" in text
        or "checksum" in text
        or "crc" in text
        or "bad gzip" in text
        or "trailer" in text
    ):
        return DecodeState.CHECKSUM_ERROR
    if "truncated stream" in text or "truncated" in text:
        return DecodeState.TRUNCATED
    if (
        name == "ClientConnectionError"
        and "connection closed" in text
        or name == "ClientPayloadError"
        and "not completed" in text
    ):
        return DecodeState.ABORTED
    return DecodeState.ERROR


class DecodeReceipt:
    """Live accounting for bytes received, decoded, and delivered.

    The receipt can be read at any time. Before the body reaches a terminal
    state, its properties expose progress only and ``state`` is
    :data:`DecodeState.PENDING`. Awaiting the receipt waits for the single
    terminal transition and returns the receipt itself.
    """

    __slots__ = ("_stream", "_state", "_error", "_waiters")

    def __init__(
        self,
        stream: "StreamReader | None" = None,
        *,
        state: DecodeState | str | None = None,
        error: BaseException | None = None,
    ) -> None:
        self._stream = stream
        self._state = DecodeState(state) if state is not None else None
        self._error = error
        self._waiters: list[asyncio.Future["DecodeReceipt"]] = []

    def _sync(self) -> None:
        stream = self._stream
        if stream is not None and self._state is None:
            terminal = stream._decode_terminal_state
            if terminal is not None:
                self._state = DecodeState(terminal)
                self._error = stream._decode_error
                waiters, self._waiters = self._waiters, []
                for waiter in waiters:
                    if not waiter.done():
                        waiter.set_result(self)

    def _mark_terminal(
        self, state: DecodeState | str, error: BaseException | None
    ) -> None:
        self._sync()
        if self._state is not None:
            return
        self._state = DecodeState(state)
        self._error = error
        waiters, self._waiters = self._waiters, []
        for waiter in waiters:
            if not waiter.done():
                waiter.set_result(self)

    def _counters(self) -> tuple[int, int, int, int | None, tuple[Any, ...], int | None]:
        stream = self._stream
        if stream is None:
            return 0, 0, 0, None, (), None
        return (
            stream.total_raw_bytes,
            stream.total_bytes,
            stream._cursor,
            stream._decode_declared_length,
            stream._decode_members,
            stream._decode_last_member_start,
        )

    @property
    def received_bytes(self) -> int:
        return self._counters()[0]

    @property
    def received(self) -> int:
        return self.received_bytes

    @property
    def wire_bytes(self) -> int:
        return self.received_bytes

    @property
    def bytes_received(self) -> int:
        return self.received_bytes

    @property
    def transport_bytes(self) -> int:
        return self.received_bytes

    @property
    def raw_bytes(self) -> int:
        return self.received_bytes

    @property
    def decoded_bytes(self) -> int:
        return self._counters()[1]

    @property
    def decoded(self) -> int:
        return self.decoded_bytes

    @property
    def bytes_decoded(self) -> int:
        return self.decoded_bytes

    @property
    def delivered_bytes(self) -> int:
        return self._counters()[2]

    @property
    def delivered(self) -> int:
        return self.delivered_bytes

    @property
    def bytes_delivered(self) -> int:
        return self.delivered_bytes

    @property
    def read_bytes(self) -> int:
        return self.delivered_bytes

    @property
    def progress(self) -> DecodeProgress:
        return DecodeProgress(*self._counters()[:3])

    @property
    def content_length(self) -> int | None:
        return self._counters()[3]

    @property
    def declared_length(self) -> int | None:
        return self.content_length

    @property
    def expected_bytes(self) -> int | None:
        return self.content_length

    @property
    def state(self) -> DecodeState:
        self._sync()
        return self._state if self._state is not None else DecodeState.PENDING

    @property
    def status(self) -> DecodeState:
        return self.state

    @property
    def outcome(self) -> DecodeState:
        return self.state

    @property
    def final_state(self) -> DecodeState | None:
        self._sync()
        return self._state

    @property
    def error(self) -> BaseException | None:
        self._sync()
        return self._error

    @property
    def terminal(self) -> bool:
        return self.final_state is not None

    @property
    def finalized(self) -> bool:
        return self.terminal

    @property
    def done(self) -> bool:
        return self.terminal

    @property
    def finished(self) -> bool:
        return self.terminal

    @property
    def is_terminal(self) -> bool:
        return self.terminal

    @property
    def is_finished(self) -> bool:
        return self.terminal

    @property
    def pending(self) -> bool:
        return not self.terminal

    @property
    def complete(self) -> bool:
        return self.state == DecodeState.COMPLETE

    @property
    def checksum_error(self) -> bool:
        return self.state == DecodeState.CHECKSUM_ERROR

    @property
    def crc_error(self) -> bool:
        return self.checksum_error

    @property
    def trailer_error(self) -> bool:
        return self.checksum_error

    @property
    def incomplete_length(self) -> bool:
        return self.state == DecodeState.INCOMPLETE_LENGTH

    @property
    def incomplete(self) -> bool:
        return self.state in (
            DecodeState.INCOMPLETE_LENGTH,
            DecodeState.TRUNCATED,
        )

    @property
    def truncated(self) -> bool:
        return self.state == DecodeState.TRUNCATED

    @property
    def aborted(self) -> bool:
        return self.state == DecodeState.ABORTED

    @property
    def released(self) -> bool:
        return self.aborted

    def _make_member(
        self, entry: tuple[int, int, int, int], index: int, delivered: int
    ) -> MemberReceipt:
        wire_start, wire_end, decoded_start, decoded_end = entry
        return MemberReceipt(
            wire_start=wire_start,
            wire_end=wire_end,
            decoded_start=decoded_start,
            decoded_end=decoded_end,
            delivered_end=delivered,
            state=DecodeState.COMPLETE,
            index=index,
        )

    @property
    def members(self) -> tuple[MemberReceipt, ...]:
        _, _, delivered, _, entries, _ = self._counters()
        return tuple(
            self._make_member(entry, index, delivered)
            for index, entry in enumerate(entries)
        )

    @property
    def member_receipts(self) -> tuple[MemberReceipt, ...]:
        return self.members

    @property
    def completed_members(self) -> tuple[MemberReceipt, ...]:
        return self.members

    @property
    def member_boundaries(self) -> tuple[tuple[int, int], ...]:
        return tuple((entry[1], entry[3]) for entry in self._counters()[4])

    @property
    def last_member_start(self) -> int | None:
        return self._counters()[5]

    @property
    def incomplete_member_start(self) -> int | None:
        return self.last_member_start

    @property
    def bad_member_start(self) -> int | None:
        return self.last_member_start

    @property
    def bad_member_wire_offset(self) -> int | None:
        return self.last_member_start

    @property
    def last_member_wire_start(self) -> int | None:
        return self.last_member_start

    @property
    def incomplete_member(self) -> MemberReceipt | None:
        start = self.last_member_start
        if start is None:
            return None
        received, decoded, delivered, _, entries, _ = self._counters()
        decoded_start = entries[-1][3] if entries else 0
        return MemberReceipt(
            wire_start=start,
            wire_end=received,
            decoded_start=decoded_start,
            decoded_end=decoded,
            delivered_end=delivered,
            state=self.state if self.terminal else DecodeState.PENDING,
            index=len(entries),
        )

    @property
    def last_member(self) -> MemberReceipt | None:
        incomplete = self.incomplete_member
        if incomplete is not None:
            return incomplete
        members = self.members
        return members[-1] if members else None

    @property
    def bad_member(self) -> MemberReceipt | None:
        if self.state in (DecodeState.TRUNCATED, DecodeState.CHECKSUM_ERROR):
            return self.incomplete_member
        return self.incomplete_member

    def snapshot(self) -> DecodeReceiptSnapshot:
        received, decoded, delivered, content_length, _, _ = self._counters()
        self._sync()
        return DecodeReceiptSnapshot(
            received_bytes=received,
            decoded_bytes=decoded,
            delivered_bytes=delivered,
            state=self._state,
            error=self._error,
            content_length=content_length,
            members=self.members,
            incomplete_member=self.incomplete_member,
        )

    async def wait(self) -> "DecodeReceipt":
        self._sync()
        if self._state is not None:
            return self
        waiter: asyncio.Future[DecodeReceipt] = (
            asyncio.get_running_loop().create_future()
        )
        self._waiters.append(waiter)
        try:
            return await waiter
        finally:
            if waiter in self._waiters:
                self._waiters.remove(waiter)

    def __await__(self) -> Any:
        return self.wait().__await__()

    def __repr__(self) -> str:
        return (
            f"<DecodeReceipt state={self.state!s} received={self.received_bytes} "
            f"decoded={self.decoded_bytes} delivered={self.delivered_bytes}>"
        )


DecodingReceipt = DecodeReceipt
ContentDecodeReceipt = DecodeReceipt
BodyDecodeReceipt = DecodeReceipt
DecodeReceiptState = DecodeState
