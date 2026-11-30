from __future__ import annotations

import io
from dataclasses import dataclass
from itertools import product
from typing import TYPE_CHECKING, BinaryIO

import pytest

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

    from dissect.cstruct.cstruct import cstruct


# ---------------------------------------------------------------------------
# Small synthetic grammar
# ---------------------------------------------------------------------------
# The grammar deliberately only knows short array declarations over a handful
# of self-registered element types, so every generated case is fully synthetic
# and never touches a real firmware image:
#
#   program     = typedef_* struct_pair
#   typedef     = "typedef" base alias ";"
#   struct_pair = struct_fixed struct_terminated
#   struct_x    = "struct" name "{" alias field bracket ";" "};"
#   bracket     = "[" ("" | count) "]"
#
# A "normal" short array declaration is the fixed form ``field[count]``. The
# terminated form ``field[]`` is its single bracket mutation: empty brackets
# switch the reader from a fixed count read to a null-terminator read.


@dataclass(frozen=True)
class ElementSpec:
    """A self-registered element type inside the synthetic grammar."""

    base: str
    alias: str
    width: int
    terminator: bytes
    encode: Callable[[int], bytes]


@dataclass(frozen=True)
class ArrayCase:
    """One deterministically enumerated (element, length, value, suffix) case."""

    spec: ElementSpec
    count: int
    values: tuple[int, ...]
    suffix_len: int

    @property
    def payload(self) -> bytes:
        return b"".join(self.spec.encode(value) for value in self.values)

    @property
    def array_bytes(self) -> int:
        return self.count * self.spec.width

    @property
    def fixed_end(self) -> int:
        return self.array_bytes

    @property
    def terminated_end(self) -> int:
        return self.array_bytes + self.spec.width

    @property
    def cdef(self) -> str:
        return f"""
        typedef {self.spec.base} {self.spec.alias};

        struct fixed_read {{
            {self.spec.alias} items[{self.count}];
        }};

        struct terminated_read {{
            {self.spec.alias} items[];
        }};
        """

    def label(self) -> str:
        """Return a deterministic, human-readable identifier for this case."""
        return f"{self.spec.alias}/n={self.count}/v={self.values}/suffix={self.suffix_len}"


def _uint(width: int) -> Callable[[int], bytes]:
    def encode(value: int) -> bytes:
        return value.to_bytes(width, "little")

    return encode


def _wchar(value: int) -> bytes:
    # Only encode code points that fit a single UTF-16 code unit, keeping one
    # array entry exactly two bytes wide.
    return value.to_bytes(2, "little")


ELEMENT_SPECS: tuple[ElementSpec, ...] = (
    ElementSpec("uint8", "octet", 1, b"\x00", _uint(1)),
    ElementSpec("uint16", "word16", 2, b"\x00\x00", _uint(2)),
    ElementSpec("uint32", "word32", 4, b"\x00\x00\x00\x00", _uint(4)),
    ElementSpec("char", "glyph", 1, b"\x00", _uint(1)),
    ElementSpec("wchar", "wide", 2, b"\x00\x00", _wchar),
)

COUNTS: tuple[int, ...] = (0, 1, 2, 3)
# Entry values never include zero, so the only possible terminator is the
# explicitly generated zero entry.
VALUE_CHOICES: tuple[int, ...] = (1, 2, 7)
SUFFIX_LENGTHS: tuple[int, ...] = (0, 1, 2)


def generate_cases() -> Iterator[ArrayCase]:
    """Enumerate the finite synthetic grammar without randomness or shrinking."""
    for spec, count, value_choice, suffix_len in product(ELEMENT_SPECS, COUNTS, VALUE_CHOICES, SUFFIX_LENGTHS):
        values = tuple((value_choice + index) & 0xFF for index in range(count))
        yield ArrayCase(spec=spec, count=count, values=values, suffix_len=suffix_len)


CASES: tuple[ArrayCase, ...] = tuple(generate_cases())


def case_id(case: ArrayCase) -> str:
    return case.label()


# ---------------------------------------------------------------------------
# Deterministic reading harness
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ReadOutcome:
    """Everything observable after one array read attempt."""

    ok: bool
    error_type: str | None
    error_message: str | None
    cursor: int
    remaining: bytes
    parsed: tuple[object, ...] | None


class TrackingStream:
    """Non-seekable stream that still records how far the reader advanced."""

    def __init__(self, data: bytes) -> None:
        self._stream = io.BytesIO(data)
        self.bytes_read = 0

    def read(self, size: int = -1) -> bytes:
        chunk = self._stream.read(size)
        self.bytes_read += len(chunk)
        return chunk

    def seekable(self) -> bool:
        return False


def _stream_factories() -> tuple[type[io.BytesIO], type[TrackingStream]]:
    return (io.BytesIO, TrackingStream)


def _cursor(stream: BinaryIO | TrackingStream) -> int:
    if isinstance(stream, TrackingStream):
        return stream.bytes_read
    return stream.tell()


def _remaining(stream: BinaryIO | TrackingStream) -> bytes:
    return stream.read()


def _normalized_parsed(value: object) -> tuple[object, ...]:
    if isinstance(value, (bytes, str)):
        return tuple(bytes(value, "latin-1") if isinstance(value, str) else value)
    return tuple(value)


def probe_read(type_: type, data: bytes, stream_factory: type) -> ReadOutcome:
    """Read one synthetic array and record cursor, remainder and error type."""
    stream = stream_factory(data)
    try:
        parsed = type_(stream)
    except EOFError as exc:
        return ReadOutcome(
            ok=False,
            error_type=type(exc).__name__,
            error_message=str(exc),
            cursor=_cursor(stream),
            remaining=_remaining(stream),
            parsed=None,
        )

    return ReadOutcome(
        ok=True,
        error_type=None,
        error_message=None,
        cursor=_cursor(stream),
        remaining=_remaining(stream),
        parsed=_normalized_parsed(parsed),
    )


def _load_pair(cs: cstruct, case: ArrayCase, compiled: bool) -> tuple[type, type]:
    cs.load(case.cdef, compiled=compiled)
    fixed_type = cs.fixed_read.__fields__[0].type
    terminated_type = cs.terminated_read.__fields__[0].type
    assert fixed_type.__null_terminated__ is False
    assert terminated_type.__null_terminated__ is True
    return fixed_type, terminated_type


# ---------------------------------------------------------------------------
# Properties
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("case", CASES, ids=case_id)
@pytest.mark.parametrize("stream_factory", _stream_factories(), ids=["seekable", "non_seekable"])
@pytest.mark.parametrize("compiled", [False, True], ids=["interpreted", "compiled"])
def test_fixed_and_terminated_have_distinct_end_boundaries(
    cs: cstruct, case: ArrayCase, stream_factory: type, compiled: bool
) -> None:
    """The bracket mutation must move the reader boundary by exactly a terminator."""
    fixed_type, terminated_type = _load_pair(cs, case, compiled)

    suffix = bytes((index + 1) & 0xFF for index in range(case.suffix_len))
    fixed_data = case.payload + suffix
    terminated_data = case.payload + case.spec.terminator + suffix

    fixed = probe_read(fixed_type, fixed_data, stream_factory)
    terminated = probe_read(terminated_type, terminated_data, stream_factory)

    assert fixed.ok, fixed
    assert terminated.ok, terminated

    # Fixed reads stop after exactly ``count`` entries; terminated reads consume
    # one additional, aligned null entry.
    assert fixed.cursor == case.fixed_end
    assert terminated.cursor == case.terminated_end
    assert terminated.cursor - fixed.cursor == case.spec.width

    # Whatever follows the boundary is left untouched for the surrounding struct.
    assert fixed.remaining == suffix
    assert terminated.remaining == suffix
    assert fixed.remaining == terminated.remaining

    # Both readings expose the same non-zero payload entries.
    assert fixed.parsed is not None
    assert terminated.parsed is not None
    assert fixed.parsed == terminated.parsed


@pytest.mark.parametrize("case", CASES, ids=case_id)
@pytest.mark.parametrize("stream_factory", _stream_factories(), ids=["seekable", "non_seekable"])
@pytest.mark.parametrize("compiled", [False, True], ids=["interpreted", "compiled"])
def test_terminated_without_terminator_is_eof_not_fixed_budget(
    cs: cstruct, case: ArrayCase, stream_factory: type, compiled: bool
) -> None:
    """Dropping the terminator must not make a terminated array behave as fixed."""
    _, terminated_type = _load_pair(cs, case, compiled)

    # Same bytes a fixed read accepts; the terminated reader must overrun them.
    outcome = probe_read(terminated_type, case.payload, stream_factory)

    assert not outcome.ok
    assert outcome.error_type == "EOFError"
    assert outcome.error_message is not None
    assert "expected" in outcome.error_message
    assert outcome.cursor == len(case.payload)
    assert outcome.remaining == b""


@pytest.mark.parametrize("case", CASES, ids=case_id)
@pytest.mark.parametrize("stream_factory", _stream_factories(), ids=["seekable", "non_seekable"])
@pytest.mark.parametrize("compiled", [False, True], ids=["interpreted", "compiled"])
def test_truncation_reports_eof_and_preserves_remaining_region(
    cs: cstruct, case: ArrayCase, stream_factory: type, compiled: bool
) -> None:
    """Every truncation point produces EOFError without consuming past the buffer."""
    fixed_type, terminated_type = _load_pair(cs, case, compiled)
    terminated_data = case.payload + case.spec.terminator

    for cut in range(len(terminated_data)):
        truncated = terminated_data[:cut]

        fixed_outcome = probe_read(fixed_type, truncated, stream_factory)
        terminated_outcome = probe_read(terminated_type, truncated, stream_factory)

        # The fixed read succeeds exactly when its full entry budget is present.
        fixed_may_succeed = cut >= case.array_bytes
        assert fixed_outcome.ok is fixed_may_succeed, (case.label(), cut, fixed_outcome)
        if fixed_outcome.ok:
            assert fixed_outcome.error_type is None
            assert fixed_outcome.cursor == case.array_bytes
            assert fixed_outcome.remaining == truncated[case.array_bytes :]
        else:
            assert fixed_outcome.error_type == "EOFError"
            if case.array_bytes:
                assert fixed_outcome.cursor == cut
            assert fixed_outcome.remaining == b""

        assert not terminated_outcome.ok, (case.label(), cut, terminated_outcome)
        assert terminated_outcome.error_type == "EOFError"

        # A terminated reader is never allowed to advance beyond the bytes present.
        assert terminated_outcome.cursor == cut
        assert terminated_outcome.remaining == b""


def test_generation_is_deterministic_and_fully_self_contained() -> None:
    """The generator must be a finite, order-stable enumeration of built inputs."""
    first = tuple(generate_cases())
    second = tuple(generate_cases())

    assert first == second
    assert first == CASES
    assert len(first) == len(ELEMENT_SPECS) * len(COUNTS) * len(VALUE_CHOICES) * len(SUFFIX_LENGTHS)
    cycle = len(COUNTS) * len(VALUE_CHOICES) * len(SUFFIX_LENGTHS)
    assert [first[index * cycle].spec.alias for index in range(len(ELEMENT_SPECS))] == [
        spec.alias for spec in ELEMENT_SPECS
    ]


def test_non_seekable_stream_utility_matches_real_stream_contract() -> None:
    """Guard the local tracking stream so replay observations stay trustworthy."""
    stream = TrackingStream(b"abcdef")
    assert stream.seekable() is False
    assert stream.read(2) == b"ab"
    assert stream.bytes_read == 2
    assert stream.read() == b"cdef"
    assert stream.bytes_read == 6
    assert stream.read() == b""
    assert stream.bytes_read == 6
