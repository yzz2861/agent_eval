'''
Byte-accurate event spans and source-table helpers.

Offsets in this module are zero-based byte offsets into the complete,
pre-decoding input stream.  The scanners are incremental so a token may be
split across arbitrary ``read()`` calls, including between the bytes of a
UTF-8 character or between a backslash and its escape sequence.
'''

from dataclasses import dataclass
from collections import deque
from typing import Any, Mapping

from ijson import utils


_JSON_WHITESPACE = frozenset(b' \t\r\n')
_HEX_DIGITS = frozenset(b'0123456789abcdefABCDEF')
_NUMBER_BYTES = frozenset(b'0123456789.eE+-')
_SIMPLE_ESCAPES = {
    ord('"'): '"',
    ord('\\'): '\\',
    ord('/'): '/',
    ord('b'): '\b',
    ord('f'): '\f',
    ord('n'): '\n',
    ord('r'): '\r',
    ord('t'): '\t',
}


class Span(tuple):
    '''A ``(start, end)`` half-open byte range with optional details.'''

    def __new__(cls, start: int, end: int, kind: str = 'token',
                characters: tuple['CharacterSpan', ...] = ()):
        obj = tuple.__new__(cls, (int(start), int(end)))
        obj.kind = kind
        obj.characters = tuple(characters)
        return obj

    @property
    def start(self) -> int:
        return self[0]

    @property
    def end(self) -> int:
        return self[1]

    def slice(self, data: bytes) -> bytes:
        return bytes(data[self.start:self.end])

    def character(self, index: int) -> 'CharacterSpan':
        return self.characters[index]

    def __repr__(self) -> str:
        return f'Span(start={self.start}, end={self.end}, kind={self.kind!r})'


class CharacterSpan(tuple):
    '''Byte range of one decoded Python string character.'''

    def __new__(cls, index: int, start: int, end: int,
                escaped: bool = False, representation: str = 'utf8'):
        obj = tuple.__new__(cls, (int(index), int(start), int(end)))
        obj.escaped = escaped
        obj.representation = representation
        return obj

    @property
    def index(self) -> int:
        return self[0]

    @property
    def start(self) -> int:
        return self[1]

    @property
    def end(self) -> int:
        return self[2]

    def __repr__(self) -> str:
        return (
            'CharacterSpan('
            f'index={self.index}, start={self.start}, end={self.end}, '
            f'escaped={self.escaped})'
        )


class SourceLocation(tuple):
    '''A position resolved inside one named source segment.'''

    def __new__(cls, source: str, local_start: int, local_end: int,
                global_start: int, global_end: int):
        return tuple.__new__(
            cls,
            (source, int(local_start), int(local_end),
             int(global_start), int(global_end)),
        )

    @property
    def source(self) -> str:
        return self[0]

    @property
    def start(self) -> int:
        return self[1]

    @property
    def end(self) -> int:
        return self[2]

    @property
    def global_start(self) -> int:
        return self[3]

    @property
    def global_end(self) -> int:
        return self[4]

    @property
    def offset(self) -> int:
        return self.start

    def __repr__(self) -> str:
        return (
            f'SourceLocation(source={self.source!r}, offset={self.offset}, '
            f'local_range=({self.start}, {self.end}))'
        )


@dataclass(frozen=True)
class SourceSegment:
    '''One named uploaded segment.  ``data`` is its complete byte content.'''

    name: str
    data: bytes = b''


class SourceTable:
    '''Maps global byte offsets in a concatenated stream back to segments.'''

    def __init__(self, segments: Any = ()):
        if isinstance(segments, Mapping):
            segments = tuple(segments.items())
        self._segments = []
        offset = 0
        for segment in segments:
            name, data, length = self._parse_segment(segment)
            start = offset
            end = offset + length
            self._segments.append((name, bytes(data), start, end))
            offset = end

    @staticmethod
    def _parse_segment(segment):
        if isinstance(segment, SourceSegment):
            return segment.name, segment.data, len(segment.data)
        if isinstance(segment, Mapping):
            name = segment['name']
            data = segment.get('data', b'')
            if isinstance(data, str):
                data = data.encode('utf-8')
            return name, data, len(data)
        if isinstance(segment, tuple) and len(segment) == 2:
            name, payload = segment
            if isinstance(payload, (bytes, bytearray, memoryview)):
                data = bytes(payload)
                return name, data, len(data)
            if isinstance(payload, Mapping):
                return SourceTable._parse_segment((name, payload))
            raise TypeError('Unsupported source segment payload: %r' % type(payload))
        if isinstance(segment, tuple) and len(segment) == 3:
            name, start, end = segment
            return name, b'', int(end) - int(start)
        raise TypeError('Unsupported source segment: %r' % (segment,))

    @property
    def segments(self):
        return tuple(
            SourceSegment(name, data) for name, data, _, _ in self._segments
        )

    @property
    def total_length(self) -> int:
        return self._segments[-1][3] if self._segments else 0

    def __len__(self) -> int:
        return len(self._segments)

    def resolve(self, position: Any) -> SourceLocation:
        '''Resolve an integer offset or ``Span`` start to a segment.'''
        if isinstance(position, Span):
            return self.resolve_span(position)
        position = int(position)
        for name, _data, start, end in self._segments:
            if start <= position < end:
                return SourceLocation(name, position - start, position - start + 1,
                                     position, position + 1)
        if self._segments and position == self.total_length:
            name, _data, start, end = self._segments[-1]
            return SourceLocation(name, end - start, end - start,
                                 end, end)
        raise KeyError('Byte offset %d is outside the source table' % position)

    def locate(self, span: Any) -> SourceLocation:
        '''Resolve the beginning of a span or offset.'''
        return self.resolve(span)

    def resolve_span(self, span: Span):
        '''Resolve a full span, returning one location or a boundary list.'''
        start_location = self.resolve(span.start)
        end_position = max(span.end - 1, span.start)
        end_location = self.resolve(end_position)
        if start_location.source == end_location.source:
            name, _data, seg_start, _end = next(
                item for item in self._segments if item[0] == start_location.source
            )
            return SourceLocation(
                start_location.source,
                span.start - seg_start,
                span.end - seg_start,
                span.start,
                span.end,
            )
        return [start_location, end_location]

    def slice(self, location: SourceLocation, data: bytes | None = None) -> bytes:
        if data is not None:
            return data[location.global_start:location.global_end]
        for name, segment_data, start, end in self._segments:
            if name == location.source:
                return segment_data[location.start:location.end]
        raise KeyError(location.source)


def string_character_spans(token: bytes, global_start: int):
    '''Map every decoded Python character in a JSON string token to bytes.'''
    if token.endswith(b'"'):
        body = token[1:-1]
    else:
        body = token[1:]
    absolute_body_start = global_start + 1
    characters = []
    body_pos = 0
    decoded_index = 0

    while body_pos < len(body):
        byte = body[body_pos]
        if byte != ord('\\'):
            if byte < 0x80:
                utf8_length = 1
            elif byte >> 5 == 0b110:
                utf8_length = 2
            elif byte >> 4 == 0b1110:
                utf8_length = 3
            elif byte >> 3 == 0b11110:
                utf8_length = 4
            else:
                utf8_length = 1
            next_pos = min(body_pos + utf8_length, len(body))
            characters.append(CharacterSpan(
                decoded_index,
                absolute_body_start + body_pos,
                absolute_body_start + next_pos,
                False,
                'utf8',
            ))
            body_pos = next_pos
            decoded_index += 1
            continue

        escape_start = body_pos
        if body_pos + 1 >= len(body):
            break
        escape = body[body_pos + 1]
        if escape in _SIMPLE_ESCAPES:
            body_pos += 2
            characters.append(CharacterSpan(
                decoded_index,
                absolute_body_start + escape_start,
                absolute_body_start + body_pos,
                True,
                'simple-escape',
            ))
            decoded_index += 1
        elif escape == ord('u') and body_pos + 6 <= len(body):
            code_point = int(body[body_pos + 2:body_pos + 6], 16)
            pair_end = body_pos + 6
            if (0xD800 <= code_point <= 0xDBFF and
                    body_pos + 12 <= len(body) and
                    body[body_pos + 6:body_pos + 8] == b'\\u'):
                low_bytes = body[body_pos + 8:body_pos + 12]
                if (all(byte in _HEX_DIGITS for byte in low_bytes) and
                        0xDC00 <= int(low_bytes, 16) <= 0xDFFF):
                    pair_end = body_pos + 12
            characters.append(CharacterSpan(
                decoded_index,
                absolute_body_start + escape_start,
                absolute_body_start + pair_end,
                True,
                'unicode-escape',
            ))
            body_pos = pair_end
            decoded_index += 1
        else:
            body_pos += 2
            characters.append(CharacterSpan(
                decoded_index,
                absolute_body_start + escape_start,
                absolute_body_start + body_pos,
                True,
                'invalid-escape',
            ))
            decoded_index += 1

    return tuple(characters)


def _scan_string(buffer: bytes, start: int, base: int, final: bool):
    '''Return ``(relative_end, CharacterSpan tuple)`` for a string token.'''
    length = len(buffer)
    pos = start + 1
    while pos < length:
        byte = buffer[pos]
        if byte == ord('"'):
            end = pos + 1
            token = buffer[start:end]
            return end, string_character_spans(token, base + start)
        if byte == ord('\\'):
            if pos + 1 >= length:
                if final:
                    token = buffer[start:length]
                    return length, string_character_spans(token, base + start)
                return None
            escape = buffer[pos + 1]
            if escape == ord('u'):
                if pos + 6 > length:
                    if final:
                        token = buffer[start:length]
                        return length, string_character_spans(token, base + start)
                    return None
                pos += 6
            else:
                pos += 2
        else:
            pos += 1

    if final:
        token = buffer[start:length]
        return length, string_character_spans(token, base + start)
    return None


class SpanTracker:
    '''Incrementally orders byte-accurate spans for JSON events.'''

    def __init__(self, source_table: SourceTable | None = None):
        self.source_table = source_table
        self._buffer = b''
        self._base = 0
        self._spans = deque()
        self._last_span = None

    def feed(self, chunk: bytes) -> None:
        if chunk is None:
            chunk = b''
        if not isinstance(chunk, (bytes, bytearray, memoryview)):
            raise TypeError('span tracking requires bytes input, got %r' % type(chunk))
        self._buffer += bytes(chunk)
        self._scan(False)

    def finish(self) -> None:
        self._scan(True)

    def _emit(self, span: Span) -> None:
        self._spans.append(span)
        self._last_span = span

    def _scan(self, final: bool) -> None:
        buffer = self._buffer
        base = self._base
        pos = 0
        length = len(buffer)

        while pos < length:
            while pos < length and buffer[pos] in _JSON_WHITESPACE:
                pos += 1
            if pos >= length:
                break

            start = pos
            first = buffer[pos]

            if first == ord('"'):
                scanned = _scan_string(buffer, start, base, final)
                if scanned is None:
                    break
                end, characters = scanned
                self._emit(Span(base + start, base + end, 'string', characters))
                pos = end
            elif first in (ord('{'), ord('}'), ord('['), ord(']')):
                self._emit(Span(base + start, base + start + 1, 'container'))
                pos += 1
            elif first in (ord(':'), ord(',')):
                pos += 1
            elif first in _NUMBER_BYTES or 48 <= first <= 57:
                end = start + 1
                while end < length and buffer[end] in _NUMBER_BYTES:
                    end += 1
                if end == length and not final:
                    break
                self._emit(Span(base + start, base + end, 'number'))
                pos = end
            elif first in (ord('t'), ord('f'), ord('n')):
                end = start + 1
                while end < length and 97 <= buffer[end] <= 122:
                    end += 1
                if end == length and not final:
                    break
                self._emit(Span(base + start, base + end, 'literal'))
                pos = end
            else:
                end = start + 1
                while (end < length and buffer[end] not in _JSON_WHITESPACE and
                       buffer[end] not in b'{}[]:,'):
                    end += 1
                if end == length and not final:
                    break
                self._emit(Span(base + start, base + end, 'token'))
                pos = end

            # The token at the current tail may be extended by the next chunk.
            if pos == start and not final:
                break

        consumed = pos
        if consumed:
            self._buffer = buffer[consumed:]
            self._base += consumed

    def acquire(self, event: str | None = None, value: Any = None) -> Span:
        expected_kind = {
            'start_map': 'container',
            'end_map': 'container',
            'start_array': 'container',
            'end_array': 'container',
            'string': 'string',
            'map_key': 'string',
            'number': 'number',
            'null': 'literal',
            'boolean': 'literal',
        }.get(event)

        while self._spans:
            span = self._spans.popleft()
            if expected_kind is None or span.kind == expected_kind:
                return span

        if self._last_span is not None and (
                expected_kind is None or self._last_span.kind == expected_kind):
            return self._last_span
        raise RuntimeError('No event span is available for %r' % (event,))

    def error_span(self) -> Span | None:
        if self._spans:
            return self._spans[0]
        return self._last_span

    @property
    def pending_spans(self):
        return tuple(self._spans)


class SpannedEvent(tuple):
    '''A ``(event, value, span)`` basic-parse event.'''

    __slots__ = ()

    def __new__(cls, event: str, value: Any, span: Span):
        return tuple.__new__(cls, (event, value, span))

    @property
    def event(self) -> str:
        return self[0]

    @property
    def value(self) -> Any:
        return self[1]

    @property
    def span(self) -> Span:
        return self[2]


class SpannedParseEvent(tuple):
    '''A ``(prefix, event, value, span)`` parse event.'''

    __slots__ = ()

    def __new__(cls, prefix: str, event: str, value: Any, span: Span):
        return tuple.__new__(cls, (prefix, event, value, span))

    @property
    def prefix(self) -> str:
        return self[0]

    @property
    def event(self) -> str:
        return self[1]

    @property
    def value(self) -> Any:
        return self[2]

    @property
    def span(self) -> Span:
        return self[3]


@utils.coroutine
def span_chunk_basecoro(target, tracker: SpanTracker):
    '''Feed every incoming byte chunk to the tracker before forwarding it.'''
    try:
        while True:
            chunk = (yield)
            tracker.feed(chunk)
            try:
                target.send(chunk)
            except StopIteration:
                # The backend pipeline finishes when it receives the empty
                # terminal chunk.  Report that normal completion to coros2gen.
                return
    except GeneratorExit:
        tracker.finish()
        close = getattr(target, 'close', None)
        if callable(close):
            close()
        raise


@utils.coroutine
def span_basic_event_basecoro(target, tracker: SpanTracker):
    '''Attach the next byte span to a basic ``(event, value)`` event.'''
    while True:
        event, value = (yield)
        span = tracker.acquire(event, value)
        target.send(SpannedEvent(event, value, span))


@utils.coroutine
def span_parse_event_basecoro(target, tracker: SpanTracker):
    '''Attach the next byte span to a prefixed ``(prefix, event, value)`` event.'''
    while True:
        prefix, event, value = (yield)
        span = tracker.acquire(event, value)
        target.send(SpannedParseEvent(prefix, event, value, span))


# Convenience aliases for callers that prefer the "source map" / "event span"
# terminology used in issue reports and downstream tooling.
SourceMap = SourceTable
SpanIndex = SpanTracker
EventSpan = Span
