"""Composable provenance mapping for percent-decoding edges.

When Unfurl decodes a value (percent-escapes, "+" as space, UTF-8 assembly), the
decoded text alone cannot answer the question a report needs answered: which
characters of the *original* input produced this character? This module decodes
while recording that mapping, in three unit kinds:

- 'raw': literal bytes copied through unchanged.
- 'escape': one "%xx" escape unit decoded to one byte (also "+" -> " " in a
  query string, which is an escaping convention rather than a literal).
- 'unicode': a run of consecutive escape units whose bytes form one UTF-8
  encoded character.

The same input byte may take part in several interpretations at once -- each
"%E4" is an escape unit in its own right and also a component of the unicode
unit U+4E2D -- and DecodedUnit.components records that overlap. What a byte may
*not* do is be silently decoded twice: decoding is a single pass, so "%2526"
yields "%26", never "&". A second decoding is only ever produced by explicitly
composing a new layer on a DecodedString, which records the chain.

Sequences that cannot be decoded (a malformed "%" escape, an invalid or
truncated UTF-8 sequence) are kept exactly as written, in an 'error' unit
whose 'reason' says why.

Any character of any layer can be traced back to the minimal fragment of the
original string it came from (DecodedString.trace), and the trace can be
replayed (Trace.replay) to re-derive the character with the same
interpretations, proving the chain.
"""

from dataclasses import dataclass

RAW = 'raw'
ESCAPE = 'escape'
UNICODE = 'unicode'
ERROR = 'error'

UNIT_KINDS = (RAW, ESCAPE, UNICODE, ERROR)

_HEX_DIGITS = frozenset('0123456789abcdefABCDEF')
_ASCII_ALNUM = frozenset(
    'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789')


class ProvenanceReplayError(Exception):
    """A trace did not re-derive the character it claims to explain."""


@dataclass
class DecodedUnit:
    """One unit of decoded output and where it came from.

    in_span: (start, end) offsets into the immediate input string.
    out_span: (start, end) offsets into the decoded output text.
    reason: for an error unit, why it was kept as written; for a "+" decoded
        as a space, the convention that was applied; otherwise None.
    components: input spans of the individual escape units this unit is
        assembled from. A unicode unit has one per byte, which is how one
        byte's membership in both interpretations is recorded.
    """
    text: str
    kind: str
    in_span: tuple
    out_span: tuple
    reason: str = None
    components: tuple = ()

    def to_dict(self):
        return {
            'text': self.text,
            'kind': self.kind,
            'in_span': list(self.in_span),
            'out_span': list(self.out_span),
            'reason': self.reason,
            'components': [list(span) for span in self.components],
        }

    @classmethod
    def from_dict(cls, data):
        return cls(
            text=data['text'], kind=data['kind'],
            in_span=tuple(data['in_span']), out_span=tuple(data['out_span']),
            reason=data.get('reason'),
            components=tuple(tuple(span) for span in data.get('components', ())))


def _scan_escapes(value, plus_is_space):
    """Split value into tokens: ('raw', s, e), ('byte', int, s, e),
    ('plus', s, e), or ('error', s, e, reason).

    A "%" starts an escape only when followed by two hex digits. Anything else
    is an error token covering the "%" and up to two would-be body characters,
    kept as written; decoding never looks past it, so a "%" that decoding
    produced is never re-read as an escape introducer.
    """
    tokens = []
    raw_start = None
    index = 0
    length = len(value)

    def flush_raw(upto):
        nonlocal raw_start
        if raw_start is not None:
            tokens.append(('raw', raw_start, upto))
            raw_start = None

    while index < length:
        char = value[index]
        if char == '%':
            end = index + 1
            while end < length and end < index + 3 and value[end] in _ASCII_ALNUM:
                end += 1
            body = value[index + 1:end]
            flush_raw(index)
            if len(body) == 2 and all(c in _HEX_DIGITS for c in body):
                tokens.append(('byte', int(body, 16), index, end))
            else:
                reason = ('truncated percent escape' if len(body) < 2
                          else f'invalid hex digits "%{body}" in percent escape')
                tokens.append(('error', index, end, reason))
            index = end
        elif char == '+' and plus_is_space:
            flush_raw(index)
            tokens.append(('plus', index, index + 1))
            index += 1
        else:
            if raw_start is None:
                raw_start = index
            index += 1

    flush_raw(length)
    return tokens


def _assemble_utf8(run):
    """Turn a run of consecutive escape bytes into escape/unicode/error units.

    Returns tuples (text_or_None, kind, in_span, reason, components); error
    units get None text, filled in by the caller with the original slice so
    the sequence is preserved exactly as written.
    """
    units = []
    data = [byte for byte, _, _ in run]
    pos = 0

    while pos < len(run):
        first_byte = data[pos]
        first_span = (run[pos][1], run[pos][2])

        if first_byte < 0x80:
            units.append((chr(first_byte), ESCAPE, first_span, None, (first_span,)))
            pos += 1
            continue

        if 0xC2 <= first_byte <= 0xDF:
            needed = 2
        elif 0xE0 <= first_byte <= 0xEF:
            needed = 3
        elif 0xF0 <= first_byte <= 0xF4:
            needed = 4
        else:
            units.append((None, ERROR, first_span,
                          f'invalid UTF-8 start byte 0x{first_byte:02X}',
                          (first_span,)))
            pos += 1
            continue

        # Continuation bytes are validated by the decode below, so "available"
        # here is only about how many bytes the run still has, not their values.
        available = min(needed, len(run) - pos)

        if available < needed:
            covered = run[pos:pos + available]
            units.append((None, ERROR, (covered[0][1], covered[-1][2]),
                          f'truncated UTF-8 sequence (expected {needed} bytes, '
                          f'found {available})',
                          tuple((s, e) for _, s, e in covered)))
            pos += available
            continue

        chunk = bytes(data[pos:pos + needed])
        try:
            char = chunk.decode('utf-8')
        except UnicodeDecodeError as decode_error:
            # decode_error.start is the offset of the failing byte within the
            # chunk; the bytes before it are the ill-formed sequence.
            failed = max(decode_error.start, 1)
            covered = run[pos:pos + failed]
            units.append((None, ERROR, (covered[0][1], covered[-1][2]),
                          f'invalid UTF-8 sequence ({decode_error.reason})',
                          tuple((s, e) for _, s, e in covered)))
            pos += failed
            continue

        covered = run[pos:pos + needed]
        units.append((char, UNICODE, (covered[0][1], covered[-1][2]), None,
                      tuple((s, e) for _, s, e in covered)))
        pos += needed

    return units


def percent_decode(value, plus_is_space=False, parent=None):
    """Decode percent-escapes in value once, recording where each unit came from.

    The output is never re-scanned: an escape produced by decoding ("%25" ->
    "%") is output text, not a new escape. To decode again, call
    DecodedString.decode() (or pass the previous DecodedString as 'parent') so
    the new layer is composed onto the recorded chain.

    parent, when given, must be the DecodedString whose text is value; this is
    what makes composition explicit rather than a silent second pass.
    """
    if not isinstance(value, str):
        raise TypeError(f'percent_decode() needs a str, got {type(value).__name__}')
    if parent is None:
        # The undecoded input becomes the depth-0 layer, so a trace from the
        # decoded text reaches back into the original string, not just to it.
        parent = DecodedString.original(value)
    elif not isinstance(parent, DecodedString):
        raise TypeError('parent must be a DecodedString; compose layers '
                        'explicitly rather than re-decoding output in place')
    elif parent.text != value:
        raise ValueError('parent is the provenance of a different value '
                         '(its text does not match the value being decoded)')

    units = []
    output = []
    out_pos = 0

    def add_unit(text, kind, in_span, reason=None, components=()):
        nonlocal out_pos
        units.append(DecodedUnit(
            text=text, kind=kind, in_span=in_span,
            out_span=(out_pos, out_pos + len(text)),
            reason=reason, components=components))
        output.append(text)
        out_pos += len(text)

    tokens = _scan_escapes(value, plus_is_space)
    index = 0
    while index < len(tokens):
        token = tokens[index]
        if token[0] == 'raw':
            add_unit(value[token[1]:token[2]], RAW, (token[1], token[2]))
            index += 1
        elif token[0] == 'error':
            add_unit(value[token[1]:token[2]], ERROR, (token[1], token[2]),
                     reason=token[3])
            index += 1
        elif token[0] == 'plus':
            add_unit(' ', ESCAPE, (token[1], token[2]),
                     reason='query-string "+" decoded as a space',
                     components=((token[1], token[2]),))
            index += 1
        else:
            run = []
            while index < len(tokens) and tokens[index][0] == 'byte':
                run.append((tokens[index][1], tokens[index][2], tokens[index][3]))
                index += 1
            for text, kind, in_span, reason, components in _assemble_utf8(run):
                if kind == ERROR:
                    text = value[in_span[0]:in_span[1]]
                add_unit(text, kind, in_span, reason, components)

    return DecodedString(''.join(output), units,
                         plus_is_space=plus_is_space, parent=parent)


@dataclass
class _Hop:
    """One layer of a trace: the units of that layer covering the fragment."""
    depth: int
    units: tuple
    span: tuple
    text: str
    plus_is_space: bool

    def to_dict(self):
        return {
            'depth': self.depth,
            'span': list(self.span),
            'text': self.text,
            'plus_is_space': self.plus_is_space,
            'units': [unit.to_dict() for unit in self.units],
        }


class Trace:
    """The provenance of one derived character, ordered origin -> derived."""

    def __init__(self, root_text, hops):
        self.root_text = root_text
        self.hops = hops

    @property
    def origin_span(self):
        """(start, end) of the minimal original fragment."""
        return self.hops[0].span

    @property
    def origin_text(self):
        """The minimal fragment of the original string this trace explains."""
        return self.root_text[self.origin_span[0]:self.origin_span[1]]

    @property
    def derived_text(self):
        return self.hops[-1].text

    def replay(self):
        """Re-apply each recorded decoding to the minimal original fragment.

        Returns the re-derived text, which is the derived character itself.
        Raises ProvenanceReplayError if any hop fails to reproduce what the
        trace recorded -- i.e. the chain does not actually explain the value.
        """
        fragment = self.origin_text
        for hop in self.hops[1:]:
            fragment = percent_decode(fragment, plus_is_space=hop.plus_is_space).text
            if fragment != hop.text:
                raise ProvenanceReplayError(
                    f'replay diverged at layer {hop.depth}: re-decoding produced '
                    f'{fragment!r}, but the trace recorded {hop.text!r}')
        return fragment

    def to_dict(self):
        return {
            'root_text': self.root_text,
            'origin_span': list(self.origin_span),
            'origin_text': self.origin_text,
            'derived_text': self.derived_text,
            'hops': [hop.to_dict() for hop in self.hops],
        }


class DecodedString:
    """A decoded string plus the map from each of its characters back to its input.

    Layers compose: decoding a DecodedString produces another whose parent is
    this one, so a character several decodings deep still traces back to the
    original string. Depth 0 is the original string itself.
    """

    def __init__(self, text, units, plus_is_space=False, parent=None):
        self.text = text
        self.units = list(units)
        self.plus_is_space = plus_is_space
        self.parent = parent
        self.depth = parent.depth + 1 if parent is not None else 0

    @classmethod
    def original(cls, text):
        """The depth-0 layer: an undecoded string, the root of every trace."""
        units = []
        if text:
            units.append(DecodedUnit(
                text=text, kind=RAW, in_span=(0, len(text)), out_span=(0, len(text))))
        return cls(text, units)

    def decode(self, plus_is_space=False):
        """Decode this string, composing the new layer onto this one."""
        return percent_decode(self.text, plus_is_space=plus_is_space, parent=self)

    def unit_at(self, index):
        """The unit whose output covers offset index in this layer's text."""
        for unit in self.units:
            if unit.out_span[0] <= index < unit.out_span[1]:
                return unit
        raise IndexError(f'no unit covers offset {index}')

    def trace(self, index):
        """Trace the character at offset index back to the original string.

        Walks up the layers, widening each span only where a unit cannot be
        subdivided (an escape, a multi-byte character, an error): raw text
        maps 1:1, so the fragment that survives to the original string is the
        minimal one that produced the character.
        """
        self.unit_at(index)  # raises IndexError for an offset outside the text
        span = (index, index + 1)
        layer = self
        hops = []

        while True:
            covering = tuple(
                candidate for candidate in layer.units
                if candidate.out_span[0] < span[1] and candidate.out_span[1] > span[0])
            if not all(candidate.kind == RAW for candidate in covering):
                # The character is part of a unit that cannot be subdivided
                # (an escape, a multi-byte character, an error); the fragment
                # is the whole of every unit it touches.
                span = (covering[0].out_span[0], covering[-1].out_span[1])
            hops.append(_Hop(
                depth=layer.depth, units=covering, span=span,
                text=layer.text[span[0]:span[1]],
                plus_is_space=layer.plus_is_space))
            if layer.parent is None:
                break
            if all(candidate.kind == RAW for candidate in covering):
                # Raw units copy their input 1:1, so the exact pre-image keeps
                # the same offsets, shifted by each boundary unit's own delta.
                first, last = covering[0], covering[-1]
                span = (span[0] + first.in_span[0] - first.out_span[0],
                        span[1] + last.in_span[0] - last.out_span[0])
            else:
                # A non-raw unit cannot be subdivided; take the whole span of
                # every unit the fragment touches.
                span = (covering[0].in_span[0], covering[-1].in_span[1])
            layer = layer.parent

        hops.reverse()
        return Trace(root_text=layer.text, hops=hops)

    def to_dict(self):
        return {
            'text': self.text,
            'plus_is_space': self.plus_is_space,
            'depth': self.depth,
            'units': [unit.to_dict() for unit in self.units],
            'parent': self.parent.to_dict() if self.parent is not None else None,
        }

    @classmethod
    def from_dict(cls, data):
        parent_data = data.get('parent')
        parent = cls.from_dict(parent_data) if parent_data else None
        return cls(
            text=data['text'],
            units=[DecodedUnit.from_dict(unit) for unit in data.get('units', [])],
            plus_is_space=data.get('plus_is_space', False),
            parent=parent)
