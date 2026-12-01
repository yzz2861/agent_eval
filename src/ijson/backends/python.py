'''
Pure-python parsing backend.
'''
from bisect import bisect_right
from json.decoder import scanstring
import re
from typing import NamedTuple

from ijson import common, utils
import codecs


LEXEME_RE = re.compile(r'[a-z0-9eE\.\+-]+|\S')
INTEGER_RE = re.compile(r'-?[0-9]+')
UNARY_LEXEMES = set('[]{},')
EOF = -1, None
LOCATION_EOF = -1, None, None

LINE_BREAK_RE = re.compile(r'\r\n|\r|\n')


class Location(NamedTuple):
    '''Byte and text position of a JSON event's raw lexeme.'''

    start_byte: int
    end_byte: int
    start_line: int
    start_column: int
    end_line: int
    end_column: int

    @property
    def byte_span(self):
        return self.start_byte, self.end_byte

    @property
    def start_position(self):
        return self.start_line, self.start_column

    @property
    def end_position(self):
        return self.end_line, self.end_column


def _utf8_char_length(char):
    code = ord(char)
    if code <= 0x7F:
        return 1
    if code <= 0x7FF:
        return 2
    if code <= 0xFFFF:
        return 3
    return 4


class _LocationTracker:
    __slots__ = (
        'discarded_bytes', 'byte_offsets', 'line_starts',
        'pending_carriage_return',
    )

    def __init__(self):
        self.discarded_bytes = 0
        self.byte_offsets = [0]
        self.line_starts = [0]
        self.pending_carriage_return = False

    def append(self, data, base_char):
        byte_offset = self.byte_offsets[-1]
        for char in data:
            byte_offset += _utf8_char_length(char)
            self.byte_offsets.append(byte_offset)
        line_data = data
        line_base = base_char
        if self.pending_carriage_return and data.startswith('\n'):
            line_data = data[1:]
            line_base = base_char + 1
        for match in LINE_BREAK_RE.finditer(line_data):
            self.line_starts.append(line_base + match.end())
        self.pending_carriage_return = data.endswith('\r')

    def discard(self):
        self.discarded_bytes += self.byte_offsets[-1]
        self.byte_offsets = [0]

    def _line_and_column(self, char_position):
        line_index = bisect_right(self.line_starts, char_position) - 1
        line_start = self.line_starts[line_index]
        return line_index + 1, char_position - line_start + 1

    def location(self, discarded_chars, start, end):
        start_byte = self.discarded_bytes + self.byte_offsets[start]
        end_byte = self.discarded_bytes + self.byte_offsets[end]
        start_line, start_column = self._line_and_column(discarded_chars + start)
        end_line, end_column = self._line_and_column(discarded_chars + end)
        return Location(
            start_byte, end_byte,
            start_line, start_column,
            end_line, end_column,
        )


class UnexpectedSymbol(common.JSONError):
    def __init__(self, symbol, pos):
        super(UnexpectedSymbol, self).__init__(
            'Unexpected symbol %r at %d' % (symbol, pos)
        )


@utils.coroutine
def utf8_encoder(target):
    decoder = codecs.getincrementaldecoder('utf-8')()
    decode = decoder.decode
    send = target.send
    while True:
        try:
            final = False
            bdata = (yield)
        except GeneratorExit:
            final = True
            bdata = b''
        try:
            sdata = decode(bdata, final)
        except UnicodeDecodeError as e:
            try:
                target.close()
            except:
                pass
            raise common.IncompleteJSONError(e)
        except:
            try:
                target.close()
            except:
                pass
            raise
        if sdata:
            send(sdata)
        elif not bdata:
            target.close()
            break

@utils.coroutine
def Lexer(target, with_locations=False):
    """
    Parses lexemes out of the incoming content, and sends them to parse_value.
    A special EOF result is sent when the data source has been exhausted to
    give parse_value the possibility of raising custom exceptions due to missing
    content.
    """
    try:
        data = (yield)
        location_tracker = _LocationTracker() if with_locations else None
        if with_locations:
            location_tracker.append(data, 0)
    except GeneratorExit:
        data = ''
    buf = data
    pos = 0
    discarded = 0
    send = target.send
    while True:
        match = LEXEME_RE.search(buf, pos)
        if match:
            lexeme = match.group()
            if lexeme == '"':
                pos = match.start()
                start = pos + 1
                while True:
                    try:
                        end = buf.index('"', start)
                        escpos = end - 1
                        while buf[escpos] == '\\':
                            escpos -= 1
                        if (end - escpos) % 2 == 0:
                            start = end + 1
                        else:
                            break
                    except ValueError:
                        try:
                            data = (yield)
                        except GeneratorExit:
                            data = ''
                        if not data:
                            raise common.IncompleteJSONError('Incomplete string lexeme')
                        if with_locations:
                            location_tracker.append(data, discarded + len(buf))
                        buf += data
                symbol = buf[pos:end + 1]
                if with_locations:
                    location = location_tracker.location(discarded, pos, end + 1)
                    send((discarded + pos, symbol, location))
                else:
                    send((discarded + pos, symbol))
                pos = end + 1
            else:
                while lexeme not in UNARY_LEXEMES and match.end() == len(buf):
                    try:
                        data = (yield)
                    except GeneratorExit:
                        data = ''
                    if not data:
                        break
                    if with_locations:
                        location_tracker.append(data, discarded + len(buf))
                    buf += data
                    match = LEXEME_RE.search(buf, pos)
                    lexeme = match.group()
                if with_locations:
                    location = location_tracker.location(
                        discarded, match.start(), match.end()
                    )
                    send((discarded + match.start(), lexeme, location))
                else:
                    send((discarded + match.start(), lexeme))
                pos = match.end()
        else:
            # Don't ask data from an already exhausted source
            if data:
                try:
                    data = (yield)
                except GeneratorExit:
                    data = ''
            if not data:
                # Normally should raise StopIteration, but can raise
                # IncompleteJSONError too, which is the point of sending EOF
                try:
                    target.send(LOCATION_EOF if with_locations else EOF)
                except StopIteration:
                    pass
                break
            if with_locations:
                location_tracker.discard()
            discarded += len(buf)
            buf = data
            pos = 0
            if with_locations:
                location_tracker.append(data, discarded)


# Parsing states
_PARSE_VALUE = 0
_PARSE_ARRAY_ELEMENT_END = 1
_PARSE_OBJECT_KEY = 2
_PARSE_OBJECT_END = 3

# infinity singletons for overflow checks
inf = float("inf")
neg_inf = float("-inf")

@utils.coroutine
def parse_value(target, multivalue, use_float, with_locations=False):
    """
    Parses results coming out of the Lexer into ijson events, which are sent to
    `target`. A stack keeps track of the type of object being parsed at the time
    (a value, and object or array -- the last two being values themselves).

    A special EOF result coming from the Lexer indicates that no more content is
    expected. This is used to check for incomplete content and raise the
    appropriate exception, which wouldn't be possible if the Lexer simply closed
    this co-routine (either explicitly via .close(), or implicitly by itself
    finishing and decreasing the only reference to the co-routine) since that
    causes a GeneratorExit exception that cannot be replaced with a custom one.
    """

    state_stack = [_PARSE_VALUE]
    pop = state_stack.pop
    push = state_stack.append
    send = target.send
    prev_pos, prev_symbol, prev_location = None, None, None
    to_number = common.integer_or_float if use_float else common.integer_or_decimal

    def emit(event, value, location):
        if with_locations:
            send((event, value, location))
        else:
            send((event, value))

    while True:

        if prev_pos is None:
            result = (yield)
            if with_locations:
                pos, symbol, location = result
            else:
                pos, symbol = result
                location = None
            if (pos, symbol) == EOF:
                if state_stack:
                    raise common.IncompleteJSONError('Incomplete JSON content')
                break
        else:
            pos, symbol, location = prev_pos, prev_symbol, prev_location
            prev_pos, prev_symbol, prev_location = None, None, None
        try:
            state = state_stack[-1]
        except IndexError:
            if multivalue:
                state = _PARSE_VALUE
                push(state)
            else:
                raise common.JSONError('Additional data found')
        assert state_stack

        if state == _PARSE_VALUE:
            # Simple, common cases
            if symbol == 'null':
                emit('null', None, location)
                pop()
            elif symbol == 'true':
                emit('boolean', True, location)
                pop()
            elif symbol == 'false':
                emit('boolean', False, location)
                pop()
            elif symbol[0] == '"':
                emit('string', parse_string(symbol), location)
                pop()
            # Array start
            elif symbol == '[':
                emit('start_array', None, location)
                result = (yield)
                if with_locations:
                    pos, symbol, location = result
                else:
                    pos, symbol = result
                    location = None
                if (pos, symbol) == EOF:
                    raise common.IncompleteJSONError('Incomplete JSON content')
                if symbol == ']':
                    emit('end_array', None, location)
                    pop()
                else:
                    prev_pos, prev_symbol, prev_location = pos, symbol, location
                    push(_PARSE_ARRAY_ELEMENT_END)
                    push(_PARSE_VALUE)
            # Object start
            elif symbol == '{':
                emit('start_map', None, location)
                result = (yield)
                if with_locations:
                    pos, symbol, location = result
                else:
                    pos, symbol = result
                    location = None
                if (pos, symbol) == EOF:
                    raise common.IncompleteJSONError('Incomplete JSON content')
                if symbol == '}':
                    emit('end_map', None, location)
                    pop()
                else:
                    prev_pos, prev_symbol, prev_location = pos, symbol, location
                    push(_PARSE_OBJECT_KEY)
            # A number
            else:
                # JSON numbers can't contain leading zeros
                if ((len(symbol) > 1 and symbol[0] == '0' and symbol[1] not in ('e', 'E', '.')) or
                    (len(symbol) > 2 and symbol[0:2] == '-0' and symbol[2] not in ('e', 'E', '.'))):
                    raise common.JSONError('Invalid JSON number: %s' % (symbol,))
                # JSON numbers can't start with a plus sign
                if symbol[0] == '+':
                    raise common.JSONError(f'Invalid JSON number: {symbol}')
                # Fractions need a leading digit and must be followed by a digit
                dot = symbol.find('.')
                if dot != -1 and not (symbol[dot - 1:dot].isdigit() and symbol[dot + 1:dot + 2].isdigit()):
                    raise common.JSONError('Invalid JSON number: %s' % (symbol,))
                try:
                    number = to_number(symbol)
                    if number == inf or number == neg_inf:
                        raise common.JSONError("float overflow: %s" % (symbol,))
                except:
                    if 'true'.startswith(symbol) or 'false'.startswith(symbol) or 'null'.startswith(symbol):
                        raise common.IncompleteJSONError('Incomplete JSON content')
                    # a well-formed integer that int() still refused is one
                    # longer than sys.get_int_max_str_digits(); let that
                    # error through as the other backends do
                    if INTEGER_RE.fullmatch(symbol):
                        raise
                    raise UnexpectedSymbol(symbol, pos)
                else:
                    emit('number', number, location)
                    pop()

        elif state == _PARSE_OBJECT_KEY:
            if symbol[0] != '"':
                raise UnexpectedSymbol(symbol, pos)
            emit('map_key', parse_string(symbol), location)
            result = (yield)
            if with_locations:
                pos, symbol, location = result
            else:
                pos, symbol = result
                location = None
            if (pos, symbol) == EOF:
                raise common.IncompleteJSONError('Incomplete JSON content')
            if symbol != ':':
                raise UnexpectedSymbol(symbol, pos)
            state_stack[-1] = _PARSE_OBJECT_END
            push(_PARSE_VALUE)

        elif state == _PARSE_OBJECT_END:
            if symbol == ',':
                state_stack[-1] = _PARSE_OBJECT_KEY
            elif symbol != '}':
                raise UnexpectedSymbol(symbol, pos)
            else:
                emit('end_map', None, location)
                pop()
                pop()

        elif state == _PARSE_ARRAY_ELEMENT_END:
            if symbol == ',':
                state_stack[-1] = _PARSE_ARRAY_ELEMENT_END
                push(_PARSE_VALUE)
            elif symbol != ']':
                raise UnexpectedSymbol(symbol, pos)
            else:
                emit('end_array', None, location)
                pop()
                pop()


def parse_string(symbol):
    return scanstring(symbol, 1)[0]


def basic_parse_basecoro(target, multiple_values=False, allow_comments=False,
                         use_float=False, with_locations=False):
    '''
    Iterator yielding unprefixed events.

    Parameters:

    - file: a readable file-like object with JSON input
    '''
    if allow_comments:
        raise ValueError("Comments are not supported by the python backend")
    return utf8_encoder(Lexer(
        parse_value(target, multiple_values, use_float, with_locations),
        with_locations,
    ))


common.enrich_backend(globals(), c_comments=False)


def locations(source, buf_size=64*1024, **config):
    '''Iterate basic parsing events and their raw source locations.'''
    return basic_parse(source, buf_size=buf_size, with_locations=True, **config)


def locations_gen(file_obj, buf_size=64*1024, **config):
    return basic_parse_gen(
        file_obj, buf_size=buf_size, with_locations=True, **config
    )


def locations_coro(target, **config):
    return utils.chain(
        target,
        (
            basic_parse_basecoro,
            (),
            dict(config, with_locations=True),
        ),
    )


def locations_async(file_obj, buf_size=64*1024, **config):
    from ijson import utils35
    return utils35.async_iterable(
        file_obj,
        buf_size,
        (
            basic_parse_basecoro,
            (),
            dict(config, with_locations=True),
        ),
    )


basic_parse_locations = locations
basic_parse_locations_gen = locations_gen
basic_parse_locations_coro = locations_coro
basic_parse_locations_async = locations_async
