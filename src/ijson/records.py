'''
Parsing of Record Separator (RS, ``\\x1e``) separated JSON sequences.

Each RS-delimited piece is parsed as an independent JSON value. A record that
cannot be parsed does not invalidate the rest of the sequence: the parser
resynchronizes at the next RS. Because splitting happens at the byte level,
before JSON decoding starts, an RS escaped inside a JSON string (for example
as ``\\u001e``) remains part of the string value and never acts as a record
delimiter.
'''
import io

from ijson import common, utils
from ijson.backends import python as python_backend


RECORD_SEPARATOR = b'\x1e'
'''
Byte separating consecutive JSON records in the input sequence.
'''


class RecordError(common.JSONError):
    '''
    Raised for a record that cannot be parsed as JSON.

    ``record_index`` is the zero-based position of the offending record among
    the records in the sequence. ``__cause__`` holds the original parsing
    exception.
    '''

    def __init__(self, record_index, error):
        self.record_index = record_index
        self.error = error
        super(RecordError, self).__init__(
            'Could not parse record %d: %s' % (record_index, error)
        )


class RecordResult(tuple):
    '''
    Outcome of parsing a record, exposed as ``(index, value, error)``.

    ``value`` is the parsed Python object for valid records, otherwise
    ``None``. ``error`` is the original parsing exception for invalid records,
    otherwise ``None``. Indices are zero-based.
    '''

    __slots__ = ()

    def __new__(cls, index, value, error=None):
        return tuple.__new__(cls, (index, value, error))

    @property
    def index(self):
        return self[0]

    @property
    def value(self):
        return self[1]

    @property
    def error(self):
        return self[2]


@utils.coroutine
def _record_splitter(target):
    '''
    Splits an incoming byte stream into records.

    Bytes belonging to a record are forwarded to ``target``; ``None`` is sent
    after every RS so the downstream driver knows where the current record
    ends. Splitting at this layer means an RS only delimits records when it is
    present as an actual control byte: an escaped RS written inside a JSON
    string never reaches this layer as the RS byte.
    '''
    send = target.send
    pending = False
    try:
        while True:
            data = (yield)
            if not data:
                if pending:
                    send(None)
                    pending = False
                continue
            pieces = data.split(RECORD_SEPARATOR)
            for index, piece in enumerate(pieces):
                if index:
                    send(None)
                    pending = False
                if piece:
                    send(piece)
                    pending = True
    except GeneratorExit:
        if pending:
            send(None)
        raise


def _is_empty_record(error):
    if not isinstance(error, common.IncompleteJSONError):
        return False
    return str(error) in (
        'Incomplete JSON content',
        'Incomplete string lexeme',
    )


@utils.coroutine
def _object_builder(sink):
    while True:
        event, value = (yield)
        sink.event(event, value)


@utils.coroutine
def _record_driver(target, on_error, map_type, use_float, include_errors):
    '''
    Runs one pure-python parsing pipeline per record and isolates failures.
    '''
    record_index = -1
    builder = None
    pipeline = None
    error = None
    discard = False
    has_content = False

    def start_record():
        nonlocal builder, pipeline, error, discard, has_content
        sink = common.ObjectBuilder(map_type=map_type)
        builder = sink
        lexer = python_backend.Lexer(
            python_backend.parse_value(
                _object_builder(sink), multivalue=False, use_float=use_float
            )
        )
        pipeline = python_backend.utf8_encoder(lexer)
        error = None
        discard = False
        has_content = False

    def finalize(current_pipeline):
        try:
            current_pipeline.close()
        except StopIteration:
            pass

    while True:
        piece = (yield)
        if piece is None:
            if builder is None:
                continue
            current_index = record_index
            current_builder = builder
            current_pipeline = pipeline
            current_error = error
            current_has_content = has_content
            builder = None
            pipeline = None
            error = None
            discard = False
            has_content = False

            if current_error is None:
                try:
                    finalize(current_pipeline)
                except Exception as close_error:
                    current_error = close_error

            if current_error is None:
                target.send(RecordResult(current_index, current_builder.value))
            elif not current_has_content and _is_empty_record(current_error):
                # Leading, trailing or repeated separators are not records.
                continue
            else:
                record_error = RecordError(current_index, current_error)
                if include_errors:
                    target.send(
                        RecordResult(current_index, None, current_error)
                    )
                if on_error is not None:
                    on_error(record_error)
                else:
                    raise record_error from current_error
            continue

        if discard:
            continue
        if builder is None:
            record_index += 1
            start_record()
        if piece.strip():
            has_content = True
        try:
            pipeline.send(piece)
        except Exception as parse_error:
            error = parse_error
            discard = True
            try:
                pipeline.close()
            except Exception:
                pass


def records_coro(target, on_error=None, map_type=None, use_float=False):
    '''
    Push-style counterpart of :func:`records`.

    Send bytes chunks to the returned coroutine. Parsed objects are forwarded
    to ``target``. With ``on_error`` set, each unparseable record is reported
    through the callback and parsing resumes at the next RS; without it the
    first bad record closes the sequence with :class:`RecordError`.
    '''
    return _record_splitter(
        _record_driver(target, on_error, map_type, use_float, False)
    )


def record_results_coro(target, map_type=None, use_float=False):
    '''
    Push-style counterpart of :func:`record_results`.

    Every record produces a :class:`RecordResult`, including malformed ones.
    '''
    return _record_splitter(
        _record_driver(
            target, lambda error: None, map_type, use_float, True
        )
    )


def _record_source(source, buf_size):
    if isinstance(source, (bytes, bytearray)):
        source = io.BytesIO(bytes(source))
    if common.is_file(source):
        reader = common.compat.bytes_reader(source)
        while True:
            chunk = reader.read(buf_size)
            if not chunk:
                break
            yield chunk
    elif common.is_iterable(source):
        for chunk in source:
            if not isinstance(chunk, (bytes, bytearray)):
                raise TypeError(
                    'record sources must yield bytes chunks, got %r' %
                    type(chunk)
                )
            if chunk:
                yield chunk
    else:
        raise ValueError('Unknown source type: %r' % type(source))


def _iter_record_results(source, on_error, map_type, use_float,
                         include_errors):
    events = utils.sendable_list()
    if include_errors:
        pipeline = record_results_coro(
            events, map_type=map_type, use_float=use_float
        )
    else:
        pipeline = records_coro(
            events, on_error=on_error, map_type=map_type,
            use_float=use_float
        )
    try:
        for chunk in source:
            pipeline.send(chunk)
            while events:
                yield events.pop(0)
        # The final record need not end with a RS: explicitly close it before
        # tearing down the coroutine chain so its result reaches the sink.
        pipeline.send(b'')
        while events:
            yield events.pop(0)
        pipeline.close()
    except GeneratorExit:
        try:
            pipeline.close()
        except Exception:
            pass
        raise


def records(source, on_error=None, map_type=None, use_float=False,
            buf_size=64 * 1024):
    '''
    Iterates over the JSON records in an RS-separated sequence.

    ``source`` is a binary file-like object or an iterable yielding ``bytes``
    chunks; chunks can be arbitrarily small, even a single byte. Each record is
    parsed independently, so a malformed record does not discard later
    records.

    By default the first malformed record raises :class:`RecordError`; its
    ``record_index`` attribute identifies the zero-based offending record. Pass
    an ``on_error`` callable to recover instead: it receives the
    :class:`RecordError` and iteration continues from the next RS-delimited
    record.

    An RS control byte inside a JSON string must be escaped as part of the
    string (e.g. ``"\\u001e"``); the escaped form is returned as part of the
    decoded value rather than treated as a delimiter.
    '''
    results = _iter_record_results(
        _record_source(source, buf_size), on_error, map_type, use_float, False
    )
    for result in results:
        yield result.value


def record_results(source, map_type=None, use_float=False,
                   buf_size=64 * 1024):
    '''
    Like :func:`records`, but yields a :class:`RecordResult` for every record.

    Valid and invalid records are both reported with their zero-based index;
    no exception is raised for malformed records.
    '''
    return _iter_record_results(
        _record_source(source, buf_size), lambda error: None, map_type,
        use_float, True
    )
