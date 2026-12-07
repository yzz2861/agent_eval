'''
Backend independent higher level interfaces, common exceptions.
'''
import decimal
import inspect
import io
import warnings

from ijson import compat, utils, utils35


class JSONError(Exception):
    '''
    Base exception for all parsing errors.
    '''
    pass


class IncompleteJSONError(JSONError):
    '''
    Raised when the parser can't read expected data from a stream.
    '''
    pass


@utils.coroutine
def parse_basecoro(target):
    '''
    A coroutine dispatching parsing events with the information about their
    location with the JSON object tree. Events are tuples
    ``(prefix, type, value)``.

    Available types and values are:

    ('null', None)
    ('boolean', <True or False>)
    ('number', <int or Decimal>)
    ('string', <unicode>)
    ('map_key', <str>)
    ('start_map', None)
    ('end_map', None)
    ('start_array', None)
    ('end_array', None)

    Prefixes represent the path to the nested elements from the root of the JSON
    document. For example, given this document::

        {
          "array": [1, 2],
          "map": {
            "key": "value"
          }
        }

    the parser would yield events:

      ('', 'start_map', None)
      ('', 'map_key', 'array')
      ('array', 'start_array', None)
      ('array.item', 'number', 1)
      ('array.item', 'number', 2)
      ('array', 'end_array', None)
      ('', 'map_key', 'map')
      ('map', 'start_map', None)
      ('map', 'map_key', 'key')
      ('map.key', 'string', u'value')
      ('map', 'end_map', None)
      ('', 'end_map', None)

    '''
    path = []
    while True:
        event, value = yield
        if event == 'map_key':
            prefix = '.'.join(path[:-1])
            path[-1] = value
        elif event == 'start_map':
            prefix = '.'.join(path)
            path.append(None)
        elif event == 'end_map':
            path.pop()
            prefix = '.'.join(path)
        elif event == 'start_array':
            prefix = '.'.join(path)
            path.append('item')
        elif event == 'end_array':
            path.pop()
            prefix = '.'.join(path)
        else: # any scalar value
            prefix = '.'.join(path)
        target.send((prefix, event, value))


class ObjectBuilder:
    '''
    Incrementally builds an object from JSON parser events. Events are passed
    into the `event` function that accepts two parameters: event type and
    value. The object being built is available at any time from the `value`
    attribute.

    Example::

        >>> from io import BytesIO
        >>> from ijson import basic_parse
        >>> from ijson.common import ObjectBuilder

        >>> builder = ObjectBuilder()
        >>> f = BytesIO(b'{"key": "value"}')
        >>> for event, value in basic_parse(f):
        ...     builder.event(event, value)
        >>> builder.value == {'key': 'value'}
        True

    '''
    def __init__(self, map_type=None):
        self.value = None
        self.containers = []
        self.map_type = map_type or dict

    def _add(self, value):
        # Storing the in-progress containers themselves (rather than setter
        # closures, which would reference back to self and create reference
        # cycles) keeps the builder collectable by plain refcounting
        if not self.containers:
            self.value = value
        else:
            top = self.containers[-1]
            if isinstance(top, list):
                top.append(value)
            else:
                top[self.key] = value

    def event(self, event, value):
        if event == 'map_key':
            self.key = value
        elif event == 'start_map':
            mappable = self.map_type()
            self._add(mappable)
            self.containers.append(mappable)
        elif event == 'start_array':
            array = []
            self._add(array)
            self.containers.append(array)
        elif event == 'end_array' or event == 'end_map':
            self.containers.pop()
        else:
            self._add(value)


@utils.coroutine
def items_basecoro(target, prefix, map_type=None):
    '''
    An couroutine dispatching native Python objects constructed from the events
    under a given prefix.
    '''
    while True:
        current, event, value = (yield)
        if current == prefix:
            if event in ('start_map', 'start_array'):
                object_depth = 1
                builder = ObjectBuilder(map_type=map_type)
                while object_depth:
                    builder.event(event, value)
                    current, event, value = (yield)
                    if event in ('start_map', 'start_array'):
                        object_depth += 1
                    elif event in ('end_map', 'end_array'):
                        object_depth -= 1
                target.send(builder.value)
            else:
                target.send(value)


@utils.coroutine
def kvitems_basecoro(target, prefix, map_type=None):
    '''
    An coroutine dispatching (key, value) pairs constructed from the events
    under a given prefix. The prefix should point to JSON objects
    '''
    builder = None
    while True:
        path, event, value = (yield)
        while path == prefix and event == 'map_key':
            object_depth = 0
            key = value
            builder = ObjectBuilder(map_type=map_type)
            path, event, value = (yield)
            if event == 'start_map':
                object_depth += 1
            while (
                (event != 'map_key' or object_depth != 0) and
                (event != 'end_map' or object_depth != -1)):
                builder.event(event, value)
                path, event, value = (yield)
                if event == 'start_map':
                    object_depth += 1
                elif event == 'end_map':
                    object_depth -= 1
            target.send((key, builder.value))


def integer_or_decimal(str_value):
    '''
    Converts string with a numeric value into an int or a Decimal.
    Used in different backends for consistent number representation.
    '''
    if not ('.' in str_value or 'e' in str_value or 'E' in str_value):
        return int(str_value)
    return decimal.Decimal(str_value)

def integer_or_float(str_value):
    '''
    Converts string with a numeric value into an int or a float.
    Used in different backends for consistent number representation.
    '''
    if not ('.' in str_value or 'e' in str_value or 'E' in str_value):
        return int(str_value)
    return float(str_value)

def number(str_value):
    warnings.warn("number() function will be removed in a later release", DeprecationWarning)
    return integer_or_decimal(str_value)

def file_source(f, buf_size=64*1024):
    '''A generator that yields data from a file-like object'''
    f = compat.bytes_reader(f)
    while True:
        data = f.read(buf_size)
        yield data
        if not data:
            break


def _basic_parse_pipeline(backend, config):
    return (
        (backend['basic_parse_basecoro'], [], config),
    )


def _parse_pipeline(backend, config):
    return (
        (backend['parse_basecoro'], [], {}),
        (backend['basic_parse_basecoro'], [], config)
    )


def _items_pipeline(backend, prefix, map_type, config):
    return (
        (backend['items_basecoro'], (prefix,), {'map_type': map_type}),
        (backend['parse_basecoro'], [], {}),
        (backend['basic_parse_basecoro'], [], config)
    )


def _kvitems_pipeline(backend, prefix, map_type, config):
    return (
        (backend['kvitems_basecoro'], (prefix,), {'map_type': map_type}),
        (backend['parse_basecoro'], [], {}),
        (backend['basic_parse_basecoro'], [], config)
    )


class FrameError(JSONError):
    '''
    Error associated with one caller-defined JSON frame.

    Frames are delimited by the caller, not by the parser.  A frame error keeps
    the logical frame number and the message produced by the underlying parser
    (YAJL for the C backends, the pure-python parser for the ``python``
    backend).  This gives both backends the same error surface even though the
    detailed parser messages differ.

    The original parser exception, if any, is available as ``underlying`` (also
    ``exception`` and ``original``).  ``reason`` is one of ``json``,
    ``length`` or ``json+length``.
    '''

    def __init__(self, frame_number, frame_length, received_length,
                 reason, underlying=None):
        self.frame_number = frame_number
        self.frame_index = frame_number - 1
        self.index = self.frame_index
        self.frame_no = frame_number
        self.frame = frame_number
        self.logical_frame_number = frame_number
        self.frame_length = frame_length
        self.declared_length = frame_length
        self.received_length = received_length
        self.bytes_consumed = received_length
        self.reason = reason
        self.underlying = underlying
        self.exception = underlying
        self.original = underlying
        self.error = underlying
        self.underlying_error = underlying
        self.__cause__ = underlying
        if underlying is None:
            self.error_type = None
            self.error_message = None
        else:
            self.error_type = type(underlying).__name__
            self.error_message = str(underlying)
        msg = self._format_message()
        super(FrameError, self).__init__(msg)

    def _format_message(self):
        parts = ['frame %d' % self.frame_number]
        if self.frame_length is not None:
            parts.append('%d/%d bytes' % (
                self.received_length, self.frame_length))
        if self.reason == 'length':
            parts.append('frame length not closed')
        elif self.reason == 'json':
            parts.append('invalid JSON frame')
        else:
            parts.append('invalid JSON frame and length not closed')
        if self.underlying is not None:
            parts.append('%s: %s' % (self.error_type, self.error_message))
        return ': '.join(parts)


class FrameSpec:
    '''
    A single caller-supplied frame consisting of a declared byte length and a
    payload.  The payload can be shorter or longer than ``length``; the frame
    is only accepted when both the declared length and the JSON syntax close
    inside the same frame.
    '''

    __slots__ = ('length', 'data')

    def __init__(self, length, data):
        self.length = length
        self.data = data

    def __iter__(self):
        return iter((self.length, self.data))

    def __repr__(self):
        return 'FrameSpec(length=%r, data=%r)' % (self.length, self.data)


class FrameResult:
    '''
    Outcome of parsing one caller-defined frame.

    Business events (``events``, and the objects in ``values``) are committed
    only when ``committed`` is true, which requires both ``syntax_closed`` and
    ``length_closed``.  Invalid frames still produce a result so the caller can
    continue with the next frame; their ``error`` describes why no events were
    committed.
    '''

    __slots__ = (
        'frame_index', 'index', 'frame_number', 'frame_no', 'frame',
        'logical_frame_number', 'declared_length', 'frame_length',
        'length', 'received_length', 'bytes_consumed', 'start', 'end',
        'stream_start', 'stream_end', 'network_position',
        'basic_events', 'events', 'parse_events', 'values', 'objects', 'items',
        'error', 'err', 'exception', 'underlying_error', 'parser_error', 'syntax_closed',
        'length_closed', 'valid', 'ok', 'accepted', 'complete', 'committed',
        'scanned', 'skipped', 'event_count', 'read_stop',
        'reason', 'backend_name',
    )

    def __init__(self, frame_index, declared_length, received_length,
                 start, basic_events, events, values, error, scanned,
                 event_count, syntax_closed, length_closed, backend_name=None):
        self.frame_index = frame_index
        self.frame_number = frame_index + 1
        self.index = frame_index
        self.frame_no = self.frame_number
        self.frame = self.frame_number
        self.logical_frame_number = self.frame_number
        self.declared_length = declared_length
        self.frame_length = declared_length
        self.length = declared_length
        self.received_length = received_length
        self.bytes_consumed = received_length
        self.start = start
        self.stream_start = start
        self.end = start + received_length
        self.stream_end = self.end
        self.network_position = self.end
        self.read_stop = self.network_position
        self.basic_events = basic_events
        self.events = events
        self.parse_events = events
        self.values = values
        self.objects = values
        self.items = values
        self.error = error
        self.err = error
        self.exception = None if error is None else error.underlying
        self.underlying_error = self.exception
        self.parser_error = self.exception
        self.syntax_closed = syntax_closed
        self.length_closed = length_closed
        self.valid = syntax_closed and length_closed
        self.ok = self.valid
        self.accepted = self.valid
        self.complete = self.valid
        self.committed = self.valid and not scanned
        self.scanned = scanned
        self.skipped = scanned
        self.event_count = event_count
        self.reason = None if error is None else error.reason
        self.backend_name = backend_name

    @property
    def value(self):
        '''The single committed object under the requested prefix, if any.'''
        if self.committed and len(self.values) == 1:
            return self.values[0]
        return None

    def __iter__(self):
        # A convenient (frame number, committed objects, error) view.
        return iter((self.frame_number, self.values, self.error))

    def __getitem__(self, key):
        if isinstance(key, str):
            return getattr(self, key)
        return (self.frame_number, self.values, self.error)[key]

    def get(self, key, default=None):
        try:
            return self[key]
        except (AttributeError, IndexError, TypeError):
            return default

    def __repr__(self):
        return (
            'FrameResult(frame_number=%r, declared_length=%r, '
            'received_length=%r, committed=%r, scanned=%r, error=%r)'
        ) % (
            self.frame_number, self.declared_length, self.received_length,
            self.committed, self.scanned, self.error)


class _DiscardSink:
    '''A coroutine target that validates events but keeps no event data.'''

    __slots__ = ('count',)

    def __init__(self):
        self.count = 0

    def send(self, event):
        self.count += 1


def _frame_chunk_bytes(chunk):
    if isinstance(chunk, bytes):
        return chunk
    if isinstance(chunk, bytearray):
        return bytes(chunk)
    if isinstance(chunk, memoryview):
        return chunk.tobytes()
    if isinstance(chunk, str):
        compat._warn_and_return(None)
        return chunk.encode('utf-8')
    raise TypeError('frames expect an iterable of bytes, got %r' % type(chunk))


def _close_frame_parser(parser):
    close = getattr(parser, 'close', None)
    if close is None:
        return
    try:
        close()
    except Exception:
        pass


def _events_to_parse(basic_events):
    sink = utils.sendable_list()
    coro = parse_basecoro(sink)
    try:
        for event in basic_events:
            coro.send(event)
    finally:
        try:
            coro.close()
        except Exception:
            pass
    return list(sink)


def _events_to_values(parse_events, prefix, map_type):
    sink = utils.sendable_list()
    coro = items_basecoro(sink, prefix, map_type=map_type)
    try:
        for event in parse_events:
            coro.send(event)
    finally:
        try:
            coro.close()
        except Exception:
            pass
    return list(sink)


def _consume_frame(backend, frame_index, declared_length, chunks,
                   start, parser_config, prefix='', map_type=None,
                   scan_limit=None, actual_length=None, backend_name=None):
    '''Parse exactly one frame, retaining events only if the frame commits.'''
    scan_only = scan_limit is not None and declared_length is not None \
        and declared_length > scan_limit
    sink = _DiscardSink() if scan_only else utils.sendable_list()
    parser = None
    json_error = None
    consumed = 0
    try:
        parser = backend['basic_parse_basecoro'](sink, **parser_config)
    except Exception as exc:
        json_error = exc

    for chunk in chunks:
        data = _frame_chunk_bytes(chunk)
        consumed += len(data)
        if not data:
            continue
        if parser is not None and json_error is None:
            try:
                parser.send(data)
            except StopIteration:
                # A backend stopped before the caller's frame boundary.  The
                # frame cannot be committed; the remaining bytes are drained
                # below so the next frame starts at the right place.
                json_error = JSONError('parser stopped before frame end')
                _close_frame_parser(parser)
                parser = None
            except Exception as exc:
                json_error = exc
                _close_frame_parser(parser)
                parser = None

    if parser is not None and json_error is None:
        # An empty send is the backends' EOF marker.  This is the only place
        # where syntax can be declared closed.
        try:
            parser.send(b'')
        except StopIteration:
            pass
        except Exception as exc:
            json_error = exc

    if parser is not None:
        _close_frame_parser(parser)

    received_length = consumed if actual_length is None else actual_length
    length_closed = declared_length is not None and \
        received_length == declared_length
    syntax_closed = json_error is None
    parsed_events_count = sink.count if scan_only else len(sink)

    if syntax_closed and not scan_only:
        basic_events = list(sink)
        parse_events = _events_to_parse(basic_events)
        values = _events_to_values(parse_events, prefix, map_type)
    else:
        basic_events = []
        parse_events = []
        values = []

    if syntax_closed and length_closed:
        error = None
    else:
        reason = 'json+length'
        if syntax_closed:
            reason = 'length'
        elif length_closed:
            reason = 'json'
        error = FrameError(frame_index + 1, declared_length, received_length,
                           reason, underlying=json_error)
        if json_error is not None:
            # Keep the frame information on the backend exception too, so a
            # caller inspecting the original parser error sees the same
            # logical frame number as the cross-backend FrameError wrapper.
            try:
                json_error.frame_number = frame_index + 1
                json_error.frame_index = frame_index
                json_error.frame_length = declared_length
                json_error.bytes_consumed = received_length
            except Exception:
                pass

    return FrameResult(
        frame_index=frame_index,
        declared_length=declared_length,
        received_length=received_length,
        start=start,
        basic_events=basic_events,
        events=parse_events,
        values=values,
        error=error,
        scanned=scan_only,
        event_count=parsed_events_count,
        syntax_closed=syntax_closed,
        length_closed=length_closed,
        backend_name=backend_name,
    )


class _SourceReader:
    '''Read caller-sized frames without reading past the current frame.'''

    def __init__(self, source, buf_size):
        self._source = source
        self._buf_size = max(1, buf_size)
        self._read = getattr(source, 'read', None)
        self._iterator = None if callable(self._read) else iter(source)
        self._buffer = b''
        self.bytes_pulled = 0
        self.bytes_consumed = 0
        self.read_calls = 0
        self.eof = False

    def _fetch(self, want):
        if self._read is not None:
            self.read_calls += 1
            data = self._read(want)
        else:
            data = next(self._iterator, b'')
        if data is None:
            data = b''
        data = _frame_chunk_bytes(data)
        self.bytes_pulled += len(data)
        if not data:
            self.eof = True
        return data

    def read(self, size):
        if size <= 0:
            return b''
        if self._buffer:
            data = self._buffer[:size]
            self._buffer = self._buffer[size:]
            self.bytes_consumed += len(data)
            return data
        want = min(size, self._buf_size) if self._read is not None else size
        data = self._fetch(want)
        if not data:
            return b''
        if len(data) > size:
            result = data[:size]
            self._buffer = data[size:]
            data = result
        self.bytes_consumed += len(data)
        return data

    def iter_exact(self, size):
        remaining = size
        while remaining > 0:
            data = self.read(min(remaining, self._buf_size))
            if not data:
                break
            remaining -= len(data)
            yield data


def _coerce_frame_descriptor(item):
    '''Return (declared_length, payload, actual_length) for a frame item.'''
    if isinstance(item, FrameSpec):
        data = item.data
        declared = item.length
    elif isinstance(item, (bytes, bytearray, memoryview, str)):
        data = item
        declared = None
    elif isinstance(item, dict):
        declared = None
        for key in ('length', 'declared_length', 'size', 'frame_length'):
            if key in item:
                declared = item[key]
                break
        data = None
        for key in ('data', 'payload', 'body', 'chunk', 'bytes'):
            if key in item:
                data = item[key]
                break
        if data is None:
            raise TypeError('frame descriptor has no payload: %r' % (item,))
    elif isinstance(item, (tuple, list)) and len(item) == 2:
        first, second = item
        if isinstance(first, int) and not isinstance(first, bool):
            declared, data = first, second
        elif isinstance(second, int) and not isinstance(second, bool):
            declared, data = second, first
        else:
            raise TypeError('frame descriptor must contain a byte length')
    else:
        declared = None
        data = None
        for name in ('length', 'declared_length', 'size', 'frame_length'):
            if hasattr(item, name):
                declared = getattr(item, name)
                break
        for name in ('data', 'payload', 'body', 'chunk', 'bytes'):
            if hasattr(item, name):
                data = getattr(item, name)
                break
        if data is None:
            raise TypeError('unknown frame descriptor: %r' % (item,))

    payload = _frame_chunk_bytes(data)
    if declared is None:
        declared = len(payload)
    declared = int(declared)
    return declared, payload, len(payload)


def _descriptor_chunks(declared_length, payload):
    if declared_length <= 0:
        return
    yield payload[:declared_length]


def _frames_descriptor_impl(backend, source, parser_config, prefix, map_type,
                            scan_limit, backend_name):
    if isinstance(source, (bytes, bytearray, memoryview, str)):
        items = (source,)
    else:
        items = source
    offset = 0
    for frame_index, item in enumerate(items):
        declared, payload, actual = _coerce_frame_descriptor(item)
        result = _consume_frame(
            backend, frame_index, declared,
            _descriptor_chunks(declared, payload), offset,
            parser_config, prefix, map_type, scan_limit,
            actual_length=actual, backend_name=backend_name)
        offset += actual
        yield result


def _int_lengths(frame_lengths):
    '''Normalise a finite length iterable or a fixed frame size.'''
    if isinstance(frame_lengths, int) and not isinstance(frame_lengths, bool):
        if frame_lengths <= 0:
            raise ValueError('fixed frame length must be positive')
        return None, frame_lengths
    if isinstance(frame_lengths, (str, bytes, bytearray)):
        raise TypeError('frame_lengths must be an iterable of integers')
    return iter(frame_lengths), None


def _frames_stream_impl(backend, source, frame_lengths, parser_config, prefix,
                        map_type, scan_limit, buf_size, length_prefix,
                        backend_name):
    reader = _SourceReader(source, buf_size)
    if frame_lengths is None:
        if not length_prefix:
            raise TypeError('frame_lengths or length_prefix is required')
        lengths_iter, fixed_length = None, None
        pending_length = 0
    else:
        lengths_iter, fixed_length = _int_lengths(frame_lengths)
        pending_length = fixed_length if fixed_length is not None \
            else next(lengths_iter, None)

    if fixed_length is not None:
        pending_length = fixed_length

    frame_index = 0
    while pending_length is not None:
        declared = int(pending_length)
        if declared < 0:
            raise ValueError('frame length cannot be negative')
        start = reader.bytes_consumed

        if length_prefix:
            header = b''
            while len(header) < length_prefix:
                chunk = reader.read(length_prefix - len(header))
                if not chunk:
                    break
                header += chunk
            if len(header) < length_prefix:
                break
            declared = int.from_bytes(header, 'big', signed=False)
            start = reader.bytes_consumed

        result = _consume_frame(
            backend, frame_index, declared,
            reader.iter_exact(declared), start,
            parser_config, prefix, map_type, scan_limit,
            backend_name=backend_name)
        yield result
        frame_index += 1

        if fixed_length is not None:
            if reader.eof and not reader._buffer:
                break
            pending_length = fixed_length
        elif lengths_iter is None:
            if reader.eof and not reader._buffer:
                break
            pending_length = 0
        else:
            try:
                pending_length = next(lengths_iter)
            except StopIteration:
                break


def _frame_kwargs(config, buf_size, max_buffer_size, scan_threshold):
    '''Pop the public aliases accepted by the frame entry points.'''
    config_frame_sizes = None
    for name in ('frame_sizes', 'frame_size', 'frame_lengths'):
        if name in config:
            if config_frame_sizes is None:
                config_frame_sizes = config.pop(name)
            else:
                config.pop(name)
    lengths_alias = None
    for name in ('lengths', 'sizes', 'chunk_lengths'):
        if name in config:
            if lengths_alias is None:
                lengths_alias = config.pop(name)
            else:
                config.pop(name)
    for name in ('max_frame_size', 'large_frame_threshold', 'scan_over',
                 'max_buffer', 'max_bytes', 'buffer_limit', 'scan_limit'):
        if scan_threshold is None and name in config:
            scan_threshold = config.pop(name)
        elif name in config:
            config.pop(name)
    return config_frame_sizes, lengths_alias, scan_threshold


def _length_prefix_alias(config, length_prefix):
    for name in ('length_size', 'header_size', 'length_header', 'size_prefix'):
        if name in config:
            if length_prefix is None:
                length_prefix = config.pop(name)
            else:
                config.pop(name)
    return length_prefix


def _make_basic_parse_coro(backend):
    def basic_parse_coro(target, **config):
        return utils.chain(
            target,
            *_basic_parse_pipeline(backend, config)
        )
    return basic_parse_coro


def _make_parse_coro(backend):
    def parse_coro(target, **config):
        return utils.chain(
            target,
            *_parse_pipeline(backend, config)
        )
    return parse_coro


def _make_items_coro(backend):
    def items_coro(target, prefix, map_type=None, **config):
        return utils.chain(
            target,
            *_items_pipeline(backend, prefix, map_type, config)
        )
    return items_coro


def _make_kvitems_coro(backend):
    def kvitems_coro(target, prefix, map_type=None, **config):
        return utils.chain(
            target,
            *_kvitems_pipeline(backend, prefix, map_type, config)
        )
    return kvitems_coro


def is_awaitablefunction(func):
    """True if `func` is an awaitable function"""
    return (
        inspect.iscoroutinefunction(func) or (
          inspect.isgeneratorfunction(func) and
          (func.__code__.co_flags & inspect.CO_ITERABLE_COROUTINE)
        )
    )

def is_async_file(f):
    """True if `f` has an asynchronous `read` method"""
    return (
        hasattr(f, 'read') and
        is_awaitablefunction(f.read)
    )

def is_file(x):
    """True if x has a `read` method"""
    return hasattr(x, 'read')


def is_iterable(x):
    """True if x can be iterated over"""
    return hasattr(x, '__iter__')


def _get_source(source):
    if isinstance(source, bytes):
        return io.BytesIO(source)
    elif isinstance(source, str):
        return io.StringIO(source)
    return source


def _make_basic_parse_gen(backend):
    def basic_parse_gen(file_obj, buf_size=64*1024, **config):
        return utils.coros2gen(
            file_source(file_obj, buf_size=buf_size),
            *_basic_parse_pipeline(backend, config)
        )
    return basic_parse_gen


def _make_parse_gen(backend):
    def parse_gen(file_obj, buf_size=64*1024, **config):
        return utils.coros2gen(
            file_source(file_obj, buf_size=buf_size),
            *_parse_pipeline(backend, config)
        )
    return parse_gen


def _make_items_gen(backend):
    def items_gen(file_obj, prefix, map_type=None, buf_size=64*1024, **config):
        return utils.coros2gen(
            file_source(file_obj, buf_size=buf_size),
            *_items_pipeline(backend, prefix, map_type, config)
        )
    return items_gen


def _make_kvitems_gen(backend):
    def kvitems_gen(file_obj, prefix, map_type=None, buf_size=64*1024, **config):
        return utils.coros2gen(
            file_source(file_obj, buf_size=buf_size),
            *_kvitems_pipeline(backend, prefix, map_type, config)
        )
    return kvitems_gen


def _make_frames(backend):
    def frames(source, frame_lengths=None, prefix='', map_type=None,
               buf_size=64*1024, max_buffer_size=None, scan_threshold=None,
               length_prefix=None, **config):
        frame_sizes_alias, lengths_alias, scan_threshold = _frame_kwargs(
            config, buf_size, max_buffer_size, scan_threshold)
        if frame_lengths is None:
            if frame_sizes_alias is not None:
                frame_lengths = frame_sizes_alias
            elif lengths_alias is not None:
                frame_lengths = lengths_alias
        scan_limit = max_buffer_size if max_buffer_size is not None \
            else scan_threshold
        length_prefix = _length_prefix_alias(config, length_prefix)
        backend_name = backend.get('backend_name')

        if frame_lengths is not None and isinstance(
                source, (bytes, bytearray, memoryview, str)):
            source = _get_source(source)
        if hasattr(source, '__aiter__') and not is_async_file(source):
            if frame_lengths is not None or length_prefix is not None:
                from ijson.adapters import AiterReader
                source = AiterReader(source)
            return backend['frames_async'](
                source, frame_lengths, prefix=prefix, map_type=map_type,
                buf_size=buf_size, max_buffer_size=scan_limit, **config)
        if is_async_file(source):
            return backend['frames_async'](
                source, frame_lengths, prefix=prefix, map_type=map_type,
                buf_size=buf_size, max_buffer_size=scan_limit, **config)
        if frame_lengths is None and length_prefix is None:
            if is_file(source):
                raise TypeError(
                    'frame_lengths or length_prefix is required for a file-like source')
            return _frames_descriptor_impl(
                backend, source, config, prefix, map_type, scan_limit,
                backend_name)
        if frame_lengths is None and length_prefix is None:
            raise TypeError('frame_lengths or length_prefix is required')
        return _frames_stream_impl(
            backend, source, frame_lengths, config, prefix, map_type,
            scan_limit, buf_size, length_prefix, backend_name)
    return frames


def _make_frames_gen(backend):
    frames = _make_frames(backend)

    def frames_gen(file_obj, frame_lengths=None, **kwargs):
        return frames(file_obj, frame_lengths, **kwargs)
    return frames_gen


def _make_frames_async(backend):
    async def read_exact(source, size, buf_size):
        parts = []
        remaining = size
        while remaining > 0:
            chunk = await source.read(min(remaining, buf_size))
            if not chunk:
                break
            chunk = _frame_chunk_bytes(chunk)
            parts.append(chunk)
            remaining -= len(chunk)
        return b''.join(parts)

    async def frames_async(source, frame_lengths=None, prefix='', map_type=None,
                           buf_size=64*1024, max_buffer_size=None,
                           scan_threshold=None, length_prefix=None, **config):
        frame_sizes_alias, lengths_alias, scan_threshold = _frame_kwargs(
            config, buf_size, max_buffer_size, scan_threshold)
        if frame_lengths is None:
            if frame_sizes_alias is not None:
                frame_lengths = frame_sizes_alias
            elif lengths_alias is not None:
                frame_lengths = lengths_alias
        scan_limit = max_buffer_size if max_buffer_size is not None \
            else scan_threshold
        length_prefix = _length_prefix_alias(config, length_prefix)
        backend_name = backend.get('backend_name')

        if frame_lengths is None and length_prefix is None:
            offset = 0
            frame_index = 0
            async for item in source:
                declared, payload, actual = _coerce_frame_descriptor(item)
                result = _consume_frame(
                    backend, frame_index, declared,
                    _descriptor_chunks(declared, payload), offset,
                    config, prefix, map_type, scan_limit,
                    actual_length=actual, backend_name=backend_name)
                offset += actual
                frame_index += 1
                yield result
            return

        if frame_lengths is None:
            lengths_iter, fixed_length = None, None
            pending_length = 0
        else:
            lengths_iter, fixed_length = _int_lengths(frame_lengths)
            pending_length = fixed_length if fixed_length is not None \
                else next(lengths_iter, None)
        if fixed_length is not None:
            pending_length = fixed_length

        frame_index = 0
        offset = 0
        while pending_length is not None:
            declared = int(pending_length)
            if declared < 0:
                raise ValueError('frame length cannot be negative')
            start = offset
            if length_prefix:
                header = await read_exact(source, length_prefix, buf_size)
                if len(header) < length_prefix:
                    break
                offset += len(header)
                start = offset
                declared = int.from_bytes(header, 'big', signed=False)
            payload = await read_exact(source, declared, buf_size)
            offset += len(payload)
            result = _consume_frame(
                backend, frame_index, declared,
                _descriptor_chunks(declared, payload), start,
                config, prefix, map_type, scan_limit,
                actual_length=len(payload), backend_name=backend_name)
            yield result
            frame_index += 1

            if fixed_length is not None:
                if not payload and declared:
                    break
                pending_length = fixed_length
            elif lengths_iter is None:
                if not payload and declared:
                    break
                pending_length = 0
            else:
                try:
                    pending_length = next(lengths_iter)
                except StopIteration:
                    break
    return frames_async


def _make_frames_coro(backend):
    @utils.coroutine
    def frames_coro(target, frame_lengths=None, prefix='', map_type=None,
                    max_buffer_size=None, scan_threshold=None,
                    length_prefix=None, **config):
        frame_sizes_alias, lengths_alias, scan_threshold = _frame_kwargs(
            config, 64 * 1024, max_buffer_size, scan_threshold)
        if frame_lengths is None:
            if frame_sizes_alias is not None:
                frame_lengths = frame_sizes_alias
            elif lengths_alias is not None:
                frame_lengths = lengths_alias
        scan_limit = max_buffer_size if max_buffer_size is not None \
            else scan_threshold
        length_prefix = _length_prefix_alias(config, length_prefix)
        backend_name = backend.get('backend_name')
        target_send = getattr(target, 'send', None)
        if target_send is None:
            target_send = target.append

        if frame_lengths is None and length_prefix is not None:
            raise ValueError(
                'frames_coro requires frame_lengths when length_prefix is used')
        if frame_lengths is None:
            frame_index = 0
            offset = 0
            while True:
                try:
                    item = yield
                except GeneratorExit:
                    return
                declared, payload, actual = _coerce_frame_descriptor(item)
                result = _consume_frame(
                    backend, frame_index, declared,
                    _descriptor_chunks(declared, payload), offset,
                    config, prefix, map_type, scan_limit,
                    actual_length=actual, backend_name=backend_name)
                offset += actual
                frame_index += 1
                target_send(result)

        lengths_iter, fixed_length = _int_lengths(frame_lengths)
        if fixed_length is not None:
            pending_length = fixed_length
        else:
            pending_length = next(lengths_iter, None)

        frame_index = 0
        offset = 0
        buffer = b''
        while True:
            try:
                item = yield
            except GeneratorExit:
                if buffer and pending_length is not None:
                    payload = buffer
                    result = _consume_frame(
                        backend, frame_index, pending_length,
                        _descriptor_chunks(pending_length, payload), offset,
                        config, prefix, map_type, scan_limit,
                        actual_length=len(payload), backend_name=backend_name)
                    target_send(result)
                return
            if pending_length is None:
                continue
            buffer += _frame_chunk_bytes(item)
            while pending_length is not None and len(buffer) >= pending_length:
                payload = buffer[:pending_length]
                buffer = buffer[pending_length:]
                result = _consume_frame(
                    backend, frame_index, pending_length,
                    _descriptor_chunks(pending_length, payload), offset,
                    config, prefix, map_type, scan_limit,
                    actual_length=len(payload), backend_name=backend_name)
                target_send(result)
                offset += len(payload)
                frame_index += 1
                if fixed_length is not None:
                    pending_length = fixed_length
                else:
                    try:
                        pending_length = next(lengths_iter)
                    except StopIteration:
                        pending_length = None
    return frames_coro


def _make_frame_items(backend):
    frames = backend['frames']

    def frame_items(source, frame_lengths=None, prefix='', map_type=None,
                    with_frame_number=False, max_buffer_size=None,
                    scan_threshold=None, **config):
        for result in frames(
                source, frame_lengths, prefix=prefix, map_type=map_type,
                max_buffer_size=max_buffer_size, scan_threshold=scan_threshold,
                **config):
            if not result.committed:
                continue
            for value in result.values:
                if with_frame_number:
                    yield result.frame_number, value
                else:
                    yield value
    return frame_items


def _make_frame_events(backend):
    frames = backend['frames']

    def frame_events(source, frame_lengths=None, prefix='', map_type=None,
                     with_frame_number=True, basic=False, max_buffer_size=None,
                     scan_threshold=None, **config):
        for result in frames(
                source, frame_lengths, prefix=prefix, map_type=map_type,
                max_buffer_size=max_buffer_size, scan_threshold=scan_threshold,
                **config):
            if not result.committed:
                continue
            events = result.basic_events if basic else result.events
            for event, value in events:
                if with_frame_number:
                    yield result.frame_number, event, value
                else:
                    yield event, value
    return frame_events


def _make_basic_parse(backend):
    def basic_parse(source, buf_size=64*1024, **config):
        source = _get_source(source)
        if is_async_file(source):
            return backend['basic_parse_async'](
                source, buf_size=buf_size, **config
            )
        elif is_file(source):
            return backend['basic_parse_gen'](
                source, buf_size=buf_size, **config
            )
        raise ValueError("Unknown source type: %r" % type(source))
    return basic_parse


def _make_parse(backend):
    def parse(source, buf_size=64*1024, **config):
        source = _get_source(source)
        if is_async_file(source):
            return backend['parse_async'](
                source, buf_size=buf_size, **config
            )
        elif is_file(source):
            return backend['parse_gen'](
                source, buf_size=buf_size, **config
            )
        elif is_iterable(source):
            return utils.coros2gen(source,
                (backend['parse_basecoro'], (), {})
            )
        raise ValueError("Unknown source type: %r" % type(source))
    return parse


def _make_items(backend):
    def items(source, prefix, map_type=None, buf_size=64*1024, **config):
        source = _get_source(source)
        if is_async_file(source):
            return backend['items_async'](
                source, prefix, map_type=map_type, buf_size=buf_size, **config
            )
        elif is_file(source):
            return backend['items_gen'](
                source, prefix, map_type=map_type, buf_size=buf_size, **config
            )
        elif is_iterable(source):
            return utils.coros2gen(source,
                (backend['items_basecoro'], (prefix,), {'map_type': map_type})
            )
        raise ValueError("Unknown source type: %r" % type(source))
    return items


def _make_kvitems(backend):
    def kvitems(source, prefix, map_type=None, buf_size=64*1024, **config):
        source = _get_source(source)
        if is_async_file(source):
            return backend['kvitems_async'](
                source, prefix, map_type=map_type, buf_size=buf_size, **config
            )
        elif is_file(source):
            return backend['kvitems_gen'](
                source, prefix, map_type=map_type, buf_size=buf_size, **config
            )
        elif is_iterable(source):
            return utils.coros2gen(source,
                (backend['kvitems_basecoro'], (prefix,), {'map_type': map_type})
            )
        raise ValueError("Unknown source type: %r" % type(source))
    return kvitems


_common_functions_warn = '''
Don't use the ijson.common.* functions; instead go directly with the ijson.* ones.
See the documentation for more information.
'''

def parse(events):
    """Like ijson.parse, but takes events generated via ijson.basic_parse instead
    of a file"""
    warnings.warn(_common_functions_warn, DeprecationWarning)
    return utils.coros2gen(events,
        (parse_basecoro, (), {})
    )


def kvitems(events, prefix, map_type=None):
    """Like ijson.kvitems, but takes events generated via ijson.parse instead of
    a file"""
    warnings.warn(_common_functions_warn, DeprecationWarning)
    return utils.coros2gen(events,
        (kvitems_basecoro, (prefix,), {'map_type': map_type})
    )


def items(events, prefix, map_type=None):
    """Like ijson.items, but takes events generated via ijson.parse instead of
    a file"""
    warnings.warn(_common_functions_warn, DeprecationWarning)
    return utils.coros2gen(events,
        (items_basecoro, (prefix,), {'map_type': map_type})
    )


class BackendCapabilities:
    '''
    Capabilities supported by a backend.
    '''

    __slots__ = {
        'c_comments': 'C-ctyle comments (non-standard in JSON)',
        'multiple_values': 'Multiple top-level values (non-standard in JSON)',
        'invalid_leading_zeros_detection': 'Detection of leading zeros in numbers, marking them as invalid',
        'incomplete_json_tokens_detection': 'Documents with incomplete JSON tokens',
        'int64': '64 bit integers supported when running with ``use_float=True``',
    }

    def __init__(self):
        self.c_comments = True
        self.multiple_values = True
        self.invalid_leading_zeros_detection = True
        self.incomplete_json_tokens_detection = True
        self.int64 = True


def enrich_backend(backend, **capabilities_overrides):
    '''
    Provides a backend with any missing coroutines/generators/async-iterables
    it might be missing by using the generic ones written in python.
    '''
    # Backends unset some of these
    capabilities = BackendCapabilities()
    for name, value in capabilities_overrides.items():
        setattr(capabilities, name, value)
    backend['capabilities'] = capabilities
    backend['backend'] = backend['__name__'].split('.')[-1]
    backend['backend_name'] = backend['backend']
    for name in ('basic_parse', 'parse', 'items', 'kvitems'):
        basecoro_name = name + '_basecoro'
        if basecoro_name not in backend:
            backend[basecoro_name] = globals()[basecoro_name]
        coro_name = name + '_coro'
        if coro_name not in backend:
            factory = globals()['_make_' + coro_name]
            backend[coro_name] = factory(backend)
        gen_name = name + '_gen'
        if gen_name not in backend:
            factory = globals()['_make_' + gen_name]
            backend[gen_name] = factory(backend)
        async_name = name + '_async'
        if async_name not in backend:
            factory = getattr(utils35, '_make_' + async_name)
            backend[async_name] = factory(backend)
        factory = globals()['_make_' + name]
        backend[name] = factory(backend)

    # Caller-framed batch parsing.  It builds on each backend's
    # basic_parse_basecoro, so the C and python backends share the same frame
    # bookkeeping and transaction rules while retaining their own parser
    # messages.
    if 'frames_async' not in backend:
        backend['frames_async'] = _make_frames_async(backend)
    if 'frames_coro' not in backend:
        backend['frames_coro'] = _make_frames_coro(backend)
    if 'frames_gen' not in backend:
        backend['frames_gen'] = _make_frames_gen(backend)
    if 'frames' not in backend:
        backend['frames'] = _make_frames(backend)
    if 'frame_items' not in backend:
        backend['frame_items'] = _make_frame_items(backend)
    if 'frame_events' not in backend:
        backend['frame_events'] = _make_frame_events(backend)
    backend['batch_parse'] = backend['frames']
    backend['batch_read'] = backend['frames']
    backend['frames_results'] = backend['frames']
