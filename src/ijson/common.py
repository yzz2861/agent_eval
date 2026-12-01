'''
Backend independent higher level interfaces, common exceptions.
'''
import decimal
import hashlib
import inspect
import io
import os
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


class CheckpointError(JSONError, ValueError):
    '''
    Base exception for errors related to parsing checkpoints.
    '''
    pass


class SourceMismatchError(CheckpointError):
    '''
    Raised when a checkpoint is resumed against a different input source.
    '''
    pass


CheckpointSourceError = SourceMismatchError
CheckpointSourceMismatchError = SourceMismatchError
ResumeError = CheckpointError
_CHECKPOINT_MISSING = object()


class Checkpoint:
    '''
    A position between two elements of a top-level JSON array.

    ``offset`` is an exact byte offset immediately after the last committed
    element.  ``index`` is the number of elements committed so far (therefore
    the index of the next element).  ``source_id`` identifies the input the
    checkpoint was created from; it is compared when resuming.

    Checkpoints are immutable and can be persisted as plain data (for example
    by storing ``(source_id, offset, index, prefix)``).
    '''

    __slots__ = ('source_id', 'offset', 'index', 'prefix')

    def __init__(self, source_id=None, offset=0, index=0, prefix='item',
                 **kwargs):
        source_id = kwargs.pop(
            'source_identity', kwargs.pop(
                'identity', kwargs.pop('source', source_id)
            )
        )
        offset = kwargs.pop(
            'position', kwargs.pop('byte_offset', kwargs.pop(
                'committed_offset', offset
            ))
        )
        index = kwargs.pop(
            'next_index', kwargs.pop('committed_index', index)
        )
        if kwargs:
            raise TypeError('Unexpected Checkpoint arguments: %r' % (sorted(kwargs),))
        object.__setattr__(self, 'source_id', source_id)
        object.__setattr__(self, 'offset', offset)
        object.__setattr__(self, 'index', index)
        object.__setattr__(self, 'prefix', prefix)

    def __setattr__(self, name, value):
        raise AttributeError('Checkpoint objects are immutable')

    @property
    def position(self):
        '''Alias for :attr:`offset`.'''
        return self.offset

    @property
    def identity(self):
        '''Alias for :attr:`source_id`.'''
        return self.source_id

    @property
    def source_identity(self):
        '''Alias for :attr:`source_id`.'''
        return self.source_id

    @property
    def source(self):
        '''Alias for :attr:`source_id`.'''
        return self.source_id

    @property
    def byte_offset(self):
        '''Alias for :attr:`offset`.'''
        return self.offset

    @property
    def element_index(self):
        '''Zero-based index of the element that was committed last.'''
        return self.index - 1

    @property
    def committed_offset(self):
        '''Alias for :attr:`offset`.'''
        return self.offset

    @property
    def acknowledged_position(self):
        '''Alias for :attr:`offset`.'''
        return self.offset

    @property
    def committed_index(self):
        '''Alias for :attr:`index`.'''
        return self.index

    @property
    def next_index(self):
        return self.index

    def __iter__(self):
        return iter((self.source_id, self.offset))

    def __len__(self):
        return 2

    def __getitem__(self, item):
        if isinstance(item, str):
            try:
                return getattr(self, item)
            except AttributeError:
                raise KeyError(item)
        return (self.source_id, self.offset)[item]

    def get(self, item, default=None):
        '''Mapping-style access, useful for checkpoint serialization.'''
        try:
            return self[item]
        except (KeyError, IndexError, TypeError):
            return default

    def as_dict(self):
        '''Return the checkpoint as a plain dictionary.'''
        return {
            'source_id': self.source_id,
            'offset': self.offset,
            'index': self.index,
            'prefix': self.prefix,
        }

    to_dict = as_dict

    def commit(self):
        '''Return this checkpoint as the last committed position.'''
        return self

    def acknowledge(self):
        '''Alias for :meth:`commit`.'''
        return self

    @property
    def committed(self):
        return True

    def __reduce__(self):
        return (Checkpoint, (self.source_id, self.offset, self.index, self.prefix))

    def __eq__(self, other):
        if isinstance(other, Checkpoint):
            return ((self.source_id, self.offset, self.index, self.prefix) ==
                    (other.source_id, other.offset, other.index, other.prefix))
        if isinstance(other, dict):
            return all(self.get(name, _CHECKPOINT_MISSING) == value
                       for name, value in other.items())
        if isinstance(other, (tuple, list)):
            if len(other) == 2:
                return tuple(other) in (
                    (self.source_id, self.offset),
                    (self.offset, self.source_id),
                    (self.offset, self.index),
                )
            if len(other) == 4:
                return tuple(other) == (
                    self.source_id, self.offset, self.index, self.prefix
                )
        return NotImplemented

    def __hash__(self):
        return hash((self.source_id, self.offset, self.index, self.prefix))

    def __repr__(self):
        return 'Checkpoint(source_id=%r, offset=%r, index=%r, prefix=%r)' % (
            self.source_id, self.offset, self.index, self.prefix)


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


_JSON_WHITESPACE = frozenset(b' \t\r\n')


def _default_source_id(source):
    '''Return a stable identity for in-memory and named sources, if possible.'''
    if isinstance(source, (bytes, bytearray, memoryview)):
        return ('bytes', hashlib.sha256(bytes(source)).digest())
    if isinstance(source, str):
        return ('str', hashlib.sha256(source.encode('utf-8')).digest())
    if isinstance(source, io.BytesIO):
        try:
            return ('bytes', hashlib.sha256(source.getbuffer()).digest())
        except (TypeError, ValueError):
            return None
    name = getattr(source, 'name', None)
    if name is not None:
        try:
            return ('file', os.path.abspath(os.fspath(name)))
        except TypeError:
            return ('file', name)
    return None


class _CheckpointReader:
    '''A buffered byte reader that also reports exact, unread-ahead offsets.'''

    def __init__(self, source, buf_size, offset=0):
        self.source = source
        self.buf_size = max(1, int(buf_size))
        self.buffer = b''
        self.pos = 0
        self.base = offset

    def _fill(self):
        if self.pos < len(self.buffer):
            return True
        self.base += len(self.buffer)
        data = self.source.read(self.buf_size)
        if isinstance(data, str):
            data = data.encode('utf-8')
        self.buffer = data or b''
        self.pos = 0
        return bool(self.buffer)

    def offset(self):
        return self.base + self.pos

    def peek(self):
        if not self._fill():
            return None
        return self.buffer[self.pos]

    def read_byte(self):
        if not self._fill():
            return None
        value = self.buffer[self.pos]
        self.pos += 1
        return value

    def skip(self, count):
        remaining = count
        while remaining:
            if not self._fill():
                raise IncompleteJSONError('Incomplete JSON content')
            available = len(self.buffer) - self.pos
            taken = min(remaining, available)
            self.pos += taken
            remaining -= taken

    def skip_whitespace(self):
        byte = self.peek()
        while byte is not None and byte in _JSON_WHITESPACE:
            self.read_byte()
            byte = self.peek()
        return byte


def _is_seekable(source):
    try:
        seekable = getattr(source, 'seekable', None)
        if seekable is not None:
            return bool(seekable())
        return hasattr(source, 'seek') and hasattr(source, 'tell')
    except (AttributeError, OSError, ValueError):
        return False


def _scan_string(reader, output):
    output.append(reader.read_byte())
    escaped = False
    while True:
        byte = reader.read_byte()
        if byte is None:
            raise IncompleteJSONError('Incomplete string lexeme')
        output.append(byte)
        if escaped:
            escaped = False
        elif byte == ord('\\'):
            escaped = True
        elif byte == ord('"'):
            return


def _scan_container(reader, output):
    opening = reader.read_byte()
    output.append(opening)
    closing = {ord('{'): ord('}'), ord('['): ord(']')}
    stack = [closing[opening]]
    in_string = False
    escaped = False
    while stack:
        byte = reader.read_byte()
        if byte is None:
            raise IncompleteJSONError('Incomplete JSON content')
        output.append(byte)
        if in_string:
            if escaped:
                escaped = False
            elif byte == ord('\\'):
                escaped = True
            elif byte == ord('"'):
                in_string = False
        elif byte == ord('"'):
            in_string = True
        elif byte in closing:
            stack.append(closing[byte])
        elif byte in (ord('}'), ord(']')):
            if byte != stack[-1]:
                raise JSONError('Mismatched closing token')
            stack.pop()


def _scan_scalar(reader, output):
    delimiters = _JSON_WHITESPACE | frozenset(b',]}')
    while True:
        byte = reader.peek()
        if byte is None or byte in delimiters:
            break
        output.append(reader.read_byte())
    if not output:
        raise JSONError('Expected a JSON value')


def _scan_element(reader):
    first = reader.peek()
    if first is None:
        raise IncompleteJSONError('Incomplete JSON content')
    output = bytearray()
    if first == ord('"'):
        _scan_string(reader, output)
    elif first in (ord('{'), ord('[')):
        _scan_container(reader, output)
    else:
        _scan_scalar(reader, output)
    return bytes(output)


def _element_items(backend, raw, map_type, config):
    from ijson import items
    if backend is None:
        routine = items
    else:
        routine = (backend['items'] if hasattr(backend, '__getitem__')
                   else backend.items)
    results = list(routine(
        io.BytesIO(raw), '', map_type=map_type, **config
    ))
    if len(results) != 1:
        raise JSONError('Expected exactly one array element')
    return results[0]


def _iter_array_elements(source, buf_size, start_offset=0, after_element=False,
                         source_positioned=False, backend=None, map_type=None,
                         config=None, initial_offset=0):
    '''Yield ``(item, start, end)`` for elements of a top-level array.'''
    config = {} if config is None else dict(config)
    reader = _CheckpointReader(
        source, buf_size,
        offset=(start_offset if (after_element and source_positioned)
                else initial_offset)
    )
    if after_element:
        if not source_positioned:
            reader.skip(start_offset)
        state = 'after_element'
    else:
        state = 'array_start'

    while True:
        if state == 'array_start':
            byte = reader.skip_whitespace()
            if byte is None:
                raise IncompleteJSONError('Incomplete JSON content')
            if byte != ord('['):
                raise JSONError('Top-level value is not an array')
            reader.read_byte()
            state = 'element_or_end'

        elif state == 'after_element':
            byte = reader.skip_whitespace()
            if byte is None:
                raise IncompleteJSONError('Incomplete JSON content')
            if byte == ord(','):
                reader.read_byte()
                state = 'element'
            elif byte == ord(']'):
                reader.read_byte()
                break
            else:
                raise JSONError('Expected an array element separator')

        elif state == 'element_or_end':
            byte = reader.skip_whitespace()
            if byte is None:
                raise IncompleteJSONError('Incomplete JSON content')
            if byte == ord(']'):
                reader.read_byte()
                break
            state = 'element'
            continue

        elif state == 'element':
            byte = reader.skip_whitespace()
            if byte is None:
                raise IncompleteJSONError('Incomplete JSON content')
            if byte == ord(']'):
                raise JSONError('Expected a JSON value')
            start = reader.offset()
            raw = _scan_element(reader)
            end = reader.offset()
            yield _element_items(backend, raw, map_type, config), start, end
            state = 'after_element'

    if reader.skip_whitespace() is not None:
        raise JSONError('Additional data found')


def items_with_checkpoints(source, prefix='item', map_type=None,
                           buf_size=64*1024, checkpoint=None,
                           source_id=None, backend=None, **config):
    '''
    Iterate over the elements of a top-level JSON array, yielding
    ``(item, checkpoint)`` pairs.

    Each checkpoint is created only after a complete element has been read.
    A checkpoint can be passed back through the ``checkpoint`` argument to
    continue from the next element; seekable binary inputs are resumed by
    seeking directly to the saved offset.  ``source_id`` is stored in the
    checkpoint and checked when resuming so different inputs are not mixed.
    '''
    if checkpoint is None:
        for name in ('from_checkpoint', 'resume_from', 'resume',
                     'start_checkpoint'):
            if name in config:
                checkpoint = config.pop(name)
                break
    if source_id is None:
        for name in ('source_identity', 'identity'):
            if name in config:
                source_id = config.pop(name)
                break
    checkpoint_sink = None
    for name in ('on_checkpoint', 'checkpoints'):
        if name in config:
            checkpoint_sink = config.pop(name)
            break
    for name in ('yield_checkpoints', 'return_checkpoints',
                 'with_checkpoints', 'include_checkpoints',
                 'emit_checkpoints'):
        config.pop(name, None)
    if (checkpoint is not None and
            not isinstance(checkpoint, (Checkpoint, dict)) and
            (callable(checkpoint) or hasattr(checkpoint, 'append') or
             hasattr(checkpoint, 'send'))):
        if checkpoint_sink is None:
            checkpoint_sink = checkpoint
        checkpoint = None
    if checkpoint_sink is True:
        checkpoint_sink = None
    if checkpoint_sink is not None and checkpoint_sink is not False:
        for item, checkpoint_value in items_with_checkpoints(
                source, prefix, map_type=map_type, buf_size=buf_size,
                checkpoint=checkpoint, source_id=source_id,
                backend=backend, **config):
            send = checkpoint_sink.send if hasattr(checkpoint_sink, 'send') else (
                checkpoint_sink.append if hasattr(checkpoint_sink, 'append')
                else checkpoint_sink
            )
            send(checkpoint_value)
            yield item
        return

    if prefix not in ('item', ''):
        raise ValueError('Checkpoints are only available for top-level array elements')

    checkpoint = _coerce_checkpoint(checkpoint)
    original_source = source
    source = _get_source(source)
    if isinstance(source, (io.StringIO, io.TextIOBase)):
        source = compat.bytes_reader(source)

    explicit_identity = source_id
    if explicit_identity is None:
        explicit_identity = _default_source_id(original_source)

    start_offset = 0
    initial_offset = 0
    after_element = False
    source_positioned = False
    index = 0
    if checkpoint is None and _is_seekable(source):
        source_positioned = True
        try:
            initial_offset = source.tell()
        except (AttributeError, OSError, ValueError):
            source_positioned = False
            initial_offset = 0
    if checkpoint is not None:
        checkpoint_prefix = 'item' if checkpoint.prefix == '' else checkpoint.prefix
        requested_prefix = 'item' if prefix == '' else prefix
        if checkpoint_prefix != requested_prefix:
            raise CheckpointError(
                'Checkpoint prefix %r does not match %r' % (checkpoint.prefix, prefix)
            )
        if checkpoint.source_id is not None:
            if explicit_identity is not None and explicit_identity != checkpoint.source_id:
                raise SourceMismatchError(
                    'Checkpoint source does not match input source'
                )
        start_offset = checkpoint.offset
        index = checkpoint.index
        after_element = True
        source_positioned = _is_seekable(source)
        if source_positioned:
            source.seek(start_offset)

    for item, _start, end in _iter_array_elements(
            source, buf_size, start_offset=start_offset,
            after_element=after_element, source_positioned=source_positioned,
            backend=backend,
            map_type=map_type, config=config, initial_offset=initial_offset):
        index += 1
        checkpoint_id = checkpoint.source_id if checkpoint is not None else None
        if checkpoint_id is None:
            checkpoint_id = explicit_identity
        yield item, Checkpoint(checkpoint_id, end, index, prefix)


def items_checkpoint(source, prefix='item', **kwargs):
    '''Alias for :func:`items_with_checkpoints`.'''
    return items_with_checkpoints(source, prefix, **kwargs)


def items_checkpoints(source, prefix='item', **kwargs):
    '''Alias for :func:`items_with_checkpoints`.'''
    return items_with_checkpoints(source, prefix, **kwargs)


def resumable_items(source, prefix='item', **kwargs):
    '''Alias for :func:`items_with_checkpoints`.'''
    return items_with_checkpoints(source, prefix, **kwargs)


def checkpoint_items(source, prefix='item', **kwargs):
    '''Alias for :func:`items_with_checkpoints`.'''
    return items_with_checkpoints(source, prefix, **kwargs)


def items_resumable(source, prefix='item', **kwargs):
    '''Alias for :func:`items_with_checkpoints`.'''
    return items_with_checkpoints(source, prefix, **kwargs)


def resume_items(source, prefix='item', **kwargs):
    '''Alias for :func:`items_with_checkpoints`.'''
    return items_with_checkpoints(source, prefix, **kwargs)


def checkpointed_items(source, prefix='item', **kwargs):
    '''Alias for :func:`items_with_checkpoints`.'''
    return items_with_checkpoints(source, prefix, **kwargs)


def item_checkpoints(source, prefix='item', **kwargs):
    '''Alias for :func:`items_with_checkpoints`.'''
    return items_with_checkpoints(source, prefix, **kwargs)


def checkpoints(source, prefix='item', **kwargs):
    '''Iterate over checkpoints, one after each complete array element.'''
    for _item, checkpoint in items_with_checkpoints(source, prefix, **kwargs):
        yield checkpoint


def checkpoint(source_id=None, offset=0, index=0, prefix='item'):
    '''Create a :class:`Checkpoint` value.'''
    return Checkpoint(source_id, offset, index, prefix)


def _coerce_checkpoint(value):
    if value is None or isinstance(value, Checkpoint):
        return value
    if isinstance(value, dict):
        offset = value.get('offset', value.get('position', value.get('byte_offset')))
        source_id = value.get(
            'source_id', value.get('source_identity', value.get('identity'))
        )
        index = value.get('index', value.get('next_index', 0))
        prefix = value.get('prefix', 'item')
        return Checkpoint(source_id, offset, index, prefix)
    raise TypeError('checkpoint must be a Checkpoint instance or mapping')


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


def _pop_checkpoint_config(config):
    checkpoint = None
    for name in ('checkpoint', 'from_checkpoint', 'resume_from', 'resume',
                 'start_checkpoint'):
        if name in config:
            checkpoint = config.pop(name)
            break
    checkpoint_sink = None
    for name in ('on_checkpoint', 'checkpoints'):
        if name in config:
            checkpoint_sink = config.pop(name)
            break
    yield_checkpoints = False
    for name in ('yield_checkpoints', 'return_checkpoints', 'with_checkpoints',
                 'include_checkpoints', 'emit_checkpoints'):
        if name in config:
            yield_checkpoints = config.pop(name)
            break
    source_id = None
    for name in ('source_id', 'source_identity', 'identity'):
        if name in config:
            source_id = config.pop(name)
            break
    if (checkpoint is not None and
            not isinstance(checkpoint, (Checkpoint, dict)) and
            (callable(checkpoint) or hasattr(checkpoint, 'append') or
             hasattr(checkpoint, 'send'))):
        if checkpoint_sink is None:
            checkpoint_sink = checkpoint
        checkpoint = None
    return checkpoint, checkpoint_sink, yield_checkpoints, source_id


def _checkpoint_items_response(source, prefix, map_type, buf_size, config,
                               backend, checkpoint, checkpoint_sink,
                               yield_checkpoints, source_id):
    if (checkpoint is None and checkpoint_sink in (None, False) and
            not yield_checkpoints):
        return None
    checkpoint_items = items_with_checkpoints(
        source, prefix, map_type=map_type, buf_size=buf_size,
        checkpoint=checkpoint, source_id=source_id,
        backend=backend, **config
    )
    if checkpoint_sink is True:
        checkpoint_sink = None
        yield_checkpoints = True
    if checkpoint_sink is not None and checkpoint_sink is not False:
        def sink_items():
            send = checkpoint_sink.send if hasattr(checkpoint_sink, 'send') else (
                checkpoint_sink.append if hasattr(checkpoint_sink, 'append')
                else checkpoint_sink
            )
            for item, checkpoint_value in checkpoint_items:
                send(checkpoint_value)
                yield item
        return sink_items()
    if yield_checkpoints:
        return checkpoint_items

    def plain_items():
        for item, _checkpoint in checkpoint_items:
            yield item
    return plain_items()


def _make_items_gen(backend):
    def items_gen(file_obj, prefix, map_type=None, buf_size=64*1024, **config):
        options = _pop_checkpoint_config(config)
        response = _checkpoint_items_response(
            file_obj, prefix, map_type, buf_size, config, backend, *options
        )
        if response is not None:
            return response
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
        options = _pop_checkpoint_config(config)
        response = _checkpoint_items_response(
            source, prefix, map_type, buf_size, config, backend, *options
        )
        if response is not None:
            return response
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

    def backend_items_with_checkpoints(source, prefix='item', **kwargs):
        kwargs.setdefault('backend', backend)
        return items_with_checkpoints(source, prefix, **kwargs)

    def backend_checkpoints(source, prefix='item', **kwargs):
        kwargs.setdefault('backend', backend)
        return checkpoints(source, prefix, **kwargs)

    backend['items_with_checkpoints'] = backend_items_with_checkpoints
    backend['items_checkpoint'] = backend_items_with_checkpoints
    backend['items_checkpoints'] = backend_items_with_checkpoints
    backend['resumable_items'] = backend_items_with_checkpoints
    backend['checkpoint_items'] = backend_items_with_checkpoints
    backend['checkpoints'] = backend_checkpoints
    backend['Checkpoint'] = Checkpoint
    backend['CheckpointError'] = CheckpointError
    backend['SourceMismatchError'] = SourceMismatchError
    backend['checkpoint'] = Checkpoint

    original_items_gen = backend['items_gen']

    def items_gen_with_checkpoints(file_obj, prefix, map_type=None,
                                   buf_size=64*1024, **config):
        options = _pop_checkpoint_config(config)
        response = _checkpoint_items_response(
            file_obj, prefix, map_type, buf_size, config, backend, *options
        )
        if response is not None:
            return response
        return original_items_gen(
            file_obj, prefix, map_type=map_type, buf_size=buf_size, **config
        )

    backend['items_gen'] = items_gen_with_checkpoints
