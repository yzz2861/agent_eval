'''
Backend independent higher level interfaces, common exceptions.
'''
import decimal
import inspect
import io
import warnings

from ijson import compat, utils, utils35
from ijson import spans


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


class EventSpanUnsupported(JSONError, NotImplementedError, ValueError):
    '''
    Raised when event spans were requested from a backend without support.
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
        received = yield
        if isinstance(received, spans.SpannedEvent):
            event, value, span = received
        else:
            try:
                event, value, extra = received
            except ValueError:
                event, value = received
                span = None
            else:
                if isinstance(extra, spans.Span):
                    span = extra
                else:
                    # Preserve the standard unpacking error for user events with
                    # unrelated extra fields.
                    event, value = received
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
        if span is None:
            target.send((prefix, event, value))
        else:
            target.send(spans.SpannedParseEvent(prefix, event, value, span))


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
    enabled, backend_config = extract_span_config(config)
    if not enabled:
        return (
            (backend['basic_parse_basecoro'], [], backend_config),
        )
    tracker = require_event_spans_backend(backend)
    return (
        (spans.span_basic_event_basecoro, (tracker,), {}),
        (backend['basic_parse_basecoro'], [], backend_config),
        (spans.span_chunk_basecoro, (tracker,), {}),
    )


def _parse_pipeline(backend, config):
    enabled, backend_config = extract_span_config(config)
    if not enabled:
        return (
            (backend['parse_basecoro'], [], {}),
            (backend['basic_parse_basecoro'], [], backend_config),
        )
    tracker = require_event_spans_backend(backend)
    return (
        (spans.span_parse_event_basecoro, (tracker,), {}),
        (backend['parse_basecoro'], [], {}),
        (backend['basic_parse_basecoro'], [], backend_config),
        (spans.span_chunk_basecoro, (tracker,), {}),
    )


def _basic_parse_span_pipeline(backend, config):
    enabled, backend_config = extract_span_config(config)
    if not enabled:
        return _basic_parse_pipeline(backend, config), backend_config, None
    tracker = require_event_spans_backend(backend)
    pipeline = (
        (spans.span_basic_event_basecoro, (tracker,), {}),
        (backend['basic_parse_basecoro'], [], backend_config),
        (spans.span_chunk_basecoro, (tracker,), {}),
    )
    return pipeline, backend_config, tracker


def _parse_span_pipeline(backend, config):
    enabled, backend_config = extract_span_config(config)
    if not enabled:
        return _parse_pipeline(backend, config), backend_config, None
    tracker = require_event_spans_backend(backend)
    pipeline = (
        (spans.span_parse_event_basecoro, (tracker,), {}),
        (backend['parse_basecoro'], [], {}),
        (backend['basic_parse_basecoro'], [], backend_config),
        (spans.span_chunk_basecoro, (tracker,), {}),
    )
    return pipeline, backend_config, tracker


def _items_pipeline(backend, prefix, map_type, config):
    if span_config_requested(config):
        raise EventSpanUnsupported(
            'event spans are available from ijson.basic_parse and ijson.parse; '
            'use ijson.parse(..., event_spans=True) and build objects from span events'
        )
    return (
        (backend['items_basecoro'], (prefix,), {'map_type': map_type}),
        (backend['parse_basecoro'], [], {}),
        (backend['basic_parse_basecoro'], [], config)
    )


def _kvitems_pipeline(backend, prefix, map_type, config):
    if span_config_requested(config):
        raise EventSpanUnsupported(
            'event spans are available from ijson.basic_parse and ijson.parse; '
            'use ijson.parse(..., event_spans=True) and build key/value pairs from span events'
        )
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
        if span_config_requested(config):
            pipeline, _backend_config, tracker = _basic_parse_span_pipeline(backend, config)
            events = utils.coros2gen(
                file_source(file_obj, buf_size=buf_size),
                *pipeline
            )
            return _attach_span_errors(events, tracker)
        return utils.coros2gen(
            file_source(file_obj, buf_size=buf_size),
            *_basic_parse_pipeline(backend, config)
        )
    return basic_parse_gen


def _make_parse_gen(backend):
    def parse_gen(file_obj, buf_size=64*1024, **config):
        if span_config_requested(config):
            pipeline, _backend_config, tracker = _parse_span_pipeline(backend, config)
            events = utils.coros2gen(
                file_source(file_obj, buf_size=buf_size),
                *pipeline
            )
            return _attach_span_errors(events, tracker)
        return utils.coros2gen(
            file_source(file_obj, buf_size=buf_size),
            *_parse_pipeline(backend, config)
        )
    return parse_gen


def make_basic_parse_span_gen(backend, file_obj, buf_size=64*1024, **config):
    pipeline, _backend_config, tracker = _basic_parse_span_pipeline(backend, config)
    events = utils.coros2gen(
        file_source(file_obj, buf_size=buf_size),
        *pipeline
    )
    return _attach_span_errors(events, tracker)


def make_parse_span_gen(backend, file_obj, buf_size=64*1024, **config):
    pipeline, _backend_config, tracker = _parse_span_pipeline(backend, config)
    events = utils.coros2gen(
        file_source(file_obj, buf_size=buf_size),
        *pipeline
    )
    return _attach_span_errors(events, tracker)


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


def _make_basic_parse(backend):
    def basic_parse(source, buf_size=64*1024, **config):
        source = _get_source(source)
        if span_config_requested(config):
            if is_async_file(source):
                return utils35._make_basic_parse_async(backend)(
                    source, buf_size=buf_size, **config
                )
            if is_file(source):
                return make_basic_parse_span_gen(
                    backend, source, buf_size=buf_size, **config
                )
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
        if span_config_requested(config):
            if is_async_file(source):
                return utils35._make_parse_async(backend)(
                    source, buf_size=buf_size, **config
                )
            if is_file(source):
                return make_parse_span_gen(
                    backend, source, buf_size=buf_size, **config
                )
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
        if span_config_requested(config):
            raise EventSpanUnsupported(
                'event spans are available from ijson.basic_parse and ijson.parse'
            )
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
        if span_config_requested(config):
            raise EventSpanUnsupported(
                'event spans are available from ijson.basic_parse and ijson.parse'
            )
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
        'event_spans': 'Byte-accurate spans for events on the pre-parse input',
    }

    def __init__(self):
        self.c_comments = True
        self.multiple_values = True
        self.invalid_leading_zeros_detection = True
        self.incomplete_json_tokens_detection = True
        self.int64 = True
        self.event_spans = True


SPAN_CONFIG_KEYS = (
    'event_spans',
    'with_event_spans',
    'with_span',
    'spans',
    'span',
    'with_spans',
    'include_spans',
    'return_spans',
    'enable_spans',
)


def span_config_requested(config):
    return any(bool(config.get(key, False)) for key in SPAN_CONFIG_KEYS)


def extract_span_config(config):
    backend_config = dict(config)
    enabled = False
    for key in SPAN_CONFIG_KEYS:
        if key in backend_config:
            enabled = bool(backend_config.pop(key)) or enabled
    return enabled, backend_config


def require_event_spans_backend(backend):
    capabilities = backend.get('capabilities') if hasattr(backend, 'get') else None
    if capabilities is None or not getattr(capabilities, 'event_spans', False):
        backend_name = backend.get('backend_name') if hasattr(backend, 'get') else getattr(backend, 'backend_name', 'unknown')
        warnings.warn(
            f'Backend {backend_name!r} does not declare event span support; '
            'pass event_spans=True only with a supported backend.',
            UserWarning,
            stacklevel=3,
        )
        raise EventSpanUnsupported(
            f'Backend {backend_name!r} does not support event spans'
        )
    return spans.SpanTracker()


def _attach_span_errors(generator, tracker):
    try:
        for event in generator:
            yield event
    except JSONError as exc:
        span = tracker.error_span()
        if span is not None:
            try:
                exc.span = span
            except Exception:
                pass
        raise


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
    backend_name = backend.get('__name__', 'ijson.backends.unknown')
    backend['backend'] = backend_name.split('.')[-1]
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

    for spanned_name, primary_name in (
        ('basic_parse_spans', 'basic_parse'),
        ('parse_spans', 'parse'),
        ('basic_parse_span', 'basic_parse'),
        ('parse_span', 'parse'),
        ('basic_parse_with_spans', 'basic_parse'),
        ('parse_with_spans', 'parse'),
    ):
        primary = backend[primary_name]

        def make_spanned_entry_point(primary):
            def spanned_entry_point(source, *args, **kwargs):
                kwargs['event_spans'] = True
                return primary(source, *args, **kwargs)
            spanned_entry_point.__name__ = spanned_name
            spanned_entry_point.__doc__ = primary.__doc__
            return spanned_entry_point

        backend[spanned_name] = make_spanned_entry_point(primary)
