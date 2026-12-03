'''
Backend independent higher level interfaces, common exceptions.
'''
import decimal
import inspect
import io
import warnings

from collections.abc import Mapping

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


def _comparable(value):
    if isinstance(value, (list, tuple, set, frozenset)):
        return tuple(value)
    return value


class _StateNames(list):
    '''List of field names that also compares equal to tuples and sets.'''

    def __eq__(self, other):
        if isinstance(other, (list, tuple, set, frozenset)):
            return tuple(self) == _comparable(other)
        return list.__eq__(self, other)

    __hash__ = None


class FieldReport(Mapping):
    '''
    The state of one field subscribed to while an object was built.

    Reports are mappings containing only the fields that carry information:
    ``missing`` for absent fields, ``duplicate`` for fields seen more than
    once, and ``last_value`` for the final value of a field that was seen.
    '''

    def __init__(self, name, count=0, last_value=None):
        self.name = name
        self.count = count
        self.last_value = last_value

    @property
    def missing(self):
        return self.count == 0

    @property
    def duplicate(self):
        return self.count > 1

    @property
    def present(self):
        return self.count > 0

    @property
    def last(self):
        return self.last_value

    @property
    def value(self):
        return self.last_value

    def _active_keys(self):
        keys = []
        if self.missing:
            keys.append('missing')
        if self.duplicate:
            keys.append('duplicate')
        if self.present:
            keys.append('last_value')
        return keys

    def __iter__(self):
        return iter(self._active_keys())

    def __len__(self):
        return len(self._active_keys())

    def __getitem__(self, key):
        if key == 'missing':
            return self.missing
        if key in ('duplicate', 'duplicates', 'is_duplicate'):
            return self.duplicate
        if key in ('last_value', 'last', 'value', 'val'):
            return self.last_value
        if key in ('count', 'seen', 'occurrences'):
            return self.count
        if key in ('present', 'exists'):
            return self.present
        raise KeyError(key)

    def as_dict(self, include_all=False):
        if include_all:
            return {
                'missing': self.missing,
                'duplicate': self.duplicate,
                'last_value': self.last_value,
                'count': self.count,
            }
        return {key: self[key] for key in self}

    def __eq__(self, other):
        if isinstance(other, FieldReport):
            return self.count == other.count and self.last_value == other.last_value
        if isinstance(other, Mapping):
            for key, expected in other.items():
                try:
                    actual = self[key]
                except KeyError:
                    return False
                if key in ('duplicate', 'duplicates', 'is_duplicate') and \
                        isinstance(expected, int) and not isinstance(expected, bool):
                    actual = self.count
                if _comparable(actual) != _comparable(expected):
                    return False
            return True
        return self.present and self.last_value == other

    __hash__ = None

    def __repr__(self):
        return 'FieldReport(%r, count=%r, last_value=%r)' % (
            self.name, self.count, self.last_value)


class SubscriptionResult(Mapping):
    '''
    The result emitted when an object under a prefix is closed.

    The mapping contains ``missing`` (fields never seen), ``duplicate``
    (fields seen more than once), and ``last_value`` (the final value of
    every field that was seen). Each field can also be accessed directly to
    obtain its :class:`FieldReport`.
    '''

    def __init__(self, reports):
        if isinstance(reports, Mapping):
            reports = reports.values()
        self._reports = {report.name: report for report in reports}

    @property
    def reports(self):
        return dict(self._reports)

    @property
    def fields(self):
        return self.reports

    @property
    def missing(self):
        return _StateNames(name for name, report in self._reports.items() if report.missing)

    @property
    def duplicates(self):
        return _StateNames(name for name, report in self._reports.items() if report.duplicate)

    @property
    def duplicate(self):
        return self.duplicates

    @property
    def last_values(self):
        return {name: report.last_value for name, report in self._reports.items()
                if report.present}

    @property
    def last_value(self):
        return self.last_values

    @property
    def last(self):
        return self.last_values

    @property
    def values(self):
        return self.last_values

    @property
    def states(self):
        return {
            'missing': self.missing,
            'duplicate': self.duplicates,
            'last_value': self.last_values,
        }

    def events(self):
        '''Yield ``(field, state, last_value)`` triples for each field.'''
        for name, report in self._reports.items():
            if report.missing:
                yield name, 'missing', None
            elif report.duplicate:
                yield name, 'duplicate', report.last_value
            else:
                yield name, 'value', report.last_value

    def _active_keys(self):
        keys = []
        if self.missing:
            keys.append('missing')
        if self.duplicates:
            keys.append('duplicate')
        if self.last_values:
            keys.append('last_value')
        return keys

    def __iter__(self):
        return iter(self._active_keys())

    def __len__(self):
        return len(self._active_keys())

    def __getitem__(self, key):
        if key in self._reports:
            return self._reports[key]
        if key == 'missing':
            return self.missing
        if key in ('duplicate', 'duplicates'):
            return self.duplicates
        if key in ('last_value', 'last_values', 'last', 'values'):
            return self.last_values
        if key in ('fields', 'reports'):
            return self.reports
        if key == 'states':
            return self.states
        if key == 'present':
            return _StateNames(name for name, report in self._reports.items()
                               if report.present)
        if key in ('count', 'counts'):
            return {name: report.count for name, report in self._reports.items()}
        raise KeyError(key)

    def as_dict(self, include_all=False):
        if include_all:
            return self.states
        return {key: self[key] for key in self}

    def __eq__(self, other):
        if isinstance(other, SubscriptionResult):
            return self._reports == other._reports
        if isinstance(other, Mapping):
            keys = set(other.keys())
            if keys and keys.issubset(self._reports.keys()):
                return all(self._reports[key] == expected
                           for key, expected in other.items())
            if not keys:
                return not self._active_keys()
            for key, expected in other.items():
                try:
                    actual = self[key]
                except KeyError:
                    return False
                if key in ('missing', 'duplicate', 'duplicates', 'present'):
                    actual = _comparable(actual)
                    expected = _comparable(expected)
                if actual != expected:
                    return False
            return True
        if isinstance(other, (list, tuple)) and len(other) == 3:
            return _comparable((self.missing, self.duplicates, self.last_values)) == \
                _comparable(other)
        return NotImplemented

    __hash__ = None

    def __repr__(self):
        return 'SubscriptionResult(%s)' % self.states


class Subscription:
    '''Declarative set of field paths whose object-close results are wanted.'''

    __slots__ = ('fields',)

    def __init__(self, *fields):
        if len(fields) == 1 and not isinstance(fields[0], str):
            fields = fields[0]
        self.fields = _normalize_fields(fields)

    def close(self, reports):
        return SubscriptionResult(reports)

    result = close

    def __repr__(self):
        return 'Subscription(%r)' % (self.fields,)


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


_FIELD_KWARGS = ('fields', 'subscriptions', 'subscribe', 'keys',
                 'watched_keys', 'watched', 'field', 'paths',
                 'field_names', 'declared_fields', 'object_fields',
                 'tracked_fields', 'close_fields', 'subscription_fields',
                 'required', 'required_fields', 'required_keys',
                 'select', 'selection', 'include', 'include_fields')


def _normalize_fields(fields):
    if fields is None:
        return None
    if isinstance(fields, Subscription):
        fields = fields.fields
    if isinstance(fields, Mapping):
        fields = fields.keys()
    if isinstance(fields, str):
        fields = (fields,)
    else:
        fields = tuple(fields)
    return tuple(dict.fromkeys(fields))


def _pop_fields(config, fields=None):
    if fields is not None:
        for key in _FIELD_KWARGS:
            config.pop(key, None)
    else:
        for key in _FIELD_KWARGS:
            if key in config:
                value = config.pop(key)
                if value is not None:
                    fields = value
                    break
    return _normalize_fields(fields)


def _resolve_map_type_fields(map_type, fields):
    if fields is None and map_type is not None and not callable(map_type):
        fields = map_type
        map_type = None
    return map_type, _normalize_fields(fields)


def _field_path(prefix, field):
    if prefix and (field == prefix or field.startswith(prefix + '.')):
        return field
    if prefix:
        return prefix + '.' + field
    return field


class _SubscriptionTracker:
    '''Tracks one subscribed path while a single object is parsed.'''

    def __init__(self, name, path, map_type=None):
        self.name = name
        self.path = path
        self.map_type = map_type
        self.count = 0
        self.last_value = None
        self._builder = None
        self._depth = 0

    def _record(self, value):
        self.count += 1
        self.last_value = value

    def feed(self, path, event, value):
        if self._builder is not None:
            self._builder.event(event, value)
            if event in ('start_map', 'start_array'):
                self._depth += 1
            elif event in ('end_map', 'end_array'):
                self._depth -= 1
                if self._depth == 0:
                    self._record(self._builder.value)
                    self._builder = None
            return

        if path != self.path:
            return
        if event in ('start_map', 'start_array'):
            self._builder = ObjectBuilder(map_type=self.map_type)
            self._builder.event(event, value)
            self._depth = 1
        elif event in ('end_map', 'end_array', 'map_key'):
            return
        else:
            self._record(value)

    def report(self):
        return FieldReport(self.name, self.count, self.last_value)


@utils.coroutine
def kvitems_fields_basecoro(target, prefix, fields, map_type=None):
    '''
    Coroutine emitting one :class:`SubscriptionResult` per object under
    ``prefix``. Only the requested field paths are tracked; nested values
    under unrelated keys are never counted for a direct field.
    '''
    fields = _normalize_fields(fields) or ()
    while True:
        path, event, value = (yield)
        if path != prefix or event != 'start_map':
            continue

        trackers = [
            _SubscriptionTracker(field, _field_path(prefix, field), map_type)
            for field in fields
        ]
        depth = 1
        while depth:
            path, event, value = (yield)
            if depth == 1 and path == prefix and event == 'end_map':
                target.send(SubscriptionResult([tracker.report() for tracker in trackers]))
                break
            for tracker in trackers:
                tracker.feed(path, event, value)
            if event in ('start_map', 'start_array'):
                depth += 1
            elif event in ('end_map', 'end_array'):
                depth -= 1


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


def _kvitems_events_pipeline(backend, prefix, map_type, fields=None):
    if fields is None:
        return (
            (backend['kvitems_basecoro'], (prefix,), {'map_type': map_type}),
        )
    return (
        (kvitems_fields_basecoro, (prefix,), {
            'fields': fields,
            'map_type': map_type,
        }),
    )


def _kvitems_pipeline(backend, prefix, map_type, config, fields=None):
    return _kvitems_events_pipeline(backend, prefix, map_type, fields) + (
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
    def kvitems_coro(target, prefix, map_type=None, fields=None, **config):
        fields = _pop_fields(config, fields)
        map_type, fields = _resolve_map_type_fields(map_type, fields)
        return utils.chain(
            target,
            *_kvitems_pipeline(backend, prefix, map_type, config, fields)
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
    def kvitems_gen(file_obj, prefix, map_type=None, buf_size=64*1024, fields=None, **config):
        fields = _pop_fields(config, fields)
        map_type, fields = _resolve_map_type_fields(map_type, fields)
        return utils.coros2gen(
            file_source(file_obj, buf_size=buf_size),
            *_kvitems_pipeline(backend, prefix, map_type, config, fields)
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
    def kvitems(source, prefix, map_type=None, buf_size=64*1024, fields=None, **config):
        fields = _pop_fields(config, fields)
        map_type, fields = _resolve_map_type_fields(map_type, fields)
        source = _get_source(source)
        extra = {'fields': fields} if fields is not None else {}
        if is_async_file(source):
            return backend['kvitems_async'](
                source, prefix, map_type=map_type, buf_size=buf_size,
                **extra, **config
            )
        elif is_file(source):
            return backend['kvitems_gen'](
                source, prefix, map_type=map_type, buf_size=buf_size,
                **extra, **config
            )
        elif is_iterable(source):
            return utils.coros2gen(source,
                *_kvitems_events_pipeline(backend, prefix, map_type, fields)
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


def kvitems(events, prefix, map_type=None, fields=None):
    """Like ijson.kvitems, but takes events generated via ijson.parse instead of
    a file"""
    warnings.warn(_common_functions_warn, DeprecationWarning)
    return utils.coros2gen(events,
        *_kvitems_events_pipeline(
            {'kvitems_basecoro': kvitems_basecoro},
            prefix, map_type, _normalize_fields(fields))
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

    def kvitems_fields(source, prefix, fields=None, map_type=None, **kwargs):
        return backend['kvitems'](
            source, prefix, map_type=map_type, fields=fields, **kwargs)

    def kvitems_fields_gen(file_obj, prefix, fields=None, map_type=None,
                           buf_size=64*1024, **kwargs):
        return backend['kvitems_gen'](
            file_obj, prefix, map_type=map_type, fields=fields,
            buf_size=buf_size, **kwargs)

    def kvitems_fields_coro(target, prefix, fields=None, map_type=None, **kwargs):
        return backend['kvitems_coro'](
            target, prefix, map_type=map_type, fields=fields, **kwargs)

    def kvitems_fields_async(file_obj, prefix, fields=None, map_type=None,
                             buf_size=64*1024, **kwargs):
        return backend['kvitems_async'](
            file_obj, prefix, map_type=map_type, fields=fields,
            buf_size=buf_size, **kwargs)

    backend.setdefault('kvitems_fields', kvitems_fields)
    backend.setdefault('kvitems_fields_gen', kvitems_fields_gen)
    backend.setdefault('kvitems_fields_coro', kvitems_fields_coro)
    backend.setdefault('kvitems_fields_async', kvitems_fields_async)
