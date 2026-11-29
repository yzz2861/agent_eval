'''
Iterative JSON parser.

Main API:

- ``ijson.parse``: iterator returning parsing events with the object tree context,
  see ``ijson.common.parse`` for docs.

- ``ijson.items``: iterator returning Python objects found under a specified prefix,
  see ``ijson.common.items`` for docs.

Top-level ``ijson`` module exposes method from the pure Python backend. There's
also two other backends using the C library yajl in ``ijson.backends`` that have
the same API and are faster under CPython.
'''
from ijson.adapters import from_iter
from ijson.common import JSONError, IncompleteJSONError, ObjectBuilder
from ijson.paths import (
    ArrayIndex,
    Index,
    Key,
    MapKey,
    Member,
    MemberWildcard,
    MEMBER,
    Path,
    PathIndex,
    PathKey,
    PathMember,
    PathSegment,
    PathError,
    Wildcard,
    WILDCARD,
    coerce_path,
    display_prefix,
    index,
    key,
    matches,
    member,
    path,
    wildcard,
)

from ijson.utils import coroutine, sendable_list
from .version import __version__


ALL_BACKENDS = ('yajl2_c', 'yajl2_cffi', 'yajl2', 'yajl', 'python')
"""
All supported backends, in descending order or speed. Not all might be available at
runtime.
"""

def get_backend(backend):
    """Import the backend named ``backend``"""
    import importlib
    return importlib.import_module('ijson.backends.' + backend)

def _default_backend():
    import os
    if 'IJSON_BACKEND' in os.environ:
        return get_backend(os.environ['IJSON_BACKEND'])
    for backend in ALL_BACKENDS:
        try:
            return get_backend(backend)
        except ImportError:
            continue
    raise ImportError('no backends available')
backend = _default_backend()
del _default_backend

basic_parse = backend.basic_parse
basic_parse_coro = backend.basic_parse_coro
parse = backend.parse
parse_coro = backend.parse_coro
items = backend.items
items_coro = backend.items_coro
kvitems = backend.kvitems
kvitems_coro = backend.kvitems_coro
structured_parse = backend.structured_parse
structured_parse_coro = backend.structured_parse_coro
structured_parse_gen = backend.structured_parse_gen
located_parse = backend.located_parse
located_parse_coro = backend.located_parse_coro
located_parse_gen = backend.located_parse_gen
items_safe = backend.items_safe
items_safe_coro = backend.items_safe_coro
items_safe_gen = backend.items_safe_gen
kvitems_safe = backend.kvitems_safe
kvitems_safe_coro = backend.kvitems_safe_coro
kvitems_safe_gen = backend.kvitems_safe_gen
basic_parse_async = backend.basic_parse_async
parse_async = backend.parse_async
items_async = backend.items_async
kvitems_async = backend.kvitems_async
structured_parse_async = backend.structured_parse_async
located_parse_async = backend.located_parse_async
items_safe_async = backend.items_safe_async
kvitems_safe_async = backend.kvitems_safe_async

# Descriptive aliases; ``parse_structured`` reads naturally next to ``parse``.
parse_structured = structured_parse
parse_structured_coro = structured_parse_coro
parse_structured_gen = structured_parse_gen
parse_structured_async = structured_parse_async
parse_paths = structured_parse
parse_paths_coro = structured_parse_coro
parse_paths_gen = structured_parse_gen
parse_paths_async = structured_parse_async
parse_with_paths = structured_parse
parse_with_paths_coro = structured_parse_coro
parse_with_paths_gen = structured_parse_gen
parse_with_paths_async = structured_parse_async
parse_located = located_parse
parse_located_coro = located_parse_coro
parse_located_gen = located_parse_gen
parse_located_async = located_parse_async
parse_with_locations = located_parse
parse_with_locations_coro = located_parse_coro
parse_with_locations_gen = located_parse_gen
parse_with_locations_async = located_parse_async
safe_items = items_safe
safe_items_coro = items_safe_coro
safe_items_gen = items_safe_gen
safe_items_async = items_safe_async
safe_kvitems = kvitems_safe
safe_kvitems_coro = kvitems_safe_coro
safe_kvitems_gen = kvitems_safe_gen
safe_kvitems_async = kvitems_safe_async
items_structured = items_safe
items_structured_coro = items_safe_coro
items_structured_gen = items_safe_gen
items_structured_async = items_safe_async
kvitems_structured = kvitems_safe
kvitems_structured_coro = kvitems_safe_coro
kvitems_structured_gen = kvitems_safe_gen
kvitems_structured_async = kvitems_safe_async
backend_name = backend.backend_name
backend = backend.backend
