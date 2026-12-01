"""
Explicit composite indexes for :class:`~tinydb.table.Table`.

This module implements a small, dependency-free composite index that can
accelerate queries of the form::

    where('aircraft') == 'A320' & where('reported_at') >= 1700000000

The index key is an ordered tuple of field paths. All but the last field
form the *equality prefix* (looked up with ``==``); the last field is the
single *range field* (used with ``<``, ``<=``, ``>``, ``>=`` and point
``==``). This mirrors the access pattern of a traditional composite
database index: equality constraints narrow the prefix, then one ordered
field is scanned as a range.

The index never replaces the query evaluator for correctness: the
:class:`~tinydb.queries.QueryInstance` is still evaluated against every
candidate document. The optimizer only selects an index when the query's
structured hash can be proven to consist solely of predicates that the
index can serve; anything else (user-defined ``test`` functions, regular
expressions, ``OR``/``NOT``, unsupported fields, ...) falls back to a
full table scan.

The index is maintained incrementally by
:meth:`tinydb.table.Table._update_table`, so inserts (including
``insert_multiple``), updates (including callable mutators and
``update_multiple``) and deletes keep it consistent.
"""

from bisect import bisect_left, bisect_right
from collections.abc import Mapping, Sequence
from typing import Any, NamedTuple, Optional, Union

from .utils import freeze

__all__ = (
    'MISSING',
    'UNCONSTRAINED',
    'CompositeIndex',
    'Index',
    'create_index',
    'IndexPlan',
    'IndexOptimizer',
    'normalize_field_paths',
    'parse_index_spec',
    'extract_conjuncts',
    'plan_query',
    'optimize_query',
)

#: Sentinel used for index components whose field is absent (or whose path
#: cannot be resolved) in a document.
MISSING = object()

#: Sentinel for an unconstrained equality-prefix position in a plan.
UNCONSTRAINED = object()


class _MissingKey:
    """Hashable bucket key representing a missing equality-prefix field."""

    __slots__ = ()

    def __hash__(self) -> int:
        return hash('__tinydb_missing_index_field__')

    def __eq__(self, other: object) -> bool:
        return isinstance(other, _MissingKey)

    def __repr__(self) -> str:
        return '<MISSING>'


_MISSING_KEY = _MissingKey()


class _UnhashableKey:
    """Hashable stand-in for a canonicalized value that cannot be hashed.

    Most field values are JSON types and become hashable through
    :func:`~tinydb.utils.freeze`. This wrapper keeps the index usable for
    exotic in-memory values as well; the original query is still
    re-evaluated on candidates so correctness does not depend on the
    wrapper's equality semantics.
    """

    __slots__ = ('type_name', 'repr_value')

    def __init__(self, value: Any):
        self.type_name = type(value).__module__ + '.' + type(value).__name__
        try:
            self.repr_value = repr(value)
        except Exception:  # pragma: no cover - defensive for hostile objects
            self.repr_value = '<unrepresentable value>'

    def __hash__(self) -> int:
        return hash((self.type_name, self.repr_value))

    def __eq__(self, other: object) -> bool:
        return (
            isinstance(other, _UnhashableKey)
            and self.type_name == other.type_name
            and self.repr_value == other.repr_value
        )


def canonical_component(value: Any) -> Any:
    """Return a hashable, structurally canonical index component.

    Both document values and query bounds pass through this function so
    that containers (lists/dicts/sets) are represented consistently.
    """
    frozen = freeze(value)
    try:
        hash(frozen)
    except TypeError:
        return _UnhashableKey(frozen)
    return frozen


def _safe_repr(value: Any) -> str:
    try:
        return repr(value)
    except Exception:  # pragma: no cover - defensive
        return '<unrepresentable value>'


class SortKey:
    """A totally-ordered key for the range field.

    Python 3 refuses to order values of unrelated types (e.g. ``int`` vs
    ``str``). Index maintenance and range lookup must never raise while
    building the index over mixed-type documents, so values are grouped by
    a stable type rank and ordered naturally within each group.

    The rank order is: ``None``, ``bool``, numbers (``int``/``float``),
    ``str``, ``bytes``, then any other type by type name and ``repr``.
    """

    __slots__ = ('rank', 'value')

    def __init__(self, value: Any):
        if value is None:
            self.rank = 0
            self.value: Any = None
        elif value is MISSING:
            # Unresolvable/missing range field: ordered before every real
            # value so a range slice without bounds still covers the doc.
            self.rank = -1
            self.value = MISSING
        elif isinstance(value, bool):
            # ``bool`` must be checked before ``int`` (``bool`` is a subclass)
            self.rank = 1
            self.value = bool(value)
        elif isinstance(value, (int, float)):
            self.rank = 2
            self.value = value
        elif isinstance(value, str):
            self.rank = 3
            self.value = value
        elif isinstance(value, bytes):
            self.rank = 4
            self.value = value
        else:
            self.rank = 5
            self.value = value

    def _compare(self, other: 'SortKey') -> int:
        if self.rank != other.rank:
            return -1 if self.rank < other.rank else 1
        try:
            if self.value < other.value:
                return -1
            if self.value > other.value:
                return 1
            return 0
        except TypeError:
            left = (
                type(self.value).__module__ + '.' + type(self.value).__name__,
                _safe_repr(self.value),
            )
            right = (
                type(other.value).__module__ + '.' + type(other.value).__name__,
                _safe_repr(other.value),
            )
            if left < right:
                return -1
            if left > right:
                return 1
            return 0

    def _ordering(self) -> tuple[int, Any]:
        return self.rank, _safe_repr(self.value)

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, SortKey):
            return NotImplemented
        return self._compare(other) < 0

    def __le__(self, other: object) -> bool:
        if not isinstance(other, SortKey):
            return NotImplemented
        return self._compare(other) <= 0

    def __gt__(self, other: object) -> bool:
        if not isinstance(other, SortKey):
            return NotImplemented
        return self._compare(other) > 0

    def __ge__(self, other: object) -> bool:
        if not isinstance(other, SortKey):
            return NotImplemented
        return self._compare(other) >= 0

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, SortKey):
            return NotImplemented
        return self._compare(other) == 0

    def __hash__(self) -> int:
        return hash(self._ordering())

    def __repr__(self) -> str:
        return f'SortKey(rank={self.rank}, value={self.value!r})'


#: A field path is either a plain field name or a tuple of nested names.
FieldPath = tuple[str, ...]
FieldSpec = Union[str, Sequence[Union[str, Sequence[str]]], Mapping[str, Any]]


def normalize_field_path(field: Union[str, Sequence[str]]) -> FieldPath:
    """Normalize a field name/path to a tuple of string path parts."""
    if isinstance(field, str):
        if not field:
            raise ValueError('Index field names must not be empty')
        return (field,)
    if isinstance(field, Sequence) and not isinstance(field, (bytes, bytearray)):
        parts = tuple(field)
        if not parts or not all(isinstance(part, str) and part for part in parts):
            raise ValueError(
                'Index field paths must be non-empty sequences of strings'
            )
        return parts
    raise TypeError(
        'Index fields must be field names (str) or sequences of str paths'
    )


def normalize_field_paths(fields: Union[str, Sequence[Any]]) -> tuple[FieldPath, ...]:
    """Normalize an ordered list of index fields."""
    if isinstance(fields, str):
        return (normalize_field_path(fields),)
    if isinstance(fields, Sequence) and not isinstance(fields, (bytes, bytearray)):
        paths = tuple(normalize_field_path(field) for field in fields)
        if not paths:
            raise ValueError('A composite index needs at least one field')
        return paths
    raise TypeError('Index fields must be a str or a sequence of field specs')


def resolve_path(doc: Mapping[str, Any], path: FieldPath) -> tuple[bool, Any]:
    """Resolve a string path in a document.

    Mirrors the path resolution in
    :meth:`tinydb.queries.Query._generate_test`: a ``KeyError`` or
    ``TypeError`` while traversing means the path does not resolve and the
    query evaluates to ``False``.

    :returns: ``(found, value)`` where ``found`` is ``False`` for missing
              or unresolvable paths.
    """
    value: Any = doc
    try:
        for part in path:
            value = value[part]
    except (KeyError, TypeError, IndexError):
        return False, MISSING
    return True, value


def parse_index_spec(
    args: tuple[Any, ...],
    name: Optional[str] = None,
    fields: Union[str, Sequence[Any], None] = None,
    range_field: Optional[str] = None,
) -> tuple[tuple[FieldPath, ...], Optional[str]]:
    """Parse the flexible argument styles accepted by ``Table.create_index``.

    Supported styles include::

        create_index(['aircraft', 'reported_at'])
        create_index('aircraft', 'reported_at')
        create_index('faults_by_model_time', ['aircraft', 'reported_at'])
        create_index(name='idx', fields=['aircraft', 'reported_at'])
        create_index(['aircraft'], range_field='reported_at')
        create_index({'name': 'idx', 'fields': ['aircraft', 'time']})

    The last field of the resulting ordered path tuple is the range field;
    all preceding fields are the equality prefix.
    """
    mapping_spec: Optional[Mapping[str, Any]] = None
    positional_strings: list[str] = []
    positional_fields: Optional[Sequence[Any]] = None

    for arg in args:
        if isinstance(arg, Mapping):
            mapping_spec = arg
        elif isinstance(arg, str):
            positional_strings.append(arg)
        elif isinstance(arg, Sequence) and not isinstance(arg, (bytes, bytearray)):
            positional_fields = arg
        else:
            raise TypeError(
                'create_index() arguments must be field names, a sequence '
                'of fields, or a specification mapping'
            )

    if mapping_spec is not None:
        name = name or mapping_spec.get('name') or mapping_spec.get('index_name')
        spec_fields = (
            fields
            or mapping_spec.get('fields')
            or mapping_spec.get('columns')
            or mapping_spec.get('keys')
        )
        if range_field is None:
            range_field = mapping_spec.get('range_field')
    else:
        spec_fields = fields

    if spec_fields is not None:
        paths = list(normalize_field_paths(spec_fields))
    elif positional_fields is not None:
        paths = list(normalize_field_paths(positional_fields))
    elif positional_strings:
        # All positional strings are field names when there is no separate
        # fields sequence; a lone string together with ``fields=`` or an
        # explicit ``name=`` is handled by the name logic below.
        paths = [normalize_field_path(part) for part in positional_strings]
    else:
        paths = []

    if range_field is not None:
        range_path = normalize_field_path(range_field)
        if not paths:
            paths = [range_path]
        elif paths[-1] != range_path:
            paths.append(range_path)

    if not paths:
        raise ValueError(
            'create_index() requires at least one field, e.g. '
            "create_index(['aircraft', 'reported_at'])"
        )

    if name is None and positional_fields is not None and len(positional_strings) == 1:
        # create_index('my_index', ['field', ...])
        name = positional_strings[0]
    elif name is None and fields is not None and len(positional_strings) == 1:
        # create_index('my_index', fields=['field', ...])
        name = positional_strings[0]

    if name is not None and not isinstance(name, str):
        raise TypeError('Index name must be a string')

    return tuple(paths), name


class _RangeBucket:
    """Sorted range-field entries for one equality-prefix key."""

    __slots__ = ('keys', 'ids', 'doc_keys')

    def __init__(self) -> None:
        # Parallel sorted lists: ``keys[i]`` is the SortKey of ``ids[i]``.
        self.keys: list[SortKey] = []
        self.ids: list[Any] = []
        # Current SortKey per doc id, used for removal.
        self.doc_keys: dict[Any, SortKey] = {}

    def add(self, doc_id: Any, key: SortKey) -> None:
        position = bisect_left(self.keys, key)
        self.keys.insert(position, key)
        self.ids.insert(position, doc_id)
        self.doc_keys[doc_id] = key

    def remove(self, doc_id: Any) -> None:
        key = self.doc_keys.pop(doc_id, None)
        if key is None:
            return
        left = bisect_left(self.keys, key)
        right = bisect_right(self.keys, key)
        for index in range(left, right):
            if self.ids[index] == doc_id:
                del self.keys[index]
                del self.ids[index]
                return
        # The entry should always be found; keep the structures consistent
        # even if a custom doc-id class compares oddly.
        self.doc_keys.pop(doc_id, None)

    def range_slice(self, bounds: Sequence[tuple[str, SortKey]]) -> tuple[int, int]:
        """Return the half-open ``[lo, hi)`` slice matching all bounds."""
        lo = 0
        hi = len(self.keys)
        for op, bound in bounds:
            if op == '>':
                lo = max(lo, bisect_right(self.keys, bound))
            elif op == '>=':
                lo = max(lo, bisect_left(self.keys, bound))
            elif op == '<':
                hi = min(hi, bisect_left(self.keys, bound))
            elif op == '<=':
                hi = min(hi, bisect_right(self.keys, bound))
            elif op == '==':
                lo = max(lo, bisect_left(self.keys, bound))
                hi = min(hi, bisect_right(self.keys, bound))
        return lo, hi

    def ids_in_slice(self, lo: int, hi: int) -> list[Any]:
        return self.ids[lo:hi]


class IndexPlan(NamedTuple):
    """A proven-usable index access plan for a query."""

    index: 'CompositeIndex'
    #: Canonical equality component per equality-prefix position; the
    #: :data:`UNCONSTRAINED` sentinel marks positions without an equality.
    prefix_keys: tuple[Any, ...]
    #: ``(operator, SortKey)`` bounds on the range field.
    range_bounds: tuple[tuple[str, SortKey], ...]
    #: The original parsed predicates (for diagnostics).
    predicates: tuple[tuple[str, FieldPath, Any], ...]
    #: Optimizer score; higher means a more constrained index.
    score: int


#: Comparison operators that can be served by an index key.
COMPARISON_OPS = frozenset(('==', '!=', '<', '<=', '>', '>='))
#: Operators usable on the ordered range field.
RANGE_OPS = frozenset(('==', '<', '<=', '>', '>='))


def extract_conjuncts(
    hashval: Any,
) -> Optional[list[tuple[str, FieldPath, Any]]]:
    """Flatten a ``QueryInstance._hash`` tree into AND conjunct leaves.

    Returns a list of ``(operator, path, rhs)`` leaf triples when the hash
    describes a pure conjunction of comparison leaves on string paths, or
    ``None`` when the query contains any structure the optimizer cannot
    prove equivalent (``OR``, ``NOT``, regex, user tests, ...).
    """
    leaves: list[tuple[str, FieldPath, Any]] = []

    def walk(node: Any) -> bool:
        if not isinstance(node, tuple) or not node:
            return False
        tag = node[0]
        if tag == 'and':
            children = node[1] if len(node) > 1 else None
            if not isinstance(children, frozenset):
                return False
            for child in children:
                if not walk(child):
                    return False
            return True
        if tag in COMPARISON_OPS:
            if len(node) != 3:
                return False
            op, path, rhs = node
            if not isinstance(path, tuple) or not path:
                return False
            if not all(isinstance(part, str) for part in path):
                return False
            leaves.append((op, path, rhs))
            return True
        return False

    if not walk(hashval):
        return None
    return leaves


def _match_index(
    index: 'CompositeIndex',
    predicates: Sequence[tuple[str, FieldPath, Any]],
) -> Optional[IndexPlan]:
    prefix_position = {path: i for i, path in enumerate(index.prefix_paths)}
    prefix_constraints: dict[int, Any] = {}
    range_bounds: list[tuple[str, SortKey]] = []
    consumed = 0

    for op, path, rhs in predicates:
        if path == index.range_path:
            if op not in RANGE_OPS:
                # ``!=`` on the range field is a complement, not a single
                # contiguous range.
                return None
            range_bounds.append((op, SortKey(rhs)))
            consumed += 1
        elif path in prefix_position:
            if op != '==':
                # Only equality constraints are supported on prefix fields.
                return None
            position = prefix_position[path]
            component = canonical_component(rhs)
            if position not in prefix_constraints:
                prefix_constraints[position] = component
            # Repeated equality on the same path (e.g. contradictory or
            # redundant) is left for the original QueryInstance to decide.
            consumed += 1
        else:
            # A predicate on a field this index does not cover means the
            # index key is not provably equivalent to the whole query.
            return None

    if consumed == 0:
        return None

    prefix_keys = tuple(
        prefix_constraints.get(position, UNCONSTRAINED)
        for position in range(len(index.prefix_paths))
    )
    constrained_prefix = sum(key is not UNCONSTRAINED for key in prefix_keys)
    score = (
        constrained_prefix * 2
        + (1 if range_bounds else 0)
        + min(consumed, 8)
    )
    return IndexPlan(
        index=index,
        prefix_keys=prefix_keys,
        range_bounds=tuple(range_bounds),
        predicates=tuple(predicates),
        score=score,
    )


def plan_query(
    cond: Any,
    indexes: Sequence['CompositeIndex'],
) -> Optional[IndexPlan]:
    """Choose the best index plan for ``cond``.

    The query must expose the structured ``_hash`` tuple produced by
    :class:`~tinydb.queries.QueryInstance` and be a pure conjunction of
    comparison predicates fully covered by one of the indexes. Any
    user-defined or otherwise unprovable condition yields ``None`` so the
    caller falls back to a normal scan.
    """
    hashval = getattr(cond, '_hash', None)
    if hashval is None or not isinstance(hashval, tuple):
        return None

    predicates = extract_conjuncts(hashval)
    if not predicates:
        return None

    best: Optional[IndexPlan] = None
    for index in indexes:
        plan = _match_index(index, predicates)
        if plan is not None and (best is None or plan.score > best.score):
            best = plan
    return best


#: Alias used by callers that prefer an optimizer-style name.
optimize_query = plan_query


class IndexOptimizer:
    """Hold a table's indexes and produce :class:`IndexPlan` objects."""

    def __init__(self, indexes: Optional[Sequence['CompositeIndex']] = None):
        self.indexes: list[CompositeIndex] = list(indexes or ())

    def add_index(self, index: 'CompositeIndex') -> None:
        self.indexes.append(index)

    def plan(self, cond: Any) -> Optional[IndexPlan]:
        return plan_query(cond, self.indexes)


class CompositeIndex:
    """An explicit composite index over an ordered list of field paths.

    The last field path is the range field; the preceding paths are the
    equality prefix. The index maintains sorted per-prefix buckets and
    incremental bookkeeping so it stays correct across all table writes.
    """

    def __init__(
        self,
        name: str,
        fields: Union[str, Sequence[Union[str, Sequence[str]]]],
    ):
        self.name = name
        self.paths: tuple[FieldPath, ...] = normalize_field_paths(fields)
        if len(self.paths) < 1:
            raise ValueError('A composite index needs at least one field')
        self.prefix_paths: tuple[FieldPath, ...] = self.paths[:-1]
        self.range_path: FieldPath = self.paths[-1]

        #: Prefix canonical key -> sorted range bucket.
        self._buckets: dict[tuple[Any, ...], _RangeBucket] = {}
        #: Document id -> ``(prefix_key, SortKey)`` location.
        self._doc_loc: dict[Any, tuple[tuple[Any, ...], SortKey]] = {}

        self.stats: dict[str, int] = {
            'queries': 0,
            'lookups': 0,
            'entries_visited': 0,
            # Common aliases for the visited/accessed record counter.
            'visited': 0,
            'accessed': 0,
            'scanned': 0,
            'candidates': 0,
            'examined': 0,
            'matched': 0,
        }
        self.last_lookup: dict[str, int] = {
            'entries_visited': 0,
            'candidates': 0,
            'matched': 0,
            'visited': 0,
            'accessed': 0,
        }

    # -- inspection ---------------------------------------------------------

    @property
    def fields(self) -> tuple[FieldPath, ...]:
        """The normalized indexed field paths in key order."""
        return self.paths

    @property
    def field_names(self) -> tuple[str, ...]:
        """Best-effort flat field names (single-string paths only)."""
        return tuple(path[0] if len(path) == 1 else '.'.join(path)
                     for path in self.paths)

    @property
    def query_count(self) -> int:
        return self.stats['queries']

    @property
    def entries_visited(self) -> int:
        return self.stats['entries_visited']

    #: Cumulative number of index entries visited by lookups.
    visited_count: property = property(entries_visited.fget)
    #: Alias for :attr:`entries_visited`, describing records/entries accessed.
    access_count: property = property(entries_visited.fget)
    #: Alias for :attr:`entries_visited` (cumulative records accessed).
    accessed: property = property(entries_visited.fget)
    #: Alias for :attr:`entries_visited` (cumulative records accessed).
    visited: property = property(entries_visited.fget)

    @property
    def candidate_count(self) -> int:
        return self.stats['candidates']

    @property
    def matched_count(self) -> int:
        return self.stats['matched']

    @property
    def last_visited(self) -> int:
        return self.last_lookup['entries_visited']

    @property
    def last_candidates(self) -> int:
        return self.last_lookup['candidates']

    @property
    def last_accessed(self) -> int:
        """Index entries visited by the most recent lookup."""
        return self.last_lookup['entries_visited']

    def describe(self) -> dict[str, Any]:
        """Return a JSON-friendly description of the index and its stats."""
        return {
            'name': self.name,
            'fields': ['.'.join(path) for path in self.paths],
            'prefix_fields': ['.'.join(path) for path in self.prefix_paths],
            'range_field': '.'.join(self.range_path),
            'documents': len(self._doc_loc),
            'prefix_buckets': len(self._buckets),
            'stats': dict(self.stats),
            'last_lookup': dict(self.last_lookup),
        }

    def __len__(self) -> int:
        return len(self._doc_loc)

    def __repr__(self) -> str:
        return '<CompositeIndex name={!r} fields={}>'.format(
            self.name, ['.'.join(path) for path in self.paths]
        )

    # -- key extraction ----------------------------------------------------

    def _location(
        self, doc: Mapping[str, Any]
    ) -> tuple[tuple[Any, ...], SortKey]:
        prefix_components: list[Any] = []
        for path in self.prefix_paths:
            found, value = resolve_path(doc, path)
            if found:
                prefix_components.append(canonical_component(value))
            else:
                prefix_components.append(_MISSING_KEY)
        prefix_key = tuple(prefix_components)
        found, value = resolve_path(doc, self.range_path)
        range_key = SortKey(value if found else MISSING)
        return prefix_key, range_key

    def _bucket(self, prefix_key: tuple[Any, ...]) -> _RangeBucket:
        bucket = self._buckets.get(prefix_key)
        if bucket is None:
            bucket = _RangeBucket()
            self._buckets[prefix_key] = bucket
        return bucket

    # -- maintenance -------------------------------------------------------

    def clear(self) -> None:
        """Remove all entries while keeping the index definition."""
        self._buckets.clear()
        self._doc_loc.clear()

    def build(self, table: Mapping[Any, Mapping[str, Any]]) -> 'CompositeIndex':
        """(Re)build the index from a ``doc_id -> document`` table mapping."""
        self.clear()
        for doc_id, doc in table.items():
            self.add(doc_id, doc)
        return self

    def rebuild(self, table: Mapping[Any, Mapping[str, Any]]) -> 'CompositeIndex':
        """Rebuild all entries from the given table mapping."""
        return self.build(table)

    def add(self, doc_id: Any, doc: Mapping[str, Any]) -> None:
        """Add or replace the index entry for one document."""
        old = self._doc_loc.get(doc_id)
        if old is not None:
            self._remove_location(doc_id, old)
        location = self._location(doc)
        self._doc_loc[doc_id] = location
        prefix_key, range_key = location
        self._bucket(prefix_key).add(doc_id, range_key)

    def remove(self, doc_id: Any) -> None:
        """Remove the index entry for one document."""
        old = self._doc_loc.pop(doc_id, None)
        if old is not None:
            self._remove_location(doc_id, old)

    def _remove_location(
        self,
        doc_id: Any,
        location: tuple[tuple[Any, ...], SortKey],
    ) -> None:
        prefix_key, range_key = location
        bucket = self._buckets.get(prefix_key)
        if bucket is not None:
            bucket.remove(doc_id)
            if not bucket.ids and doc_id not in bucket.doc_keys:
                self._buckets.pop(prefix_key, None)

    def snapshot_locations(self) -> dict[Any, tuple[tuple[Any, ...], SortKey]]:
        """Copy of the current per-document locations (pre-write snapshot)."""
        return dict(self._doc_loc)

    def reconcile(
        self,
        table: Mapping[Any, Mapping[str, Any]],
        old_locations: Mapping[Any, tuple[tuple[Any, ...], SortKey]],
    ) -> None:
        """Incrementally align the index with ``table`` after a write.

        Documents present in neither the snapshot nor the new table are
        ignored; inserted, removed and key-changed documents are moved.
        """
        for doc_id in set(old_locations) | set(table.keys()):
            old_location = old_locations.get(doc_id)
            if doc_id in table:
                new_location = self._location(table[doc_id])
            else:
                new_location = None

            if old_location == new_location:
                continue

            if old_location is not None:
                self._remove_location(doc_id, old_location)
                self._doc_loc.pop(doc_id, None)
            if new_location is not None:
                self._doc_loc[doc_id] = new_location
                prefix_key, range_key = new_location
                self._bucket(prefix_key).add(doc_id, range_key)

    # -- lookup ------------------------------------------------------------

    def lookup(self, plan: IndexPlan) -> tuple[list[Any], int]:
        """Return ``(candidate_doc_ids, entries_visited)`` for a plan."""
        self.stats['queries'] += 1
        self.stats['lookups'] += 1

        constrained = [
            (position, key)
            for position, key in enumerate(plan.prefix_keys)
            if key is not UNCONSTRAINED
        ]
        if len(constrained) == len(plan.prefix_keys):
            bucket = self._buckets.get(tuple(plan.prefix_keys))
            buckets = [bucket] if bucket is not None else []
        else:
            buckets = [
                bucket
                for prefix_key, bucket in self._buckets.items()
                if all(prefix_key[position] == key for position, key in constrained)
            ]

        candidate_ids: list[Any] = []
        entries_visited = 0
        for bucket in buckets:
            lo, hi = bucket.range_slice(plan.range_bounds)
            entries_visited += hi - lo
            candidate_ids.extend(bucket.ids_in_slice(lo, hi))

        self.stats['entries_visited'] += entries_visited
        self.stats['visited'] += entries_visited
        self.stats['accessed'] += entries_visited
        self.stats['scanned'] += entries_visited
        self.stats['candidates'] += len(candidate_ids)
        self.stats['examined'] += len(candidate_ids)
        self.last_lookup['entries_visited'] = entries_visited
        self.last_lookup['candidates'] = len(candidate_ids)
        self.last_lookup['visited'] = entries_visited
        self.last_lookup['accessed'] = entries_visited
        return candidate_ids, entries_visited

    def record_matches(self, matched: int) -> None:
        """Record how many candidates survived the original query check."""
        self.stats['matched'] += matched
        self.last_lookup['matched'] = matched

    # -- direct query helper ----------------------------------------------

    def query_ids(self, cond: Any) -> tuple[list[Any], int]:
        """Plan ``cond`` against this index and return candidate ids.

        Raises ``ValueError`` if the query cannot be proven equivalent to
        an index access path; callers should fall back to a scan in that
        case (see :func:`plan_query`).
        """
        plan = plan_query(cond, [self])
        if plan is None or plan.index is not self:
            raise ValueError('Query is not supported by this index')
        return self.lookup(plan)


#: Short alias for callers that prefer the name ``Index``.
Index = CompositeIndex


def create_index(table: Any, *args: Any, **kwargs: Any) -> CompositeIndex:
    """Functional shortcut for :meth:`tinydb.table.Table.create_index`.

    Accepts the same argument styles as the table method, e.g.::

        create_index(table, ['aircraft', 'reported_at'], name='model_time')
    """
    return table.create_index(*args, **kwargs)
