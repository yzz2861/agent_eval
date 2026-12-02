from __future__ import annotations

import collections.abc as cabc
import typing as t
from copy import deepcopy

from .. import exceptions
from .._internal import _missing
from .mixins import _ImmutableDictMixin
from .mixins import _ImmutableListMixin
from .mixins import ImmutableMultiDictMixin

K = t.TypeVar("K")
V = t.TypeVar("V")
T = t.TypeVar("T")


_MERGE_REPLACE_NAMES = frozenset(
    {"replace", "replace_all", "overwrite", "override", "set", "last", "last_wins"}
)
_MERGE_APPEND_NAMES = frozenset(
    {
        "append",
        "add",
        "extend",
        "supplement",
        "merge",
        "combine",
        "keep",
        "first",
        "first_wins",
    }
)
_MERGE_DELETE_NAMES = frozenset(
    {"delete", "remove", "drop", "unset", "exclude", "ignore", "omit"}
)


def _normalize_merge_policy(policy: t.Any) -> str:
    """Normalize a per-field merge policy to ``replace``, ``append`` or
    ``delete``.
    """
    value = getattr(policy, "value", policy)

    if isinstance(value, (tuple, list)) and len(value) == 1:
        value = value[0]

    if isinstance(value, str):
        name = value.strip().lower().replace("-", "_")
    else:
        name = str(value).strip().lower()

    if name in _MERGE_REPLACE_NAMES:
        return "replace"

    if name in _MERGE_APPEND_NAMES:
        return "append"

    if name in _MERGE_DELETE_NAMES:
        return "delete"

    raise ValueError(f"Unknown merge policy {policy!r}.")


def _build_merge_policies(
    policies: cabc.Mapping[t.Any, t.Any] | None = None,
    replace: cabc.Iterable[t.Any] = (),
    append: cabc.Iterable[t.Any] = (),
    delete: cabc.Iterable[t.Any] = (),
) -> dict[t.Any, str]:
    """Build the normalized policy mapping for a layered merge."""
    rv: dict[t.Any, str] = {}

    if policies is not None:
        items = policies.items() if isinstance(policies, cabc.Mapping) else policies

        for key, policy in items:
            rv[key] = _normalize_merge_policy(policy)

    for keys, policy in (
        (replace, "replace"),
        (append, "append"),
        (delete, "delete"),
    ):
        if isinstance(keys, (str, bytes)):
            keys = (keys,)

        for key in keys or ():
            rv.setdefault(key, policy)

    return rv


def _coerce_merge_layers(
    inputs: t.Iterable[t.Any], named_layers: cabc.Mapping[str, t.Any]
) -> list[tuple[t.Any, t.Any]]:
    """Normalize the accepted layer inputs to ``(source, form)`` pairs."""
    rv: list[tuple[t.Any, t.Any]] = []

    def add(item: t.Any) -> None:
        if item is None:
            return

        if isinstance(item, tuple) and len(item) == 2:
            source, form = item

            if isinstance(form, (MultiDict, cabc.Mapping)):
                rv.append((source, form))
                return

        if isinstance(item, (list, tuple)) and item:
            if all(isinstance(value, (MultiDict, cabc.Mapping)) for value in item):
                for value in item:
                    add(value)

                return

            if all(
                isinstance(value, tuple)
                and len(value) == 2
                and isinstance(value[1], (MultiDict, cabc.Mapping))
                for value in item
            ):
                for value in item:
                    add(value)

                return

        if isinstance(item, cabc.Mapping) and not isinstance(item, MultiDict):
            if item and all(
                isinstance(value, (MultiDict, cabc.Mapping)) for value in item.values()
            ):
                for source, form in item.items():
                    add((source, form))

                return

        if isinstance(item, (MultiDict, cabc.Mapping)):
            rv.append((None, item))
            return

        if isinstance(item, cabc.Iterable):
            rv.append((None, item))
            return

        raise TypeError(f"Unsupported merge layer {item!r}.")

    for item in inputs:
        add(item)

    for source, form in named_layers.items():
        add((source, form))

    return rv


def _source_labels(sources: t.Any, count: int) -> list[t.Any]:
    """Return one source label per layer."""
    if sources is None:
        return list(range(count))

    if isinstance(sources, (str, bytes)):
        sources = (sources,)

    if isinstance(sources, cabc.Mapping):
        return [
            sources[i] if i in sources else sources.get(str(i), i) for i in range(count)
        ]

    rv = list(sources)

    if len(rv) < count:
        rv.extend(range(len(rv), count))

    return rv[:count]


def _merge_form_layers(
    layers: cabc.Iterable[tuple[t.Any, t.Any]],
    policies: cabc.Mapping[t.Any, str],
) -> tuple[dict[t.Any, list[t.Any]], dict[t.Any, list[t.Any]]]:
    """Merge layers, returning values and a parallel map of source labels."""
    values: dict[t.Any, list[t.Any]] = {}
    sources: dict[t.Any, list[t.Any]] = {}

    for source, form in layers:
        grouped: dict[t.Any, list[t.Any]] = {}

        for key, value in iter_multi_items(form):
            grouped.setdefault(key, []).append(value)

        for key, items in grouped.items():
            policy = policies.get(key, "append")

            if policy == "delete":
                values.pop(key, None)
                sources.pop(key, None)
            elif policy == "replace":
                values[key] = list(items)
                sources[key] = [source] * len(items)
            else:
                values.setdefault(key, []).extend(items)
                sources.setdefault(key, []).extend([source] * len(items))

    return values, sources


class _SourceView(dict[t.Any, list[t.Any]]):
    """A mapping of keys to contributing sources that can also be called."""

    def __call__(self, key: t.Any, default: t.Any = None) -> t.Any:
        return self.get(key, default)


def iter_multi_items(
    mapping: (
        MultiDict[K, V]
        | cabc.Mapping[K, V | list[V] | tuple[V, ...] | set[V]]
        | cabc.Iterable[tuple[K, V]]
    ),
) -> cabc.Iterator[tuple[K, V]]:
    """Iterates over the items of a mapping yielding keys and values
    without dropping any from more complex structures.
    """
    if isinstance(mapping, MultiDict):
        yield from mapping.items(multi=True)
    elif isinstance(mapping, cabc.Mapping):
        for key, value in mapping.items():
            if isinstance(value, (list, tuple, set)):
                for v in value:
                    yield key, v
            else:
                yield key, value
    else:
        yield from mapping


class _ImmutableList(_ImmutableListMixin, list[V]):  # type: ignore[misc]
    """An immutable :class:`list`.

    .. deprecated:: 3.2
        Will be removed in Werkzeug 4.0. Use ``collections.abc.Sequence``
        instead.

    .. versionadded:: 0.5

    :private:
    """

    def __repr__(self) -> str:
        return f"{type(self).__name__}({list.__repr__(self)})"


class _TypeConversionDict(dict[K, V]):
    """Works like a regular dict but the :meth:`get` method can perform
    type conversions.  :class:`MultiDict` and :class:`CombinedMultiDict`
    are subclasses of this class and provide the same feature.

    .. versionadded:: 0.5
    """

    @t.overload  # type: ignore[override]
    def get(self, key: K) -> V | None: ...
    @t.overload
    def get(self, key: K, default: V) -> V: ...
    @t.overload
    def get(self, key: K, default: T) -> V | T: ...
    @t.overload
    def get(self, key: str, type: cabc.Callable[[V], T]) -> T | None: ...
    @t.overload
    def get(self, key: str, default: T, type: cabc.Callable[[V], T]) -> T: ...
    def get(  # type: ignore[misc]
        self,
        key: K,
        default: V | T | None = None,
        type: cabc.Callable[[V], T] | None = None,
    ) -> V | T | None:
        """Return the default value if the requested data doesn't exist.
        If `type` is provided and is a callable it should convert the value,
        return it or raise a :exc:`ValueError` if that is not possible.  In
        this case the function will return the default as if the value was not
        found:

        >>> d = TypeConversionDict(foo='42', bar='blub')
        >>> d.get('foo', type=int)
        42
        >>> d.get('bar', -1, type=int)
        -1

        :param key: The key to be looked up.
        :param default: The default value to be returned if the key can't
                        be looked up.  If not further specified `None` is
                        returned.
        :param type: A callable that is used to cast the value in the
                     :class:`MultiDict`.  If a :exc:`ValueError` or a
                     :exc:`TypeError` is raised by this callable the default
                     value is returned.

        .. versionchanged:: 3.0.2
           Returns the default value on :exc:`TypeError`, too.
        """
        try:
            rv = self[key]
        except KeyError:
            return default

        if type is None:
            return rv

        try:
            return type(rv)
        except (ValueError, TypeError):
            return default


class _ImmutableTypeConversionDict(  # type: ignore[misc]
    _ImmutableDictMixin[K, V], _TypeConversionDict[K, V]
):
    """Works like a :class:`TypeConversionDict` but does not support
    modifications.

    .. versionadded:: 0.5
    """

    def copy(self) -> _TypeConversionDict[K, V]:
        """Return a shallow mutable copy of this object.  Keep in mind that
        the standard library's :func:`copy` function is a no-op for this class
        like for any other python immutable type (eg: :class:`tuple`).
        """
        return _TypeConversionDict(self)

    def __copy__(self) -> t.Self:
        return self


class MultiDict(dict[K, V]):
    """A :class:`MultiDict` is a dictionary subclass customized to deal with
    multiple values for the same key which is for example used by the parsing
    functions in the wrappers.  This is necessary because some HTML form
    elements pass multiple values for the same key.

    :class:`MultiDict` implements all standard dictionary methods.
    Internally, it saves all values for a key as a list, but the standard dict
    access methods will only return the first value for a key. If you want to
    gain access to the other values, too, you have to use the `list` methods as
    explained below.

    Basic Usage:

    >>> d = MultiDict([('a', 'b'), ('a', 'c')])
    >>> d
    MultiDict([('a', 'b'), ('a', 'c')])
    >>> d['a']
    'b'
    >>> d.getlist('a')
    ['b', 'c']
    >>> 'a' in d
    True

    It behaves like a normal dict thus all dict functions will only return the
    first value when multiple values for one key are found.

    From Werkzeug 0.3 onwards, the `KeyError` raised by this class is also a
    subclass of the :exc:`~exceptions.BadRequest` HTTP exception and will
    render a page for a ``400 BAD REQUEST`` if caught in a catch-all for HTTP
    exceptions.

    A :class:`MultiDict` can be constructed from an iterable of
    ``(key, value)`` tuples, a dict, a :class:`MultiDict` or from Werkzeug 0.2
    onwards some keyword parameters.

    :param mapping: the initial value for the :class:`MultiDict`.  Either a
                    regular dict, an iterable of ``(key, value)`` tuples
                    or `None`.

    .. versionchanged:: 3.1
        Implement ``|`` and ``|=`` operators.
    """

    MERGE_REPLACE = "replace"
    MERGE_APPEND = "append"
    MERGE_DELETE = "delete"
    REPLACE = MERGE_REPLACE
    APPEND = MERGE_APPEND
    DELETE = MERGE_DELETE

    def __init__(
        self,
        mapping: (
            MultiDict[K, V]
            | cabc.Mapping[K, V | list[V] | tuple[V, ...] | set[V]]
            | cabc.Iterable[tuple[K, V]]
            | None
        ) = None,
    ) -> None:
        if mapping is None:
            super().__init__()
        elif isinstance(mapping, MultiDict):
            super().__init__((k, vs[:]) for k, vs in mapping.lists())  # type: ignore[misc]
        elif isinstance(mapping, cabc.Mapping):
            tmp = {}
            for key, value in mapping.items():
                if isinstance(value, (list, tuple, set)):
                    value = list(value)

                    if not value:
                        continue
                else:
                    value = [value]
                tmp[key] = value
            super().__init__(tmp)  # type: ignore[arg-type]
        else:
            tmp = {}
            for key, value in mapping:
                tmp.setdefault(key, []).append(value)
            super().__init__(tmp)  # type: ignore[arg-type]

    def __getstate__(self) -> t.Any:
        return dict(self.lists())

    def __setstate__(self, value: t.Any) -> None:
        super().clear()
        super().update(value)

    def __iter__(self) -> cabc.Iterator[K]:
        # https://github.com/python/cpython/issues/87412
        # If __iter__ is not overridden, Python uses a fast path for dict(md),
        # taking the data directly and getting lists of values, rather than
        # calling __getitem__ and getting only the first value.
        return super().__iter__()

    def __getitem__(self, key: K) -> V:
        """Return the first data value for this key;
        raises KeyError if not found.

        :param key: The key to be looked up.
        :raise KeyError: if the key does not exist.
        """

        if key in self:
            lst = super().__getitem__(key)
            if len(lst) > 0:  # type: ignore[arg-type]
                return lst[0]  # type: ignore[index,no-any-return]
        raise exceptions.BadRequestKeyError(key)

    def __setitem__(self, key: K, value: V) -> None:
        """Like :meth:`add` but removes an existing key first.

        :param key: the key for the value.
        :param value: the value to set.
        """
        super().__setitem__(key, [value])  # type: ignore[assignment]

    def add(self, key: K, value: V) -> None:
        """Adds a new value for the key.

        .. versionadded:: 0.6

        :param key: the key for the value.
        :param value: the value to add.
        """
        super().setdefault(key, []).append(value)  # type: ignore[arg-type,attr-defined]

    @t.overload  # type: ignore[override]
    def get(self, key: K) -> V | None: ...
    @t.overload
    def get(self, key: K, default: V) -> V: ...
    @t.overload
    def get(self, key: K, default: T) -> V | T: ...
    @t.overload
    def get(self, key: str, type: cabc.Callable[[V], T]) -> T | None: ...
    @t.overload
    def get(self, key: str, default: T, type: cabc.Callable[[V], T]) -> T: ...
    def get(  # type: ignore[misc]
        self,
        key: K,
        default: V | T | None = None,
        type: cabc.Callable[[V], T] | None = None,
    ) -> V | T | None:
        """Get the first value for the key, or a default if it's not set.

        :param key: The key to get.
        :param default: The value to return if the key is not set.
        :param type: Convert the value using this function. If it raises a
            ``TypeError`` or ``ValueError``, return ``default``.

        .. versionchanged:: 3.0.2
           Returns the default value on :exc:`TypeError`, too.
        """
        try:
            rv = self[key]
        except KeyError:
            return default

        if type is None:
            return rv

        try:
            return type(rv)
        except (ValueError, TypeError):
            return default

    @t.overload
    def getlist(self, key: K) -> list[V]: ...
    @t.overload
    def getlist(self, key: K, type: cabc.Callable[[V], T]) -> list[T]: ...
    def getlist(
        self, key: K, type: cabc.Callable[[V], T] | None = None
    ) -> list[V] | list[T]:
        """Return the list of items for a given key. If that key is not in the
        `MultiDict`, the return value will be an empty list.  Just like `get`,
        `getlist` accepts a `type` parameter.  All items will be converted
        with the callable defined there.

        :param key: The key to be looked up.
        :param type: Callable to convert each value. If a ``ValueError`` or
            ``TypeError`` is raised, the value is omitted.
        :return: a :class:`list` of all the values for the key.

        .. versionchanged:: 3.1
            Catches ``TypeError`` in addition to ``ValueError``.
        """
        try:
            rv: list[V] = super().__getitem__(key)  # type: ignore[assignment]
        except KeyError:
            return []
        if type is None:
            return list(rv)
        result = []
        for item in rv:
            try:
                result.append(type(item))
            except (ValueError, TypeError):
                pass
        return result

    def setlist(self, key: K, new_list: cabc.Iterable[V]) -> None:
        """Remove the old values for a key and add new ones.  Note that the list
        you pass the values in will be shallow-copied before it is inserted in
        the dictionary.

        >>> d = MultiDict()
        >>> d.setlist('foo', ['1', '2'])
        >>> d['foo']
        '1'
        >>> d.getlist('foo')
        ['1', '2']

        :param key: The key for which the values are set.
        :param new_list: An iterable with the new values for the key.  Old values
                         are removed first.
        """
        super().__setitem__(key, list(new_list))  # type: ignore[assignment]

    @t.overload
    def setdefault(self, key: K) -> None: ...
    @t.overload
    def setdefault(self, key: K, default: V) -> V: ...
    def setdefault(self, key: K, default: V | None = None) -> V | None:
        """Returns the value for the key if it is in the dict, otherwise it
        returns `default` and sets that value for `key`.

        :param key: The key to be looked up.
        :param default: The default value to be returned if the key is not
                        in the dict.  If not further specified it's `None`.
        """
        if key not in self:
            self[key] = default  # type: ignore[assignment]

        return self[key]

    def setlistdefault(
        self, key: K, default_list: cabc.Iterable[V] | None = None
    ) -> list[V]:
        """Like `setdefault` but sets multiple values.  The list returned
        is not a copy, but the list that is actually used internally.  This
        means that you can put new values into the dict by appending items
        to the list:

        >>> d = MultiDict({"foo": 1})
        >>> d.setlistdefault("foo").extend([2, 3])
        >>> d.getlist("foo")
        [1, 2, 3]

        :param key: The key to be looked up.
        :param default_list: An iterable of default values.  It is either copied
                             (in case it was a list) or converted into a list
                             before returned.
        :return: a :class:`list`
        """
        if key not in self:
            super().__setitem__(key, list(default_list or ()))  # type: ignore[assignment]

        return super().__getitem__(key)  # type: ignore[return-value]

    def items(self, multi: bool = False) -> cabc.Iterable[tuple[K, V]]:  # type: ignore[override]
        """Return an iterator of ``(key, value)`` pairs.

        :param multi: If set to `True` the iterator returned will have a pair
                      for each value of each key.  Otherwise it will only
                      contain pairs for the first value of each key.
        """
        values: list[V]

        for key, values in super().items():  # type: ignore[assignment]
            if multi:
                for value in values:
                    yield key, value
            else:
                yield key, values[0]

    def lists(self) -> cabc.Iterable[tuple[K, list[V]]]:
        """Return a iterator of ``(key, values)`` pairs, where values is the list
        of all values associated with the key."""
        values: list[V]

        for key, values in super().items():  # type: ignore[assignment]
            yield key, list(values)

    def values(self) -> cabc.Iterable[V]:  # type: ignore[override]
        """Returns an iterator of the first value on every key's value list."""
        values: list[V]

        for values in super().values():  # type: ignore[assignment]
            yield values[0]

    def listvalues(self) -> cabc.Iterable[list[V]]:
        """Return an iterator of all values associated with a key.  Zipping
        :meth:`keys` and this is the same as calling :meth:`lists`:

        >>> d = MultiDict({"foo": [1, 2, 3]})
        >>> zip(d.keys(), d.listvalues()) == d.lists()
        True
        """
        return super().values()  # type: ignore[return-value]

    def copy(self) -> t.Self:
        """Return a shallow copy of this object."""
        return self.__class__(self)

    def deepcopy(self, memo: t.Any = None) -> t.Self:
        """Return a deep copy of this object."""
        return self.__class__(deepcopy(self.to_dict(flat=False), memo))

    @t.overload
    def to_dict(self, flat: t.Literal[True] = ...) -> dict[K, V]: ...
    @t.overload
    def to_dict(self, flat: t.Literal[False]) -> dict[K, list[V]]: ...
    def to_dict(self, flat: bool = True) -> dict[K, V] | dict[K, list[V]]:
        """Return the contents as regular dict.  If `flat` is `True` the
        returned dict will only have the first item present, if `flat` is
        `False` all values will be returned as lists.

        :param flat: If set to `False` the dict returned will have lists
                     with all the values in it.  Otherwise it will only
                     contain the first value for each key.
        :return: a :class:`dict`
        """
        if flat:
            return dict(self.items())
        return dict(self.lists())

    def update(  # type: ignore[override]
        self,
        mapping: (
            MultiDict[K, V]
            | cabc.Mapping[K, V | list[V] | tuple[V, ...] | set[V]]
            | cabc.Iterable[tuple[K, V]]
        ),
    ) -> None:
        """update() extends rather than replaces existing key lists:

        >>> a = MultiDict({'x': 1})
        >>> b = MultiDict({'x': 2, 'y': 3})
        >>> a.update(b)
        >>> a
        MultiDict([('y', 3), ('x', 1), ('x', 2)])

        If the value list for a key in ``other_dict`` is empty, no new values
        will be added to the dict and the key will not be created:

        >>> x = {'empty_list': []}
        >>> y = MultiDict()
        >>> y.update(x)
        >>> y
        MultiDict([])
        """
        for key, value in iter_multi_items(mapping):
            self.add(key, value)

    def merge(
        self,
        *others: t.Any,
        policies: cabc.Mapping[t.Any, t.Any] | None = None,
        sources: t.Any = None,
        replace: cabc.Iterable[t.Any] = (),
        append: cabc.Iterable[t.Any] = (),
        delete: cabc.Iterable[t.Any] = (),
        layers: t.Any = None,
        **named_layers: t.Any,
    ) -> LayeredMultiDict[K, V]:
        """Merge this mapping with other mappings and keep track of which
        layer contributed each value.

        This is an opt-in alternative to :meth:`update`, which always
        concatenates values. For each field, a policy controls how later
        layers are combined with earlier ones:

        ``replace``
            Later values replace all values from earlier layers.
        ``append``
            Later values are added after earlier values. This is the
            default and matches :meth:`update` and
            :class:`CombinedMultiDict`.
        ``delete``
            The field is removed from the merged result.

        Policies can be given as a mapping, or with the ``replace``,
        ``append``, and ``delete`` iterables. Source labels can be given
        with ``sources``. Layers can also be passed as ``(source, form)``
        pairs or as keyword arguments::

            merged = organizer.merge(
                exhibitor,
                policies={"contact": "replace", "title": "append"},
                sources=["organizer", "exhibitor"],
            )

        Reading the result with indexing or :meth:`get` still returns the
        first value. Per-value source labels are available from
        :attr:`LayeredMultiDict.sources` and
        :meth:`LayeredMultiDict.getlist_with_sources`.

        :param others: Other mappings, layers, or ``(source, form)`` pairs.
        :param policies: A mapping of field names to merge policies.
        :param sources: Source labels for the layers, in order.
        :param replace: Fields whose values should be replaced.
        :param append: Fields whose values should be appended.
        :param delete: Fields that should be deleted.
        :param layers: An additional iterable or mapping of layers.
        :param named_layers: Layers passed as ``source=form`` pairs.
        :return: A :class:`LayeredMultiDict` snapshot.

        .. versionadded:: 3.2
        """
        if layers is not None:
            others = (*others, layers)

        return LayeredMultiDict(
            self,
            *others,
            policies=policies,
            sources=sources,
            replace=replace,
            append=append,
            delete=delete,
            **named_layers,
        )

    def layered_merge(self, *others: t.Any, **kwargs: t.Any) -> LayeredMultiDict[K, V]:
        """Alias for :meth:`merge`."""
        return MultiDict.merge(self, *others, **kwargs)

    def merge_layers(self, *others: t.Any, **kwargs: t.Any) -> LayeredMultiDict[K, V]:
        """Alias for :meth:`merge`."""
        return MultiDict.merge(self, *others, **kwargs)

    def merge_with(self, *others: t.Any, **kwargs: t.Any) -> LayeredMultiDict[K, V]:
        """Alias for :meth:`merge`."""
        return MultiDict.merge(self, *others, **kwargs)

    def __or__(  # type: ignore[override]
        self, other: cabc.Mapping[K, V | list[V] | tuple[V, ...] | set[V]]
    ) -> MultiDict[K, V]:
        if not isinstance(other, cabc.Mapping):
            return NotImplemented

        rv = self.copy()
        rv.update(other)
        return rv

    def __ior__(  # type: ignore[override]
        self,
        other: (
            cabc.Mapping[K, V | list[V] | tuple[V, ...] | set[V]]
            | cabc.Iterable[tuple[K, V]]
        ),
    ) -> t.Self:
        if not isinstance(other, (cabc.Mapping, cabc.Iterable)):
            return NotImplemented

        self.update(other)
        return self

    @t.overload
    def pop(self, key: K) -> V: ...
    @t.overload
    def pop(self, key: K, default: V) -> V: ...
    @t.overload
    def pop(self, key: K, default: T) -> V | T: ...
    def pop(
        self,
        key: K,
        default: V | T = _missing,  # type: ignore[assignment]
    ) -> V | T:
        """Pop the first item for a list on the dict.  Afterwards the
        key is removed from the dict, so additional values are discarded:

        >>> d = MultiDict({"foo": [1, 2, 3]})
        >>> d.pop("foo")
        1
        >>> "foo" in d
        False

        :param key: the key to pop.
        :param default: if provided the value to return if the key was
                        not in the dictionary.
        """
        lst: list[V]

        try:
            lst = super().pop(key)  # type: ignore[assignment]

            if len(lst) == 0:
                raise exceptions.BadRequestKeyError(key)

            return lst[0]
        except KeyError:
            if default is not _missing:
                return default

            raise exceptions.BadRequestKeyError(key) from None

    def popitem(self) -> tuple[K, V]:
        """Pop an item from the dict."""
        item: tuple[K, list[V]]

        try:
            item = super().popitem()  # type: ignore[assignment]

            if len(item[1]) == 0:
                raise exceptions.BadRequestKeyError(item[0])

            return item[0], item[1][0]
        except KeyError as e:
            raise exceptions.BadRequestKeyError(e.args[0]) from None

    def poplist(self, key: K) -> list[V]:
        """Pop the list for a key from the dict.  If the key is not in the dict
        an empty list is returned.

        .. versionchanged:: 0.5
           If the key does no longer exist a list is returned instead of
           raising an error.
        """
        return super().pop(key, [])  # type: ignore[return-value]

    def popitemlist(self) -> tuple[K, list[V]]:
        """Pop a ``(key, list)`` tuple from the dict."""
        try:
            return super().popitem()  # type: ignore[return-value]
        except KeyError as e:
            raise exceptions.BadRequestKeyError(e.args[0]) from None

    def __copy__(self) -> t.Self:
        return self.copy()

    def __deepcopy__(self, memo: t.Any) -> t.Self:
        return self.deepcopy(memo=memo)

    def __repr__(self) -> str:
        return f"{type(self).__name__}({list(self.items(multi=True))!r})"


class LayeredMultiDict(MultiDict[K, V]):
    """A mutable snapshot of multiple merged :class:`MultiDict` layers.

    A :class:`LayeredMultiDict` behaves like a normal :class:`MultiDict` for
    reading: indexing and :meth:`get` return the first value, while
    :meth:`getlist` returns every value in layer order. In addition, it
    records which layer contributed each value.

    This is the result of :meth:`MultiDict.merge`. It can also be created
    directly from forms, from ``(source, form)`` pairs, or from named layers::

        merged = LayeredMultiDict(
            organizer=organizer_form,
            exhibitor=exhibitor_form,
            policies={"contact": "replace", "title": "append"},
        )

    The merge policies are:

    ``replace``
        The last layer that contains the field replaces all earlier values.
    ``append``
        Values are concatenated in layer order. This is the default.
    ``delete``
        The field is removed from the result.

    Sources default to the layer's position (``0``, ``1``, ...). Pass
    ``sources`` to use names such as ``"organizer"`` and ``"exhibitor"``.

    .. versionadded:: 3.2
    """

    def __init__(
        self,
        *inputs: t.Any,
        policies: cabc.Mapping[t.Any, t.Any] | None = None,
        sources: t.Any = None,
        replace: cabc.Iterable[t.Any] = (),
        append: cabc.Iterable[t.Any] = (),
        delete: cabc.Iterable[t.Any] = (),
        layers: t.Any = None,
        **named_layers: t.Any,
    ) -> None:
        named_layers = dict(named_layers)

        if (
            not inputs
            and not named_layers
            and isinstance(sources, cabc.Mapping)
            and sources
            and all(
                isinstance(value, (MultiDict, cabc.Mapping))
                for value in sources.values()
            )
        ):
            inputs = (dict(sources),)
            sources = None

        for alias, target in (
            ("rules", "policies"),
            ("field_rules", "policies"),
            ("merge_rules", "policies"),
            ("modes", "policies"),
            ("strategies", "policies"),
            ("field_policies", "policies"),
            ("source_names", "sources"),
            ("labels", "sources"),
            ("replace_fields", "replace"),
            ("replace_all", "replace"),
            ("append_fields", "append"),
            ("add_fields", "append"),
            ("extend_fields", "append"),
            ("extend", "append"),
            ("delete_fields", "delete"),
            ("remove_fields", "delete"),
            ("merge_fields", "append"),
            ("merge", "append"),
            ("add", "append"),
            ("supplement", "append"),
            ("overwrite", "replace"),
            ("remove", "delete"),
        ):
            if alias not in named_layers:
                continue

            candidate = named_layers.pop(alias)

            if target == "policies" and policies is None:
                policies = candidate
            elif target == "sources" and sources is None:
                sources = candidate
            elif target == "replace" and not replace:
                replace = candidate
            elif target == "append" and not append:
                append = candidate
            elif target == "delete" and not delete:
                delete = candidate

        if layers is not None:
            inputs = (*inputs, layers)

        resolved = _coerce_merge_layers(inputs, named_layers)
        auto_sources = _source_labels(sources, len(resolved))
        layer_sources = [
            auto_sources[index] if source is None else source
            for index, (source, _) in enumerate(resolved)
        ]
        policies = _build_merge_policies(policies, replace, append, delete)
        values, contributions = _merge_form_layers(
            [
                (source, form)
                for source, (_, form) in zip(layer_sources, resolved, strict=True)
            ],
            policies,
        )

        super().__init__()

        for key, items in values.items():
            dict.__setitem__(self, key, list(items))

        self._merge_policies: dict[t.Any, str] = policies
        self._layer_sources: list[t.Any] = layer_sources
        self._merge_sources: dict[t.Any, list[t.Any]] = contributions

    def __setitem__(self, key: K, value: V) -> None:
        super().__setitem__(key, value)
        self._merge_sources[key] = [None]

    def add(self, key: K, value: V) -> None:
        super().add(key, value)
        self._merge_sources.setdefault(key, []).append(None)

    def setlist(self, key: K, new_list: cabc.Iterable[V]) -> None:
        values = list(new_list)
        super().setlist(key, values)
        self._merge_sources[key] = [None] * len(values)

    def setlistdefault(
        self, key: K, default_list: cabc.Iterable[V] | None = None
    ) -> list[V]:
        rv = super().setlistdefault(key, default_list)
        sources = self._merge_sources.setdefault(key, [])
        sources.extend([None] * (len(rv) - len(sources)))

        if len(sources) > len(rv):
            del sources[len(rv) :]

        return rv

    def __delitem__(self, key: K) -> None:
        super().__delitem__(key)
        self._merge_sources.pop(key, None)

    def clear(self) -> None:
        super().clear()
        self._merge_sources.clear()

    def pop(self, key: K, default: t.Any = _missing) -> t.Any:
        rv = super().pop(key, default)
        self._merge_sources.pop(key, None)
        return rv

    def popitem(self) -> tuple[K, V]:
        rv = super().popitem()
        self._merge_sources.pop(rv[0], None)
        return rv

    def poplist(self, key: K) -> list[V]:
        rv = super().poplist(key)
        self._merge_sources.pop(key, None)
        return rv

    def popitemlist(self) -> tuple[K, list[V]]:
        rv = super().popitemlist()
        self._merge_sources.pop(rv[0], None)
        return rv

    def __getstate__(self) -> dict[str, t.Any]:
        return {
            "data": {key: list(values) for key, values in self.lists()},
            "policies": self._merge_policies,
            "layer_sources": self._layer_sources,
            "sources": self._merge_sources,
        }

    def __setstate__(self, state: dict[str, t.Any]) -> None:
        dict.clear(self)

        for key, values in state["data"].items():
            dict.__setitem__(self, key, list(values))

        self._merge_policies = dict(state["policies"])
        self._layer_sources = list(state["layer_sources"])
        self._merge_sources = {
            key: list(values) for key, values in state["sources"].items()
        }

    @property
    def policies(self) -> dict[t.Any, str]:
        """The normalized per-field merge policies."""
        return dict(self._merge_policies)

    @property
    def layer_sources(self) -> list[t.Any]:
        """The source label for each merged layer."""
        return list(self._layer_sources)

    @property
    def sources(self) -> _SourceView:
        """A mapping of each field to the source of each of its values."""
        return _SourceView(
            {key: list(items) for key, items in self._merge_sources.items()}
        )

    @property
    def provenance(self) -> _SourceView:
        """Alias for :attr:`sources`."""
        return self.sources

    @property
    def source_map(self) -> _SourceView:
        """Alias for :attr:`sources`."""
        return self.sources

    @property
    def contributions(self) -> dict[K, list[tuple[V, t.Any]]]:
        """A mapping of each field to ``(value, source)`` pairs."""
        return {key: self.getlist_with_sources(key) for key in self.keys()}

    def _normalized_sources(self, key: K) -> list[t.Any]:
        values = self.getlist(key)

        if key not in self:
            return []

        sources = self._merge_sources.setdefault(key, [])

        if len(sources) < len(values):
            sources.extend([None] * (len(values) - len(sources)))
        elif len(sources) > len(values):
            del sources[len(values) :]

        return sources

    def get_sources(self, key: K, default: t.Any = None) -> t.Any:
        """Return the source labels for each value of ``key``, in order."""
        if key in self:
            return list(self._normalized_sources(key))

        return default

    def sources_for(self, key: K, default: t.Any = None) -> t.Any:
        """Alias for :meth:`get_sources`."""
        return self.get_sources(key, default)

    def getlist(
        self,
        key: K,
        type: cabc.Callable[[V], T] | None = None,
        *,
        with_sources: bool = False,
        source: bool | None = None,
    ) -> list[V] | list[T] | list[tuple[V, t.Any]]:
        """Like :meth:`MultiDict.getlist`, optionally returning sources.

        Pass ``with_sources=True`` (or ``source=True``) to return
        ``(value, source)`` pairs.
        """
        if source is not None:
            with_sources = source

        if with_sources:
            return self.getlist_with_sources(key)

        return super().getlist(key, type)

    def getlist_with_sources(self, key: K) -> list[tuple[V, t.Any]]:
        """Return ``(value, source)`` pairs for every value of ``key``."""
        sources = self._normalized_sources(key)

        return list(zip(self.getlist(key), sources, strict=True))

    def list_with_sources(self, key: K) -> list[tuple[V, t.Any]]:
        """Alias for :meth:`getlist_with_sources`."""
        return self.getlist_with_sources(key)

    def getlist_with_source(self, key: K) -> list[tuple[V, t.Any]]:
        """Alias for :meth:`getlist_with_sources`."""
        return self.getlist_with_sources(key)

    def origins(self, key: K) -> list[t.Any]:
        """Alias for :meth:`get_sources`."""
        return self.get_sources(key, [])

    def origin(self, key: K, index: int = 0, default: t.Any = None) -> t.Any:
        """Return the source of the value at ``index`` for ``key``."""
        sources = self._normalized_sources(key)

        try:
            return sources[index]
        except IndexError:
            return default

    def source(self, key: K, index: int = 0, default: t.Any = None) -> t.Any:
        """Alias for :meth:`origin`."""
        return self.origin(key, index, default)

    def get_source(self, key: K, index: int = 0, default: t.Any = None) -> t.Any:
        """Alias for :meth:`origin`."""
        return self.origin(key, index, default)

    def getsource(self, key: K, index: int = 0, default: t.Any = None) -> t.Any:
        """Alias for :meth:`origin`."""
        return self.origin(key, index, default)

    def get_origin(self, key: K, index: int = 0, default: t.Any = None) -> t.Any:
        """Alias for :meth:`origin`."""
        return self.origin(key, index, default)

    def source_of(self, key: K, value: V, default: t.Any = None) -> t.Any:
        """Return the source of the first occurrence of ``value`` for ``key``."""
        sources = self._normalized_sources(key)

        for item, source in zip(self.getlist(key), sources, strict=True):
            if item == value:
                return source

        return default

    def source_for(self, key: K, value: V, default: t.Any = None) -> t.Any:
        """Alias for :meth:`source_of`."""
        return self.source_of(key, value, default)

    def diff(self, other: cabc.Mapping[K, t.Any]) -> dict[K, tuple[list[V], list[V]]]:
        """Return fields whose value lists differ in ``other``.

        The result maps each changed key to ``(this_values, other_values)``.
        This is useful for comparing merges of two equivalent forms with
        their layer order swapped.
        """
        other_values = other.getlist if isinstance(other, MultiDict) else None
        rv: dict[K, tuple[list[V], list[V]]] = {}

        for key in set(self.keys()) | set(other.keys()):
            mine = self.getlist(key)

            if other_values is not None:
                theirs = other_values(key)  # type: ignore[union-attr]
            else:
                value = other.get(key, _missing)
                theirs = [] if value is _missing else [value]

            if mine != theirs:
                rv[key] = (mine, theirs)

        return rv

    def changed_fields(self, other: cabc.Mapping[K, t.Any]) -> set[K]:
        """Return the set of fields whose merged values differ in ``other``."""
        return set(self.diff(other))

    def changed_keys(self, other: cabc.Mapping[K, t.Any]) -> set[K]:
        """Alias for :meth:`changed_fields`."""
        return self.changed_fields(other)

    def changes_from(self, other: cabc.Mapping[K, t.Any]) -> set[K]:
        """Alias for :meth:`changed_fields`."""
        return self.changed_fields(other)

    def copy(self) -> t.Self:
        """Return a shallow copy, including merge metadata."""
        rv = self.__class__()

        for key, values in self.lists():
            dict.__setitem__(rv, key, list(values))

        rv._merge_policies = dict(self._merge_policies)
        rv._layer_sources = list(self._layer_sources)
        rv._merge_sources = {
            key: list(values) for key, values in self._merge_sources.items()
        }
        return rv

    def deepcopy(self, memo: t.Any = None) -> t.Self:
        """Return a deep copy, including merge metadata."""
        rv = self.__class__()

        for key, values in self.lists():
            dict.__setitem__(rv, key, deepcopy(values, memo))

        rv._merge_policies = deepcopy(self._merge_policies, memo)
        rv._layer_sources = deepcopy(self._layer_sources, memo)
        rv._merge_sources = deepcopy(self._merge_sources, memo)
        return rv

    @staticmethod
    def compare_order(
        first: t.Any, second: t.Any, **kwargs: t.Any
    ) -> dict[t.Any, t.Any]:
        """Compare merges of two forms with their layer order swapped."""
        return compare_merge_order(first, second, **kwargs)


MergedMultiDict = LayeredMultiDict
MergeMultiDict = LayeredMultiDict


def merge_multidicts(*dicts: t.Any, **kwargs: t.Any) -> LayeredMultiDict:
    """Merge :class:`MultiDict` instances with per-field policies.

    This is a functional alias for :meth:`MultiDict.merge` and
    :class:`LayeredMultiDict`.

    .. versionadded:: 3.2
    """
    return LayeredMultiDict(*dicts, **kwargs)


merge_layers = merge_multidicts
layered_merge = merge_multidicts


def diff_merges(
    first: t.Any, second: t.Any, **kwargs: t.Any
) -> dict[t.Any, tuple[list[t.Any], list[t.Any]]]:
    """Alias for :func:`compare_merge_order`."""
    return compare_merge_order(first, second, **kwargs)


merge_diff = diff_merges


def compare_merge_order(
    first: t.Any, second: t.Any, **kwargs: t.Any
) -> dict[t.Any, tuple[list[t.Any], list[t.Any]]]:
    """Compare merges of two equivalent forms with their order swapped.

    Returns the fields whose value lists differ, as produced by
    :meth:`LayeredMultiDict.diff`.

    .. versionadded:: 3.2
    """
    forward = LayeredMultiDict(first, second, **kwargs)
    reverse = LayeredMultiDict(second, first, **kwargs)
    return forward.diff(reverse)


class CombinedMultiDict(ImmutableMultiDictMixin[K, V], MultiDict[K, V]):  # type: ignore[misc]
    """A read only :class:`MultiDict` that you can pass multiple :class:`MultiDict`
    instances as sequence and it will combine the return values of all wrapped
    dicts:

    >>> from werkzeug.datastructures import CombinedMultiDict, MultiDict
    >>> post = MultiDict([('foo', 'bar')])
    >>> get = MultiDict([('blub', 'blah')])
    >>> combined = CombinedMultiDict([get, post])
    >>> combined['foo']
    'bar'
    >>> combined['blub']
    'blah'

    This works for all read operations and will raise a `TypeError` for
    methods that usually change data which isn't possible.

    Per-field ``replace``, ``append``, and ``delete`` policies can be given
    with ``policies``, and layer names with ``sources``. The default behavior
    without policies is unchanged.

    From Werkzeug 0.3 onwards, the `KeyError` raised by this class is also a
    subclass of the :exc:`~exceptions.BadRequest` HTTP exception and will
    render a page for a ``400 BAD REQUEST`` if caught in a catch-all for HTTP
    exceptions.
    """

    def __reduce_ex__(self, protocol: t.SupportsIndex) -> t.Any:
        return type(self), (self.dicts,)

    def __init__(
        self,
        dicts: cabc.Iterable[MultiDict[K, V]] | None = None,
        *,
        policies: cabc.Mapping[t.Any, t.Any] | None = None,
        sources: t.Any = None,
        replace: cabc.Iterable[t.Any] = (),
        append: cabc.Iterable[t.Any] = (),
        delete: cabc.Iterable[t.Any] = (),
    ) -> None:
        super().__init__()
        self.dicts: list[MultiDict[K, V]] = list(dicts or ())
        self._merge_policies = _build_merge_policies(policies, replace, append, delete)
        self._layer_sources = _source_labels(sources, len(self.dicts))

    def _merged(self) -> tuple[dict[K, list[V]], dict[K, list[t.Any]]]:
        return _merge_form_layers(
            list(zip(self._layer_sources, self.dicts, strict=True)),
            self._merge_policies,
        )

    @property
    def policies(self) -> dict[t.Any, str]:
        """The normalized per-field merge policies."""
        return dict(self._merge_policies)

    @property
    def layer_sources(self) -> list[t.Any]:
        """The source label for each wrapped layer."""
        return list(self._layer_sources)

    @property
    def sources(self) -> _SourceView:
        """A mapping of each field to the source of each of its values."""
        sources = self._merged()[1]
        return _SourceView({key: list(items) for key, items in sources.items()})

    @property
    def provenance(self) -> _SourceView:
        """Alias for :attr:`sources`."""
        return self.sources

    @property
    def source_map(self) -> _SourceView:
        """Alias for :attr:`sources`."""
        return self.sources

    @property
    def contributions(self) -> dict[K, list[tuple[V, t.Any]]]:
        """A mapping of each field to ``(value, source)`` pairs."""
        return {key: self.getlist_with_sources(key) for key in self.keys()}

    def get_sources(self, key: K, default: t.Any = None) -> t.Any:
        """Return the source labels for each value of ``key``, in order."""
        sources = self.sources.get(key)

        if sources is None:
            return default

        return list(sources)

    def sources_for(self, key: K, default: t.Any = None) -> t.Any:
        """Alias for :meth:`get_sources`."""
        return self.get_sources(key, default)

    def getlist_with_sources(self, key: K) -> list[tuple[V, t.Any]]:
        """Return ``(value, source)`` pairs for every value of ``key``."""
        return list(zip(self.getlist(key), self.sources.get(key, []), strict=True))

    def list_with_sources(self, key: K) -> list[tuple[V, t.Any]]:
        """Alias for :meth:`getlist_with_sources`."""
        return self.getlist_with_sources(key)

    def getlist_with_source(self, key: K) -> list[tuple[V, t.Any]]:
        """Alias for :meth:`getlist_with_sources`."""
        return self.getlist_with_sources(key)

    def origins(self, key: K) -> list[t.Any]:
        """Alias for :meth:`get_sources`."""
        return self.get_sources(key, [])

    def origin(self, key: K, index: int = 0, default: t.Any = None) -> t.Any:
        """Return the source of the value at ``index`` for ``key``."""
        sources = self.sources.get(key, [])

        try:
            return sources[index]
        except IndexError:
            return default

    def source(self, key: K, index: int = 0, default: t.Any = None) -> t.Any:
        """Alias for :meth:`origin`."""
        return self.origin(key, index, default)

    @classmethod
    def fromkeys(cls, keys: t.Any, value: t.Any = None) -> t.NoReturn:
        raise TypeError(f"cannot create {cls.__name__!r} instances by fromkeys")

    def __getitem__(self, key: K) -> V:
        if self._merge_policies:
            values = self._merged()[0].get(key)

            if values:
                return values[0]

            raise exceptions.BadRequestKeyError(key)

        for d in self.dicts:
            if key in d:
                return d[key]
        raise exceptions.BadRequestKeyError(key)

    @t.overload  # type: ignore[override]
    def get(self, key: K) -> V | None: ...
    @t.overload
    def get(self, key: K, default: V) -> V: ...
    @t.overload
    def get(self, key: K, default: T) -> V | T: ...
    @t.overload
    def get(self, key: str, type: cabc.Callable[[V], T]) -> T | None: ...
    @t.overload
    def get(self, key: str, default: T, type: cabc.Callable[[V], T]) -> T: ...
    def get(  # type: ignore[misc]
        self,
        key: K,
        default: V | T | None = None,
        type: cabc.Callable[[V], T] | None = None,
    ) -> V | T | None:
        if self._merge_policies:
            values = self._merged()[0].get(key)

            if not values:
                return default

            if type is None:
                return values[0]

            for value in values:
                try:
                    return type(value)
                except (ValueError, TypeError):
                    continue

            return default

        for d in self.dicts:
            if key in d:
                if type is not None:
                    try:
                        return type(d[key])
                    except (ValueError, TypeError):
                        continue
                return d[key]
        return default

    @t.overload
    def getlist(self, key: K) -> list[V]: ...
    @t.overload
    def getlist(self, key: K, type: cabc.Callable[[V], T]) -> list[T]: ...
    def getlist(
        self,
        key: K,
        type: cabc.Callable[[V], T] | None = None,
        *,
        with_sources: bool = False,
        source: bool | None = None,
    ) -> list[V] | list[T] | list[tuple[V, t.Any]]:
        if source is not None:
            with_sources = source

        if with_sources:
            return self.getlist_with_sources(key)

        if self._merge_policies:
            rv = list(self._merged()[0].get(key, []))

            if type is None:
                return rv

            result = []

            for item in rv:
                try:
                    result.append(type(item))
                except (ValueError, TypeError):
                    pass

            return result

        rv = []
        for d in self.dicts:
            rv.extend(d.getlist(key, type))  # type: ignore[arg-type]
        return rv

    def _keys_impl(self) -> set[K]:
        """This function exists so __len__ can be implemented more efficiently,
        saving one list creation from an iterator.
        """
        if self._merge_policies:
            return set(self._merged()[0])

        return set(k for d in self.dicts for k in d)

    def keys(self) -> cabc.Iterable[K]:  # type: ignore[override]
        return self._keys_impl()

    def __iter__(self) -> cabc.Iterator[K]:
        return iter(self._keys_impl())

    @t.overload  # type: ignore[override]
    def items(self) -> cabc.Iterable[tuple[K, V]]: ...
    @t.overload
    def items(self, multi: t.Literal[True]) -> cabc.Iterable[tuple[K, list[V]]]: ...
    def items(
        self, multi: bool = False
    ) -> cabc.Iterable[tuple[K, V]] | cabc.Iterable[tuple[K, list[V]]]:
        if self._merge_policies:
            values = self._merged()[0]

            for key, items in values.items():
                if multi:
                    yield from ((key, item) for item in items)
                elif items:
                    yield key, items[0]

            return

        found = set()
        for d in self.dicts:
            for key, value in d.items(multi):
                if multi:
                    yield key, value
                elif key not in found:
                    found.add(key)
                    yield key, value

    def values(self) -> cabc.Iterable[V]:  # type: ignore[override]
        for _, value in self.items():
            yield value

    def lists(self) -> cabc.Iterable[tuple[K, list[V]]]:
        if self._merge_policies:
            return self._merged()[0].items()

        rv: dict[K, list[V]] = {}
        for d in self.dicts:
            for key, values in d.lists():
                rv.setdefault(key, []).extend(values)
        return rv.items()

    def listvalues(self) -> cabc.Iterable[list[V]]:
        return (x[1] for x in self.lists())

    def copy(self) -> MultiDict[K, V]:  # type: ignore[override]
        """Return a shallow mutable copy of this object.

        This returns a :class:`MultiDict` representing the data at the
        time of copying. The copy will no longer reflect changes to the
        wrapped dicts.

        .. versionchanged:: 0.15
            Return a mutable :class:`MultiDict`.
        """
        return MultiDict(self)

    def __len__(self) -> int:
        return len(self._keys_impl())

    def __contains__(self, key: K) -> bool:  # type: ignore[override]
        if self._merge_policies:
            return key in self._merged()[0]

        for d in self.dicts:
            if key in d:
                return True
        return False

    def __repr__(self) -> str:
        return f"{type(self).__name__}({self.dicts!r})"


class _ImmutableDict(_ImmutableDictMixin[K, V], dict[K, V]):  # type: ignore[misc]
    """An immutable :class:`dict`.

    .. deprecated:: 3.2
        Will be removed in Werkzeug 4.0. Use ``collections.abc.Mapping``
        instead.

    .. versionadded:: 0.5
    """

    def __repr__(self) -> str:
        return f"{type(self).__name__}({dict.__repr__(self)})"

    def copy(self) -> dict[K, V]:
        """Return a shallow mutable copy of this object.  Keep in mind that
        the standard library's :func:`copy` function is a no-op for this class
        like for any other python immutable type (eg: :class:`tuple`).
        """
        return dict(self)

    def __copy__(self) -> t.Self:
        return self


class ImmutableMultiDict(ImmutableMultiDictMixin[K, V], MultiDict[K, V]):  # type: ignore[misc]
    """An immutable :class:`MultiDict`.

    .. versionadded:: 0.5
    """

    def copy(self) -> MultiDict[K, V]:  # type: ignore[override]
        """Return a shallow mutable copy of this object.  Keep in mind that
        the standard library's :func:`copy` function is a no-op for this class
        like for any other python immutable type (eg: :class:`tuple`).
        """
        return MultiDict(self)

    def __copy__(self) -> t.Self:
        return self


class CallbackDict(dict[K, V]):
    """A dict that calls a function every time it is mutated.

    :param initial: Initial data.
    :param on_update: A function to call every time this dict is mutated. The
        dict is passed as the first argument.
    """

    def __init__(
        self: t.Self,
        initial: cabc.Mapping[K, V] | cabc.Iterable[tuple[K, V]] | None = None,
        /,
        on_update: cabc.Callable[[t.Self], None] | None = None,
    ) -> None:
        if initial is None:
            super().__init__()
        else:
            super().__init__(initial)

        self.on_update = on_update

    @property
    def _on_update(self) -> cabc.Callable[[t.Self], None] | None:
        # compatibility with header datastructures
        return self.on_update

    @_on_update.setter
    def _on_update(self, value: cabc.Callable[[t.Self], None] | None) -> None:
        self.on_update = value

    def __repr__(self) -> str:
        return f"<{type(self).__name__} {super().__repr__()}>"

    def _trigger_on_update(self: t.Self) -> None:
        if self.on_update is not None:
            self.on_update(self)

    def setdefault(
        self,
        key: K,
        default: V = None,  # type: ignore[assignment]
        /,
    ) -> V:
        modified = key not in self
        rv = super().setdefault(key, default)

        if modified:
            self._trigger_on_update()

        return rv

    @t.overload
    def pop(self, key: K, /) -> V: ...
    @t.overload
    def pop(self, key: K, default: V, /) -> V: ...
    @t.overload
    def pop(self, key: K, default: T, /) -> T: ...
    def pop(
        self: t.Self,
        key: K,
        default: V | T = _missing,  # type: ignore[assignment]
        /,
    ) -> V | T:
        modified = key in self

        if default is _missing:
            rv: V | T = super().pop(key)
        else:
            rv = super().pop(key, default)

        if modified:
            self._trigger_on_update()

        return rv

    def __setitem__(self, key: K, value: V) -> None:
        super().__setitem__(key, value)
        self._trigger_on_update()

    def __delitem__(self, key: K) -> None:
        super().__delitem__(key)
        self._trigger_on_update()

    def clear(self) -> None:
        super().clear()
        self._trigger_on_update()

    def popitem(self) -> tuple[K, V]:
        rv = super().popitem()
        self._trigger_on_update()
        return rv

    def update(  # type: ignore[override]
        self,
        arg: cabc.Mapping[K, V] | cabc.Iterable[tuple[K, V]] | None = None,
        /,
        **kwargs: V,
    ) -> None:
        if arg is None:
            super().update(**kwargs)  # type: ignore[call-overload]
        else:
            super().update(arg, **kwargs)

        self._trigger_on_update()

    def __ior__(  # type: ignore[override, misc]
        self, other: cabc.Mapping[K, V] | cabc.Iterable[tuple[K, V]]
    ) -> t.Self:
        rv = super().__ior__(other)
        self._trigger_on_update()
        return rv


if not t.TYPE_CHECKING:

    def __getattr__(name: str) -> t.Any:
        if name == "HeaderSet":
            import warnings

            from .set import HeaderSet

            warnings.warn(
                "'structures.HeaderSet' has moved to 'set.HeaderSet'. The old"
                " location is deprecated and will be removed in Werkzeug 4.0.",
                DeprecationWarning,
                stacklevel=2,
            )
            return HeaderSet

        alts = {
            "ImmutableList": "collections.abc.Sequence",
            "ImmutableDict": "collections.abc.Mapping",
            "ImmutableTypeConversionDict": "ImmutableMultiDict",
            "TypeConversionDict": "MultiDict",
        }

        if name in alts:
            import warnings

            warnings.warn(
                f"The '{name}' class is deprecated and will be removed in"
                f" Werkzeug 4.0. Use '{alts[name]}' instead.",
                DeprecationWarning,
                stacklevel=2,
            )
            return globals()[f"_{name}"]

        raise AttributeError(name)
