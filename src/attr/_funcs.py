# SPDX-License-Identifier: MIT

import copy as _copy
import datetime as _datetime
import decimal as _decimal
import enum as _enum
import types as _types
import uuid as _uuid

from collections.abc import Mapping as _MappingABC

from ._compat import get_generic_base
from ._make import _OBJ_SETATTR, NOTHING, fields
from .exceptions import AttrsAttributeNotFoundError, SnapshotError


_ATOMIC_TYPES = frozenset(
    {
        type(None),
        bool,
        int,
        float,
        str,
        complex,
        bytes,
        type(...),
        type,
        range,
        property,
    }
)

_MISSING = object()

_SNAPSHOT_ATOMIC_BASES = (
    str,
    bytes,
    int,
    float,
    complex,
    _decimal.Decimal,
    _datetime.date,
    _datetime.datetime,
    _datetime.time,
    _datetime.timedelta,
    _uuid.UUID,
    _enum.Enum,
)

_SNAPSHOT_REFERENCE_TYPES = (
    _types.BuiltinFunctionType,
    _types.CodeType,
    _types.FunctionType,
    _types.MethodType,
    _types.ModuleType,
)


class _SnapshotContext:
    """
    State shared by one snapshot traversal.

    ``memo`` maps source identities to snapshot identities so aliases and
    cycles are preserved.  ``failures`` collects unsnapshottable paths so
    callers get the complete picture instead of just the first bad field.
    """

    __slots__ = (
        "copy_rule",
        "copy_rules",
        "dict_factory",
        "failures",
        "filter",
        "memo",
        "mode",
        "on_unsnapshottable",
        "retain_collection_types",
        "tuple_factory",
        "value_serializer",
    )

    def __init__(
        self,
        *,
        mode,
        filter,
        dict_factory,
        tuple_factory,
        retain_collection_types,
        value_serializer,
        copy_rule,
        copy_rules,
        on_unsnapshottable,
    ):
        self.mode = mode
        self.filter = filter
        self.dict_factory = dict_factory
        self.tuple_factory = tuple_factory
        self.retain_collection_types = retain_collection_types
        self.value_serializer = value_serializer
        self.copy_rule = copy_rule
        self.copy_rules = copy_rules
        self.on_unsnapshottable = on_unsnapshottable
        self.memo = {}
        self.failures = {}

    def fail(self, path, value, exc):
        """Record *path* or let the caller provide a replacement value."""
        handler = self.on_unsnapshottable
        if handler == "ignore":
            return value
        if handler == "warn":
            import warnings

            warnings.warn(
                f"cannot snapshot {path}: {exc}",
                RuntimeWarning,
                stacklevel=3,
            )
            return value
        if callable(handler):
            import inspect

            try:
                sig = inspect.signature(handler)
            except (TypeError, ValueError):
                result = handler(path, value, exc)
            else:
                positional = [
                    p
                    for p in sig.parameters.values()
                    if p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD)
                ]
                if len(positional) == 1:
                    result = handler(path)
                elif len(positional) == 2:
                    result = handler(path, value)
                else:
                    result = handler(path, value, exc)
            if result is not _MISSING and result is not NOTHING:
                return result

        self.failures.setdefault(path, exc)
        return value

    def finish(self):
        if self.failures:
            raise SnapshotError(list(self.failures), self.failures)


def _join_path(path, name):
    return f"{path}.{name}" if path else name


def _item_path(path, item):
    try:
        suffix = repr(item)
    except Exception:  # noqa: BLE001
        suffix = f"<{type(item).__name__}>"

    return f"{path}[{suffix}]"


def _is_snapshot_atomic(value):
    """
    Values that can be shared by a snapshot without copying.
    """
    value_type = type(value)
    if value_type in _ATOMIC_TYPES:
        return True
    if isinstance(value, _SNAPSHOT_REFERENCE_TYPES):
        return True
    if isinstance(value, _SNAPSHOT_ATOMIC_BASES):
        # Exclude exact immutable *containers*; they are handled separately.
        return not isinstance(value, (tuple, frozenset))

    return False


def _pop_one(kwargs, names, default=_MISSING):
    found = _MISSING
    for name in names:
        if name in kwargs:
            if found is not _MISSING:
                msg = f"asdict() got multiple values for {name!r}"
                raise TypeError(msg)
            found = kwargs.pop(name)

    if found is _MISSING:
        return default
    return found


def _normalize_snapshot_options(snapshot, kwargs):
    """
    Parse the snapshot-related keyword arguments.

    ``snapshot`` is the documented switch.  A few friendly aliases are
    accepted as well so callers can use the mode without having to remember
    whether their copy hook is called ``copy`` or ``copier``.
    """
    if isinstance(snapshot, _MappingABC) and not isinstance(snapshot, bool):
        kwargs.setdefault("copy_rules", snapshot)
        snapshot = True
    elif callable(snapshot) and not isinstance(snapshot, bool):
        kwargs.setdefault("copy", snapshot)
        snapshot = True

    for flag in ("read_only", "readonly", "freeze", "frozen"):
        if kwargs.pop(flag, False):
            snapshot = True

    copy_rule = _pop_one(
        kwargs,
        (
            "copy",
            "copier",
            "value_copier",
            "snapshot_copy",
            "snapshot_copier",
            "copy_function",
            "copy_func",
            "value_copy",
            "copy_value",
            "copy_rule",
        ),
    )
    copy_rules = _pop_one(kwargs, ("copy_rules", "copy_rules_by_type"))

    deepcopy = kwargs.pop("deepcopy", _MISSING)
    if deepcopy is not _MISSING:
        if deepcopy is True:
            copy_rule = _copy.deepcopy
        elif deepcopy is False:
            copy_rule = None
        elif callable(deepcopy):
            copy_rule = deepcopy
        else:
            msg = "asdict()'s deepcopy argument must be a boolean or callable"
            raise TypeError(msg)
        snapshot = True

    on_unsnapshottable = _pop_one(
        kwargs,
        ("on_unsnapshottable", "on_snapshot_error", "on_error"),
        default=None,
    )
    errors = _pop_one(kwargs, ("snapshot_errors", "errors"))
    if errors is not _MISSING:
        on_unsnapshottable = errors

    strict = kwargs.pop("strict", _MISSING)
    if strict is not _MISSING:
        snapshot = True
        if strict and copy_rule is _MISSING:
            copy_rule = None
        elif not strict and copy_rule is _MISSING:
            copy_rule = _copy.deepcopy

    if copy_rules is not _MISSING and not isinstance(copy_rules, _MappingABC):
        msg = "asdict()'s copy_rules argument must be a mapping"
        raise TypeError(msg)

    if isinstance(copy_rule, _MappingABC):
        if copy_rules is _MISSING:
            copy_rules = copy_rule
        else:
            copy_rules = {**copy_rules, **copy_rule}
        copy_rule = _MISSING

    if copy_rule is True:
        copy_rule = _copy.deepcopy
    elif copy_rule is False:
        copy_rule = None

    if kwargs:
        unexpected = next(iter(kwargs))
        msg = f"asdict() got an unexpected keyword argument {unexpected!r}"
        raise TypeError(msg)

    if copy_rule is not _MISSING or copy_rules is not _MISSING:
        snapshot = True

    # Deep copying is the safe default for ordinary, non-attrs values.
    if snapshot and copy_rule is _MISSING:
        copy_rule = _copy.deepcopy
    if copy_rules is _MISSING:
        copy_rules = {}

    return snapshot, copy_rule, copy_rules, on_unsnapshottable


def _rule_for_value(value, ctx, path):
    if path in ctx.copy_rules:
        return ctx.copy_rules[path]

    value_type = type(value)
    if value_type in ctx.copy_rules:
        return ctx.copy_rules[value_type]

    for candidate, rule in ctx.copy_rules.items():
        try:
            matches = isinstance(value, candidate)
        except TypeError:
            matches = False
        if matches:
            return rule

    return ctx.copy_rule


def _call_copy_rule(rule, value, path):
    if rule in (_copy.copy, _copy.deepcopy):
        return rule(value)
    if isinstance(rule, str):
        if rule == "copy":
            return _copy.copy(value)
        if rule == "deepcopy":
            return _copy.deepcopy(value)
        msg = f"unknown copy rule {rule!r}"
        raise ValueError(msg)
    if not callable(rule):
        msg = f"copy rule {rule!r} is not callable"
        raise TypeError(msg)

    # A custom copier may either take just the value, or value and path.
    import inspect

    try:
        sig = inspect.signature(rule)
    except (TypeError, ValueError):
        return rule(value)

    positional = [
        p
        for p in sig.parameters.values()
        if p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD)
    ]
    has_varargs = any(
        p.kind is p.VAR_POSITIONAL for p in sig.parameters.values()
    )
    if has_varargs or len(positional) >= 2:
        return rule(value, path)

    return rule(value)


def _snapshot_custom(value, ctx, path):
    key = ("custom", id(value))
    if key in ctx.memo:
        return ctx.memo[key]

    rule = _rule_for_value(value, ctx, path)
    if rule is None or rule is False:
        return ctx.fail(
            path,
            value,
            TypeError(f"no copy rule for {type(value).__name__}"),
        )

    try:
        rv = _call_copy_rule(rule, value, path)
    except Exception as exc:  # noqa: BLE001
        return ctx.fail(path, value, exc)

    if rv is _MISSING or rv is NOTHING:
        return ctx.fail(
            path,
            value,
            TypeError(
                f"copy rule produced no value for {type(value).__name__}"
            ),
        )

    ctx.memo[key] = rv
    return rv


def _make_collection(factory, items):
    try:
        return factory(items)
    except TypeError:
        if not issubclass(factory, tuple):
            raise
        # Named tuples take their items as separate arguments.
        return factory(*items)


def _snapshot_sequence(value, ctx, path, *, is_key):
    value_type = type(value)
    if ctx.retain_collection_types:
        factory = value_type
    elif is_key:
        factory = tuple
    else:
        factory = list

    key = ("sequence", id(value), factory)
    if key in ctx.memo:
        return ctx.memo[key]

    # Mutable outputs get an entry before their items are visited, which
    # makes self-referential and aliased containers work naturally.
    if factory is list:
        rv = []
        ctx.memo[key] = rv
        for index, item in enumerate(value):
            rv.append(_snapshot_value(item, ctx, _item_path(path, index)))
        return rv

    if factory is set:
        rv = set()
        ctx.memo[key] = rv
        for index, item in enumerate(value):
            rv.add(_snapshot_value(item, ctx, _item_path(path, index)))
        return rv

    items = [
        _snapshot_value(item, ctx, _item_path(path, index))
        for index, item in enumerate(value)
    ]
    rv = _make_collection(factory, items)
    ctx.memo[key] = rv
    return rv


def _snapshot_dict(value, ctx, path, *, is_key):
    value_type = type(value)
    if ctx.mode == "tuple":
        factory = value_type if ctx.retain_collection_types else dict
    else:
        factory = ctx.dict_factory

    key = ("mapping", id(value), factory)
    if key in ctx.memo:
        return ctx.memo[key]

    rv = factory()
    ctx.memo[key] = rv
    for k, v in value.items():
        rv[_snapshot_value(k, ctx, _item_path(path, k), is_key=True)] = (
            _snapshot_value(v, ctx, _item_path(path, k), is_key=False)
        )

    return rv


def _snapshot_value(value, ctx, path, *, is_key=False):
    if _is_snapshot_atomic(value):
        rv = value
        if ctx.value_serializer is not None:
            rv = ctx.value_serializer(None, None, rv)
        return rv

    if getattr(type(value), "__attrs_attrs__", None) is not None:
        return _snapshot_attrs(value, ctx, path)

    value_type = type(value)
    if issubclass(value_type, (tuple, list, set, frozenset)):
        return _snapshot_sequence(value, ctx, path, is_key=is_key)
    if issubclass(value_type, dict):
        return _snapshot_dict(value, ctx, path, is_key=is_key)

    rv = value
    if ctx.value_serializer is not None:
        rv = ctx.value_serializer(None, None, rv)
    return _snapshot_custom(rv, ctx, path)


def _snapshot_attrs(inst, ctx, path):
    key = ("attrs", id(inst), ctx.mode)
    if key in ctx.memo:
        return ctx.memo[key]

    attrs = fields(inst.__class__)
    rv = ctx.dict_factory() if ctx.mode == "dict" else []
    ctx.memo[key] = rv

    for a in attrs:
        v = getattr(inst, a.name)
        if ctx.filter is not None and not ctx.filter(a, v):
            continue
        if ctx.value_serializer is not None:
            v = ctx.value_serializer(inst, a, v)

        field_path = _join_path(path, a.name)
        exported = _snapshot_value(v, ctx, field_path)
        if ctx.mode == "dict":
            rv[a.name] = exported
        else:
            rv.append(exported)

    if ctx.mode == "tuple":
        rv = _make_collection(ctx.tuple_factory, rv)
        ctx.memo[key] = rv

    return rv


def asdict(
    inst,
    recurse=True,
    filter=None,
    dict_factory=dict,
    retain_collection_types=False,
    value_serializer=None,
    snapshot=False,
    **kwargs,
):
    """
    Return the *attrs* attribute values of *inst* as a dict.

    Optionally recurse into other *attrs*-decorated classes.

    Args:
        inst: Instance of an *attrs*-decorated class.

        recurse (bool): Recurse into classes that are also *attrs*-decorated.

        filter (~typing.Callable):
            A callable whose return code determines whether an attribute or
            element is included (`True`) or dropped (`False`).  Is called with
            the `attrs.Attribute` as the first argument and the value as the
            second argument.

        dict_factory (~typing.Callable):
            A callable to produce dictionaries from.  For example, to produce
            ordered dictionaries instead of normal Python dictionaries, pass in
            ``collections.OrderedDict``.

        retain_collection_types (bool):
            Do not convert to `list` when encountering an attribute whose type
            is `tuple` or `set`.  Only meaningful if *recurse* is `True`.

        value_serializer (typing.Callable | None):
            A hook that is called for every attribute or dict key/value.  It
            receives the current instance, field and value and must return the
            (updated) value.  The hook is run *after* the optional *filter* has
            been applied.

        snapshot (bool):
            Create a detached, read-only-in-intent snapshot instead of a
            shallow export.  Containers are copied recursively, attrs
            instances are exported once and reused for every alias, and
            ordinary custom values are copied according to *copy* or
            *copy_rules*.  Paths that cannot be copied are reported together
            using `attrs.exceptions.SnapshotError`.

            Since this is a keyword-only compatibility extension, the default
            remains a regular `asdict`.

        copy (typing.Callable | Mapping[type, typing.Callable] | None):
            How to copy ordinary custom values.  A callable receives the value
            (and, when it accepts two arguments, its field path); a mapping
            maps types to such callables.  ``None`` disables copying and makes
            opaque values unsnapshottable.

    Returns:
        Return type of *dict_factory*.

    Raises:
        attrs.exceptions.NotAnAttrsClassError:
            If *cls* is not an *attrs* class.

    ..  versionadded:: 16.0.0 *dict_factory*
    ..  versionadded:: 16.1.0 *retain_collection_types*
    ..  versionadded:: 20.3.0 *value_serializer*
    ..  versionadded:: 21.3.0
        If a dict has a collection for a key, it is serialized as a tuple.
    ..  versionadded:: 26.2.0 *snapshot* and *copy*
    """
    snapshot, copy_rule, copy_rules, on_unsnapshottable = (
        _normalize_snapshot_options(snapshot, kwargs)
    )
    if snapshot:
        ctx = _SnapshotContext(
            mode="dict",
            filter=filter,
            dict_factory=dict_factory,
            tuple_factory=tuple,
            retain_collection_types=retain_collection_types,
            value_serializer=value_serializer,
            copy_rule=copy_rule,
            copy_rules=copy_rules,
            on_unsnapshottable=on_unsnapshottable,
        )
        rv = _snapshot_attrs(inst, ctx, "")
        ctx.finish()
        return rv

    attrs = fields(inst.__class__)
    rv = dict_factory()
    for a in attrs:
        v = getattr(inst, a.name)
        if filter is not None and not filter(a, v):
            continue

        if value_serializer is not None:
            v = value_serializer(inst, a, v)

        if recurse is True:
            value_type = type(v)
            if value_type in _ATOMIC_TYPES:
                rv[a.name] = v
            elif has(value_type):
                rv[a.name] = asdict(
                    v,
                    recurse=True,
                    filter=filter,
                    dict_factory=dict_factory,
                    retain_collection_types=retain_collection_types,
                    value_serializer=value_serializer,
                )
            elif issubclass(value_type, (tuple, list, set, frozenset)):
                cf = value_type if retain_collection_types is True else list
                items = [
                    _asdict_anything(
                        i,
                        is_key=False,
                        filter=filter,
                        dict_factory=dict_factory,
                        retain_collection_types=retain_collection_types,
                        value_serializer=value_serializer,
                    )
                    for i in v
                ]
                try:
                    rv[a.name] = cf(items)
                except TypeError:
                    if not issubclass(cf, tuple):
                        raise
                    # Workaround for TypeError: cf.__new__() missing 1 required
                    # positional argument (which appears, for a namedturle)
                    rv[a.name] = cf(*items)
            elif issubclass(value_type, dict):
                df = dict_factory
                rv[a.name] = df(
                    (
                        _asdict_anything(
                            kk,
                            is_key=True,
                            filter=filter,
                            dict_factory=df,
                            retain_collection_types=retain_collection_types,
                            value_serializer=value_serializer,
                        ),
                        _asdict_anything(
                            vv,
                            is_key=False,
                            filter=filter,
                            dict_factory=df,
                            retain_collection_types=retain_collection_types,
                            value_serializer=value_serializer,
                        ),
                    )
                    for kk, vv in v.items()
                )
            else:
                rv[a.name] = v
        else:
            rv[a.name] = v
    return rv


def _asdict_anything(
    val,
    is_key,
    filter,
    dict_factory,
    retain_collection_types,
    value_serializer,
):
    """
    ``asdict`` only works on attrs instances, this works on anything.
    """
    val_type = type(val)
    if val_type in _ATOMIC_TYPES:
        rv = val
        if value_serializer is not None:
            rv = value_serializer(None, None, rv)
    elif getattr(val_type, "__attrs_attrs__", None) is not None:
        # Attrs class.
        rv = asdict(
            val,
            recurse=True,
            filter=filter,
            dict_factory=dict_factory,
            retain_collection_types=retain_collection_types,
            value_serializer=value_serializer,
        )
    elif issubclass(val_type, (tuple, list, set, frozenset)):
        if retain_collection_types is True:
            cf = val.__class__
        elif is_key:
            cf = tuple
        else:
            cf = list

        rv = cf(
            [
                _asdict_anything(
                    i,
                    is_key=False,
                    filter=filter,
                    dict_factory=dict_factory,
                    retain_collection_types=retain_collection_types,
                    value_serializer=value_serializer,
                )
                for i in val
            ]
        )
    elif issubclass(val_type, dict):
        df = dict_factory
        rv = df(
            (
                _asdict_anything(
                    kk,
                    is_key=True,
                    filter=filter,
                    dict_factory=df,
                    retain_collection_types=retain_collection_types,
                    value_serializer=value_serializer,
                ),
                _asdict_anything(
                    vv,
                    is_key=False,
                    filter=filter,
                    dict_factory=df,
                    retain_collection_types=retain_collection_types,
                    value_serializer=value_serializer,
                ),
            )
            for kk, vv in val.items()
        )
    else:
        rv = val
        if value_serializer is not None:
            rv = value_serializer(None, None, rv)

    return rv


def astuple(
    inst,
    recurse=True,
    filter=None,
    tuple_factory=tuple,
    retain_collection_types=False,
    snapshot=False,
    **kwargs,
):
    """
    Return the *attrs* attribute values of *inst* as a tuple.

    Optionally recurse into other *attrs*-decorated classes.

    Args:
        inst: Instance of an *attrs*-decorated class.

        recurse (bool):
            Recurse into classes that are also *attrs*-decorated.

        filter (~typing.Callable):
            A callable whose return code determines whether an attribute or
            element is included (`True`) or dropped (`False`).  Is called with
            the `attrs.Attribute` as the first argument and the value as the
            second argument.

        tuple_factory (~typing.Callable):
            A callable to produce tuples from. For example, to produce lists
            instead of tuples.

        retain_collection_types (bool):
            Do not convert to `list` or `dict` when encountering an attribute
            which type is `tuple`, `dict` or `set`. Only meaningful if
            *recurse* is `True`.

        snapshot (bool):
            Create a detached snapshot with the same aliasing and copy
            semantics as `asdict(..., snapshot=True)`.

    Returns:
        Return type of *tuple_factory*

    Raises:
        attrs.exceptions.NotAnAttrsClassError:
            If *cls* is not an *attrs* class.

    ..  versionadded:: 16.2.0
    ..  versionadded:: 26.2.0 *snapshot*
    """
    snapshot, copy_rule, copy_rules, on_unsnapshottable = (
        _normalize_snapshot_options(snapshot, kwargs)
    )
    if snapshot:
        ctx = _SnapshotContext(
            mode="tuple",
            filter=filter,
            dict_factory=dict,
            tuple_factory=tuple_factory,
            retain_collection_types=retain_collection_types,
            value_serializer=None,
            copy_rule=copy_rule,
            copy_rules=copy_rules,
            on_unsnapshottable=on_unsnapshottable,
        )
        rv = _snapshot_attrs(inst, ctx, "")
        ctx.finish()
        return rv

    attrs = fields(inst.__class__)
    rv = []
    retain = retain_collection_types  # Very long. :/
    for a in attrs:
        v = getattr(inst, a.name)
        if filter is not None and not filter(a, v):
            continue
        value_type = type(v)
        if recurse is True:
            if value_type in _ATOMIC_TYPES:
                rv.append(v)
            elif has(value_type):
                rv.append(
                    astuple(
                        v,
                        recurse=True,
                        filter=filter,
                        tuple_factory=tuple_factory,
                        retain_collection_types=retain,
                    )
                )
            elif issubclass(value_type, (tuple, list, set, frozenset)):
                cf = v.__class__ if retain is True else list
                items = [
                    (
                        astuple(
                            j,
                            recurse=True,
                            filter=filter,
                            tuple_factory=tuple_factory,
                            retain_collection_types=retain,
                        )
                        if type(j) not in _ATOMIC_TYPES and has(j.__class__)
                        else j
                    )
                    for j in v
                ]
                try:
                    rv.append(cf(items))
                except TypeError:
                    if not issubclass(cf, tuple):
                        raise
                    # Workaround for TypeError: cf.__new__() missing 1 required
                    # positional argument (which appears, for a namedturle)
                    rv.append(cf(*items))
            elif issubclass(value_type, dict):
                df = value_type if retain is True else dict
                rv.append(
                    df(
                        (
                            (
                                astuple(
                                    kk,
                                    tuple_factory=tuple_factory,
                                    retain_collection_types=retain,
                                )
                                if type(kk) not in _ATOMIC_TYPES
                                and has(kk.__class__)
                                else kk
                            ),
                            (
                                astuple(
                                    vv,
                                    tuple_factory=tuple_factory,
                                    retain_collection_types=retain,
                                )
                                if type(vv) not in _ATOMIC_TYPES
                                and has(vv.__class__)
                                else vv
                            ),
                        )
                        for kk, vv in v.items()
                    )
                )
            else:
                rv.append(v)
        else:
            rv.append(v)

    return rv if tuple_factory is list else tuple_factory(rv)


def snapshot(
    inst,
    *,
    recurse=True,
    filter=None,
    dict_factory=dict,
    retain_collection_types=False,
    value_serializer=None,
    **kwargs,
):
    """
    Return a detached snapshot of *inst* as a dict.

    This is a convenience wrapper around
    ``asdict(inst, snapshot=True, ...)`` with the same arguments.

    .. versionadded:: 26.2.0
    """
    return asdict(
        inst,
        recurse=recurse,
        filter=filter,
        dict_factory=dict_factory,
        retain_collection_types=retain_collection_types,
        value_serializer=value_serializer,
        snapshot=True,
        **kwargs,
    )


def has(cls):
    """
    Check whether *cls* is a class with *attrs* attributes.

    Args:
        cls (type): Class to introspect.

    Raises:
        TypeError: If *cls* is not a class.

    Returns:
        bool:
    """
    attrs = getattr(cls, "__attrs_attrs__", None)
    if attrs is not None:
        return True

    # No attrs, maybe it's a specialized generic (A[str])?
    generic_base = get_generic_base(cls)
    if generic_base is not None:
        generic_attrs = getattr(generic_base, "__attrs_attrs__", None)
        if generic_attrs is not None:
            # Stick it on here for speed next time.
            cls.__attrs_attrs__ = generic_attrs
        return generic_attrs is not None
    return False


def assoc(inst, **changes):
    """
    Copy *inst* and apply *changes*.

    This is different from `evolve` that applies the changes to the arguments
    that create the new instance.

    `evolve`'s behavior is preferable, but there are `edge cases`_ where it
    doesn't work. Therefore `assoc` is deprecated, but will not be removed.

    .. _`edge cases`: https://github.com/python-attrs/attrs/issues/251

    Args:
        inst: Instance of a class with *attrs* attributes.

        changes: Keyword changes in the new copy.

    Returns:
        A copy of inst with *changes* incorporated.

    Raises:
        attrs.exceptions.AttrsAttributeNotFoundError:
            If *attr_name* couldn't be found on *cls*.

        attrs.exceptions.NotAnAttrsClassError:
            If *cls* is not an *attrs* class.

    ..  deprecated:: 17.1.0
        Use `attrs.evolve` instead if you can. This function will not be
        removed du to the slightly different approach compared to
        `attrs.evolve`, though.
    """
    import copy

    new = copy.copy(inst)
    attrs = fields(inst.__class__)
    for k, v in changes.items():
        a = getattr(attrs, k, NOTHING)
        if a is NOTHING:
            msg = f"{k} is not an attrs attribute on {new.__class__}."
            raise AttrsAttributeNotFoundError(msg)
        _OBJ_SETATTR(new, k, v)
    return new


def resolve_types(
    cls, globalns=None, localns=None, attribs=None, include_extras=True
):
    """
    Resolve any strings and forward annotations in type annotations.

    This is only required if you need concrete types in :class:`Attribute`'s
    *type* field. In other words, you don't need to resolve your types if you
    only use them for static type checking.

    With no arguments, names will be looked up in the module in which the class
    was created. If this is not what you want, for example, if the name only
    exists inside a method, you may pass *globalns* or *localns* to specify
    other dictionaries in which to look up these names. See the docs of
    `typing.get_type_hints` for more details.

    Args:
        cls (type): Class to resolve.

        globalns (dict | None): Dictionary containing global variables.

        localns (dict | None): Dictionary containing local variables.

        attribs (list | None):
            List of attribs for the given class. This is necessary when calling
            from inside a ``field_transformer`` since *cls* is not an *attrs*
            class yet.

        include_extras (bool):
            Resolve more accurately by passing ``include_extras=True`` to
            `typing.get_type_hints`.

    Raises:
        TypeError: If *cls* is not a class.

        attrs.exceptions.NotAnAttrsClassError:
            If *cls* is not an *attrs* class and you didn't pass any attribs.

        NameError: If types cannot be resolved because of missing variables.

    Returns:
        *cls* so you can use this function also as a class decorator. Please
        note that you have to apply it **after** `attrs.define`. That means the
        decorator has to come in the line **before** `attrs.define`.

    ..  versionadded:: 20.1.0
    ..  versionadded:: 21.1.0 *attribs*
    ..  versionadded:: 23.1.0 *include_extras*
    """
    # Since calling get_type_hints is expensive we cache whether we've
    # done it already.
    if getattr(cls, "__attrs_types_resolved__", None) != cls:
        import typing

        kwargs = {
            "globalns": globalns,
            "localns": localns,
            "include_extras": include_extras,
        }

        hints = typing.get_type_hints(cls, **kwargs)
        for field in fields(cls) if attribs is None else attribs:
            if field.name in hints:
                # Since fields have been frozen we must work around it.
                _OBJ_SETATTR(field, "type", hints[field.name])
        # We store the class we resolved so that subclasses know they haven't
        # been resolved.
        cls.__attrs_types_resolved__ = cls

    # Return the class so you can use it as a decorator too.
    return cls
