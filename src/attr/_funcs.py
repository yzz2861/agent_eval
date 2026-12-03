# SPDX-License-Identifier: MIT


import importlib

from ._compat import get_generic_base
from ._make import _OBJ_SETATTR, NOTHING, Factory, fields
from .exceptions import (
    AttrsAttributeNotFoundError,
    ReferenceCycleError,
    UnrestorableError,
)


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


_CLASS_KEY = "__attrs_class__"
_REF_KEY = "__attrs_ref__"
_DEF_KEY = "__attrs_def__"
_DEF_VALUE_KEY = "value"
_DEF_CONTAINER_KEY = "__attrs_container__"
_DEF_KEYS = frozenset({_DEF_KEY, _DEF_VALUE_KEY, _DEF_CONTAINER_KEY})

# Exact container types that get a transferable identity when
# *retain_references* is active. Subclasses keep the historical behavior
# and are serialized without identities.
_TRACKABLE_CONTAINER_TYPES = frozenset({list, tuple, set, frozenset, dict})

# Sentinel for definitions that are currently being reconstructed.
_IN_PROGRESS = object()


class _RefTracker:
    """
    Bookkeeping for `asdict`'s *retain_references*: maps live objects to
    the transferable identities that end up in the serialized structure.
    """

    __slots__ = ("allow_cycles", "memo", "next_id", "used")

    def __init__(self, allow_cycles):
        self.allow_cycles = allow_cycles
        self.memo = {}  # id(obj) -> (ref_id, serialization_done)
        self.used = set()  # ref_ids that are referenced at least once
        self.next_id = 1

    def wrap(self, obj, serialize):
        """
        Return a reference if *obj* has been seen before, otherwise run
        *serialize* and wrap its result into a definition that carries
        the transferable identity of *obj*.
        """
        entry = self.memo.get(id(obj))
        if entry is not None:
            ref_id, done = entry
            if not done and not self.allow_cycles:
                msg = (
                    "Detected a reference cycle while serializing "
                    f"{obj!r}, but allow_cycles is False."
                )
                raise ReferenceCycleError(msg)
            self.used.add(ref_id)
            return {_REF_KEY: ref_id}

        ref_id = self.next_id
        self.next_id += 1
        self.memo[id(obj)] = (ref_id, False)
        serialized = serialize()
        self.memo[id(obj)] = (ref_id, True)
        return {_DEF_KEY: ref_id, _DEF_VALUE_KEY: serialized}


def _is_definition(node):
    return type(node) is dict and _DEF_KEY in node and set(node) <= _DEF_KEYS


def _wrap_container(tracker, container, container_type, serialize):
    """
    Track *container*'s identity and annotate the definition with the
    container kind so it can be rebuilt later.
    """
    wrapped = tracker.wrap(container, serialize)
    if _DEF_KEY in wrapped:
        wrapped[_DEF_CONTAINER_KEY] = container_type.__name__
    return wrapped


def _strip_unused_definitions(node, used):
    """
    Remove definitions whose identity is never referenced, so only
    genuinely shared nodes carry one in the final structure.
    """
    if _is_definition(node):
        value = _strip_unused_definitions(node[_DEF_VALUE_KEY], used)
        if node[_DEF_KEY] not in used:
            return value
        node[_DEF_VALUE_KEY] = value
        return node
    if isinstance(node, dict):
        return type(node)(
            (k, _strip_unused_definitions(v, used)) for k, v in node.items()
        )
    if isinstance(node, list):
        return [_strip_unused_definitions(item, used) for item in node]
    if isinstance(node, tuple):
        return tuple(_strip_unused_definitions(item, used) for item in node)
    return node


def asdict(
    inst,
    recurse=True,
    filter=None,
    dict_factory=dict,
    retain_collection_types=False,
    value_serializer=None,
    retain_references=False,
    allow_cycles=True,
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

        retain_references (bool):
            Give *attrs* instances and builtin containers that are
            referenced more than once -- or cyclically -- a transferable
            identity, so that a later `restore_references` call can
            restore the original sharing.  Only meaningful if *recurse* is
            `True`.

        allow_cycles (bool):
            Allow reference cycles when *retain_references* is active.  If
            `False`, encountering a cycle raises
            `attrs.exceptions.ReferenceCycleError`.  Cycles that run
            through immutable containers can't be reconstructed and are
            reported by `restore_references`.

    Returns:
        Return type of *dict_factory*.

    Raises:
        attrs.exceptions.NotAnAttrsClassError:
            If *cls* is not an *attrs* class.

        attrs.exceptions.ReferenceCycleError:
            If *retain_references* is active, *allow_cycles* is `False`,
            and a reference cycle is detected.

    ..  versionadded:: 16.0.0 *dict_factory*
    ..  versionadded:: 16.1.0 *retain_collection_types*
    ..  versionadded:: 20.3.0 *value_serializer*
    ..  versionadded:: 21.3.0
        If a dict has a collection for a key, it is serialized as a tuple.
    ..  versionadded:: 26.2.0 *retain_references* and *allow_cycles*
    """
    tracker = _RefTracker(allow_cycles) if retain_references else None
    rv = _asdict(
        inst,
        recurse=recurse,
        filter=filter,
        dict_factory=dict_factory,
        retain_collection_types=retain_collection_types,
        value_serializer=value_serializer,
        tracker=tracker,
    )
    if tracker is not None:
        rv = _strip_unused_definitions(rv, tracker.used)
    return rv


def _asdict(
    inst,
    recurse,
    filter,
    dict_factory,
    retain_collection_types,
    value_serializer,
    tracker,
):
    """
    Serialize *inst*, tracking its identity if *tracker* is not None.
    """
    if tracker is None:
        return _asdict_fields(
            inst,
            recurse=recurse,
            filter=filter,
            dict_factory=dict_factory,
            retain_collection_types=retain_collection_types,
            value_serializer=value_serializer,
            tracker=tracker,
        )
    return tracker.wrap(
        inst,
        lambda: _asdict_fields(
            inst,
            recurse=recurse,
            filter=filter,
            dict_factory=dict_factory,
            retain_collection_types=retain_collection_types,
            value_serializer=value_serializer,
            tracker=tracker,
        ),
    )


def _asdict_fields(
    inst,
    recurse,
    filter,
    dict_factory,
    retain_collection_types,
    value_serializer,
    tracker,
):
    attrs = fields(inst.__class__)
    rv = dict_factory()
    if tracker is not None:
        cls = inst.__class__
        rv[_CLASS_KEY] = f"{cls.__module__}:{cls.__qualname__}"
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
                rv[a.name] = _asdict(
                    v,
                    recurse=True,
                    filter=filter,
                    dict_factory=dict_factory,
                    retain_collection_types=retain_collection_types,
                    value_serializer=value_serializer,
                    tracker=tracker,
                )
            elif issubclass(value_type, (tuple, list, set, frozenset)):
                cf = value_type if retain_collection_types is True else list

                def serialize(value=v, cf=cf):
                    items = [
                        _asdict_anything(
                            i,
                            is_key=False,
                            filter=filter,
                            dict_factory=dict_factory,
                            retain_collection_types=retain_collection_types,
                            value_serializer=value_serializer,
                            tracker=tracker,
                        )
                        for i in value
                    ]
                    try:
                        return cf(items)
                    except TypeError:
                        if not issubclass(cf, tuple):
                            raise
                        # Workaround for TypeError: cf.__new__() missing 1
                        # required positional argument (which appears, for a
                        # namedtuple)
                        return cf(*items)

                if (
                    tracker is not None
                    and value_type in _TRACKABLE_CONTAINER_TYPES
                ):
                    rv[a.name] = _wrap_container(
                        tracker, v, value_type, serialize
                    )
                else:
                    rv[a.name] = serialize()
            elif issubclass(value_type, dict):
                df = dict_factory

                def serialize(value=v, df=df, retain=retain_collection_types):
                    return df(
                        (
                            _asdict_anything(
                                kk,
                                is_key=True,
                                filter=filter,
                                dict_factory=df,
                                retain_collection_types=retain,
                                value_serializer=value_serializer,
                                tracker=tracker,
                            ),
                            _asdict_anything(
                                vv,
                                is_key=False,
                                filter=filter,
                                dict_factory=df,
                                retain_collection_types=retain,
                                value_serializer=value_serializer,
                                tracker=tracker,
                            ),
                        )
                        for kk, vv in value.items()
                    )

                if tracker is not None and value_type is dict:
                    rv[a.name] = _wrap_container(
                        tracker, v, value_type, serialize
                    )
                else:
                    rv[a.name] = serialize()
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
    tracker=None,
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
        rv = _asdict(
            val,
            recurse=True,
            filter=filter,
            dict_factory=dict_factory,
            retain_collection_types=retain_collection_types,
            value_serializer=value_serializer,
            tracker=tracker,
        )
    elif issubclass(val_type, (tuple, list, set, frozenset)):
        if retain_collection_types is True:
            cf = val.__class__
        elif is_key:
            cf = tuple
        else:
            cf = list

        def serialize(value=val, cf=cf):
            return cf(
                [
                    _asdict_anything(
                        i,
                        is_key=False,
                        filter=filter,
                        dict_factory=dict_factory,
                        retain_collection_types=retain_collection_types,
                        value_serializer=value_serializer,
                        tracker=tracker,
                    )
                    for i in value
                ]
            )

        if tracker is not None and val_type in _TRACKABLE_CONTAINER_TYPES:
            rv = _wrap_container(tracker, val, val_type, serialize)
        else:
            rv = serialize()
    elif issubclass(val_type, dict):
        df = dict_factory

        def serialize(value=val, df=df):
            return df(
                (
                    _asdict_anything(
                        kk,
                        is_key=True,
                        filter=filter,
                        dict_factory=df,
                        retain_collection_types=retain_collection_types,
                        value_serializer=value_serializer,
                        tracker=tracker,
                    ),
                    _asdict_anything(
                        vv,
                        is_key=False,
                        filter=filter,
                        dict_factory=df,
                        retain_collection_types=retain_collection_types,
                        value_serializer=value_serializer,
                        tracker=tracker,
                    ),
                )
                for kk, vv in value.items()
            )

        if tracker is not None and val_type is dict:
            rv = _wrap_container(tracker, val, val_type, serialize)
        else:
            rv = serialize()
    else:
        rv = val
        if value_serializer is not None:
            rv = value_serializer(None, None, rv)

    return rv


_CONTAINER_FACTORIES = {
    "list": list,
    "tuple": tuple,
    "set": set,
    "frozenset": frozenset,
    "dict": dict,
}


def restore_references(data, *, classes=None):
    """
    Rebuild an object graph that has been serialized using
    `asdict(..., retain_references=True)`, restoring the original
    identity relationships: nodes that were shared at serialization time
    are shared again, while equal-but-independent nodes stay independent.

    Args:
        data:
            A structure produced by `asdict` with
            ``retain_references=True``.

        classes (~collections.abc.Iterable[type] |
        ~collections.abc.Mapping[str, type] | None):
            Classes used to resolve serialized classes that can't be
            imported -- for example classes defined within a function.  A
            mapping is used as-is, an iterable of classes is indexed by
            their (qualified) names.

    Returns:
        The reconstructed object graph.

    Raises:
        attrs.exceptions.UnrestorableError:
            If the structure can't be fully reconstructed -- for example
            because a reference has no matching definition, or a field
            without a default has been filtered out during serialization.
            The exception's *problems* attribute lists every problem that
            has been found.

    ..  versionadded:: 26.2.0
    """
    registry = _build_class_registry(classes)
    memo = {}
    problems = []
    rv = _restore_node(data, memo, problems, registry, "$")
    if problems:
        raise UnrestorableError(problems)
    return rv


def _build_class_registry(classes):
    if classes is None:
        return {}
    if isinstance(classes, dict):
        return dict(classes)
    registry = {}
    for cls in classes:
        registry[f"{cls.__module__}:{cls.__qualname__}"] = cls
        registry[cls.__qualname__] = cls
        registry[cls.__name__] = cls
    return registry


def _resolve_class(path, registry):
    cls = registry.get(path)
    if cls is not None:
        return cls
    module_name, _, qualname = path.partition(":")
    if module_name and qualname:
        try:
            obj = importlib.import_module(module_name)
            for part in qualname.split("."):
                if part == "<locals>":
                    raise AttributeError(part)
                obj = getattr(obj, part)
        except (ImportError, AttributeError):
            pass
        else:
            return obj
    return registry.get(qualname) or registry.get(qualname.rsplit(".", 1)[-1])


def _restore_node(node, memo, problems, registry, path):
    if isinstance(node, dict):
        keys = set(node)
        if keys == {_REF_KEY}:
            ref_id = node[_REF_KEY]
            target = memo.get(ref_id)
            if target is None:
                problems.append(
                    f"{path}: reference {ref_id} has no definition; the "
                    "defining node is missing (filtered out during "
                    "serialization or lost in transit?)"
                )
                return None
            if target is _IN_PROGRESS:
                problems.append(
                    f"{path}: reference {ref_id} points into an immutable "
                    "container that is still being built; cycles through "
                    "tuples, sets, and frozensets can't be reconstructed"
                )
                return None
            return target
        if _DEF_KEY in keys and keys <= _DEF_KEYS:
            ref_id = node[_DEF_KEY]
            value = node[_DEF_VALUE_KEY]
            kind = node.get(_DEF_CONTAINER_KEY)
            if kind is None:
                return _restore_instance(
                    ref_id, value, memo, problems, registry, path
                )
            return _restore_container(
                ref_id, kind, value, memo, problems, registry, path
            )
        if _CLASS_KEY in node:
            return _restore_instance(
                None, node, memo, problems, registry, path
            )
        return {
            _restore_node(k, memo, problems, registry, path): _restore_node(
                v, memo, problems, registry, f"{path}[{k!r}]"
            )
            for k, v in node.items()
        }
    if isinstance(node, list):
        return [
            _restore_node(item, memo, problems, registry, f"{path}[{i}]")
            for i, item in enumerate(node)
        ]
    if isinstance(node, tuple):
        return tuple(
            _restore_node(item, memo, problems, registry, f"{path}[{i}]")
            for i, item in enumerate(node)
        )
    if isinstance(node, (set, frozenset)):
        return type(node)(
            _restore_node(item, memo, problems, registry, path)
            for item in node
        )
    return node


def _restore_instance(ref_id, data, memo, problems, registry, path):
    class_path = data.get(_CLASS_KEY)
    cls = _resolve_class(class_path, registry) if class_path else None
    if cls is None or not has(cls):
        problems.append(
            f"{path}: can't resolve attrs class {class_path!r}; pass it "
            "using the classes argument"
        )
        return None

    inst = object.__new__(cls)
    if ref_id is not None:
        memo[ref_id] = inst
    for a in fields(cls):
        if a.name in data:
            value = _restore_node(
                data[a.name], memo, problems, registry, f"{path}.{a.name}"
            )
        elif isinstance(a.default, Factory):
            factory = a.default.factory
            value = factory(inst) if a.default.takes_self else factory()
        elif a.default is not NOTHING:
            value = a.default
        else:
            problems.append(
                f"{path}: field {a.name!r} of "
                f"{cls.__module__}.{cls.__qualname__} is missing (filtered "
                "out during serialization?) and has no default"
            )
            continue
        _OBJ_SETATTR(inst, a.name, value)
    return inst


def _restore_container(ref_id, kind, value, memo, problems, registry, path):
    factory = _CONTAINER_FACTORIES.get(kind)
    if factory is None:
        problems.append(f"{path}: unknown container kind {kind!r}")
        return None

    if factory is list:
        rv = []
        memo[ref_id] = rv
        rv.extend(
            _restore_node(item, memo, problems, registry, f"{path}[{i}]")
            for i, item in enumerate(value)
        )
        return rv
    if factory is dict:
        rv = {}
        memo[ref_id] = rv
        for k, v in value.items():
            rk = _restore_node(k, memo, problems, registry, path)
            rv[rk] = _restore_node(
                v, memo, problems, registry, f"{path}[{k!r}]"
            )
        return rv

    # Immutable containers can't be filled after creation, so references
    # to them from within their own subtree can't be satisfied and end up
    # in the report.
    memo[ref_id] = _IN_PROGRESS
    items = [
        _restore_node(item, memo, problems, registry, f"{path}[{i}]")
        for i, item in enumerate(value)
    ]
    rv = factory(items)
    memo[ref_id] = rv
    return rv


def astuple(
    inst,
    recurse=True,
    filter=None,
    tuple_factory=tuple,
    retain_collection_types=False,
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

    Returns:
        Return type of *tuple_factory*

    Raises:
        attrs.exceptions.NotAnAttrsClassError:
            If *cls* is not an *attrs* class.

    ..  versionadded:: 16.2.0
    """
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
