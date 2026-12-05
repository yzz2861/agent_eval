"""Key functions for memoizing decorators."""

import inspect

__all__ = (
    "hashkey",
    "methodkey",
    "signaturekey",
    "signaturemethodkey",
    "typedkey",
    "typedmethodkey",
    "typedsignaturekey",
    "typedsignaturemethodkey",
)


class _HashedTuple(tuple):
    """A tuple subclass formerly used for cache keys.

    Keys are now plain tuples: the key functions return their argument
    tuple as is, saving a copy into a subclass instance on every call.
    The class remains as the kwargs separator and for loading keys
    pickled by earlier versions, which compare equal to plain tuples.

    """


# A sentinel for separating args from kwargs.  Using the class itself
# ensures uniqueness and preserves identity when pickling/unpickling.
_kwmark = (_HashedTuple,)


def hashkey(*args, **kwargs):
    """Return a cache key for the specified hashable arguments."""

    if kwargs:
        return args + _kwmark + tuple(sorted(kwargs.items()))
    else:
        return args


def methodkey(self, /, *args, **kwargs):
    """Return a cache key for use with cached methods."""

    if kwargs:
        return args + _kwmark + tuple(sorted(kwargs.items()))
    else:
        return args


def typedkey(*args, **kwargs):
    """Return a typed cache key for the specified hashable arguments."""

    if kwargs:
        sorted_kwargs = tuple(sorted(kwargs.items()))
        key = args + _kwmark + sorted_kwargs
        key += tuple([type(v) for _, v in sorted_kwargs])
    else:
        key = args
    return key + tuple(map(type, args))


def typedmethodkey(self, /, *args, **kwargs):
    """Return a typed cache key for use with cached methods."""

    if kwargs:
        sorted_kwargs = tuple(sorted(kwargs.items()))
        key = args + _kwmark + sorted_kwargs
        key += tuple([type(v) for _, v in sorted_kwargs])
    else:
        key = args
    return key + tuple(map(type, args))


def _signature_type(value):
    if isinstance(value, tuple):
        return (type(value), tuple(map(type, value)))
    return type(value)


def signaturekey(func, *, namespace=None):
    """Return a signature-aware cache key function."""

    return _signature_key_factory(func, namespace, False, False)


def signaturemethodkey(func, *, namespace=None):
    """Return a signature-aware cache key function for cached methods."""

    return _signature_key_factory(func, namespace, False, True)


def typedsignaturekey(func, *, namespace=None):
    """Return a typed signature-aware cache key function."""

    return _signature_key_factory(func, namespace, True, False)


def typedsignaturemethodkey(func, *, namespace=None):
    """Return a typed signature-aware cache key function for cached methods."""

    return _signature_key_factory(func, namespace, True, True)


def _signature_key_factory(func, namespace, typed, method):
    signature = inspect.signature(func)
    parameters = tuple(signature.parameters.values())
    if method:
        method_parameters = parameters[1:]
    else:
        method_parameters = parameters
    kinds = tuple(parameter.kind for parameter in method_parameters)
    names = tuple(parameter.name for parameter in method_parameters)
    if namespace is None:
        namespace = (func.__module__, func.__qualname__)
    hash(namespace)
    variadic_keyword = next(
        (
            parameter.name
            for parameter in parameters
            if parameter.kind is inspect.Parameter.VAR_KEYWORD
        ),
        None,
    )

    def key(*args, **kwargs):
        bound = signature.bind(*args, **kwargs)
        bound.apply_defaults()
        values = tuple(
            tuple(sorted(bound.arguments[name].items()))
            if name == variadic_keyword
            else bound.arguments.get(
                name,
                () if kind is inspect.Parameter.VAR_POSITIONAL else None,
            )
            for name, kind in zip(names, kinds)
        )
        cache_key = (namespace, tuple(zip(kinds, values)))
        if typed:
            type_values = tuple(
                tuple((name, type(value)) for name, value in item)
                if name == variadic_keyword
                else _signature_type(item)
                for name, item in zip(names, values)
            )
            cache_key += (_kwmark, type_values)
        return cache_key

    return key
