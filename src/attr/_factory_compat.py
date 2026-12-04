# SPDX-License-Identifier: MIT

"""
Compatibility validation and call adaptation between *attrs* classes and
third-party factory callables.

This allows a plugin that brings its own factory function to promise that it
accepts configuration delivered according to an *attrs* class's declaration
-- and to have that promise checked at load time, without constructing any
business objects.
"""

import inspect

from typing import NamedTuple

from ._make import NOTHING, Factory, fields
from .exceptions import IncompatibleFactoryError


__all__ = ["adapt_factory", "check_factory"]


class _Plan(NamedTuple):
    cls: type
    factory: object
    pass_through: dict
    positional: tuple
    skipped: tuple
    defaults: dict
    required: frozenset


def _build_plan(cls, factory):
    """
    Compute how configuration declared by *cls* maps onto the signature of
    *factory*, and verify that the mapping is complete.

    Only introspects the class's fields and the factory's signature --
    nothing is instantiated and no default factory is called.
    """
    attribs = [a for a in fields(cls) if a.init]
    params = inspect.signature(factory).parameters

    has_var_keyword = any(
        p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values()
    )

    pass_through = {}  # field name -> init alias, delivered by keyword
    positional = []  # field names, delivered positionally in field order
    skipped = []  # optional fields the factory does not accept
    missing = []  # required fields the factory cannot accept

    for a in attribs:
        p = params.get(a.alias)
        if p is not None and p.kind is not inspect.Parameter.POSITIONAL_ONLY:
            pass_through[a.name] = a.alias
        elif p is not None:
            # The factory takes this parameter positionally only.
            if a.kw_only:
                missing.append(a.name)
            else:
                positional.append(a.name)
        elif has_var_keyword:
            pass_through[a.name] = a.alias
        elif a.default is NOTHING:
            missing.append(a.name)
        else:
            skipped.append(a.name)

    delivered = set(pass_through.values())
    delivered.update(a.alias for a in attribs if a.name in positional)

    unsatisfied = [
        name
        for name, p in params.items()
        if p.default is inspect.Parameter.empty
        and p.kind
        not in (
            inspect.Parameter.VAR_POSITIONAL,
            inspect.Parameter.VAR_KEYWORD,
        )
        and name not in delivered
    ]

    if missing or unsatisfied:
        raise IncompatibleFactoryError(cls, factory, missing, unsatisfied)

    return _Plan(
        cls=cls,
        factory=factory,
        pass_through=pass_through,
        positional=tuple(positional),
        skipped=tuple(skipped),
        defaults={a.name: a for a in attribs if a.default is not NOTHING},
        required=frozenset(a.name for a in attribs if a.default is NOTHING),
    )


def check_factory(cls, factory):
    """
    Check that *factory* can be called with the configuration declared by
    the *attrs* class *cls*, without constructing anything.

    Every field of *cls* -- including inherited ones -- is matched against
    the signature of *factory* by its init alias. Fields with defaults
    (including 'attrs.Factory') that *factory* does not accept are simply
    omitted at delivery time; required fields must be accepted.

    Args:
        cls (type): The *attrs* class describing the configuration.

        factory (typing.Callable): The third-party factory to validate.

    Raises:
        attrs.exceptions.IncompatibleFactoryError: If *factory* cannot
            accept a required field, or declares required parameters that
            no field maps to. The offending field names are reported.
        attrs.exceptions.NotAnAttrsClassError: If *cls* is not an *attrs*
            class.

    .. versionadded:: 26.2.0
    """
    _build_plan(cls, factory)


def adapt_factory(cls, factory):
    """
    Like 'check_factory', but return a callable that delivers configuration
    mappings to *factory*.

    The returned callable accepts a mapping keyed by *field name* (plus
    optional keyword arguments) and calls *factory* with the corresponding
    init aliases. Defaults of omitted fields are resolved lazily; each
    'attrs.Factory' default is called at most once per delivery.

    .. versionadded:: 26.2.0
    """
    return _FactoryAdapter(_build_plan(cls, factory))


class _FactoryAdapter:
    """
    Delivers *attrs*-declared configuration to a third-party factory.
    """

    def __init__(self, plan):
        self._plan = plan
        self.__wrapped__ = plan.factory

    def __repr__(self):
        return (
            f"<attrs factory adapter for {self._plan.cls.__qualname__} "
            f"-> {self._plan.factory!r}>"
        )

    def _resolve(self, name, config, cache):
        if name in config:
            return config[name]
        if name in cache:
            return cache[name]

        attribute = self._plan.defaults.get(name)
        if attribute is None:
            msg = (
                f"missing required field: {name!r} "
                f"for {self._plan.cls.__qualname__}"
            )
            raise TypeError(msg)

        default = attribute.default
        if isinstance(default, Factory):
            if default.takes_self:
                msg = (
                    f"cannot resolve takes_self default of field {name!r} "
                    "without an instance"
                )
                raise TypeError(msg)
            value = default.factory()
        else:
            value = default

        cache[name] = value
        return value

    def __call__(self, config=None, /, **kwargs):
        plan = self._plan

        config = dict(config) if config else {}
        config.update(kwargs)

        known = (
            set(plan.pass_through) | set(plan.positional) | set(plan.skipped)
        )
        unknown = sorted(set(config) - known)
        if unknown:
            msg = f"unknown fields for {plan.cls.__qualname__}: " + ", ".join(
                unknown
            )
            raise TypeError(msg)

        undeliverable = sorted(set(config) & set(plan.skipped))
        if undeliverable:
            msg = f"{plan.factory!r} does not accept fields: " + ", ".join(
                undeliverable
            )
            raise TypeError(msg)

        cache = {}
        args = [self._resolve(name, config, cache) for name in plan.positional]
        kw = {
            alias: self._resolve(name, config, cache)
            for name, alias in plan.pass_through.items()
        }
        return plan.factory(*args, **kw)
