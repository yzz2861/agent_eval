"""Response header contracts.

This module defines the declarative contract that can be attached to a resource
(or to an application) in order to describe a business version together with
the headers that may be overridden or accumulated by later response producers.
"""

from __future__ import annotations

from collections.abc import Iterable
from collections.abc import Mapping
from enum import Enum
from typing import Any


__all__ = (
    'HeaderContract',
    'HeaderMerge',
    'HeaderMergePolicy',
    'HeaderPolicy',
    'HeaderRule',
    'ResponseContract',
    'ResponseHeaderContract',
    'ResponseHeadersContract',
)


class HeaderPolicy(str, Enum):
    """Policy used when a new value is supplied for an existing header."""

    OVERRIDE = 'override'
    """Replace the current value with the new one."""

    APPEND = 'append'
    """Keep the current value and append the new one."""

    PRESERVE = 'preserve'
    """Keep the current value and ignore the new one."""

    # NOTE: These aliases make the API pleasant to use from configuration
    #   files that use different, but equally obvious, terminology.
    REPLACE = 'override'
    SET = 'override'
    OVERWRITE = 'override'

    MULTIPLE = 'append'
    ADD = 'append'
    KEEP_MULTIPLE = 'append'

    KEEP = 'preserve'
    PROTECTED = 'preserve'
    IMMUTABLE = 'preserve'

    @classmethod
    def coerce(cls, value: Any) -> 'HeaderPolicy':
        """Normalize a configuration value into a header policy."""

        if isinstance(value, cls):
            return value

        if isinstance(value, bool):
            return cls.OVERRIDE if value else cls.PRESERVE

        normalized = str(value).strip().lower()
        normalized = normalized.replace('_', '-').replace(' ', '-')

        aliases = {
            'replace': cls.OVERRIDE,
            'set': cls.OVERRIDE,
            'overwrite': cls.OVERRIDE,
            'override': cls.OVERRIDE,
            'multiple': cls.APPEND,
            'multi': cls.APPEND,
            'append': cls.APPEND,
            'add': cls.APPEND,
            'keep-multiple': cls.APPEND,
            'preserve': cls.PRESERVE,
            'keep': cls.PRESERVE,
            'protected': cls.PRESERVE,
            'immutable': cls.PRESERVE,
        }

        try:
            return aliases[normalized]
        except KeyError:
            raise ValueError(f'Unknown header policy: {value!r}') from None


class HeaderRule:
    """Declarative rule for one header in a :class:`ResponseContract`.

    A rule combines one or more baseline values with the policy that controls
    how later values are merged, and an optional producer label.

    Keyword Arguments:
        value: A single baseline value.
        values: Multiple baseline values. Mutually exclusive with *value*.
        policy: A :class:`HeaderPolicy` member or a recognizable string.
        producer: Optional label describing where the header came from.
        source: Alias of *producer*.
        origin: Alias of *producer*.
        overridable: Shortcut that resolves to override or preserve.
        multiple: Shortcut that selects the append policy.
    """

    __slots__ = ('value', 'values', 'policy', 'producer')

    value: str | None
    values: tuple[str, ...]
    policy: HeaderPolicy | None
    producer: Any

    def __init__(
        self,
        value: Any = None,
        *,
        values: Iterable[Any] | None = None,
        policy: Any = None,
        producer: Any = None,
        source: Any = None,
        origin: Any = None,
        overridable: bool | None = None,
        override: bool | None = None,
        overwrite: bool | None = None,
        allow_override: bool | None = None,
        multiple: bool | None = None,
        append: bool | None = None,
        keep_multiple: bool | None = None,
        **kwargs: Any,
    ) -> None:
        merge = kwargs.pop('merge', None)
        if merge is None:
            merge = kwargs.pop('mode', None)
        if merge is None:
            merge = kwargs.pop('strategy', None)

        if values is not None:
            if value is not None:
                raise ValueError('Either value or values may be specified, not both')
            self.values = tuple(str(item) for item in values)
            self.value = self.values[0] if len(self.values) == 1 else None
        elif value is None:
            self.values = ()
            self.value = None
        elif isinstance(value, (list, tuple)):
            self.values = tuple(str(item) for item in value)
            self.value = self.values[0] if len(self.values) == 1 else None
        else:
            self.value = str(value)
            self.values = (self.value,)

        if producer is None:
            producer = source if source is not None else origin

        if allow_override is not None:
            overridable = allow_override

        if policy is None and overridable is not None:
            policy = (
                HeaderPolicy.OVERRIDE if overridable else HeaderPolicy.PRESERVE
            )

        if override is None:
            override = overwrite

        if policy is None and override is not None:
            policy = (
                HeaderPolicy.OVERRIDE if override else HeaderPolicy.PRESERVE
            )

        if policy is None and merge is not None:
            policy = merge

        if policy is None:
            if keep_multiple is not None:
                multiple = keep_multiple
            multiple_value = multiple if multiple is not None else append
            if multiple_value:
                policy = HeaderPolicy.APPEND
            elif len(self.values) > 1:
                policy = HeaderPolicy.APPEND

        self.policy = HeaderPolicy.coerce(policy) if policy is not None else None
        self.producer = producer

    @classmethod
    def from_value(cls, value: Any, **kwargs: Any) -> 'HeaderRule':
        """Build a rule from a compact mapping or scalar value."""

        if isinstance(value, cls):
            return value

        if isinstance(value, Mapping):
            return cls(**dict(value))

        return cls(value, **kwargs)

    def __repr__(self) -> str:
        return (
            f'{self.__class__.__name__}(values={self.values!r}, '
            f'policy={self.policy!r}, producer={self.producer!r})'
        )

    def __eq__(self, other: Any) -> bool:
        if isinstance(other, str):
            return self.value == other
        if isinstance(other, HeaderRule):
            return (
                self.values == other.values
                and self.policy is other.policy
                and self.producer == other.producer
            )
        return NotImplemented

    def __str__(self) -> str:
        return ', '.join(self.values)


class ResponseContract:
    """A declarative response-header contract.

    The contract can be loaded onto a :class:`falcon.Response`, declared on a
    resource as ``response_contract``, passed as a route keyword argument, or
    configured application-wide via
    :attr:`falcon.ResponseOptions.response_contract`.

    Keyword Arguments:
        version: Optional business/API version associated with the resource.
        headers: Mapping of header names to baseline values or
            :class:`HeaderRule` objects.
        overridable: Header names for which later values replace the baseline.
        multiple: Header names for which later values are appended to the
            baseline.
        producer: Default producer label for baseline values.
        version_header: Optional header name used to publish *version*.
    """

    __slots__ = (
        'version',
        'headers',
        'overridable',
        'multiple',
        'producer',
        'version_header',
    )

    version: Any
    headers: dict[str, HeaderRule]
    overridable: frozenset[str]
    multiple: frozenset[str]
    producer: Any
    version_header: str | None

    _RESERVED_KEYS = frozenset(
        {
            'headers',
            'values',
            'defaults',
            'header_values',
            'version',
            'business_version',
            'overridable',
            'overridable_headers',
            'override',
            'overwrite',
            'overwrite_headers',
            'override_headers',
            'override_allowlist',
            'allow_overrides',
            'overrides',
            'allowed_overrides',
            'allowed_override_headers',
            'allow_override_headers',
            'allow_override',
            'multiple',
            'multi',
            'append',
            'append_headers',
            'appendable_headers',
            'keep_multiple',
            'keep_multiple_headers',
            'multiple_headers',
            'multiple_values',
            'multi_value_headers',
            'multi_valued',
            'retain_multiple',
            'allow_multiple',
            'allow_multiple_headers',
            'producer',
            'source',
            'origin',
            'version_header',
            'version_header_name',
            'preserve',
            'protected',
            'immutable',
            'policy',
            'default_policy',
        }
    )

    def __init__(  # noqa: C901
        self,
        version: Any = None,
        headers: Mapping[str, Any] | Iterable[tuple[str, Any]] | None = None,
        *,
        overridable: Iterable[str] | None = None,
        multiple: Iterable[str] | None = None,
        producer: Any = None,
        version_header: str | None = None,
        **kwargs: Any,
    ) -> None:
        if isinstance(version, Mapping) and headers is None:
            config = dict(version)
            version = None
            kwargs = {**config, **kwargs}

        version = kwargs.pop('business_version', version)
        headers = kwargs.pop('headers', headers)
        if headers is None:
            headers = kwargs.pop('values', None)
        if headers is None:
            headers = kwargs.pop('defaults', None)
        if headers is None:
            headers = kwargs.pop('header_values', None)

        overridable = kwargs.pop('overridable', overridable)
        if overridable is None:
            overridable = kwargs.pop('overridable_headers', None)
        if overridable is None:
            overridable = kwargs.pop('override_allowlist', None)
        if overridable is None:
            overridable = kwargs.pop('allow_overrides', None)
        if overridable is None:
            overridable = kwargs.pop('overrides', None)
        if overridable is None:
            overridable = kwargs.pop('override', None)
        if overridable is None:
            overridable = kwargs.pop('allowed_overrides', None)
        if overridable is None:
            overridable = kwargs.pop('allowed_override_headers', None)
        if overridable is None:
            overridable = kwargs.pop('allow_override_headers', None)
        if overridable is None:
            overridable = kwargs.pop('override_headers', None)
        if overridable is None:
            overridable = kwargs.pop('overwrite_headers', None)
        if overridable is None:
            overridable = kwargs.pop('overwrite', None)
        if overridable is None:
            overridable = kwargs.pop('allow_override', None)

        multiple = kwargs.pop('multiple', multiple)
        if multiple is None:
            multiple = kwargs.pop('multi', None)
        if multiple is None:
            multiple = kwargs.pop('append', None)
        if multiple is None:
            multiple = kwargs.pop('append_headers', None)
        if multiple is None:
            multiple = kwargs.pop('appendable_headers', None)
        if multiple is None:
            multiple = kwargs.pop('keep_multiple', None)
        if multiple is None:
            multiple = kwargs.pop('keep_multiple_headers', None)
        if multiple is None:
            multiple = kwargs.pop('multiple_headers', None)
        if multiple is None:
            multiple = kwargs.pop('multiple_values', None)
        if multiple is None:
            multiple = kwargs.pop('multi_value_headers', None)
        if multiple is None:
            multiple = kwargs.pop('multi_valued', None)
        if multiple is None:
            multiple = kwargs.pop('retain_multiple', None)
        if multiple is None:
            multiple = kwargs.pop('allow_multiple', None)
        if multiple is None:
            multiple = kwargs.pop('allow_multiple_headers', None)

        producer = kwargs.pop('producer', producer)
        if producer is None:
            producer = kwargs.pop('source', None)
        if producer is None:
            producer = kwargs.pop('origin', None)

        version_header = kwargs.pop('version_header', version_header)
        if version_header is None:
            version_header = kwargs.pop('version_header_name', None)

        protected = kwargs.pop('preserve', None)
        if protected is None:
            protected = kwargs.pop('protected', None)
        if protected is None:
            protected = kwargs.pop('immutable', None)

        default_policy = kwargs.pop('policy', None)
        if default_policy is None:
            default_policy = kwargs.pop('default_policy', None)

        if headers is None:
            headers = dict(kwargs)
        else:
            # NOTE: Unknown keyword arguments are treated as additional headers,
            #   which makes it possible to pass a flat mapping as configuration.
            header_items = getattr(headers, 'items', None)
            if callable(header_items):
                headers = dict(header_items())
            else:
                headers = dict(headers)
            headers.update(kwargs)

        header_items = getattr(headers, 'items', None)
        if callable(header_items):
            headers = header_items()

        self.version = version
        self.producer = 'contract' if producer is None else producer
        self.version_header = version_header

        self.overridable = frozenset(str(name).lower() for name in overridable or ())
        self.multiple = frozenset(str(name).lower() for name in multiple or ())
        protected = protected or ()

        normalized_headers: dict[str, HeaderRule] = {}
        for name, value in headers:
            name = str(name)
            if isinstance(value, HeaderRule):
                rule = value
            elif isinstance(value, Mapping):
                rule = HeaderRule(**dict(value))
            else:
                rule = HeaderRule(value)

            if rule.policy is None and default_policy is not None:
                rule = HeaderRule(
                    values=rule.values,
                    policy=default_policy,
                    producer=rule.producer,
                )

            normalized_headers[name.lower()] = rule

        for name in protected:
            name = str(name).lower()
            existing = normalized_headers.get(name)
            if existing is None:
                normalized_headers[name] = HeaderRule(policy=HeaderPolicy.PRESERVE)
            else:
                normalized_headers[name] = HeaderRule(
                    values=existing.values,
                    policy=HeaderPolicy.PRESERVE,
                    producer=existing.producer,
                )

        self.headers = normalized_headers

    @classmethod
    def load(cls, value: Any) -> 'ResponseContract':
        """Load a contract from a declarative value.

        Mappings containing any of the contract keywords (``version``,
        ``headers``, ``overridable``, etc.) are parsed as configuration. Other
        mappings, and iterables of ``(name, value)`` pairs, are treated as a
        simple header mapping.
        """

        if isinstance(value, cls):
            return value

        if value is None:
            return cls()

        if isinstance(value, Mapping):
            mapping = dict(value)
            if cls._RESERVED_KEYS.intersection(mapping):
                return cls(**mapping)
            return cls(headers=mapping)

        if isinstance(value, Iterable):
            return cls(headers=value)

        for attr in ('headers', 'version', 'overridable', 'multiple', 'producer'):
            if hasattr(value, attr):
                return cls(
                    version=getattr(value, 'version', None),
                    headers=getattr(value, 'headers', None),
                    overridable=getattr(value, 'overridable', None),
                    multiple=getattr(value, 'multiple', None),
                    producer=getattr(value, 'producer', None),
                    version_header=getattr(value, 'version_header', None),
                )

        raise TypeError(f'Cannot load a response contract from {value!r}')

    def get_policy(self, name: str) -> HeaderPolicy | None:
        """Return the merge policy for a header, or ``None`` if unconstrained."""

        name = name.lower()
        rule = self.headers.get(name)

        if rule is not None and rule.policy is not None:
            return rule.policy

        if name in self.multiple:
            return HeaderPolicy.APPEND

        if name in self.overridable:
            return HeaderPolicy.OVERRIDE

        if rule is not None:
            return HeaderPolicy.PRESERVE

        return None

    def get_producer(self, name: str) -> Any:
        """Return the producer associated with a contract header."""

        rule = self.headers.get(name.lower())
        if rule is not None and rule.producer is not None:
            return rule.producer
        return self.producer

    def get_values(self, name: str) -> tuple[str, ...]:
        """Return the baseline values declared for a header."""

        rule = self.headers.get(name.lower())
        if rule is None:
            return ()
        return rule.values

    def _apply_to(self, resp: Any, producer: Any = None) -> None:
        for name, rule in self.headers.items():
            rule_producer = producer
            if rule.producer is not None:
                rule_producer = rule.producer
            elif rule_producer is None:
                rule_producer = self.producer

            for value in rule.values:
                resp._apply_contract_header(name, value, rule_producer)

        if self.version is not None and self.version_header:
            resp._apply_contract_header(
                self.version_header,
                str(self.version),
                producer if producer is not None else self.producer,
            )

    def __repr__(self) -> str:
        return (
            f'{self.__class__.__name__}(version={self.version!r}, '
            f'headers={self.headers!r})'
        )

    @classmethod
    def from_mapping(cls, value: Any) -> 'ResponseContract':
        """Alias of :meth:`load`."""

        return cls.load(value)

    @classmethod
    def from_dict(cls, value: Any) -> 'ResponseContract':
        """Alias of :meth:`load`."""

        return cls.load(value)

    @classmethod
    def from_config(cls, value: Any) -> 'ResponseContract':
        """Alias of :meth:`load`."""

        return cls.load(value)


HeaderContract = ResponseContract
ResponseHeaderContract = ResponseContract
ResponseHeadersContract = ResponseContract
HeaderMerge = HeaderPolicy
HeaderMergePolicy = HeaderPolicy
