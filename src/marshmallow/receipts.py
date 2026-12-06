"""Explicit validation receipts for incremental deserialization.

Receipts make the result of a :meth:`Schema.load <marshmallow.Schema.load>`
call inspectable.  They are deliberately opt-in: a normal ``load`` call keeps
its historical return value and never pays for receipt bookkeeping.

The important distinction between a receipt and a cached ``load`` call is that
a receipt records *how* a value was produced.  Field conversions can be
reused, but schema-level hooks still run unless their declared dependencies
are demonstrably unchanged.  In particular, ``post_load`` hooks are assumed to
have side effects and are never skipped merely because the input is unchanged.
"""

from __future__ import annotations

import copy
import dataclasses
import hashlib
import inspect
import typing
from collections.abc import Mapping, Sequence
from contextvars import ContextVar

from marshmallow.constants import EXCLUDE, INCLUDE, RAISE, missing
from marshmallow.exceptions import MarshmallowError


class StaleReceiptError(MarshmallowError):
    """Raised when a receipt is used in a context that invalidates it.

    The default receipt policy is ``"reuse"``: stale parts are reported on the
    newly returned receipt and recomputed, while an ordinary ``load`` call
    continues to work.  Pass ``on_invalid_receipt="raise"`` to fail loudly
    instead.
    """

    def __init__(self, receipt: ValidationReceipt) -> None:
        self.receipt = receipt
        super().__init__(self._message(receipt))

    @staticmethod
    def _message(receipt: ValidationReceipt) -> str:
        if not receipt.invalidations:
            return "Validation receipt is not valid for this load context."
        return "; ".join(str(item) for item in receipt.invalidations)


@dataclasses.dataclass(frozen=True)
class Invalidation:
    """A precise explanation of why a receipt, or part of one, is stale."""

    reason: str
    detail: str = ""
    fields: tuple[str, ...] = ()
    hooks: tuple[str, ...] = ()

    def __str__(self) -> str:
        parts = [self.reason]
        if self.fields:
            parts.append(f"fields={','.join(self.fields)}")
        if self.hooks:
            parts.append(f"hooks={','.join(self.hooks)}")
        if self.detail:
            parts.append(self.detail)
        return ": ".join((parts[0], " ".join(parts[1:]))).rstrip()


@dataclasses.dataclass
class FieldReceipt:
    """What happened while loading one field.

    ``raw`` is a snapshot of the post-``pre_load`` input and ``value`` is the
    deserialized value before schema-level ``post_load`` hooks.  A field
    receipt may also carry child receipts for nested records.
    """

    name: str
    data_key: str | None = None
    attribute: str | None = None
    raw: typing.Any = missing
    value: typing.Any = missing
    config: tuple[typing.Any, ...] = ()
    partial: typing.Any = False
    dependencies: frozenset[str] = frozenset()
    nested: typing.Any = None
    valid: bool = True
    reused: bool = False
    skipped: bool = False
    context_keys: tuple[str, ...] = ()

    @property
    def raw_present(self) -> bool:
        return self.raw is not missing

    @property
    def invalidated(self) -> bool:
        return not self.valid


@dataclasses.dataclass
class RecordReceipt:
    """Receipt for one object in a possibly-many load."""

    fields: dict[str, FieldReceipt] = dataclasses.field(default_factory=dict)
    extras: dict[str, typing.Any] = dataclasses.field(default_factory=dict)
    value: typing.Any = None
    original: typing.Any = None
    unknown: str = RAISE
    changed_fields: frozenset[str] = frozenset()


@dataclasses.dataclass(frozen=True)
class HookReceipt:
    """Identity, dependencies, and applicability of one schema hook."""

    tag: str
    name: str
    scope: str
    code: tuple[typing.Any, ...]
    depends_on: frozenset[str] = frozenset()
    context_keys: tuple[str, ...] = ()
    reused: bool = False
    succeeded: bool = True
    calls: int = 1

    @property
    def key(self) -> tuple[str, str, str, tuple[typing.Any, ...]]:
        return (self.tag, self.name, self.scope, self.code)


@dataclasses.dataclass
class ValidationReceipt:
    """A reusable, inspectable record of a completed load."""

    schema_key: tuple[typing.Any, ...]
    many: bool
    partial: typing.Any
    unknown: str
    context: typing.Any
    records: tuple[RecordReceipt, ...]
    hooks: tuple[HookReceipt, ...] = ()
    loaded: typing.Any = None
    postprocessed: bool = False
    invalidations: list[Invalidation] = dataclasses.field(default_factory=list)
    invalidated: bool = False

    @property
    def is_valid(self) -> bool:
        return not self.invalidated and not self.invalidations

    @property
    def fields(self) -> dict[str, FieldReceipt]:
        """Field receipts for a single-record load.

        :raises ValueError: if this receipt covers multiple records.
        """
        if self.many or len(self.records) != 1:
            raise ValueError("A many=True receipt has per-item receipts; use .items")
        return self.records[0].fields

    @property
    def items(self) -> tuple[RecordReceipt, ...]:
        return self.records

    def field(self, name: str) -> FieldReceipt:
        try:
            return self.fields[name]
        except KeyError as error:
            raise KeyError(f"No field receipt named {name!r}") from error

    @property
    def invalidated_fields(self) -> frozenset[str]:
        return frozenset(
            field for item in self.invalidations for field in item.fields
        )

    @property
    def invalidated_hooks(self) -> frozenset[str]:
        return frozenset(hook for item in self.invalidations for hook in item.hooks)

    @property
    def dependencies(self) -> dict[str, frozenset[str]]:
        """Field dependencies observed in nested fields and schema hooks."""
        result: dict[str, frozenset[str]] = {}
        for item in self.records:
            for name, field in item.fields.items():
                result.setdefault(name, set()).update(field.dependencies)
        for hook in self.hooks:
            for name in hook.depends_on:
                result.setdefault(name, set())
        return {name: frozenset(deps) for name, deps in result.items()}

    def invalidate(
        self,
        reason: str,
        *,
        detail: str = "",
        fields: typing.Iterable[str] = (),
        hooks: typing.Iterable[str] = (),
    ) -> None:
        """Mark this receipt (or the documented part of it) as stale."""
        entry = Invalidation(
            reason=reason,
            detail=detail,
            fields=tuple(sorted(set(fields))),
            hooks=tuple(sorted(set(hooks))),
        )
        self.invalidations.append(entry)
        self.invalidated = True

    def __repr__(self) -> str:
        state = "invalid" if not self.is_valid else "valid"
        return (
            f"<ValidationReceipt {state} many={self.many} "
            f"records={len(self.records)} hooks={len(self.hooks)}>"
        )


class ReceiptCapture:
    """Collect child receipts emitted during one nested field conversion."""

    def __init__(self, priors: typing.Iterable[ValidationReceipt | None] = ()) -> None:
        self._priors = list(priors)
        self._index = 0
        self.receipts: list[ValidationReceipt] = []

    def take(self) -> ValidationReceipt | None:
        if self._index >= len(self._priors):
            return None
        prior = self._priors[self._index]
        self._index += 1
        return prior

    def add(self, receipt: ValidationReceipt) -> None:
        self.receipts.append(receipt)


_RECEIPT_CAPTURE: ContextVar[ReceiptCapture | None] = ContextVar(
    "marshmallow_receipt_capture", default=None
)


def snapshot(value: typing.Any) -> typing.Any:
    """Copy a value for later comparison without requiring picklability."""
    try:
        return copy.deepcopy(value)
    except Exception:  # noqa: BLE001 - receipts must tolerate exotic values
        return value


def values_equal(left: typing.Any, right: typing.Any) -> bool:
    """Best-effort structural equality used by receipt reuse checks."""
    if left is missing or right is missing:
        return left is right
    try:
        result = left == right
    except Exception:  # noqa: BLE001
        result = NotImplemented
    if isinstance(result, bool):
        return result
    if isinstance(left, Mapping) and isinstance(right, Mapping):
        if set(left) != set(right):
            return False
        return all(values_equal(left[key], right[key]) for key in left)
    if (
        isinstance(left, Sequence)
        and isinstance(right, Sequence)
        and not isinstance(left, (str, bytes, bytearray))
        and not isinstance(right, (str, bytes, bytearray))
    ):
        return len(left) == len(right) and all(
            values_equal(left_item, right_item)
            for left_item, right_item in zip(left, right)
        )
    try:
        return repr(left) == repr(right)
    except Exception:  # noqa: BLE001
        return left is right


def callable_fingerprint(func: typing.Any) -> tuple[typing.Any, ...]:
    """Stable-enough identity for a hook implementation within a process."""
    if isinstance(func, (staticmethod, classmethod)):
        func = func.__func__
    func = getattr(func, "__func__", func)
    code = getattr(func, "__code__", None)
    if code is not None:
        digest = hashlib.sha1(code.co_code).hexdigest()  # noqa: S324 - identity only
        return (
            getattr(func, "__module__", ""),
            getattr(func, "__qualname__", getattr(func, "__name__", repr(func))),
            digest,
            tuple(repr(constant) for constant in code.co_consts),
            code.co_argcount,
            code.co_kwonlyargcount,
        )
    return (repr(func),)


def field_fingerprint(field: typing.Any) -> tuple[typing.Any, ...]:
    """Configuration fingerprint for one field."""
    validators = getattr(field, "validators", ())
    pre_load = getattr(field, "pre_load", ())
    post_load = getattr(field, "post_load", ())
    config: list[typing.Any] = [
        type(field).__module__,
        type(field).__qualname__,
        getattr(field, "data_key", None),
        getattr(field, "attribute", None),
        getattr(field, "required", False),
        getattr(field, "allow_none", False),
        repr(getattr(field, "load_default", missing)),
        getattr(field, "load_only", False),
        getattr(field, "dump_only", False),
        tuple(callable_fingerprint(item) for item in validators),
        tuple(callable_fingerprint(item) for item in pre_load),
        tuple(callable_fingerprint(item) for item in post_load),
        repr(getattr(field, "metadata", {})),
    ]
    for attr in ("only", "exclude", "many", "unknown", "nested", "field_name", "inner"):
        if hasattr(field, attr):
            value = getattr(field, attr)
            if attr == "inner":
                config.append(field_fingerprint(value))
            elif attr == "nested":
                config.append(repr(value))
            else:
                config.append(repr(value))
    return tuple(config)


def hook_fingerprint(attr_name: str, hook: typing.Any, kwargs: Mapping[str, typing.Any]) -> tuple[typing.Any, ...]:
    return (
        attr_name,
        callable_fingerprint(hook),
        repr(kwargs),
    )


def hook_scope(tag: str, pass_collection: bool) -> str:
    """Human-readable applicability of a schema hook."""
    if tag == "validates":
        return "field"
    return "collection" if pass_collection else "item"


def normalize_partial(partial: typing.Any) -> typing.Any:
    if partial is None or partial is False:
        return False
    if partial is True:
        return True
    if isinstance(partial, (list, tuple, set, frozenset)):
        return tuple(sorted(str(item) for item in partial))
    return partial


def partial_allows(partial: typing.Any, name: str) -> bool:
    if partial is True:
        return True
    if partial is False or partial is None:
        return False
    return name in partial


def sub_partial(partial: typing.Any, name: str) -> typing.Any:
    normalized = normalize_partial(partial)
    if normalized is True or normalized is False:
        return normalized
    prefix = f"{name}."
    return tuple(item[len(prefix) :] for item in normalized if item.startswith(prefix))


def current_context_snapshot() -> typing.Any:
    try:
        from marshmallow.experimental.context import Context  # noqa: PLC0415
    except ImportError:  # pragma: no cover - defensive
        return missing
    try:
        return snapshot(Context.get(missing))
    except LookupError:
        return missing


def context_changed(
    old: typing.Any, new: typing.Any, keys: typing.Iterable[str] = ()
) -> bool:
    selected = tuple(keys)
    if values_equal(old, new):
        return False
    if selected and isinstance(old, Mapping) and isinstance(new, Mapping):
        return any(
            not values_equal(old.get(key, missing), new.get(key, missing))
            for key in selected
        )
    return True


def make_schema_key(schema: typing.Any) -> tuple[typing.Any, ...]:
    """Identity for a schema's fields and hooks, used to scope receipts."""
    fields = tuple(
        (name, field_fingerprint(field))
        for name, field in getattr(schema, "load_fields", {}).items()
    )
    hooks = tuple(
        (tag, name, bool(many), repr(kwargs))
        for tag, entries in getattr(schema, "_hooks", {}).items()
        for name, many, kwargs in entries
    )
    return (
        type(schema).__module__,
        type(schema).__qualname__,
        fields,
        hooks,
    )


def nested_schema_for(field: typing.Any) -> typing.Any | None:
    """Return the schema whose records are represented by a nested field."""
    from marshmallow import fields as ma_fields  # noqa: PLC0415

    if isinstance(field, ma_fields.Pluck):
        return None
    if isinstance(field, ma_fields.Nested):
        return field.schema
    if isinstance(field, ma_fields.List) and isinstance(field.inner, ma_fields.Nested):
        return field.inner.schema
    return None


def takes_nested_receipts(field: typing.Any) -> bool:
    from marshmallow import fields as ma_fields  # noqa: PLC0415

    if isinstance(field, ma_fields.Pluck):
        return False
    if isinstance(field, ma_fields.Nested):
        return True
    return isinstance(field, ma_fields.List) and isinstance(field.inner, ma_fields.Nested)
