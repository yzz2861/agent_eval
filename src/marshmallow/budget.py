"""Call-scoped validation budgets.

A :class:`ValidationBudget` limits how many (possibly expensive) subfield
conversions a single schema call is allowed to perform.  The budget is
propagated to nested schemas and can be inspected after validation through the
:class:`ValidationError` raised by ``Schema.load`` or the :class:`ErrorView`
returned by ``Schema.validate``.
"""

from __future__ import annotations

import contextlib
import contextvars
import math
import re
import typing
from collections.abc import Mapping
from dataclasses import dataclass


class _Unchecked:
    """Sentinel used for values that were left unchecked because the budget ran out."""

    __slots__ = ()

    def __repr__(self) -> str:
        return "UNCHECKED"

    def __bool__(self) -> bool:
        return False

    def __reduce__(self):
        return (_get_unchecked, ())


def _get_unchecked() -> _Unchecked:
    return UNCHECKED


#: Sentinel that marks a subfield which was intentionally left unchecked.
UNCHECKED = _Unchecked()

#: Type of :data:`UNCHECKED`.
Unchecked = _Unchecked

_MISSING = object()
_UNSET = object()


_PATH_TOKEN = re.compile(r"([^.\[\]]+)|\[(\d+)\]")


class ValidationPath(tuple):
    """An immutable path to a field inside (possibly nested) input data.

    Paths behave like tuples of field names and collection indexes, but also
    compare conveniently with dotted strings such as ``"readings.1.value"``.
    """

    def __new__(cls, parts=()):
        if isinstance(parts, ValidationPath):
            return parts
        if isinstance(parts, int):
            parts = (parts,)
        if isinstance(parts, str):
            components: list[typing.Any] = []
            for match in _PATH_TOKEN.finditer(parts):
                name, index = match.groups()
                if index is not None:
                    components.append(int(index))
                else:
                    components.append(int(name) if name.isdigit() else name)
            parts = tuple(components)
        return super().__new__(cls, tuple(parts))

    def __str__(self) -> str:
        return ".".join(str(part) for part in self)

    def __repr__(self) -> str:
        return f"ValidationPath({tuple(self)!r})"

    def __eq__(self, other) -> bool:
        if isinstance(other, ValidationPath):
            return tuple.__eq__(self, other)
        if isinstance(other, str):
            return tuple(self) == tuple(ValidationPath(other))
        if isinstance(other, (tuple, list)):
            return tuple(self) == tuple(other)
        if isinstance(other, int):
            return other in self
        return NotImplemented

    __hash__ = tuple.__hash__

    @property
    def parent(self) -> ValidationPath:
        return ValidationPath(self[:-1])

    @property
    def name(self):
        return self[-1] if self else None

    @property
    def item(self):
        return self.parent if self else None

    @property
    def index(self) -> int | None:
        for part in reversed(self):
            if isinstance(part, int):
                return part
        return None

    @property
    def first_index(self) -> int | None:
        for part in self:
            if isinstance(part, int):
                return part
        return None

    def as_tuple(self) -> tuple:
        return tuple(self)

    def to_tuple(self) -> tuple:
        return tuple(self)


class ValidationPathCollection(list):
    """A list of :class:`ValidationPath` objects with convenient membership tests."""

    def __init__(self, paths=()):
        super().__init__(ValidationPath(path) for path in paths)

    def __eq__(self, other) -> bool:
        if isinstance(other, Mapping):
            return {tuple(path) for path in self} == {
                tuple(ValidationPath(key)) for key in other
            }
        if isinstance(other, (set, frozenset)):
            if all(isinstance(item, int) for item in other):
                return {path.index for path in self} == set(other)
            return {tuple(path) for path in self} == {
                tuple(ValidationPath(other_path)) for other_path in other
            }
        return super().__eq__(other)

    def __contains__(self, item) -> bool:
        if isinstance(item, int):
            return any(item in path for path in self)
        try:
            query = ValidationPath(item)
        except (TypeError, ValueError):
            return super().__contains__(item)
        return any(
            path == query or path.parent == query or query.parent == path
            for path in self
        )

    def add(self, path) -> None:
        path = ValidationPath(path)
        if not any(existing == path for existing in self):
            super().append(path)

    def __getitem__(self, key):
        if isinstance(key, (str, tuple, ValidationPath)):
            if key in self:
                return UNCHECKED
            raise KeyError(key)
        return super().__getitem__(key)

    def get(self, key, default=None):
        try:
            return self[key]
        except KeyError:
            return default

    @property
    def paths(self) -> list[str]:
        return [str(path) for path in self]

    @property
    def items(self) -> list[ValidationPath]:
        return [path.parent for path in self]

    @property
    def fields(self) -> list[ValidationPath]:
        return list(self)

    @property
    def indexes(self) -> list[int]:
        return sorted({index for path in self if (index := path.index) is not None})

    def to_list(self) -> list[str]:
        return self.paths


@dataclass(frozen=True)
class BudgetEntry:
    """A record of one conversion charged against a budget."""

    path: ValidationPath
    cost: int
    remaining: int | float
    used: int
    automatic: bool = False

    @property
    def item(self) -> ValidationPath:
        return self.path.parent

    @property
    def index(self) -> int | None:
        return self.path.index


def _coerce_limit(value):
    if value is None:
        return None
    if isinstance(value, bool):
        return int(value)
    if not isinstance(value, int):
        raise TypeError("validation budget limit must be an int or None")
    if value < 0:
        raise ValueError("validation budget limit must be non-negative")
    return value


class ValidationBudget:
    """A validation budget shared by all schemas participating in one call.

    ``limit`` is the maximum number of subfield conversions that may be
    charged.  A limit of ``None`` means unlimited.  Each field deserialization
    charges one unit by default; application code may also call
    :meth:`consume` explicitly (for example from an expensive converter).
    Explicit consumption of the field currently being processed is folded into
    the automatic charge, so converters are not double-counted.
    """

    def __init__(
        self,
        limit: int | None = _UNSET,
        *,
        max_validations: int | None = _UNSET,
        max_conversions: int | None = _UNSET,
        budget: int | None = _UNSET,
        **kwargs,
    ):
        choices = [
            value
            for value in (limit, max_validations, max_conversions, budget)
            if value is not _UNSET
        ]
        for key, value in kwargs.items():
            if key in {
                "max",
                "total",
                "capacity",
                "max_checks",
                "max_subfields",
            }:
                choices.append(value)
        if not choices:
            choices.append(None)
        chosen = choices[0]
        if chosen is None:
            self.limit: int | None = None
            self.remaining: int | float = math.inf
        else:
            self.limit = _coerce_limit(chosen)
            self.remaining = self.limit
        self.used = 0
        self.exhausted = bool(self.remaining == 0)
        self.exhausted_at: ValidationPath | None = None
        self.unchecked = ValidationPathCollection()
        self.skipped = self.unchecked
        self.records: list[BudgetEntry] = []
        # Mapping of active automatic charges to [reserved_cost, saw_explicit_charge].
        self._auto_active: dict[ValidationPath, list] = {}
        self._context_token = None

    def __enter__(self):
        self._context_token = _current_budget.set(self)
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        if self._context_token is not None:
            _current_budget.reset(self._context_token)
            self._context_token = None
        return False

    @property
    def unlimited(self) -> bool:
        return self.limit is None

    @property
    def has_remaining(self) -> bool:
        return self.remaining > 0

    @property
    def exhausted_path(self) -> ValidationPath | None:
        return self.exhausted_at

    @property
    def last_entry(self) -> BudgetEntry | None:
        return self.records[-1] if self.records else None

    @property
    def last_path(self) -> ValidationPath | None:
        entry = self.last_entry
        return entry.path if entry else None

    @property
    def last_consumed(self) -> ValidationPath | None:
        return self.last_path

    @property
    def last_consumed_entry(self) -> BudgetEntry | None:
        return self.last_entry

    @property
    def last(self) -> ValidationPath | None:
        return self.last_path

    @property
    def last_item_index(self) -> int | None:
        entry = self.last_entry
        return entry.index if entry else None

    @property
    def last_item(self) -> ValidationPath | None:
        entry = self.last_entry
        return entry.item if entry else None

    @property
    def last_index(self) -> int | None:
        entry = self.last_entry
        return entry.index if entry else None

    @property
    def consumed_paths(self) -> list[ValidationPath]:
        return [entry.path for entry in self.records]

    @property
    def unchecked_indexes(self) -> list[int]:
        return self.unchecked.indexes

    @property
    def unchecked_items(self) -> list[ValidationPath]:
        return self.unchecked.items

    @property
    def history(self) -> list[BudgetEntry]:
        return self.records

    def can_consume(self, amount: int = 1) -> bool:
        if amount < 0:
            raise ValueError("amount must be non-negative")
        return self.remaining >= amount

    def consume(
        self,
        amount: int = 1,
        *,
        path=None,
        item=None,
        field=None,
        mark_unchecked: bool = False,
    ) -> bool:
        """Charge ``amount`` to the budget, returning whether it was allowed."""
        if path is None:
            path = get_validation_path()
        path = ValidationPath(path)

        active = self._auto_active.get(path)
        if active is not None and not active[1]:
            # The automatic charge for this field already paid for its conversion.
            active[1] = True
            amount = max(0, amount - active[0])
            if amount == 0:
                return True

        if amount < 0:
            raise ValueError("amount must be non-negative")
        if amount == 0:
            return True
        if not self.can_consume(amount):
            self.exhausted = True
            if self.exhausted_at is None:
                self.exhausted_at = path
            if mark_unchecked:
                self.mark_unchecked(path)
            return False

        self.remaining -= amount
        self.used += amount
        self.records.append(
            BudgetEntry(
                path=path,
                cost=amount,
                remaining=self.remaining,
                used=self.used,
                automatic=False,
            )
        )
        if self.remaining == 0:
            self.exhausted = True
            if self.exhausted_at is None:
                self.exhausted_at = path
        return True

    spend = consume
    use = consume
    take = consume
    reserve = consume
    try_consume = consume

    def begin(self, path=None, cost: int = 1) -> bool:
        """Reserve the automatic per-subfield charge for a field."""
        if path is None:
            path = get_validation_path()
        path = ValidationPath(path)
        if cost < 0:
            raise ValueError("cost must be non-negative")
        if cost == 0:
            return True
        if not self.can_consume(cost):
            self.exhausted = True
            if self.exhausted_at is None:
                self.exhausted_at = path
            self.mark_unchecked(path)
            return False

        self.remaining -= cost
        self.used += cost
        self.records.append(
            BudgetEntry(
                path=path,
                cost=cost,
                remaining=self.remaining,
                used=self.used,
                automatic=True,
            )
        )
        self._auto_active[path] = [cost, False]
        if self.remaining == 0:
            self.exhausted = True
            if self.exhausted_at is None:
                self.exhausted_at = path
        return True

    def end(self, path=None) -> None:
        if path is None:
            path = get_validation_path()
        self._auto_active.pop(ValidationPath(path), None)

    def mark_unchecked(self, path=None) -> None:
        if path is None:
            path = get_validation_path()
        self.unchecked.add(ValidationPath(path))

    def is_unchecked(self, path) -> bool:
        return path in self.unchecked

    def reset(self, limit: int | None = _UNSET) -> None:
        if limit is not _UNSET:
            if limit is None:
                self.limit = None
                self.remaining = math.inf
            else:
                self.limit = _coerce_limit(limit)
                self.remaining = self.limit
        else:
            self.remaining = math.inf if self.limit is None else self.limit
        self.used = 0
        self.exhausted = bool(self.remaining == 0)
        self.exhausted_at = None
        self.unchecked = ValidationPathCollection()
        self.skipped = self.unchecked
        self.records.clear()
        self._auto_active.clear()

    @classmethod
    def current(cls) -> ValidationBudget | None:
        return _current_budget.get()

    def __repr__(self) -> str:
        return (
            f"<ValidationBudget(limit={self.limit!r}, remaining={self.remaining!r}, "
            f"used={self.used!r}, unchecked={len(self.unchecked)}>"
        )


_current_budget: contextvars.ContextVar[ValidationBudget | None] = (
    contextvars.ContextVar("marshmallow_validation_budget", default=None)
)
_current_path: contextvars.ContextVar[ValidationPath] = contextvars.ContextVar(
    "marshmallow_validation_path", default=ValidationPath()
)


def get_current_budget() -> ValidationBudget | None:
    return _current_budget.get()


def get_validation_path() -> ValidationPath:
    return _current_path.get()


@contextlib.contextmanager
def budget_scope(budget: ValidationBudget | None):
    if budget is None:
        yield
        return
    token = _current_budget.set(budget)
    try:
        yield
    finally:
        _current_budget.reset(token)


@contextlib.contextmanager
def path_scope(component):
    token = _current_path.set(ValidationPath((*_current_path.get(), component)))
    try:
        yield
    finally:
        _current_path.reset(token)


def append_path(component) -> ValidationPath:
    return ValidationPath((*_current_path.get(), component))


def _path_components(path) -> tuple:
    if isinstance(path, (tuple, list, ValidationPath)):
        return tuple(path)
    if isinstance(path, int):
        return (path,)
    return tuple(ValidationPath(str(path)))


def _lookup(value, path):
    components = _path_components(path)
    current = value
    for component in components:
        if isinstance(current, Mapping):
            if component in current:
                current = current[component]
            elif str(component) in current:
                current = current[str(component)]
            elif (
                isinstance(component, str)
                and component.isdigit()
                and int(component) in current
            ):
                current = current[int(component)]
            else:
                return _MISSING
        elif isinstance(current, (list, tuple)):
            try:
                index = int(component)
                current = current[index]
            except (TypeError, ValueError, IndexError):
                return _MISSING
        else:
            return _MISSING
    return current


class ErrorView(dict):
    """A dict-like view of validation errors with unchecked field metadata.

    It remains compatible with the plain error dictionary traditionally
    returned by ``Schema.validate``.  In addition, nested paths can be looked
    up with ``get`` / ``errors_at`` and unchecked paths are available through
    the ``unchecked`` attribute.
    """

    def __init__(
        self,
        errors=None,
        *,
        unchecked=(),
        budget: ValidationBudget | None = None,
        valid_data=None,
        prefix=(),
    ):
        if errors is None:
            errors = {}
        if not isinstance(errors, Mapping):
            errors = {"_schema": errors}
        super().__init__(errors)
        self.unchecked = ValidationPathCollection(unchecked)
        self.unchecked_paths = self.unchecked
        self.unchecked_fields = self.unchecked.fields
        self.unchecked_items = self.unchecked.items
        self.unchecked_indexes = self.unchecked.indexes
        self.budget = budget
        self.validation_budget = budget
        self.valid_data = valid_data
        self.prefix = ValidationPath(prefix)
        self.exhausted = bool(self.unchecked) or bool(
            budget is not None and budget.exhausted
        )
        self.partial = bool(self.unchecked)

    @property
    def errors(self):
        return self

    @property
    def messages(self):
        return self

    @property
    def error_view(self):
        return self

    @property
    def remaining(self):
        return self.budget.remaining if self.budget is not None else None

    @property
    def used(self):
        return self.budget.used if self.budget is not None else 0

    def __bool__(self) -> bool:
        return bool(dict.__len__(self)) or bool(self.unchecked)

    def __getitem__(self, key):
        try:
            value = super().__getitem__(key)
        except (KeyError, TypeError):
            if isinstance(key, (tuple, list)) or (
                isinstance(key, str) and ("." in key or "[" in key)
            ):
                value = _lookup(dict(self), key)
                if value is not _MISSING:
                    return value
            path = (
                ValidationPath(key)
                if isinstance(key, (tuple, list))
                else ValidationPath((key,))
            )
            if self.is_unchecked(path):
                return UNCHECKED
            raise
        if isinstance(value, Mapping):
            return ErrorView(
                value,
                unchecked=self.unchecked,
                budget=self.budget,
                valid_data=None,
                prefix=(*self.prefix, key),
            )
        if isinstance(value, list) and any(
            isinstance(item, Mapping) for item in value
        ):
            return ErrorListView(
                value,
                unchecked=self.unchecked,
                budget=self.budget,
                prefix=(*self.prefix, key),
            )
        return value

    def get(self, key, default=None):
        try:
            if key in self:
                return dict.get(self, key, default)
        except TypeError:
            pass
        if isinstance(key, (tuple, list)) or (
            isinstance(key, str) and ("." in key or "[" in key)
        ):
            value = _lookup(dict(self), key)
            if value is not _MISSING:
                return value
            if self.is_unchecked(_path_components(key)):
                return UNCHECKED
        path = _path_components(key)
        if self.is_unchecked(path):
            return UNCHECKED
        return default

    def errors_at(self, path, default=None):
        value = _lookup(dict(self), path)
        return default if value is _MISSING else value

    def is_unchecked(self, path) -> bool:
        path = ValidationPath(path)
        candidates = [path]
        if self.prefix:
            candidates.insert(0, ValidationPath((*self.prefix, *path)))
        return any(candidate in self.unchecked for candidate in candidates)

    def status(self, path) -> str:
        if self.errors_at(path, _MISSING) is not _MISSING:
            return "error"
        if self.is_unchecked(path):
            return "unchecked"
        return "unknown"

    def to_dict(self) -> dict:
        return dict(self)


class ErrorListView(list):
    """A list wrapper that knows how to continue querying unchecked items."""

    def __init__(self, values=(), *, unchecked=(), budget=None, prefix=()):
        super().__init__(values)
        self.unchecked = ValidationPathCollection(unchecked)
        self.budget = budget
        self.prefix = ValidationPath(prefix)

    def __getitem__(self, index):
        if isinstance(index, slice):
            return [self[item] for item in range(*index.indices(len(self)))]
        try:
            value = list.__getitem__(self, index)
        except IndexError:
            path = ValidationPath((*self.prefix, index))
            if any(item.startswith(path) for item in self.unchecked):
                return UNCHECKED
            raise
        if isinstance(value, Mapping):
            return ErrorView(
                value,
                unchecked=self.unchecked,
                budget=self.budget,
                prefix=(*self.prefix, index),
            )
        if isinstance(value, list) and any(
            isinstance(item, Mapping) for item in value
        ):
            return ErrorListView(
                value,
                unchecked=self.unchecked,
                budget=self.budget,
                prefix=(*self.prefix, index),
            )
        return value


# Friendly aliases for callers that use plural/singular names.
ValidationErrorView = ErrorView
ErrorsView = ErrorView
ValidationErrors = ErrorView


__all__ = [
    "BudgetEntry",
    "ErrorView",
    "ErrorsView",
    "UNCHECKED",
    "Unchecked",
    "ValidationBudget",
    "ValidationErrorView",
    "ValidationErrors",
    "ValidationPath",
    "ValidationPathCollection",
    "append_path",
    "budget_scope",
    "get_current_budget",
    "get_validation_path",
    "path_scope",
]
