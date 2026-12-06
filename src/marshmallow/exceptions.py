"""Exception classes for marshmallow-related errors."""

from __future__ import annotations

import typing

from marshmallow.budget import (
    ErrorView,
    ValidationBudget,
    ValidationPathCollection,
)

# Key used for schema-level validation errors
SCHEMA = "_schema"


class MarshmallowError(Exception):
    """Base class for all marshmallow-related errors."""


class ValidationError(MarshmallowError):
    """Raised when validation fails on a field or schema.

    Validators and custom fields should raise this exception.

    :param message: An error message, list of error messages, or dict of
        error messages. If a dict, the keys are subitems and the values are error messages.
    :param field_name: Field name to store the error on.
    :param data: Raw input data.
    :param valid_data: Valid (de)serialized data.
    """

    def __init__(
        self,
        message: str | list | dict,
        field_name: str = SCHEMA,
        data: typing.Mapping[str, typing.Any]
        | typing.Iterable[typing.Mapping[str, typing.Any]]
        | None = None,
        valid_data: list[typing.Any] | dict[str, typing.Any] | None = None,
        *,
        unchecked=(),
        budget: ValidationBudget | None = None,
        validation_budget: ValidationBudget | None = None,
        **kwargs,
    ):
        self.messages = [message] if isinstance(message, (str, bytes)) else message
        self.field_name = field_name
        self.data = data
        self.valid_data = valid_data
        self.unchecked = ValidationPathCollection(unchecked)
        self.unchecked_paths = self.unchecked
        self.unchecked_indexes = self.unchecked.indexes
        self.unchecked_items = self.unchecked.items
        self.validation_budget = budget if budget is not None else validation_budget
        self.budget = self.validation_budget
        if (
            isinstance(self.messages, dict)
            and (self.unchecked or self.validation_budget is not None)
        ):
            self.messages = ErrorView(
                self.messages,
                unchecked=self.unchecked,
                budget=self.validation_budget,
            )
        self.kwargs = kwargs
        super().__init__(message)

    @property
    def error_view(self) -> ErrorView:
        """A view over these errors that can also report unchecked paths."""
        if isinstance(self.messages, ErrorView):
            return self.messages
        return ErrorView(
            self.messages,
            unchecked=self.unchecked,
            budget=self.validation_budget,
            valid_data=self.valid_data,
        )

    @property
    def errors(self) -> ErrorView:
        return self.error_view

    @property
    def partial(self) -> bool:
        return bool(self.unchecked)

    @property
    def exhausted(self) -> bool:
        return bool(self.unchecked) or bool(
            self.validation_budget is not None and self.validation_budget.exhausted
        )

    @property
    def remaining(self):
        return (
            self.validation_budget.remaining
            if self.validation_budget is not None
            else None
        )

    def get(self, path, default=None):
        """Look up errors (or :data:`UNCHECKED`) at ``path``."""
        return self.error_view.get(path, default)

    def errors_at(self, path, default=None):
        return self.error_view.errors_at(path, default)

    def is_unchecked(self, path) -> bool:
        return path in self.unchecked

    def status(self, path) -> str:
        return self.error_view.status(path)

    def normalized_messages(self):
        if self.field_name == SCHEMA and isinstance(self.messages, dict):
            return self.messages
        return {self.field_name: self.messages}

    @property
    def messages_dict(self) -> dict[str, typing.Any]:
        if not isinstance(self.messages, dict):
            raise TypeError(
                "cannot access 'messages_dict' when 'messages' is of type "
                + type(self.messages).__name__
            )
        return self.messages


class RegistryError(NameError):
    """Raised when an invalid operation is performed on the serializer
    class registry.
    """


class StringNotCollectionError(MarshmallowError, TypeError):
    """Raised when a string is passed when a list of strings is expected."""


class _FieldInstanceResolutionError(MarshmallowError, TypeError):
    """Raised when an argument is passed to a field class that cannot be resolved to a Field instance."""
