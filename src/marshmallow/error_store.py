"""Utilities for storing collections of error messages.

.. warning::

    This module is treated as private API.
    Users should not need to use this module directly.
"""

from marshmallow.exceptions import FIELD, PREPROCESSING, SCHEMA


class ErrorStore:
    def __init__(
        self,
        *,
        error_budget: int | None = None,
        branch_error_budget: int | None = None,
    ):
        #: Dictionary of errors stored during serialization
        self.errors = {}
        #: Dictionary describing the source of each stored error
        self.error_sources = {}
        self.error_budget = error_budget
        self.branch_error_budget = branch_error_budget
        self.error_count = 0
        self.truncated_error_count = 0
        self.nested_truncated_error_count = 0

    def store_error(
        self,
        messages,
        field_name=SCHEMA,
        index=None,
        *,
        source=FIELD,
        error_sources=None,
        truncated_error_count=0,
    ):
        # field error  -> store/merge error messages under field name key
        # schema error -> if string or list, store/merge under _schema key
        #              -> if dict, store/merge with other top-level keys
        messages = copy_containers(messages)
        if field_name != SCHEMA or not isinstance(messages, dict):
            messages = {field_name: messages}
        if index is not None:
            messages = {index: messages}
        if error_sources is None:
            sources = copy_containers(messages)
            fill_error_sources(sources, source)
        else:
            sources = copy_containers(error_sources)
            if field_name != SCHEMA or not isinstance(sources, dict):
                sources = {field_name: sources}
            if index is not None:
                sources = {index: sources}
        self.errors = merge_errors(self.errors, messages)
        self.error_sources = merge_errors(self.error_sources, sources)
        self.error_count += count_errors(messages)
        self.nested_truncated_error_count += truncated_error_count

    def apply_budget(self):
        if self.error_budget is None and self.branch_error_budget is None:
            return
        original_count = self.error_count
        self.errors, self.error_sources = limit_errors(
            self.errors,
            self.error_sources,
            remaining_budget=self.error_budget,
            branch_budget=self.branch_error_budget,
        )
        self.error_count = count_errors(self.errors)
        self.truncated_error_count = (
            original_count - self.error_count + self.nested_truncated_error_count
        )


def copy_containers(errors):
    if isinstance(errors, list):
        return [copy_containers(val) for val in errors]
    if isinstance(errors, dict):
        return {key: copy_containers(val) for key, val in errors.items()}
    return errors


def fill_error_sources(errors, source):
    if isinstance(errors, dict):
        for key in errors:
            fill_error_sources(errors[key], source)
    elif isinstance(errors, list):
        for index, value in enumerate(errors):
            if isinstance(value, (dict, list)):
                fill_error_sources(value, source)
            else:
                errors[index] = source
    else:
        return source
    return errors


def count_errors(errors):
    if isinstance(errors, dict):
        return sum(count_errors(value) for value in errors.values())
    if isinstance(errors, list):
        return sum(
            count_errors(value) if isinstance(value, (dict, list)) else 1
            for value in errors
        )
    return 1


def limit_errors(
    errors,
    sources,
    *,
    remaining_budget: int | None,
    branch_budget: int | None,
    under_list: bool = False,
):
    if not isinstance(errors, dict):
        return errors, sources

    limited_errors = type(errors)()
    limited_sources = type(sources)() if isinstance(sources, dict) else {}
    remaining = remaining_budget

    for key, value in errors.items():
        if remaining is not None and remaining <= 0:
            break

        source_value = sources.get(key) if isinstance(sources, dict) else sources
        if isinstance(value, dict):
            nested_errors, nested_sources = limit_errors(
                value,
                source_value,
                remaining_budget=remaining,
                branch_budget=branch_budget,
                under_list=under_list or isinstance(key, int),
            )
            if nested_errors:
                limited_errors[key] = nested_errors
                limited_sources[key] = nested_sources
                if remaining is not None:
                    remaining -= count_errors(nested_errors)
            continue

        if isinstance(value, list):
            branch_limit = len(value)
            if branch_budget is not None and under_list:
                branch_limit = min(branch_limit, branch_budget)
            if remaining is not None:
                branch_limit = min(branch_limit, remaining)
            if branch_limit <= 0:
                continue
            limited_errors[key] = value[:branch_limit]
            if isinstance(source_value, list):
                limited_sources[key] = source_value[:branch_limit]
            else:
                limited_sources[key] = source_value
            if remaining is not None:
                remaining -= branch_limit
            continue

        limited_errors[key] = value
        limited_sources[key] = source_value
        if remaining is not None:
            remaining -= 1

    return limited_errors, limited_sources


def merge_errors(errors1, errors2):  # noqa: PLR0911
    """Deeply merge two error messages.

    The format of ``errors1`` and ``errors2`` matches the ``message``
    parameter of :exc:`marshmallow.exceptions.ValidationError`.
    """
    if not errors1:
        return errors2
    if not errors2:
        return errors1
    if isinstance(errors1, list):
        if isinstance(errors2, list):
            errors1.extend(errors2)
            return errors1
        if isinstance(errors2, dict):
            errors2[SCHEMA] = merge_errors(errors1, errors2.get(SCHEMA))
            return errors2
        errors1.append(errors2)
        return errors1
    if isinstance(errors1, dict):
        if isinstance(errors2, dict):
            for key, val in errors2.items():
                if key in errors1:
                    errors1[key] = merge_errors(errors1[key], val)
                else:
                    errors1[key] = val
            return errors1
        errors1[SCHEMA] = merge_errors(errors1.get(SCHEMA), errors2)
        return errors1
    if isinstance(errors2, list):
        return [errors1, *errors2]
    if isinstance(errors2, dict):
        errors2[SCHEMA] = merge_errors(errors1, errors2.get(SCHEMA))
        return errors2
    return [errors1, errors2]
