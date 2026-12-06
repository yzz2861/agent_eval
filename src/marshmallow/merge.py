"""Explicit multi-source merge loading with per-field merge strategies and
source provenance.

This module provides an explicit entry point for loading a single object from
several ordered input sources -- for example a device report that carries
common attributes plus on-site overrides. Each source is validated on its own
(field-level), the raw inputs are merged according to the merge strategy
declared on each field, and the merged result is then validated as a whole
(schema-level validators see the merged data) and post-processed exactly once.

Fields declare their merge strategy through the ``"merge_strategy"`` metadata
key, or through the ``strategies`` argument of :class:`MergeLoader` keyed by
dotted business (attribute) path::

    class DeviceReportSchema(Schema):
        serial = fields.Str(required=True)
        firmware = fields.Str(metadata={"merge_strategy": merge.REJECT})
        location = fields.Nested(
            LocationSchema, metadata={"merge_strategy": merge.DEEP}
        )

Available strategies:

- ``OVERRIDE`` (default): the value from the latest source wins.
- ``KEEP``: the value from the earliest source wins.
- ``DEEP``: nested mappings are merged recursively, leaf by leaf.
- ``REJECT``: sources must agree; disagreement is a merge conflict.

On failure a :class:`MergeValidationError` is raised. It behaves like a
regular :class:`ValidationError` (``messages`` keyed by the merged external
keys) and additionally carries the ``provenance`` of every merged value, the
per-source ``source_errors`` and the list of merge ``conflicts``, so every
error can be traced back to the original input source and to the merged
business path.
"""

from __future__ import annotations

import typing
from collections.abc import Mapping

from marshmallow.error_store import ErrorStore, merge_errors
from marshmallow.exceptions import ValidationError
from marshmallow.fields import Field, Nested
from marshmallow.fields import Mapping as MappingField
from marshmallow.schema import Schema

#: Merge strategy: the value from the latest source wins.
OVERRIDE = "override"
#: Merge strategy: the value from the earliest source wins.
KEEP = "keep"
#: Merge strategy: nested mappings are merged recursively, leaf by leaf.
DEEP = "deep"
#: Merge strategy: sources must agree; disagreement is an error.
REJECT = "reject"

MERGE_STRATEGIES: typing.Final = (OVERRIDE, KEEP, DEEP, REJECT)

#: Field metadata key used to declare a field's merge strategy.
MERGE_STRATEGY_KEY: typing.Final = "merge_strategy"


class SourceConflict(typing.NamedTuple):
    """A merge conflict between sources.

    :param path: Merged business path (dot-delimited attribute names).
    :param input_key: External key in the source payloads that was merged.
    :param sources: Names of the sources that provided the conflicting values.
    :param message: Human-readable description of the conflict.
    """

    path: str
    input_key: str
    sources: tuple[str, ...]
    message: str


class MergeValidationError(ValidationError):
    """Validation error raised by :class:`MergeLoader` / :func:`merge_load`.

    ``messages`` (inherited from :class:`ValidationError`) is keyed by the
    merged external keys, like a regular load error. In addition:

    :param provenance: Mapping of merged business path (dot-delimited
        attribute names) to the name of the source that supplied the value.
    :param source_errors: Per-source field-level errors, keyed by source name.
    :param conflicts: List of :class:`SourceConflict` detected while merging.
    """

    def __init__(
        self,
        message: str | list | dict,
        *,
        provenance: Mapping[str, str] | None = None,
        source_errors: Mapping[str, typing.Any] | None = None,
        conflicts: typing.Iterable[SourceConflict] | None = None,
        **kwargs,
    ):
        super().__init__(message, **kwargs)
        self.provenance = dict(provenance or {})
        self.source_errors = dict(source_errors or {})
        self.conflicts = list(conflicts or [])

    def source_for(self, path: str) -> str | None:
        """Return the name of the source that supplied the merged value at
        the business path ``path``, falling back to the nearest known
        ancestor path. Return `None` if the path is unknown.
        """
        parts = path.split(".")
        for end in range(len(parts), 0, -1):
            source = self.provenance.get(".".join(parts[:end]))
            if source is not None:
                return source
        return None


def _deep_merge_dicts(provided: list[tuple[str, Mapping]]) -> dict:
    """Recursively merge mappings; later sources win on scalar leaves."""
    result: dict = {}
    for _, data in provided:
        for key, value in data.items():
            if (
                key in result
                and isinstance(result[key], dict)
                and isinstance(value, Mapping)
            ):
                result[key] = _deep_merge_dicts([("", result[key]), ("", value)])
            else:
                result[key] = value
    return result


def _merge_sources(
    schema: Schema,
    items: list[tuple[str, Mapping]],
    strategy_for: typing.Callable[[str, Field], str],
    prefix: str = "",
) -> tuple[dict, dict[str, str], list[SourceConflict]]:
    """Merge raw source payloads according to the schema's field strategies.

    :return: A ``(merged, provenance, conflicts)`` tuple where ``merged`` is
        keyed by external (data_key) names and ``provenance`` maps merged
        business paths to source names.
    """
    merged: dict = {}
    provenance: dict[str, str] = {}
    conflicts: list[SourceConflict] = []

    # Group load fields by external input key to detect same-name mappings.
    claims: dict[str, list[tuple[str, Field]]] = {}
    for attr_name, field in schema.load_fields.items():
        key = field.data_key if field.data_key is not None else attr_name
        claims.setdefault(key, []).append((attr_name, field))

    for key, claimants in claims.items():
        provided = [(name, src[key]) for name, src in items if key in src]
        if not provided:
            continue
        paths = [
            prefix + (field.attribute or attr_name) for attr_name, field in claimants
        ]
        strategies = {
            strategy_for(path, field)
            for path, (_, field) in zip(paths, claimants, strict=True)
        }
        source_names = tuple(name for name, _ in provided)
        if len(strategies) > 1:
            conflicts.append(
                SourceConflict(
                    path=paths[0],
                    input_key=key,
                    sources=source_names,
                    message=(
                        f"Input key {key!r} is claimed by fields {paths} with "
                        f"conflicting merge strategies {sorted(strategies)}."
                    ),
                )
            )
            continue
        strategy = strategies.pop()
        field = claimants[0][1]

        if (
            strategy == DEEP
            and isinstance(field, Nested)
            and all(isinstance(value, Mapping) for _, value in provided)
        ):
            sub_merged, sub_provenance, sub_conflicts = _merge_sources(
                field.schema, provided, strategy_for, prefix=paths[0] + "."
            )
            merged[key] = sub_merged
            provenance.update(sub_provenance)
            conflicts.extend(sub_conflicts)
        elif (
            strategy == DEEP
            and isinstance(field, MappingField)
            and all(isinstance(value, Mapping) for _, value in provided)
        ):
            merged[key] = _deep_merge_dicts(provided)
            for path in paths:
                provenance[path] = provided[-1][0]
        elif strategy == REJECT:
            values = [value for _, value in provided]
            if any(value != values[0] for value in values[1:]):
                conflicts.append(
                    SourceConflict(
                        path=paths[0],
                        input_key=key,
                        sources=source_names,
                        message=(
                            f"Sources {list(source_names)} provide conflicting "
                            f"values for {paths[0]!r} "
                            f"(merge strategy is {REJECT!r})."
                        ),
                    )
                )
            else:
                merged[key] = values[0]
                for path in paths:
                    provenance[path] = provided[0][0]
        else:
            # OVERRIDE, or DEEP on a non-mapping value: latest source wins.
            winner = provided[0] if strategy == KEEP else provided[-1]
            merged[key] = winner[1]
            for path in paths:
                provenance[path] = winner[0]
    return merged, provenance, conflicts


class MergeLoader:
    """Explicit entry point for loading one object from several sources.

    :param schema: The schema (instance or class) describing the merged
        document.
    :param strategies: Optional mapping of dotted business (attribute) paths
        to merge strategies, overriding field metadata.
    :param default_strategy: Strategy used when a field declares none.
    :param partial: Passed through to the final load of the merged document.
    :param unknown: Passed through to per-source validation and to the final
        load of the merged document.

    Sources are passed to :meth:`load` as an ordered mapping of source name
    to payload, from lowest to highest precedence.
    """

    def __init__(
        self,
        schema: Schema | type[Schema],
        *,
        strategies: Mapping[str, str] | None = None,
        default_strategy: str = OVERRIDE,
        partial: bool | typing.Sequence[str] | None = None,
        unknown: str | None = None,
    ):
        self.schema = schema if isinstance(schema, Schema) else schema()
        self.strategies = dict(strategies or {})
        for path, strategy in self.strategies.items():
            if strategy not in MERGE_STRATEGIES:
                raise ValueError(
                    f"Invalid merge strategy {strategy!r} for path {path!r}; "
                    f"must be one of {MERGE_STRATEGIES}."
                )
        if default_strategy not in MERGE_STRATEGIES:
            raise ValueError(
                f"Invalid default merge strategy {default_strategy!r}; "
                f"must be one of {MERGE_STRATEGIES}."
            )
        self.default_strategy = default_strategy
        self.partial = partial
        self.unknown = unknown
        #: Mapping of merged business path to source name, from the last load.
        self.provenance: dict[str, str] = {}
        #: Merge conflicts detected during the last load.
        self.conflicts: list[SourceConflict] = []

    def _strategy_for(self, path: str, field: Field) -> str:
        if path in self.strategies:
            return self.strategies[path]
        strategy = field.metadata.get(MERGE_STRATEGY_KEY)
        if strategy is None:
            return self.default_strategy
        if strategy not in MERGE_STRATEGIES:
            raise ValueError(
                f"Invalid merge strategy {strategy!r} declared on field "
                f"{path!r}; must be one of {MERGE_STRATEGIES}."
            )
        return strategy

    def load(self, sources: Mapping[str, Mapping]) -> typing.Any:
        """Validate each source, merge them, then load the merged document.

        Field-level validation runs per source; schema-level validation and
        ``post_load`` processing run exactly once, on the merged result, and
        only when no error was detected.

        :param sources: Ordered mapping of source name to raw payload, from
            lowest to highest precedence.
        :raises MergeValidationError: If any source is invalid, if sources
            conflict, or if the merged document is invalid.
        """
        items = list(sources.items())
        if not items:
            raise ValueError("At least one source is required.")
        unknown = self.unknown if self.unknown is not None else self.schema.unknown

        # Phase 1: per-source field-level validation. Schema-level validators
        # and post_load processors deliberately do not run here.
        source_errors: dict[str, typing.Any] = {}
        for name, data in items:
            error_store = ErrorStore()
            deserialized = self.schema._deserialize(
                data, error_store=error_store, many=False, partial=True, unknown=unknown
            )
            self.schema._invoke_field_validators(
                error_store=error_store, data=deserialized, many=False
            )
            if error_store.errors:
                source_errors[name] = error_store.errors

        # Phase 2: merge the raw inputs, keeping per-field provenance.
        merged, provenance, conflicts = _merge_sources(
            self.schema, items, self._strategy_for
        )
        self.provenance = provenance
        self.conflicts = conflicts

        if source_errors or conflicts:
            messages: dict = {}
            for conflict in conflicts:
                messages = merge_errors(
                    messages, {conflict.input_key: [conflict.message]}
                )
            raise MergeValidationError(
                messages,
                provenance=provenance,
                source_errors=source_errors,
                conflicts=conflicts,
                data={name: data for name, data in items},
            )

        # Phase 3: load the merged document once. Schema-level validators see
        # the merged result; post_load runs only if validation succeeded.
        try:
            return self.schema._do_load(
                merged,
                many=False,
                partial=self.partial,
                unknown=self.unknown,
                postprocess=True,
            )
        except ValidationError as err:
            raise MergeValidationError(
                err.messages,
                provenance=provenance,
                data=merged,
                valid_data=err.valid_data,
            ) from err


def merge_load(
    schema: Schema | type[Schema],
    sources: Mapping[str, Mapping],
    **kwargs,
) -> typing.Any:
    """Explicit one-shot merge entry point.

    Equivalent to ``MergeLoader(schema, **kwargs).load(sources)``. Use
    :class:`MergeLoader` directly to inspect ``provenance`` and ``conflicts``
    after a successful load.
    """
    return MergeLoader(schema, **kwargs).load(sources)
