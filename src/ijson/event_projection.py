"""
Event-layer projection and multi-condition selection over streaming JSON.

The target scenario is a customs-reconciliation JSON array: each declaration
(``票``) is an object whose large ``details`` array (明细) comes first and whose
final member is the trailing ``voided`` flag (是否作废).  Materializing a whole
record with ``ijson.items`` or ``json.load`` would pull the large details into
memory before the trailing flag can decide whether the record is applicable.

This module drives ijson's low-level event stream directly.  Only values
addressed by the configured projection/condition paths are retained; every
other subtree is traversed for structure and its scalar values are discarded
as the events flow by.  A record is evaluated only when its closing event
arrives, so a condition on the last field is honoured without buffering the
record.

Paths are relative to each array element (one business record) and are
segment based, which keeps a top-level ``status`` field distinct from a
same-named ``status`` nested inside ``details[]``::

    "declaration_no"            # record.declaration_no
    "party.name"                # record.party.name
    "details[].line_no"         # record.details[*].line_no
    "items.*.amount"            # ``*`` is an array-element wildcard

The configuration file lists the projection items first and the conditions
afterwards.  See ``examples/customs_reconcile/reconcile_config.json`` for a
complete, runnable example.
"""

from __future__ import annotations

import argparse
import io
import json
import operator
import re
import sys
import textwrap
from decimal import Decimal
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator, Mapping, Sequence

import ijson
from ijson.common import ObjectBuilder

__all__ = [
    "ARRAY_ITEM",
    "WILDCARD",
    "ConfigError",
    "PathCompileError",
    "ProjectionItem",
    "Condition",
    "ProjectionConfig",
    "ProjectionStats",
    "StreamingProjector",
    "compile_path",
    "paths_match",
    "default_output_name",
    "config_from_dict",
    "load_config",
    "condition_passes",
    "project_events",
    "project_source",
    "collect_records",
    "run_file",
    "main",
]

#: Marker used in an actual event path for one array element.
ARRAY_ITEM = object()
#: Marker used in a compiled path spec for an array-element wildcard (``[]``/``*``).
WILDCARD = object()

_BRACKET_PART_RE = re.compile(r"^(?P<key>[^[\]]*)(?P<groups>(?:\[[^\]]*\])*)$")
_BRACKET_GROUP_RE = re.compile(r"\[([^\]]*)\]")

_COMPARISONS: Mapping[str, Any] = {
    "eq": operator.eq,
    "==": operator.eq,
    "=": operator.eq,
    "is": operator.eq,
    "equals": operator.eq,
    "ne": operator.ne,
    "!=": operator.ne,
    "<>": operator.ne,
    "not_eq": operator.ne,
    "gt": operator.gt,
    ">": operator.gt,
    "greater_than": operator.gt,
    "gte": operator.ge,
    ">=": operator.ge,
    "ge": operator.ge,
    "lt": operator.lt,
    "<": operator.lt,
    "less_than": operator.lt,
    "lte": operator.le,
    "<=": operator.le,
    "le": operator.le,
}


class ConfigError(ValueError):
    """Raised when a projection/condition configuration is invalid."""


class PathCompileError(ConfigError):
    """Raised when a path expression cannot be compiled."""


@dataclass(frozen=True)
class ProjectionItem:
    """One field to copy into an output business object."""

    raw_path: str
    path: tuple[Any, ...]
    output_name: str


@dataclass(frozen=True)
class Condition:
    """One selection predicate; all conditions of a config are combined with AND."""

    raw_path: str
    path: tuple[Any, ...]
    op: str
    value: Any = None


@dataclass
class ProjectionConfig:
    """Compiled projection specification."""

    projections: list[ProjectionItem]
    conditions: list[Condition]
    record_path: tuple[Any, ...] | None = None
    output_format: str = "jsonl"
    source: str | None = None
    output: str | None = None
    backend: str | None = None
    base_dir: Path | None = None


@dataclass
class ProjectionStats:
    """Counters returned by :func:`run_file`."""

    records_seen: int = 0
    records_matched: int = 0
    output_path: str | None = None


def compile_path(path: str) -> tuple[Any, ...]:
    """Compile a dot/bracket path into a segment tuple.

    Ordinary segments are literal map keys.  ``[]`` and ``[*]`` segments are
    array-element wildcards.  A leading ``$``/``$.`` JSONPath prefix is accepted.
    """
    if not isinstance(path, str) or not path.strip():
        raise PathCompileError(f"path must be a non-empty string, got {path!r}")
    text = path.strip()
    if text.startswith("$"):
        text = text[1:]
        if text.startswith("."):
            text = text[1:]
    segments: list[Any] = []
    for dot_part in text.split("."):
        if dot_part == "":
            raise PathCompileError(f"empty path segment in {path!r}")
        match = _BRACKET_PART_RE.match(dot_part)
        if match is None:
            raise PathCompileError(f"invalid path segment {dot_part!r} in {path!r}")
        key = match.group("key")
        groups = match.group("groups")
        if key == "*" and not groups:
            segments.append(WILDCARD)
            continue
        if key:
            segments.append(key)
        for group in _BRACKET_GROUP_RE.findall(groups):
            if group == "" or group == "*":
                segments.append(WILDCARD)
            else:
                raise PathCompileError(
                    f"unsupported array index [{group}] in {path!r}; "
                    "use [] or [*] for array elements"
                )
        if not key and not groups:
            raise PathCompileError(f"empty path segment in {path!r}")
    return tuple(segments)


def paths_match(actual_path: tuple[Any, ...], spec_path: tuple[Any, ...]) -> bool:
    """Match an event path (with :data:`ARRAY_ITEM` markers) against a spec path."""
    if len(actual_path) != len(spec_path):
        return False
    for actual_segment, spec_segment in zip(actual_path, spec_path):
        if spec_segment is WILDCARD:
            if actual_segment is not ARRAY_ITEM:
                return False
        elif spec_segment != actual_segment:
            return False
    return True


def default_output_name(raw_path: str) -> str:
    """Derive an output key from a path, dropping array brackets."""
    text = raw_path.strip()
    if text.startswith("$"):
        text = text[1:].lstrip(".")
    last_segment = text.split(".")[-1]
    return _BRACKET_GROUP_RE.sub("", last_segment) or text


def to_json_native(value: Any) -> Any:
    """Convert parser-specific number types to JSON-native Python values.

    ijson's pure-Python backend represents fractional numbers as
    :class:`decimal.Decimal` for precision; the C backends already return
    ``int``/``float``.  Normalising at the projection boundary keeps output
    serialisation and comparisons consistent across backends.
    """
    if isinstance(value, Decimal):
        if value == value.to_integral_value():
            return int(value)
        return float(value)
    if isinstance(value, dict):
        return {key: to_json_native(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [to_json_native(item) for item in value]
    return value


def _first_mapping(data: Mapping[str, Any], keys: Sequence[str], default: Any = None) -> Any:
    for key in keys:
        if key in data and data[key] is not None:
            return data[key]
    return default


def config_from_dict(data: Mapping[str, Any], base_dir: str | Path | None = None) -> ProjectionConfig:
    """Build a :class:`ProjectionConfig` from a parsed JSON/Python mapping."""
    if not isinstance(data, Mapping):
        raise ConfigError("configuration must be a JSON object")

    projection_raw = _first_mapping(
        data, ("projection", "projections", "fields", "columns"), []
    )
    conditions_raw = _first_mapping(
        data, ("conditions", "filters", "where", "selection"), []
    )
    if not isinstance(projection_raw, (list, tuple)):
        raise ConfigError("'projection' must be a list of path strings or objects")
    if not isinstance(conditions_raw, (list, tuple)):
        raise ConfigError("'conditions' must be a list of condition objects")

    projections: list[ProjectionItem] = []
    for index, item in enumerate(projection_raw):
        if isinstance(item, str):
            raw_path = item
            output_name = default_output_name(raw_path)
        elif isinstance(item, Mapping):
            raw_path = item.get("path") or item.get("field") or item.get("source")
            if raw_path is None and "name" in item:
                raw_path = item["name"]
            if raw_path is None:
                raise ConfigError(f"projection item #{index} is missing 'path': {item!r}")
            output_name = (
                item.get("as")
                or item.get("output")
                or item.get("key")
                or item.get("label")
                or default_output_name(str(raw_path))
            )
        else:
            raise ConfigError(f"projection item #{index} must be a string or object: {item!r}")
        projections.append(
            ProjectionItem(str(raw_path), compile_path(str(raw_path)), str(output_name))
        )

    conditions: list[Condition] = []
    for index, item in enumerate(conditions_raw):
        if isinstance(item, Mapping):
            raw_path = item.get("path") or item.get("field") or item.get("name")
            if raw_path is None:
                raise ConfigError(f"condition #{index} is missing 'path': {item!r}")
            op = str(item.get("op") or item.get("operator") or "eq").lower()
            value = item.get("value", item.get("expected"))
        elif isinstance(item, (list, tuple)) and item:
            if len(item) == 2:
                raw_path, value = item
                op = "eq"
            elif len(item) >= 3:
                raw_path, op, value = item[0], str(item[1]).lower(), item[2]
            else:
                raise ConfigError(f"condition #{index} has unsupported shape: {item!r}")
        else:
            raise ConfigError(f"condition #{index} must be an object: {item!r}")
        conditions.append(Condition(str(raw_path), compile_path(str(raw_path)), op, value))

    record_path_raw = _first_mapping(
        data, ("record_path", "record_array", "array_path", "root_path")
    )
    record_path = compile_path(str(record_path_raw)) if record_path_raw else None

    output_format = str(_first_mapping(data, ("format", "output_format"), "jsonl")).lower()
    if output_format == "ndjson":
        output_format = "jsonl"
    if output_format not in ("jsonl", "json"):
        raise ConfigError(f"unsupported output format {output_format!r}; use 'jsonl' or 'json'")

    return ProjectionConfig(
        projections=projections,
        conditions=conditions,
        record_path=record_path,
        output_format=output_format,
        source=_first_mapping(data, ("source", "input", "input_path")),
        output=_first_mapping(data, ("output", "output_path")),
        backend=_first_mapping(data, ("backend",)),
        base_dir=Path(base_dir) if base_dir is not None else None,
    )


def load_config(source: str | Path | Mapping[str, Any] | ProjectionConfig) -> ProjectionConfig:
    """Load a config from a JSON file path, a mapping, or an existing config."""
    if isinstance(source, ProjectionConfig):
        return source
    if isinstance(source, Mapping):
        return config_from_dict(source)
    path = Path(source)
    if path.exists():
        data = json.loads(path.read_text(encoding="utf-8"))
        return config_from_dict(data, base_dir=path.parent)
    try:
        data = json.loads(str(source))
    except json.JSONDecodeError as exc:
        raise ConfigError(f"config file not found and content is not JSON: {source}") from exc
    return config_from_dict(data)


def resolve_config_path(config: ProjectionConfig, value: str | Path | None) -> Path | None:
    """Resolve a config-relative path against the config file's directory."""
    if value is None:
        return None
    path = Path(value)
    if path.is_absolute() or config.base_dir is None:
        return path
    return config.base_dir / path


def _contains(haystack: Any, needle: Any) -> bool:
    if isinstance(haystack, str):
        return isinstance(needle, str) and needle in haystack
    if isinstance(haystack, (list, tuple, set, frozenset, dict)):
        return needle in haystack
    return False


def condition_passes(condition: Condition, values: list[Any]) -> bool:
    """Evaluate one condition against the scalar values captured at its path.

    A path may match several values (array wildcard); predicate semantics are
    existential across matches.  A non-wildcard record path matches at most
    one value, so this behaves like a normal field comparison.
    """
    op = condition.op
    if op == "exists":
        return any(value is not None for value in values)
    if op == "missing":
        return not any(value is not None for value in values)
    if op in ("truthy", "true"):
        return any(bool(value) for value in values)
    if op in ("falsy", "false"):
        return any(not bool(value) for value in values)
    if op in ("in", "within"):
        if not isinstance(condition.value, (list, tuple, set, frozenset, dict)):
            raise ConfigError(f"operator {op!r} requires a list of allowed values")
        return any(value in condition.value for value in values)
    if op in ("not_in", "not within"):
        if not isinstance(condition.value, (list, tuple, set, frozenset, dict)):
            raise ConfigError(f"operator {op!r} requires a list of disallowed values")
        return all(value not in condition.value for value in values)
    if op in ("contains", "includes"):
        return any(_contains(value, condition.value) for value in values)
    if op in ("not_contains", "excludes"):
        return all(not _contains(value, condition.value) for value in values)
    if op == "regex":
        pattern = condition.value
        if not hasattr(pattern, "search"):
            pattern = re.compile(str(pattern))
        return any(isinstance(value, str) and pattern.search(value) is not None for value in values)

    comparison = _COMPARISONS.get(op)
    if comparison is None:
        raise ConfigError(
            f"unsupported condition operator {op!r} for path {condition.raw_path!r}"
        )
    for value in values:
        try:
            if comparison(value, condition.value):
                return True
        except TypeError:
            continue
    return False


class StreamingProjector:
    """Stateful event-to-record projector.

    Feed raw ijson ``(event, value)`` tuples via :meth:`process`; a completed
    and accepted business object is returned from the record-closing event,
    otherwise ``None``.
    """

    def __init__(self, config: ProjectionConfig):
        self.config = config
        self.anchor: tuple[Any, ...] = config.record_path or ()
        self.path: list[Any] = []
        self.proj_values: list[list[Any]] = [[] for _ in config.projections]
        self.cond_values: list[list[Any]] = [[] for _ in config.conditions]
        self.proj_subtrees: dict[int, Any] = {}
        self._captures: list[dict[str, Any]] = []
        self._record_active = False
        self.records_seen = 0
        self.records_matched = 0

    def iter_events(self, events: Iterator[tuple[str, Any]]) -> Iterator[dict[str, Any]]:
        for event, value in events:
            record = self.process(event, value)
            if record is not None:
                yield record

    def _record_slot(self) -> tuple[Any, ...]:
        return self.anchor + (ARRAY_ITEM,)

    def _relative_path(self, absolute_path: tuple[Any, ...]) -> tuple[Any, ...] | None:
        prefix_len = len(self.anchor)
        if len(absolute_path) <= prefix_len:
            return None
        if absolute_path[:prefix_len] != self.anchor:
            return None
        if absolute_path[prefix_len] is not ARRAY_ITEM:
            return None
        return absolute_path[prefix_len + 1 :]

    def _begin_record(self) -> None:
        self.records_seen += 1
        self._record_active = True
        self.proj_values = [[] for _ in self.config.projections]
        self.cond_values = [[] for _ in self.config.conditions]
        self.proj_subtrees = {}

    def _capture_scalar(self, relative_path: tuple[Any, ...], value: Any) -> None:
        for index, item in enumerate(self.config.projections):
            if paths_match(relative_path, item.path):
                self.proj_values[index].append(to_json_native(value))
        for index, condition in enumerate(self.config.conditions):
            if paths_match(relative_path, condition.path):
                self.cond_values[index].append(to_json_native(value))

    def _start_subtree_capture(self, absolute_path: tuple[Any, ...]) -> None:
        relative_path = self._relative_path(absolute_path)
        if relative_path is None:
            return
        for index, item in enumerate(self.config.projections):
            if WILDCARD in item.path or index in self.proj_subtrees:
                continue
            if relative_path == item.path:
                self._captures.append(
                    {"index": index, "relative": relative_path, "builder": ObjectBuilder()}
                )

    def _finish_subtree_captures(self, closed_path: tuple[Any, ...]) -> None:
        closed_relative = self._relative_path(closed_path)
        remaining: list[dict[str, Any]] = []
        for capture in self._captures:
            if closed_relative == capture["relative"]:
                self.proj_subtrees[capture["index"]] = to_json_native(capture["builder"].value)
            else:
                remaining.append(capture)
        self._captures = remaining

    def _complete_record(self) -> dict[str, Any] | None:
        for condition, values in zip(self.config.conditions, self.cond_values):
            if not condition_passes(condition, values):
                self._record_active = False
                return None
        record: dict[str, Any] = {}
        for index, item in enumerate(self.config.projections):
            if index in self.proj_subtrees:
                record[item.output_name] = self.proj_subtrees[index]
            elif WILDCARD in item.path:
                record[item.output_name] = list(self.proj_values[index])
            else:
                values = self.proj_values[index]
                record[item.output_name] = values[0] if values else None
        self.records_matched += 1
        self._record_active = False
        return record

    def process(self, event: str, value: Any) -> dict[str, Any] | None:
        if event == "map_key":
            for capture in self._captures:
                capture["builder"].event(event, value)
            if self.path:
                self.path[-1] = value
            return None

        absolute_path = tuple(self.path)

        if event in ("start_map", "start_array"):
            self._start_subtree_capture(absolute_path)
            for capture in self._captures:
                capture["builder"].event(event, value)
            if event == "start_map":
                self.path.append(None)
            else:
                self.path.append(ARRAY_ITEM)
            if event == "start_map" and absolute_path == self._record_slot():
                self._begin_record()
            return None

        if event in ("end_map", "end_array"):
            for capture in self._captures:
                capture["builder"].event(event, value)
            self.path.pop()
            closed_path = tuple(self.path)
            self._finish_subtree_captures(closed_path)
            if event == "end_map" and closed_path == self._record_slot():
                return self._complete_record()
            return None

        for capture in self._captures:
            capture["builder"].event(event, value)
        relative_path = self._relative_path(absolute_path)
        if relative_path is not None and self._record_active:
            self._capture_scalar(relative_path, value)
        return None


def _basic_parse_for(backend: str | Any | None):
    if backend is None:
        return ijson.basic_parse
    if isinstance(backend, str):
        return ijson.get_backend(backend).basic_parse
    return backend.basic_parse


def _as_binary_stream(source: Any) -> tuple[Any, bool]:
    if isinstance(source, (str, Path)):
        path = Path(source)
        if path.exists():
            return path.open("rb"), True
        source = str(source)
    if isinstance(source, str):
        return io.BytesIO(source.encode("utf-8")), True
    if isinstance(source, bytes):
        return io.BytesIO(source), True
    return source, False


def project_events(
    events: Iterator[tuple[str, Any]], config: ProjectionConfig | Mapping[str, Any]
) -> Iterator[dict[str, Any]]:
    """Project raw ijson ``(event, value)`` events using ``config``."""
    cfg = config if isinstance(config, ProjectionConfig) else config_from_dict(config)
    yield from StreamingProjector(cfg).iter_events(events)


def project_source(
    source: Any,
    config: ProjectionConfig | Mapping[str, Any],
    backend: str | Any | None = None,
) -> Iterator[dict[str, Any]]:
    """Stream-project a JSON source (path, bytes, text, or binary file-like)."""
    cfg = config if isinstance(config, ProjectionConfig) else config_from_dict(config)
    stream, should_close = _as_binary_stream(source)
    try:
        parse = _basic_parse_for(backend or cfg.backend)
        events = parse(stream)
        yield from StreamingProjector(cfg).iter_events(events)
    finally:
        if should_close:
            stream.close()


def collect_records(
    source: Any,
    config: ProjectionConfig | Mapping[str, Any],
    backend: str | Any | None = None,
) -> list[dict[str, Any]]:
    """Eagerly collect projected records; convenient for tests and small files."""
    return list(project_source(source, config, backend=backend))


def _write_records(records: Iterator[dict[str, Any]], output: Any, output_format: str) -> None:
    if output_format == "jsonl":
        for record in records:
            output.write(json.dumps(record, ensure_ascii=False) + "\n")
        return
    if output_format == "json":
        output.write("[\n")
        first = True
        for record in records:
            rendered = textwrap.indent(json.dumps(record, ensure_ascii=False, indent=2), "  ")
            if not first:
                output.write(",\n")
            output.write(rendered)
            first = False
        output.write("\n]\n")
        return
    raise ConfigError(f"unsupported output format {output_format!r}")


def run_file(
    input_source: Any,
    config: ProjectionConfig | Mapping[str, Any],
    output: str | Path | None = None,
    output_format: str | None = None,
    backend: str | Any | None = None,
) -> ProjectionStats:
    """Stream ``input_source`` through the projector and write matching records.

    The input is parsed incrementally and output is written record by record;
    neither the full document nor skipped large subtrees are buffered.
    """
    cfg = config if isinstance(config, ProjectionConfig) else config_from_dict(config)
    projector = StreamingProjector(cfg)
    stream, should_close = _as_binary_stream(input_source)
    if output is None:
        output_stream: Any = sys.stdout
        close_output = False
    else:
        output_path = Path(output)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_stream = output_path.open("w", encoding="utf-8")
        close_output = True
    fmt = (output_format or cfg.output_format or "jsonl").lower()
    try:
        parse = _basic_parse_for(backend or cfg.backend)
        records = projector.iter_events(parse(stream))
        _write_records(records, output_stream, fmt)
    finally:
        if should_close:
            stream.close()
        if close_output:
            output_stream.close()
    return ProjectionStats(
        records_seen=projector.records_seen,
        records_matched=projector.records_matched,
        output_path=str(output) if output is not None else None,
    )


def main(argv: list[str] | None = None) -> int:
    """Command-line entry point: ``python -m ijson.event_projection``."""
    parser = argparse.ArgumentParser(
        prog="ijson.event_projection",
        description="Event-layer projection and condition selection for streaming JSON arrays.",
    )
    parser.add_argument("-c", "--config", required=True, help="projection config JSON file")
    parser.add_argument("-i", "--input", help="input JSON array; overrides config 'source'")
    parser.add_argument("-o", "--output", help="output file; overrides config 'output' (default: stdout)")
    parser.add_argument("-f", "--format", choices=("jsonl", "json"), help="output format")
    parser.add_argument("--backend", help="ijson backend name (default: ijson's auto-selected)")
    parser.add_argument("--stats", action="store_true", help="print seen/matched counts to stderr")
    args = parser.parse_args(argv)

    config = load_config(args.config)
    input_source = args.input or resolve_config_path(config, config.source)
    if input_source is None:
        parser.error("no input specified: pass --input or set 'source' in the config file")
    output = args.output or resolve_config_path(config, config.output)

    stats = run_file(
        input_source,
        config,
        output=output,
        output_format=args.format,
        backend=args.backend,
    )
    if args.stats:
        print(
            f"event_projection: records_seen={stats.records_seen} "
            f"records_matched={stats.records_matched}",
            file=sys.stderr,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
