"""
Optional compilation entry points for PyPika queries.

``QueryBuilder.compile`` (and the module-level :func:`compile_query`) serialize
a query together with the parameter records required by the target driver.

Compared with calling ``get_sql(parameter=...)`` directly, compilation:

* picks a PEP 249 placeholder style for the query dialect (``?`` for SQLite and
  MSSQL, ``%s`` for MySQL/PostgreSQL, ``:1`` for Oracle, ...);
* returns the SQL plus a driver-ready parameter record -- a ``list`` for
  positional styles and a ``dict`` for named styles;
* preserves the relationship between one logical parameter and every SQL site
  that references it (one :class:`~pypika.terms.LogicalParameter` instance used
  at three positions produces three ordered records sharing one logical
  binding, with the value repeated for every positional placeholder);
* handles distinct logical parameters that share a display name but carry
  different values by splitting their grouping and disambiguating named
  placeholders;
* integrates parameters already written as raw ``Parameter`` terms or
  ``ParameterValueWrapper`` nodes.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping, Sequence

from pypika.enums import Dialects
from pypika.terms import PARAMETER_VALUE_UNSET, Parameter

__author__ = "PyPika"

__all__ = (
    "STYLE_QMARK",
    "STYLE_FORMAT",
    "STYLE_NUMERIC",
    "STYLE_NAMED",
    "STYLE_PYFORMAT",
    "STYLE_RAW",
    "DIALECT_PARAM_STYLE",
    "ParameterBindingError",
    "ParameterRecord",
    "LogicalBinding",
    "CompiledQuery",
    "ParameterCompilation",
    "compile_query",
    "coerce_dialect",
    "coerce_style",
    "normalize_parameter_name",
)

STYLE_QMARK = "qmark"
STYLE_FORMAT = "format"
STYLE_NUMERIC = "numeric"
STYLE_NAMED = "named"
STYLE_PYFORMAT = "pyformat"
STYLE_RAW = "raw"

#: Default PEP 249 parameter style per PyPika dialect.  The style can always be
#: overridden with the ``style`` argument of :meth:`QueryBuilder.compile`.
DIALECT_PARAM_STYLE: dict[Dialects, str] = {
    Dialects.SQLLITE: STYLE_QMARK,
    Dialects.MYSQL: STYLE_FORMAT,
    Dialects.POSTGRESQL: STYLE_FORMAT,
    Dialects.REDSHIFT: STYLE_FORMAT,
    Dialects.MSSQL: STYLE_QMARK,
    Dialects.ORACLE: STYLE_NUMERIC,
    Dialects.VERTICA: STYLE_NAMED,
    Dialects.SNOWFLAKE: STYLE_PYFORMAT,
    Dialects.CLICKHOUSE: STYLE_FORMAT,
    Dialects.JIRA: STYLE_QMARK,
}

_DIALECT_ALIASES: dict[str, Dialects] = {
    "sqlite": Dialects.SQLLITE,
    "sqlite3": Dialects.SQLLITE,
    "sqllite": Dialects.SQLLITE,
    "mysql": Dialects.MYSQL,
    "mariadb": Dialects.MYSQL,
    "postgresql": Dialects.POSTGRESQL,
    "postgres": Dialects.POSTGRESQL,
    "psycopg": Dialects.POSTGRESQL,
    "redshift": Dialects.REDSHIFT,
    "mssql": Dialects.MSSQL,
    "sqlserver": Dialects.MSSQL,
    "oracle": Dialects.ORACLE,
    "vertica": Dialects.VERTICA,
    "snowflake": Dialects.SNOWFLAKE,
    "clickhouse": Dialects.CLICKHOUSE,
    "jira": Dialects.JIRA,
}

_STYLE_ALIASES: dict[str, str] = {
    "?": STYLE_QMARK,
    "qmark": STYLE_QMARK,
    "q": STYLE_QMARK,
    "question": STYLE_QMARK,
    "%s": STYLE_FORMAT,
    "format": STYLE_FORMAT,
    "printf": STYLE_FORMAT,
    "cli": STYLE_FORMAT,
    ":1": STYLE_NUMERIC,
    "numeric": STYLE_NUMERIC,
    "numbered": STYLE_NUMERIC,
    "positional": STYLE_NUMERIC,
    ":name": STYLE_NAMED,
    "named": STYLE_NAMED,
    "name": STYLE_NAMED,
    ":": STYLE_NAMED,
    "%(name)s": STYLE_PYFORMAT,
    "pyformat": STYLE_PYFORMAT,
    "py": STYLE_PYFORMAT,
    "python": STYLE_PYFORMAT,
    "raw": STYLE_RAW,
    "preserve": STYLE_RAW,
}

_PARAMETER_CLASS_STYLES: dict[str, str] = {
    "QmarkParameter": STYLE_QMARK,
    "FormatParameter": STYLE_FORMAT,
    "NumericParameter": STYLE_NUMERIC,
    "NamedParameter": STYLE_NAMED,
    "PyformatParameter": STYLE_PYFORMAT,
}

#: Sentinel for logical parameters that do not carry an inline value.
UNSET: Any = object()


class ParameterBindingError(ValueError):
    """Raised when a parameter site cannot be resolved to a bound value."""


@dataclass(frozen=True)
class ParameterRecord:
    """One parameter placeholder occurrence in a compiled statement.

    ``index`` is the zero-based occurrence order (the same order a positional
    driver binds ``?`` / ``%s`` / ``:1`` placeholders).  Several records may
    share ``logical_key`` when they are references to one logical parameter.
    """

    index: int
    placeholder: str
    value: Any
    logical_key: str
    style: str
    source: str
    name: str | None = None
    logical_name: str | None = None


@dataclass(frozen=True)
class LogicalBinding:
    """The resolved binding of one logical parameter across all its sites."""

    key: str
    name: str | None
    value: Any
    occurrences: tuple[int, ...]


class CompiledQuery:
    """The result of compiling a query with :func:`compile_query`.

    Attributes:
        sql: The final SQL string with dialect-appropriate placeholders.
        parameters: Driver-ready binding records -- a ``list`` of values in
            occurrence order for positional styles, or a ``dict`` of
            ``placeholder-name -> value`` for named styles.
        records: One :class:`ParameterRecord` per placeholder occurrence.
        logical_parameters: One :class:`LogicalBinding` per logical parameter,
            grouping every site that references it.
        style: The resolved placeholder style.
        dialect: The resolved dialect (``None`` for the default ANSI builder).

    The object also unpacks as ``(sql, parameters)`` and supports
    ``result["sql"]`` / ``result["parameters"]`` access.
    """

    def __init__(
        self,
        sql: str,
        parameters: Any,
        records: Sequence[ParameterRecord],
        *,
        style: str,
        dialect: Dialects | str | None,
        logical: Mapping[str, LogicalBinding] | None = None,
    ) -> None:
        self.sql = sql
        self.parameters = parameters
        self.records: tuple[ParameterRecord, ...] = tuple(records)
        self.style = style
        self.dialect = dialect
        self.logical: dict[str, LogicalBinding] = dict(logical or {})

    @property
    def params(self) -> Any:
        """Alias for :attr:`parameters` (common driver naming)."""
        return self.parameters

    @property
    def parameter_records(self) -> tuple[ParameterRecord, ...]:
        return self.records

    @property
    def logical_parameters(self) -> tuple[LogicalBinding, ...]:
        return tuple(self.logical.values())

    def as_tuple(self) -> tuple[str, Any]:
        return self.sql, self.parameters

    def __iter__(self):
        yield self.sql
        yield self.parameters

    def __getitem__(self, item: Any) -> Any:
        if item == 0 or item == "sql":
            return self.sql
        if item == 1 or item in ("parameters", "params"):
            return self.parameters
        if item in ("records", "parameter_records"):
            return self.records
        if item == "logical":
            return self.logical
        if item == "logical_parameters":
            return self.logical_parameters
        raise KeyError(item)

    def __len__(self) -> int:
        return 2

    def __repr__(self) -> str:
        return f"CompiledQuery(sql={self.sql!r}, parameters={self.parameters!r}, style={self.style!r})"


def coerce_dialect(dialect: Dialects | str | None) -> Dialects | None:
    """Normalize a dialect argument (enum, value or friendly name)."""
    if dialect is None or isinstance(dialect, Dialects):
        return dialect
    if isinstance(dialect, str):
        lowered = dialect.strip().lower()
        if lowered in _DIALECT_ALIASES:
            return _DIALECT_ALIASES[lowered]
        try:
            return Dialects(dialect)
        except ValueError:
            try:
                return Dialects(dialect.upper())
            except ValueError:
                return None
    return None


def coerce_style(style: str | type[Parameter] | Parameter | None, dialect: Dialects | None) -> str:
    """Resolve a style argument to one of the ``STYLE_*`` constants."""
    if style is None:
        return DIALECT_PARAM_STYLE.get(dialect, STYLE_QMARK) if dialect is not None else STYLE_QMARK
    if isinstance(style, str):
        resolved = _STYLE_ALIASES.get(style.strip().lower())
        if resolved is None:
            raise ParameterBindingError(f"Unsupported parameter style: {style!r}")
        return resolved
    if isinstance(style, type) and issubclass(style, Parameter):
        style = style()
    if isinstance(style, Parameter):
        resolved = _PARAMETER_CLASS_STYLES.get(type(style).__name__)
        if resolved is not None:
            return resolved
    raise ParameterBindingError(f"Unsupported parameter style: {style!r}")


def normalize_parameter_name(key: Any) -> str | None:
    """Strip a placeholder prefix/suffix and return the bare driver name."""
    if key is None:
        return None
    if isinstance(key, int):
        return str(key)
    text = str(key)
    if text.startswith("%(") and text.endswith(")s"):
        text = text[2:-2]
    elif text.startswith(":"):
        text = text[1:]
    elif text in ("?", "%s"):
        return None
    return text or None


def _values_equal(left: Any, right: Any) -> bool:
    try:
        return bool(left == right)
    except Exception:
        return False


class _Site:
    __slots__ = (
        "index",
        "source",
        "marker",
        "value",
        "requested_key",
        "display_name",
        "group_key",
        "token",
        "sql_name",
    )

    def __init__(
        self,
        index: int,
        source: str,
        marker: Parameter | None,
        value: Any,
        requested_key: str,
        display_name: str | None,
    ) -> None:
        self.index = index
        self.source = source
        self.marker = marker
        self.value = value
        self.requested_key = requested_key
        self.display_name = display_name
        self.group_key = requested_key
        self.token = "?"
        self.sql_name: str | None = None


class ParameterCompilation(Parameter):
    """Recording parameter and logical-parameter context for one compilation.

    An instance is passed to ``get_sql(parameter=...)`` so that ordinary
    literal ``ValueWrapper`` nodes report their values through the standard
    parameter protocol.  It is also passed as the private
    ``_pypika_compiler`` keyword so that embedded ``Parameter`` terms route
    through :meth:`render_parameter_term`.
    """

    def __init__(
        self,
        bindings: Mapping[str, Any] | Sequence[Any] | None = None,
        *,
        dialect: Dialects | None = None,
        style: str = STYLE_QMARK,
    ) -> None:
        super().__init__("?")
        self.bindings = bindings
        self.dialect = dialect
        self.style = style
        self._sites: list[_Site] = []
        self._groups: dict[str, dict[str, Any]] = {}
        self._used_sql_names: dict[str, str] = {}
        self._pending: _Site | None = None
        self._marker_values: dict[int, Any] = {}
        self._positional = (
            iter(bindings)
            if isinstance(bindings, Sequence) and not isinstance(bindings, (str, bytes, Mapping))
            else None
        )
        self._anon_seq = 0

    # ------------------------------------------------------------------
    # Standard Parameter accumulator protocol (literal ValueWrapper sites)
    # ------------------------------------------------------------------

    def get_sql(self, **kwargs: Any) -> str:
        site = self._register(
            source="literal",
            marker=None,
            value=UNSET,
            requested_key=f"literal-{len(self._sites)}",
            display_name=None,
        )
        self._pending = site
        return site.token

    def get_param_key(self, placeholder: Any, **kwargs: Any) -> Any:
        if self.style in (STYLE_NAMED, STYLE_PYFORMAT):
            return normalize_parameter_name(placeholder) or placeholder
        return placeholder

    def update_parameters(
        self,
        param_key: Any = None,
        value: Any = None,
        param_sql: str | None = None,
        **kwargs: Any,
    ) -> None:
        if self._pending is not None:
            site = self._pending
            self._pending = None
            site.value = value
            group = self._groups[site.group_key]
            group["value"] = value
            if param_sql is not None and self.style == STYLE_RAW:
                site.token = param_sql
            return

        # A ParameterValueWrapper reports through update_parameters without
        # calling this recorder's get_sql; register the site from its data.
        token = param_sql if param_sql is not None else str(param_key) if param_key is not None else "?"
        display_name = normalize_parameter_name(param_key) or normalize_parameter_name(token)
        self._register(
            source="wrapper",
            marker=None,
            value=value,
            requested_key=f"wrapper-{display_name or len(self._sites)}",
            display_name=display_name,
            raw_token=token,
        )

    # ------------------------------------------------------------------
    # Embedded Parameter terms
    # ------------------------------------------------------------------

    def render_parameter_term(self, marker: Parameter, **kwargs: Any) -> str:
        raw_token = str(marker.placeholder)
        name = getattr(marker, "name", None) or normalize_parameter_name(raw_token)
        logical_key = getattr(marker, "logical_key", None) or name or f"parameter-{id(marker)}"
        value = self._resolve_marker_value(marker, name, logical_key)
        site = self._register(
            source="logical" if type(marker).__name__ == "LogicalParameter" else "parameter",
            marker=marker,
            value=value,
            requested_key=str(logical_key),
            display_name=name,
            raw_token=raw_token,
        )
        return site.token

    def _resolve_marker_value(self, marker: Parameter, name: str | None, logical_key: str) -> Any:
        marker_id = id(marker)
        if marker_id in self._marker_values:
            return self._marker_values[marker_id]

        own_value = getattr(marker, "value", UNSET)
        if own_value is not UNSET and own_value is not PARAMETER_VALUE_UNSET:
            value = own_value
        elif isinstance(self.bindings, Mapping):
            value = UNSET
            for candidate in (
                logical_key,
                name,
                f":{name}" if name else None,
                f"%({name})s" if name else None,
            ):
                if candidate is not None and candidate in self.bindings:
                    value = self.bindings[candidate]
                    break
            if value is UNSET:
                raise ParameterBindingError(
                    f"No value bound for logical parameter {logical_key!r} "
                    f"(name={name!r}); pass bindings={{...}} or set the value on the parameter."
                )
        elif self._positional is not None:
            try:
                value = next(self._positional)
            except StopIteration:
                raise ParameterBindingError(
                    f"Not enough positional binding values for parameter {logical_key!r}."
                ) from None
        else:
            raise ParameterBindingError(
                f"Parameter {logical_key!r} has no value; pass bindings or set the value on it."
            )

        self._marker_values[marker_id] = value
        return value

    # ------------------------------------------------------------------
    # Site/group/token bookkeeping
    # ------------------------------------------------------------------

    def _register(
        self,
        *,
        source: str,
        marker: Parameter | None,
        value: Any,
        requested_key: str,
        display_name: str | None,
        raw_token: str | None = None,
    ) -> _Site:
        index = len(self._sites)
        site = _Site(index, source, marker, value, requested_key, display_name)
        group_key = self._resolve_group_key(site, value)
        site.group_key = group_key
        group = self._groups[group_key]
        group["occurrences"].append(index)
        self._assign_token(site, group, raw_token)
        self._sites.append(site)
        return site

    def _resolve_group_key(self, site: _Site, value: Any) -> str:
        requested = site.requested_key
        marker_id = id(site.marker) if site.marker is not None else None
        existing = self._groups.get(requested)
        if existing is None:
            key = requested
            suffix = 2
            while key in self._groups:
                key = f"{requested}#{suffix}"
                suffix += 1
            self._groups[key] = {
                "key": key,
                "name": site.display_name,
                "value": value,
                "marker_id": marker_id,
                "occurrences": [],
                "sql_name": None,
            }
            return key

        if marker_id is not None and existing.get("marker_id") == marker_id:
            return requested

        if _values_equal(existing.get("value"), value):
            return requested

        suffix = 2
        while f"{requested}#{suffix}" in self._groups:
            suffix += 1
        key = f"{requested}#{suffix}"
        self._groups[key] = {
            "key": key,
            "name": site.display_name,
            "value": value,
            "marker_id": marker_id,
            "occurrences": [],
            "sql_name": None,
        }
        return key

    def _assign_token(self, site: _Site, group: dict[str, Any], raw_token: str | None) -> None:
        style = self.style
        if style == STYLE_QMARK:
            site.token = "?"
            site.sql_name = None
            return
        if style == STYLE_FORMAT:
            site.token = "%s"
            site.sql_name = None
            return
        if style == STYLE_NUMERIC:
            site.token = f":{site.index + 1}"
            site.sql_name = str(site.index + 1)
            return
        if style == STYLE_RAW:
            site.token = (
                raw_token if raw_token is not None else str(site.marker.placeholder) if site.marker is not None else "?"
            )
            site.sql_name = normalize_parameter_name(site.token)
            return
        if style in (STYLE_NAMED, STYLE_PYFORMAT):
            sql_name = group.get("sql_name")
            if sql_name is None:
                if group.get("name"):
                    base = group["name"]
                else:
                    self._anon_seq += 1
                    base = f"param{self._anon_seq}"
                candidate = base
                suffix = 2
                while candidate in self._used_sql_names and self._used_sql_names[candidate] != group["key"]:
                    candidate = f"{base}_{suffix}"
                    suffix += 1
                self._used_sql_names[candidate] = group["key"]
                group["sql_name"] = candidate
                sql_name = candidate
            site.sql_name = sql_name
            site.token = f":{sql_name}" if style == STYLE_NAMED else f"%({sql_name})s"
            return
        raise ParameterBindingError(f"Unsupported parameter style: {style!r}")

    # ------------------------------------------------------------------
    # Result assembly
    # ------------------------------------------------------------------

    def get_parameters(self, **kwargs: Any) -> Any:
        return self.build_parameters()

    def build_parameters(self) -> Any:
        if self.style in (STYLE_NAMED, STYLE_PYFORMAT):
            return {
                group["sql_name"]: group["value"]
                for group in self._groups.values()
                if group.get("sql_name") is not None
            }
        return [site.value for site in self._sites]

    def build_records(self) -> tuple[ParameterRecord, ...]:
        return tuple(
            ParameterRecord(
                index=site.index,
                placeholder=site.token,
                value=site.value,
                logical_key=site.group_key,
                style=self.style,
                source=site.source,
                name=site.sql_name,
                logical_name=site.display_name,
            )
            for site in self._sites
        )

    def build_logical(self) -> dict[str, LogicalBinding]:
        return {
            key: LogicalBinding(
                key=group["key"],
                name=group["name"],
                value=group["value"],
                occurrences=tuple(group["occurrences"]),
            )
            for key, group in self._groups.items()
        }

    def build_result(self, sql: str) -> CompiledQuery:
        return CompiledQuery(
            sql,
            self.build_parameters(),
            self.build_records(),
            style=self.style,
            dialect=self.dialect,
            logical=self.build_logical(),
        )


def _legacy_compiled(sql: str, parameter: Parameter, dialect: Dialects | None) -> CompiledQuery:
    """Wrap the classic ``get_sql(parameter=...)`` accumulator output."""
    collected = parameter.get_parameters() if hasattr(parameter, "get_parameters") else None
    style = coerce_style(parameter, dialect)
    if isinstance(collected, Mapping):
        records = tuple(
            ParameterRecord(
                index=index,
                placeholder=f":{key}",
                value=value,
                logical_key=str(key),
                style=style,
                source="legacy",
                name=str(key),
                logical_name=str(key),
            )
            for index, (key, value) in enumerate(collected.items())
        )
        parameters: Any = dict(collected)
        logical = {
            str(key): LogicalBinding(str(key), str(key), value, (index,))
            for index, (key, value) in enumerate(collected.items())
        }
    elif isinstance(collected, Sequence) and not isinstance(collected, (str, bytes)):
        records = tuple(
            ParameterRecord(
                index=index,
                placeholder="?" if style == STYLE_QMARK else "%s" if style == STYLE_FORMAT else f":{index + 1}",
                value=value,
                logical_key=f"param-{index}",
                style=style,
                source="legacy",
            )
            for index, value in enumerate(collected)
        )
        parameters = list(collected)
        logical = {
            f"param-{index}": LogicalBinding(f"param-{index}", None, value, (index,))
            for index, value in enumerate(collected)
        }
    else:
        records = ()
        parameters = collected
        logical = {}
    return CompiledQuery(sql, parameters, records, style=style, dialect=dialect, logical=logical)


def compile_query(
    query: Any,
    bindings: Mapping[str, Any] | Sequence[Any] | None = None,
    *,
    dialect: Dialects | str | None = None,
    style: str | type[Parameter] | Parameter | None = None,
    parameter: Parameter | None = None,
    **sql_kwargs: Any,
) -> CompiledQuery:
    """Compile a PyPika query into ``(sql, parameter records)``.

    :param query: A ``QueryBuilder`` (or any object with ``get_sql``).
    :param bindings: Optional logical values.  A mapping is keyed by parameter
        name (prefix-insensitive, e.g. ``{"tax_rate": 0.13}``); a sequence is
        consumed positionally by unresolved embedded parameter sites.
    :param dialect: Optional dialect (``Dialects.SQLLITE``, ``"sqlite"``, ...).
        Defaults to the query's own dialect.
    :param style: Optional placeholder style (``"qmark"``, ``"format"``,
        ``"numeric"``, ``"named"``, ``"pyformat"``, ``"raw"``) or a PyPika
        parameter class/instance.  Defaults to the dialect's PEP 249 style.
    :param parameter: Optional classic :class:`~pypika.terms.Parameter`
        accumulator.  When supplied, compilation uses the legacy
        ``get_sql(parameter=...)`` collection flow.
    :return: A :class:`CompiledQuery`.
    """
    if isinstance(bindings, Parameter) and parameter is None:
        # A classic parameter accumulator passed positionally: use the
        # well-established get_sql(parameter=...) collection flow.
        parameter = bindings
        bindings = None

    resolved_dialect = coerce_dialect(dialect if dialect is not None else getattr(query, "dialect", None))
    if resolved_dialect is not None:
        sql_kwargs.setdefault("dialect", resolved_dialect)

    if parameter is not None:
        sql = query.get_sql(parameter=parameter, **sql_kwargs)
        return _legacy_compiled(sql, parameter, resolved_dialect)

    resolved_style = coerce_style(style, resolved_dialect)
    compilation = ParameterCompilation(bindings, dialect=resolved_dialect, style=resolved_style)
    sql = query.get_sql(parameter=compilation, _pypika_compiler=compilation, **sql_kwargs)
    return compilation.build_result(sql)


# Convenience aliases for callers that prefer the CompiledSQL / compile_sql naming.
CompiledSQL = CompiledQuery
compile_sql = compile_query
