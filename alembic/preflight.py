"""Declarative pre-migration "preflight" checks.

The preflight framework allows a revision script to declare lightweight
validation work that is run *before* any DDL of the migration is emitted.
Typical use is validating a target database that was copied from a
read-only file: the checks can verify state using read-only queries while
the actual migration, which may need to create temporary tables, is kept
for a writable target.

Checks are declared in a revision module using :func:`preflight_check`,
optionally marking checks that require a writable target with
:func:`requires_write_access`. The checks are collected and invoked by
:class:`.PreflightRunner`, which is driven transparently by
:meth:`.MigrationContext.run_migrations` when the environment was
configured with ``preflight=True``.

"""

from __future__ import annotations

from collections.abc import Callable
from collections.abc import Mapping
from collections.abc import Sequence
from dataclasses import dataclass
from dataclasses import field
import inspect
from typing import Any
from typing import TYPE_CHECKING

from . import util

if TYPE_CHECKING:
    from .runtime.migration import MigrationContext
    from .script.base import Script

#: attribute name under which a revision module stores its declared checks
PREFLIGHT_CHECKS_ATTR = "alembic_preflight_checks"

PreflightCheckFn = Callable[["MigrationContext"], Any]


class PreflightError(util.CommandError):
    """Raised when a preflight check cannot continue.

    The error always refers back to the declaration site of the failing
    check so that the originating revision can be located directly.

    """

    def __init__(
        self,
        check: "PreflightCheck",
        reason: BaseException | str,
    ) -> None:
        self.check = check
        self.reason = reason
        super().__init__(
            "Preflight check %r declared at %s failed: %s"
            % (check.name, check.declaration_location, reason)
        )


@dataclass(frozen=True)
class PreflightCheck:
    """A single check declared on a revision script.

    Instances are produced by the :func:`preflight_check` decorator and
    should not be instantiated directly.

    """

    name: str
    fn: PreflightCheckFn
    requires_write: bool = False
    source_file: str | None = None
    line_number: int | None = None

    @property
    def declaration_location(self) -> str:
        """Human-readable ``file:line`` pointer to the declaration site."""

        if self.source_file and self.line_number:
            return f"{self.source_file}:{self.line_number}"
        elif self.source_file:
            return self.source_file
        return "<unknown>"

    @property
    def capability(self) -> str:
        """Capability required to run this check on the current target."""

        return "write" if self.requires_write else "read"


@dataclass
class PreflightResult:
    """Outcome of running one declared check.

    The :attr:`status` is one of:

    * ``"ran"`` - the check was actually executed on the target;
    * ``"skipped"`` - the target could not provide the capability the check
      declared (e.g. a write-requiring check against a read-only target or
      an offline ``--sql`` run);
    * ``"failed"`` - the first check that could not continue; no further
      checks are run and no migration DDL is emitted.

    """

    revision: str
    check: PreflightCheck
    status: str
    detail: str | None = None

    @property
    def name(self) -> str:
        return self.check.name

    @property
    def declaration_location(self) -> str:
        return self.check.declaration_location


@dataclass
class PreflightReport:
    """Ordered record of every check outcome in a preflight run."""

    results: list[PreflightResult] = field(default_factory=list)

    def __iter__(self):
        return iter(self.results)

    def __len__(self) -> int:
        return len(self.results)

    @property
    def failure(self) -> PreflightResult | None:
        for result in self.results:
            if result.status == "failed":
                return result
        return None

    @property
    def failed(self) -> bool:
        return self.failure is not None

    def add(self, result: PreflightResult) -> None:
        self.results.append(result)


def preflight_check(
    fn: PreflightCheckFn | None = None,
    *,
    name: str | None = None,
    requires_write: bool = False,
) -> Any:
    """Declare a preflight check on a revision module.

    The decorated callable is invoked with the current
    :class:`.MigrationContext` as its only positional argument::

        from alembic.preflight import preflight_check

        @preflight_check
        def ensure_account_table(context):
            insp = sa.inspect(context.bind)
            assert insp.has_table("account")

    :param fn: the check callable; omitted when keyword arguments are used.
    :param name: explicit check name. Defaults to the callable's
     ``__name__``.
    :param requires_write: when True, the check is skipped on targets that
     cannot provide write access (read-only connections and offline
     ``--sql`` runs); see also :func:`requires_write_access`.

    """

    def decorate(function: PreflightCheckFn) -> PreflightCheckFn:
        # unwrap a marker produced by requires_write_access() so the callable
        # ultimately registered stays the plain user function
        requires_write_flag = requires_write
        while isinstance(function, _WriteAccessMarker):
            requires_write_flag = True
            function = function.fn

        check = PreflightCheck(
            name=name or function.__name__,
            fn=function,
            requires_write=requires_write_flag,
            source_file=inspect.getsourcefile(function),
            line_number=inspect.getsourcelines(function)[1],
        )
        module_globals = function.__globals__
        checks: list[PreflightCheck] = module_globals.get(
            PREFLIGHT_CHECKS_ATTR
        )
        if checks is None:
            # create the shared per-module registry exactly once; subsequent
            # decorators must reuse it instead of overwriting prior checks
            checks = []
            module_globals[PREFLIGHT_CHECKS_ATTR] = checks
        checks.append(check)
        function.alembic_preflight_check = check  # type: ignore[attr-defined]
        return function

    if fn is not None:
        return decorate(fn)
    return decorate


class _WriteAccessMarker:
    """Internal marker returned by :func:`requires_write_access`.

    The marker is unwrapped by :func:`preflight_check`, which keeps the
    decorator ordering irrelevant.
    """

    __slots__ = ("fn",)

    def __init__(self, fn: PreflightCheckFn) -> None:
        self.fn = fn


def requires_write_access(fn: PreflightCheckFn) -> _WriteAccessMarker:
    """Mark a declared check as requiring a writable target.

    On a read-only connection, or in offline ``--sql`` mode, the check is
    reported as ``"skipped"`` instead of being executed::

        @preflight_check
        @requires_write_access
        def can_create_temp_table(context):
            context.bind.execute(
                sa.text("CREATE TABLE _pf_probe (id INTEGER)")
            )

    The marker works regardless of decorator ordering.

    """

    existing = getattr(fn, "alembic_preflight_check", None)
    if existing is not None:
        # ordering: @requires_write_access applied on top of @preflight_check
        object.__setattr__(existing, "requires_write", True)
        return fn  # type: ignore[return-value]
    return _WriteAccessMarker(fn)


def get_preflight_checks(module: Any) -> Sequence[PreflightCheck]:
    """Return the checks declared on a revision module.

    Checks are returned in declaration order.

    """

    return tuple(getattr(module, PREFLIGHT_CHECKS_ATTR, ()))


class PreflightRunner:
    """Collect and execute the preflight checks of pending revisions.

    The runner is created by :meth:`.MigrationContext.run_migrations` when
    preflight mode is enabled. It evaluates each pending
    :class:`.RevisionStep` *before* the migration function (and therefore
    any DDL) is invoked.

    """

    def __init__(self, migration_context: "MigrationContext") -> None:
        self.context = migration_context
        self.report = PreflightReport()

    @property
    def target_is_writable(self) -> bool:
        """Whether the current target can execute write statements.

        Offline ``--sql`` mode never has a live target, and a read-only
        SQLite connection is detected through its open mode.

        """

        context = self.context
        if context.as_sql:
            return False
        return not _connection_is_read_only(context)

    def run_for_script(self, script: "Script") -> PreflightReport:
        """Run every check declared by ``script``.

        Raises :class:`PreflightError` at the first check that cannot
        continue. Checks marked as requiring write access are recorded as
        skipped when the target lacks write capability.

        """

        for check in get_preflight_checks(script.module):
            if check.requires_write and not self.target_is_writable:
                detail = self._skip_reason()
                self._emit_offline_line(
                    script.revision, check, "skipped", detail
                )
                self.report.add(
                    PreflightResult(
                        revision=script.revision,
                        check=check,
                        status="skipped",
                        detail=detail,
                    )
                )
                continue

            try:
                check.fn(self.context)
            except Exception as error:
                result = PreflightResult(
                    revision=script.revision,
                    check=check,
                    status="failed",
                    detail=str(error),
                )
                self.report.add(result)
                self._emit_offline_line(
                    script.revision, check, "failed", str(error)
                )
                raise PreflightError(check, error) from error
            else:
                self.report.add(
                    PreflightResult(
                        revision=script.revision,
                        check=check,
                        status="ran",
                    )
                )
                # emit only after the check has actually succeeded, so an
                # offline annotation never claims a check ran that failed
                self._emit_offline_line(
                    script.revision, check, "ran", None
                )
        return self.report

    def _emit_offline_line(
        self,
        revision: str,
        check: PreflightCheck,
        status: str,
        detail: str | None,
    ) -> None:
        """Render an annotation line for offline ``--sql`` output."""

        if not self.context.as_sql:
            return
        suffix = " (%s)" % detail if detail else ""
        self.context.impl.static_output(
            "--   preflight %s: %s [%s]%s"
            % (status, check.name, check.declaration_location, suffix)
        )

    def _skip_reason(self) -> str:
        if self.context.as_sql:
            return "offline --sql mode has no live target"
        return "target connection is read-only"


def _connection_is_read_only(context: "MigrationContext") -> bool:
    connection = context.connection
    if connection is None:
        return False

    # an explicit execution-option flag always wins, for any dialect
    options = connection.execution_options
    if callable(options):
        options = options()
    if isinstance(options, Mapping) and options.get("read_only", False):
        return True

    if context.dialect.name != "sqlite":
        return False

    # SQLite URI connections encode the open mode in the engine URL query,
    # e.g. "sqlite:///file:path?mode=ro&uri=true". This is the reliable
    # signal: a file opened in read-only mode still reports
    # "PRAGMA query_only = 0".
    engine = getattr(connection, "engine", None)
    url = getattr(engine, "url", None)
    query = getattr(url, "query", None)
    if query and query.get("mode") == "ro":
        return True

    # last resort: a DBAPI connection explicitly set to query-only mode
    raw_fairy = getattr(connection, "connection", None)
    dbapi_connection = getattr(raw_fairy, "driver_connection", None)
    if dbapi_connection is None:
        dbapi_connection = getattr(raw_fairy, "connection", None)
    if dbapi_connection is None:
        return False
    try:
        mode = dbapi_connection.execute("PRAGMA query_only").fetchone()[0]
    except Exception:
        return False
    return bool(mode)
