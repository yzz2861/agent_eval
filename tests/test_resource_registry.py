"""Tests for explicit per-request resource dependency registration.

The scenarios here cover the data-query setup across two blueprint layers:

* borrowed resources (a file handle and an index connection) are closed in
  dependency order, so the file is returned before the index closes;
* the dynamic registration sequence is preserved as the stable ordering key;
* dependency cycles and missing dependencies are reported;
* legacy teardown_request hooks keep their existing behavior;
* a failing view together with a failing resource close still runs every
  cleanup and aggregates the errors;
* two concurrent requests use independent registries and never wait on each
  other, and the usage log records which request/thread closed each resource.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass
from typing import Any

import flask
import pytest
from flask import Blueprint
from flask import Flask
from flask.resource_registry import ResourceCycleError
from flask.resource_registry import ResourceDependencyError
from flask.resource_registry import ResourceRegistrationError
from flask.resource_registry import ResourceRegistry

# ---------------------------------------------------------------------------
# Usage recording doubles
# ---------------------------------------------------------------------------


@dataclass
class UsageRecord:
    sequence: int
    request_id: str
    resource: str
    action: str
    thread_id: int


class UsageLog:
    """Thread-safe append-only record of every resource lifecycle action."""

    def __init__(self) -> None:
        self._records: list[UsageRecord] = []
        self._lock = threading.Lock()
        self._sequence = 0

    def add(self, request_id: str, resource: str, action: str) -> None:
        with self._lock:
            self._sequence += 1
            self._records.append(
                UsageRecord(
                    sequence=self._sequence,
                    request_id=request_id,
                    resource=resource,
                    action=action,
                    thread_id=threading.get_ident(),
                )
            )

    def close_names(self, request_id: str | None = None) -> list[str]:
        return [
            record.resource
            for record in self._records
            if record.action == "close"
            and (request_id is None or record.request_id == request_id)
        ]

    def actions(self, request_id: str, resource: str) -> list[str]:
        return [
            record.action
            for record in self._records
            if record.request_id == request_id and record.resource == resource
        ]

    @property
    def records(self) -> list[UsageRecord]:
        with self._lock:
            return list(self._records)


class IndexConnection:
    """A short-lived search-index connection.

    Files borrowed for a query depend on this connection and must be returned
    before it is closed.
    """

    def __init__(self, log: UsageLog, request_id: str, name: str = "index") -> None:
        self.log = log
        self.request_id = request_id
        self.name = name
        self.closed = False
        log.add(request_id, name, "acquire")

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        self.log.add(self.request_id, self.name, "close")


class BorrowedFile:
    """A borrowed file handle that must be returned before its index closes."""

    def __init__(
        self,
        log: UsageLog,
        request_id: str,
        name: str = "file",
        *,
        fail_on_close: bool = False,
        entered: threading.Event | None = None,
        release: threading.Event | None = None,
    ) -> None:
        self.log = log
        self.request_id = request_id
        self.name = name
        self.fail_on_close = fail_on_close
        self.entered = entered
        self.release = release
        self.closed = False

    def close(self) -> None:
        self.log.add(self.request_id, self.name, "close-start")

        if self.entered is not None:
            self.entered.set()

        if self.release is not None:
            assert self.release.wait(10), "timed out waiting for test release"

        self.log.add(self.request_id, self.name, "close")
        self.closed = True

        if self.fail_on_close:
            raise RuntimeError(f"{self.name}-cleanup-failed")


class CloseableResource:
    def __init__(self, name: str, events: list[str]) -> None:
        self.name = name
        self.events = events
        self.closed = False

    def close(self) -> None:
        self.closed = True
        self.events.append(self.name)


def flatten_exception_group(error: BaseException) -> list[BaseException]:
    leaves: list[BaseException] = []

    def visit(current: BaseException) -> None:
        if isinstance(current, BaseExceptionGroup):
            for child in current.exceptions:
                visit(child)
        else:
            leaves.append(current)

    visit(error)
    return leaves


# ---------------------------------------------------------------------------
# Registry unit behavior
# ---------------------------------------------------------------------------


def test_dependency_order_with_stable_registration_tie_break() -> None:
    events: list[str] = []
    registry = ResourceRegistry()

    registry.register(lambda: events.append("standalone"), name="standalone")
    registry.register(lambda: events.append("index"), name="index")
    registry.register(lambda: events.append("file"), name="file", depends_on=["index"])

    # Registration order is retained as the recorded sequence.
    assert registry.keys == ["standalone", "index", "file"]

    # Close order honors file-before-index and keeps registration order for
    # the unconstrained ready nodes.
    assert registry.shutdown_order() == ["standalone", "file", "index"]
    assert registry.close_all() == ["standalone", "file", "index"]
    assert events == ["standalone", "file", "index"]
    assert registry.history == ["standalone", "file", "index"]
    assert registry.get("file").closed is True
    assert registry.get("index").closed is True


def test_dependency_accepts_registered_resource_object() -> None:
    events: list[str] = []
    registry = ResourceRegistry()

    index = CloseableResource("index", events)
    file_handle = CloseableResource("file", events)

    # Names are inferred from the resource's name attribute.
    assert registry.register(index) == "index"
    # The dependency is passed as the live resource object.
    assert registry.register(file_handle, depends_on=[index]) == "file"

    assert registry.shutdown_order() == ["file", "index"]
    registry.close_all()

    assert events == ["file", "index"]
    assert index.closed is True
    assert file_handle.closed is True


def test_register_supports_release_and_context_manager_protocol() -> None:
    events: list[str] = []
    registry = ResourceRegistry()

    class Releaser:
        def release(self) -> None:
            events.append("release")

    class ContextManager:
        def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
            events.append("exit")
            return False

    registry.register(Releaser(), name="releaser")
    registry.register(ContextManager(), name="manager")
    registry.close_all()

    assert events == ["release", "exit"]


def test_duplicate_name_is_rejected() -> None:
    registry = ResourceRegistry()
    registry.register(lambda: None, name="shared")

    with pytest.raises(ResourceRegistrationError, match="already registered"):
        registry.register(lambda: None, name="shared")


def test_resource_without_close_method_is_rejected() -> None:
    registry = ResourceRegistry()

    with pytest.raises(ResourceRegistrationError, match="close"):
        registry.register(object(), name="no-close")


def test_missing_dependency_is_reported_at_ordering() -> None:
    registry = ResourceRegistry()
    registry.register(lambda: None, name="file", depends_on=["missing-index"])

    with pytest.raises(ResourceDependencyError, match="missing-index"):
        registry.shutdown_order()

    with pytest.raises(ResourceDependencyError):
        registry.close_all()


@pytest.mark.parametrize(
    "graph",
    [
        {"a": ["b"], "b": ["a"]},
        {"a": ["a"]},
        {"a": ["b"], "b": ["c"], "c": ["a"]},
    ],
)
def test_cycles_are_detected_and_nothing_closes(graph: dict[str, list[str]]) -> None:
    registry = ResourceRegistry()

    for name, dependencies in graph.items():
        # Declarations may reference resources registered later.
        registry.register(lambda: None, name=name, depends_on=dependencies)

    with pytest.raises(ResourceCycleError) as exc_info:
        registry.close_all()

    cycle = exc_info.value.cycle
    assert cycle[0] == cycle[-1]
    assert set(cycle[:-1]) == set(graph)
    # No valid order exists, so no resource is closed.
    assert registry.history == []


def test_close_all_attempts_every_resource_and_groups_errors() -> None:
    events: list[str] = []
    registry = ResourceRegistry()

    def broken_close() -> None:
        events.append("broken")
        raise RuntimeError("close-boom")

    registry.register(broken_close, name="broken")
    registry.register(lambda: events.append("healthy"), name="healthy")

    with pytest.raises(ExceptionGroup) as exc_info:  # noqa: PT012
        registry.close_all()

    # Both closers ran despite the first failure.
    assert events == ["broken", "healthy"]

    group = exc_info.value
    assert isinstance(group, ExceptionGroup)
    assert len(group.exceptions) == 1
    assert isinstance(group.exceptions[0], RuntimeError)
    assert str(group.exceptions[0]) == "close-boom"

    # Only the successful close is recorded in history.
    assert registry.history == ["healthy"]


def test_register_resource_without_context_raises() -> None:
    with pytest.raises(RuntimeError, match="application context"):
        flask.register_resource(lambda: None, name="orphan")


def test_registry_is_owned_by_each_app_context(app: Flask) -> None:
    with app.app_context() as first_ctx:
        first_registry = first_ctx.resources
        # The LocalProxy resolves to the registry owned by the active context.
        assert flask.resources._get_current_object() is first_registry
        flask.resources.register(lambda: None, name="only-in-first")
        assert len(first_registry) == 1

    with app.app_context() as second_ctx:
        second_registry = second_ctx.resources
        assert second_registry is not first_registry
        assert len(second_registry) == 0
        assert "only-in-first" not in second_registry


# ---------------------------------------------------------------------------
# Flask request integration: two blueprint layers
# ---------------------------------------------------------------------------


def build_two_layer_app(log: UsageLog, hook_events: list[str]) -> Flask:
    """Build the data-query app with a parent and a nested child blueprint."""
    app = Flask("domain_data_query")
    app.config["TESTING"] = True

    library = Blueprint("library", __name__, url_prefix="/library")
    catalog = Blueprint("catalog", __name__, url_prefix="/catalog")

    def acquire_index(request_id: str) -> IndexConnection:
        # Shared helper living in the parent blueprint layer.
        index = IndexConnection(log, request_id)
        flask.resources.register(index)
        return index

    @library.teardown_request
    def library_teardown(exc: BaseException | None) -> None:
        hook_events.append(f"library:{exc!r}")

    @catalog.teardown_request
    def catalog_teardown(exc: BaseException | None) -> None:
        hook_events.append(f"catalog:{exc!r}")

    @app.teardown_request
    def app_teardown(exc: BaseException | None) -> None:
        hook_events.append(f"app:{exc!r}")

    @catalog.get("/search")
    def search() -> tuple[dict[str, str], int]:
        request_id = "query-1"
        index = acquire_index(request_id)
        file_handle = BorrowedFile(log, request_id, name="file")
        # The file borrows from the index connection: return file first.
        flask.resources.register(file_handle, depends_on=[index])
        return {"query": "资料查询", "index": index.name}, 200

    library.register_blueprint(catalog)
    app.register_blueprint(library)
    return app


def test_two_blueprint_layers_dependency_order_and_usage_records() -> None:
    log = UsageLog()
    hook_events: list[str] = []
    app = build_two_layer_app(log, hook_events)

    response = app.test_client().get("/library/catalog/search")

    assert response.status_code == 200
    assert response.get_json() == {"query": "资料查询", "index": "index"}

    request_id = "query-1"

    # The core domain invariant: the file is returned before the index closes.
    assert log.close_names(request_id) == ["file", "index"]
    assert log.actions(request_id, "file") == ["close-start", "close"]
    assert log.actions(request_id, "index") == ["acquire", "close"]

    # The usage record is attributable to the single request and thread.
    assert {record.request_id for record in log.records} == {request_id}
    assert len({record.thread_id for record in log.records}) == 1
    assert [record.sequence for record in log.records] == list(
        range(1, len(log.records) + 1)
    )

    # Traditional hooks still run in their established scope order:
    # deepest blueprint (library.catalog) -> parent (library) -> app (None).
    assert [event.split(":", 1)[0] for event in hook_events] == [
        "catalog",
        "library",
        "app",
    ]
    assert all("None" in event for event in hook_events)


def test_legacy_teardown_hooks_keep_reverse_registration_order(app: Flask) -> None:
    order: list[str] = []

    @app.teardown_request
    def first_hook(exc: BaseException | None) -> None:
        order.append("first")

    @app.teardown_request
    def second_hook(exc: BaseException | None) -> None:
        order.append("second")

    @app.get("/")
    def index() -> str:
        flask.resources.register(lambda: order.append("resource-close"), name="r")
        return ""

    response = app.test_client().get("/")

    assert response.status_code == 200
    # Existing Flask behavior: teardown callbacks run reverse registration.
    # The new registry runs after the legacy request teardown callbacks.
    assert order == ["second", "first", "resource-close"]


# ---------------------------------------------------------------------------
# Failure scenarios
# ---------------------------------------------------------------------------


def test_view_failure_and_resource_close_error_runs_all_cleanup(app: Flask) -> None:
    log = UsageLog()
    hook_exceptions: list[BaseException | None] = []

    @app.teardown_request
    def record_teardown_exc(exc: BaseException | None) -> None:
        hook_exceptions.append(exc)

    @app.get("/boom")
    def boom() -> str:
        request_id = "req-boom"
        index = IndexConnection(log, request_id, name="index")
        flask.resources.register(index)

        broken_file = BorrowedFile(log, request_id, name="bad-file", fail_on_close=True)
        flask.resources.register(broken_file, depends_on=[index])

        good_file = BorrowedFile(log, request_id, name="good-file")
        flask.resources.register(good_file, depends_on=[index])

        raise RuntimeError("view-boom")

    with pytest.raises(
        ExceptionGroup, match="Errors during context teardown"
    ) as exc_info:
        app.test_client().get("/boom")

    leaves = flatten_exception_group(exc_info.value)
    cleanup_errors = [
        error
        for error in leaves
        if isinstance(error, RuntimeError) and "bad-file-cleanup-failed" in str(error)
    ]
    assert len(cleanup_errors) == 1

    # The view exception was passed to the traditional teardown hook.
    assert len(hook_exceptions) == 1
    assert isinstance(hook_exceptions[0], RuntimeError)
    assert "view-boom" in str(hook_exceptions[0])
    # The aggregated teardown group keeps the original view error as context.
    assert isinstance(exc_info.value.__context__, RuntimeError)
    assert "view-boom" in str(exc_info.value.__context__)

    # Every resource was invoked, and dependency order still holds among the
    # close attempts: both files before the index.
    assert log.close_names("req-boom") == ["bad-file", "good-file", "index"]
    assert any(
        record.resource == "bad-file" and record.action == "close"
        for record in log.records
    )


def test_handled_view_error_still_closes_resources(app: Flask) -> None:
    log = UsageLog()

    @app.errorhandler(RuntimeError)
    def handle_runtime(error: RuntimeError) -> tuple[flask.Response, int]:
        return flask.jsonify({"handled": str(error)}), 500

    @app.get("/handled-boom")
    def handled_boom() -> Any:
        request_id = "req-handled"
        index = IndexConnection(log, request_id, name="index")
        flask.resources.register(index)
        file_handle = BorrowedFile(log, request_id, name="file")
        flask.resources.register(file_handle, depends_on=[index])
        raise RuntimeError("view-handled")

    response = app.test_client().get("/handled-boom")

    assert response.status_code == 500
    assert response.get_json() == {"handled": "view-handled"}
    assert log.close_names("req-handled") == ["file", "index"]


def test_same_resource_names_in_two_requests_are_isolated(app: Flask) -> None:
    log = UsageLog()

    @app.get("/borrow/<request_id>")
    def borrow(request_id: str) -> str:
        index = IndexConnection(log, request_id, name="index")
        flask.resources.register(index)
        file_handle = BorrowedFile(log, request_id, name="file")
        flask.resources.register(file_handle, depends_on=[index])
        return request_id

    client = app.test_client()
    assert client.get("/borrow/one").status_code == 200
    assert client.get("/borrow/two").status_code == 200

    # Each request's registry closed its own instances in dependency order.
    assert log.close_names("one") == ["file", "index"]
    assert log.close_names("two") == ["file", "index"]
    assert log.close_names() == ["file", "index", "file", "index"]

    one_threads = {r.thread_id for r in log.records if r.request_id == "one"}
    two_threads = {r.thread_id for r in log.records if r.request_id == "two"}
    assert one_threads == two_threads == {threading.get_ident()}


# ---------------------------------------------------------------------------
# Concurrency: two requests must not wait on each other's cleanup
# ---------------------------------------------------------------------------


def test_concurrent_requests_resources_do_not_wait(app: Flask) -> None:
    log = UsageLog()
    slow_close_started = threading.Event()
    release_slow_close = threading.Event()
    slow_finished = threading.Event()
    fast_finished = threading.Event()
    errors: list[BaseException] = []

    @app.get("/slow")
    def slow_request() -> str:
        request_id = "slow"
        index = IndexConnection(log, request_id, name="index-slow")
        flask.resources.register(index)
        file_handle = BorrowedFile(
            log,
            request_id,
            name="file-slow",
            entered=slow_close_started,
            release=release_slow_close,
        )
        flask.resources.register(file_handle, depends_on=[index])
        return "slow"

    @app.get("/fast")
    def fast_request() -> str:
        request_id = "fast"
        index = IndexConnection(log, request_id, name="index-fast")
        flask.resources.register(index)
        file_handle = BorrowedFile(log, request_id, name="file-fast")
        flask.resources.register(file_handle, depends_on=[index])
        return "fast"

    slow_client = app.test_client()
    fast_client = app.test_client()

    def run_slow() -> None:
        try:
            response = slow_client.get("/slow")
            assert response.status_code == 200
        except BaseException as error:  # captured and asserted by the main thread
            errors.append(error)
        finally:
            slow_finished.set()

    def run_fast() -> None:
        try:
            response = fast_client.get("/fast")
            assert response.status_code == 200
        except BaseException as error:  # captured and asserted by the main thread
            errors.append(error)
        finally:
            fast_finished.set()

    slow_thread = threading.Thread(target=run_slow, name="request-slow")
    fast_thread = threading.Thread(target=run_fast, name="request-fast")

    slow_thread.start()
    assert slow_close_started.wait(10), "slow resource close never started"

    # The slow request is now blocked inside its own resource close. Start a
    # second request concurrently; its cleanup must not wait for the slow one.
    fast_thread.start()
    assert fast_finished.wait(10), "fast request waited for slow request cleanup"

    assert not errors
    assert log.close_names("fast") == ["file-fast", "index-fast"]
    assert not slow_finished.is_set()
    # The slow file has started closing but is blocked before recording close.
    assert log.close_names("slow") == []

    release_slow_close.set()
    slow_thread.join(10)
    assert not slow_thread.is_alive()
    assert slow_finished.wait(5)

    assert not errors
    assert log.close_names("slow") == ["file-slow", "index-slow"]

    # Usage records identify the distinct worker threads that did the closes.
    slow_thread_ids = {r.thread_id for r in log.records if r.request_id == "slow"}
    fast_thread_ids = {r.thread_id for r in log.records if r.request_id == "fast"}
    assert len(slow_thread_ids) == 1
    assert len(fast_thread_ids) == 1
    assert slow_thread_ids.isdisjoint(fast_thread_ids)


def test_cycle_in_view_is_reported_by_request_teardown(app: Flask) -> None:
    closed: list[str] = []

    @app.get("/cycle")
    def cyclic_view() -> str:
        flask.resources.register(lambda: closed.append("a"), name="a", depends_on=["b"])
        flask.resources.register(lambda: closed.append("b"), name="b", depends_on=["a"])
        return ""

    with pytest.raises(
        ExceptionGroup, match="Errors during context teardown"
    ) as exc_info:
        app.test_client().get("/cycle")

    leaves = flatten_exception_group(exc_info.value)
    assert any(isinstance(error, ResourceCycleError) for error in leaves)
    # A cyclic graph has no safe order, so no close call is made.
    assert closed == []
