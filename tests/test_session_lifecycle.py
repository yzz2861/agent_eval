from __future__ import annotations

import flask
import pytest
from flask import Flask
from flask import redirect
from flask import Response
from flask.sessions import SessionCallbackPhase
from flask.sessions import SessionInterface
from flask.sessions import SessionMixin
from werkzeug.test import EnvironBuilder


class RecordingSession(dict, SessionMixin):
    pass


class RecordingInterface(SessionInterface):
    """Two-phase backend that records every lifecycle callback."""

    cookie_name = "lifecycle_sid"

    def __init__(self) -> None:
        self.store: dict[str, str] = {}
        self.events: list[tuple] = []
        self.confirm_context: bool | None = None
        self.confirm_raises: Exception | None = None
        self.abort_raises: Exception | None = None

    def open_session(self, app: Flask, request) -> RecordingSession:
        sid = request.cookies.get(self.cookie_name) or "sid-new"
        session = RecordingSession()
        session["sid"] = sid
        return session

    def prepare_session(
        self, app: Flask, session: RecordingSession, response: Response
    ) -> None:
        self.events.append(("prepare", session["sid"]))
        self.store[session["sid"]] = "prepared"
        response.set_cookie(self.cookie_name, session["sid"], path="/", httponly=True)

    def confirm_session(
        self, app: Flask, session: RecordingSession, response: Response
    ) -> None:
        self.events.append(("confirm", session["sid"]))
        self.confirm_context = flask.has_request_context()
        self.store[session["sid"]] = "committed"
        if self.confirm_raises is not None:
            raise self.confirm_raises

    def abort_session(
        self,
        app: Flask,
        session: RecordingSession,
        response: Response | None,
        exc: BaseException | None,
        *,
        phase: SessionCallbackPhase,
        confirmed: bool,
    ) -> None:
        self.events.append(("abort", session["sid"], phase.value, confirmed))
        if self.abort_raises is not None:
            raise self.abort_raises
        if self.store.get(session["sid"]) == "prepared":
            self.store[session["sid"]] = "rolled_back"
        elif self.store.get(session["sid"]) == "committed":
            self.store[session["sid"]] = "compensated"


class LegacyInterface(SessionInterface):
    """Old-style backend that only implements open_session/save_session."""

    def __init__(self) -> None:
        self.save_events: list[str] = []
        self.chunk_save_count: list[int] = []

    def open_session(self, app: Flask, request) -> RecordingSession:
        session = RecordingSession()
        session["sid"] = "legacy-sid"
        return session

    def save_session(
        self, app: Flask, session: RecordingSession, response: Response
    ) -> None:
        self.save_events.append("save")
        response.set_cookie("legacy_sid", session["sid"], path="/", httponly=True)


def raw_request(
    app: Flask, path: str, *, start_response_error: Exception | None = None
):
    """Drive the WSGI app directly and keep headers captured at start_response."""
    environ = EnvironBuilder(path=path, method="GET").get_environ()
    captured: dict[str, object] = {"status": None, "headers": []}

    def start_response(status, headers, exc_info=None):
        captured["status"] = status
        captured["headers"] = list(headers)
        if start_response_error is not None:
            raise start_response_error

    try:
        result = app(environ, start_response)
    except BaseException as exc:  # pragma: no cover - returned to caller
        return captured, b"", exc

    chunks: list[bytes] = []
    error: BaseException | None = None
    try:
        for chunk in result:
            chunks.append(chunk)
    except BaseException as exc:  # the stream failure under test
        error = exc
    finally:
        close = getattr(result, "close", None)
        if callable(close):
            close()

    return captured, b"".join(chunks), error


def make_app(backend: SessionInterface) -> Flask:
    app = Flask(__name__)
    app.secret_key = "test-secret"
    app.session_interface = backend

    @app.get("/redirect")
    def redirect_view():
        flask.session["doc"] = "redirect-doc"
        return redirect("/target", code=302)

    @app.get("/empty")
    def empty_view():
        flask.session["doc"] = "empty-doc"

        def generate():
            if False:  # pragma: no cover
                yield b""

        return Response(generate(), mimetype="text/plain")

    @app.get("/first-chunk-fail")
    def first_chunk_fail_view():
        flask.session["doc"] = "fail-doc"

        def generate():
            raise RuntimeError("first chunk render failed")
            yield b""  # pragma: no cover

        return Response(generate(), mimetype="text/plain")

    @app.get("/second-chunk-fail")
    def second_chunk_fail_view():
        flask.session["doc"] = "late-doc"

        def generate():
            yield b"first"
            raise RuntimeError("second chunk render failed")

        return Response(generate(), mimetype="text/plain")

    return app


def test_phase_enum_values_are_strings() -> None:
    assert SessionCallbackPhase.FINALIZE.value == "finalize"
    assert SessionCallbackPhase.STREAM.value == "stream"
    assert SessionCallbackPhase.CLOSE.value == "close"
    assert SessionCallbackPhase.STREAM == "stream"


def test_redirect_prepare_then_confirm() -> None:
    backend = RecordingInterface()
    app = make_app(backend)

    captured, body, error = raw_request(app, "/redirect")

    assert error is None
    assert captured["status"] == "302 FOUND"
    set_cookies = [
        value for key, value in captured["headers"] if key.lower() == "set-cookie"
    ]
    assert len(set_cookies) == 1
    assert "lifecycle_sid=sid-new" in set_cookies[0]
    assert body.startswith(b"<!doctype html>")
    assert backend.events == [("prepare", "sid-new"), ("confirm", "sid-new")]
    assert backend.store["sid-new"] == "committed"
    # Terminal callbacks run while the server iterates the body, after the
    # request context has been popped.
    assert backend.confirm_context is False


def test_empty_stream_confirms() -> None:
    backend = RecordingInterface()
    app = make_app(backend)

    captured, body, error = raw_request(app, "/empty")

    assert error is None
    assert captured["status"] == "200 OK"
    assert body == b""
    assert backend.events == [("prepare", "sid-new"), ("confirm", "sid-new")]
    assert backend.store["sid-new"] == "committed"


def test_first_chunk_failure_aborts_prepared_state() -> None:
    backend = RecordingInterface()
    app = make_app(backend)

    captured, body, error = raw_request(app, "/first-chunk-fail")

    assert isinstance(error, RuntimeError)
    assert "first chunk render failed" in str(error)
    # The session directive was finalized and handed to start_response
    # before the first chunk render failed.
    assert captured["status"] == "200 OK"
    set_cookies = [
        value for key, value in captured["headers"] if key.lower() == "set-cookie"
    ]
    assert any("lifecycle_sid=sid-new" in value for value in set_cookies)
    assert body == b""
    assert backend.events == [
        ("prepare", "sid-new"),
        ("abort", "sid-new", "stream", False),
    ]
    assert backend.store["sid-new"] == "rolled_back"


def test_later_chunk_failure_reports_confirmed() -> None:
    backend = RecordingInterface()
    app = make_app(backend)

    _, body, error = raw_request(app, "/second-chunk-fail")

    assert isinstance(error, RuntimeError)
    assert "second chunk render failed" in str(error)
    assert body == b"first"
    assert backend.events == [
        ("prepare", "sid-new"),
        ("confirm", "sid-new"),
        ("abort", "sid-new", "stream", True),
    ]
    assert backend.store["sid-new"] == "compensated"


def test_start_response_failure_reports_finalize_phase() -> None:
    backend = RecordingInterface()
    app = make_app(backend)
    failure = RuntimeError("start_response rejected")

    captured, _, error = raw_request(app, "/redirect", start_response_error=failure)

    assert error is failure
    assert captured["status"] == "302 FOUND"
    assert backend.events == [
        ("prepare", "sid-new"),
        ("abort", "sid-new", "finalize", False),
    ]
    assert backend.store["sid-new"] == "rolled_back"


def test_abort_callback_error_does_not_mask_stream_error() -> None:
    backend = RecordingInterface()
    backend.abort_raises = RuntimeError("abort cleanup failed")
    app = make_app(backend)

    _, _, error = raw_request(app, "/first-chunk-fail")

    assert isinstance(error, RuntimeError)
    assert "first chunk render failed" in str(error)


def test_test_client_runs_three_scenarios() -> None:
    backend = RecordingInterface()
    app = make_app(backend)
    client = app.test_client()

    response = client.get("/redirect")
    assert response.status_code == 302
    assert response.headers.get("Set-Cookie", "").startswith("lifecycle_sid=")
    assert response.data
    assert backend.store["sid-new"] == "committed"

    response = client.get("/empty")
    assert response.status_code == 200
    assert response.data == b""
    assert backend.store["sid-new"] == "committed"

    with pytest.raises(RuntimeError, match="first chunk render failed"):
        client.get("/first-chunk-fail")
    assert backend.store["sid-new"] == "rolled_back"


def test_legacy_interface_keeps_save_timing() -> None:
    backend = LegacyInterface()
    app = Flask(__name__)
    app.secret_key = "test-secret"
    app.session_interface = backend

    @app.get("/stream")
    def stream_view():
        def generate():
            backend.chunk_save_count.append(len(backend.save_events))
            yield b"chunk"

        return Response(generate(), mimetype="text/plain")

    @app.get("/fail")
    def fail_view():
        def generate():
            backend.chunk_save_count.append(len(backend.save_events))
            raise RuntimeError("legacy first chunk failed")
            yield b""  # pragma: no cover

        return Response(generate(), mimetype="text/plain")

    _, body, error = raw_request(app, "/stream")
    assert error is None
    assert body == b"chunk"
    assert backend.save_events == ["save"]
    # save_session ran during finalization, before the first chunk was made.
    assert backend.chunk_save_count == [1]

    backend.save_events.clear()
    backend.chunk_save_count.clear()

    _, _, error = raw_request(app, "/fail")
    assert isinstance(error, RuntimeError)
    assert "legacy first chunk failed" in str(error)
    # Legacy backends keep the old single-phase timing: save still happens
    # once at finalization and there is no abort callback to invoke.
    assert backend.save_events == ["save"]
    assert backend.chunk_save_count == [1]


def test_null_session_skips_lifecycle_callbacks() -> None:
    class NullBackedInterface(SessionInterface):
        def __init__(self) -> None:
            self.confirms = 0
            self.aborts = 0

        def open_session(self, app: Flask, request):
            return None

        def save_session(self, app: Flask, session, response: Response) -> None:
            raise AssertionError("a null session must not be saved")

        def confirm_session(self, app: Flask, session, response: Response) -> None:
            self.confirms += 1

        def abort_session(
            self, app: Flask, session, response, exc, *, phase, confirmed
        ) -> None:
            self.aborts += 1

    backend = NullBackedInterface()
    app = Flask(__name__)
    app.session_interface = backend

    @app.get("/")
    def index():
        return "ok"

    captured, body, error = raw_request(app, "/")

    assert error is None
    assert captured["status"] == "200 OK"
    assert body == b"ok"
    assert backend.confirms == 0
    assert backend.aborts == 0


def test_early_close_after_first_chunk_reports_close_phase() -> None:
    backend = RecordingInterface()
    app = make_app(backend)
    environ = EnvironBuilder(path="/second-chunk-fail", method="GET").get_environ()
    captured: dict[str, object] = {}

    def start_response(status, headers, exc_info=None):
        captured["status"] = status
        captured["headers"] = list(headers)

    result = app(environ, start_response)
    assert next(result) == b"first"
    # The server stops reading and closes the iterator before the second chunk.
    result.close()

    assert captured["status"] == "200 OK"
    assert backend.events == [
        ("prepare", "sid-new"),
        ("confirm", "sid-new"),
        ("abort", "sid-new", "close", True),
    ]
    assert backend.store["sid-new"] == "compensated"
