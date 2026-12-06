import logging

import flask
import pytest
from flask.globals import app_ctx
from werkzeug.exceptions import Forbidden
from werkzeug.exceptions import HTTPException
from werkzeug.exceptions import InternalServerError
from werkzeug.exceptions import NotFound


class _LogRecords(logging.Handler):
    def __init__(self):
        super().__init__(level=logging.DEBUG)
        self.records = []

    def emit(self, record):
        self.records.append(self.format(record))


def _attach_log_records(app):
    handler = _LogRecords()
    app.logger.setLevel(logging.DEBUG)
    app.logger.addHandler(handler)
    return handler


def test_error_handler_no_match(app, client):
    class CustomException(Exception):
        pass

    @app.errorhandler(CustomException)
    def custom_exception_handler(e):
        assert isinstance(e, CustomException)
        return "custom"

    with pytest.raises(TypeError) as exc_info:
        app.register_error_handler(CustomException(), None)

    assert "CustomException() is an instance, not a class." in str(exc_info.value)

    with pytest.raises(ValueError) as exc_info:
        app.register_error_handler(list, None)

    assert "'list' is not a subclass of Exception." in str(exc_info.value)

    @app.errorhandler(500)
    def handle_500(e):
        assert isinstance(e, InternalServerError)

        if e.original_exception is not None:
            return f"wrapped {type(e.original_exception).__name__}"

        return "direct"

    with pytest.raises(ValueError) as exc_info:
        app.register_error_handler(999, None)

    assert "Use a subclass of HTTPException" in str(exc_info.value)

    @app.route("/custom")
    def custom_test():
        raise CustomException()

    @app.route("/keyerror")
    def key_error():
        raise KeyError()

    @app.route("/abort")
    def do_abort():
        flask.abort(500)

    app.testing = False
    assert client.get("/custom").data == b"custom"
    assert client.get("/keyerror").data == b"wrapped KeyError"
    assert client.get("/abort").data == b"direct"


def test_error_handler_subclass(app):
    class ParentException(Exception):
        pass

    class ChildExceptionUnregistered(ParentException):
        pass

    class ChildExceptionRegistered(ParentException):
        pass

    @app.errorhandler(ParentException)
    def parent_exception_handler(e):
        assert isinstance(e, ParentException)
        return "parent"

    @app.errorhandler(ChildExceptionRegistered)
    def child_exception_handler(e):
        assert isinstance(e, ChildExceptionRegistered)
        return "child-registered"

    @app.route("/parent")
    def parent_test():
        raise ParentException()

    @app.route("/child-unregistered")
    def unregistered_test():
        raise ChildExceptionUnregistered()

    @app.route("/child-registered")
    def registered_test():
        raise ChildExceptionRegistered()

    c = app.test_client()

    assert c.get("/parent").data == b"parent"
    assert c.get("/child-unregistered").data == b"parent"
    assert c.get("/child-registered").data == b"child-registered"


def test_error_handler_http_subclass(app):
    class ForbiddenSubclassRegistered(Forbidden):
        pass

    class ForbiddenSubclassUnregistered(Forbidden):
        pass

    @app.errorhandler(403)
    def code_exception_handler(e):
        assert isinstance(e, Forbidden)
        return "forbidden"

    @app.errorhandler(ForbiddenSubclassRegistered)
    def subclass_exception_handler(e):
        assert isinstance(e, ForbiddenSubclassRegistered)
        return "forbidden-registered"

    @app.route("/forbidden")
    def forbidden_test():
        raise Forbidden()

    @app.route("/forbidden-registered")
    def registered_test():
        raise ForbiddenSubclassRegistered()

    @app.route("/forbidden-unregistered")
    def unregistered_test():
        raise ForbiddenSubclassUnregistered()

    c = app.test_client()

    assert c.get("/forbidden").data == b"forbidden"
    assert c.get("/forbidden-unregistered").data == b"forbidden"
    assert c.get("/forbidden-registered").data == b"forbidden-registered"


def test_error_handler_blueprint(app):
    bp = flask.Blueprint("bp", __name__)

    @bp.errorhandler(500)
    def bp_exception_handler(e):
        return "bp-error"

    @bp.route("/error")
    def bp_test():
        raise InternalServerError()

    @app.errorhandler(500)
    def app_exception_handler(e):
        return "app-error"

    @app.route("/error")
    def app_test():
        raise InternalServerError()

    app.register_blueprint(bp, url_prefix="/bp")

    c = app.test_client()

    assert c.get("/error").data == b"app-error"
    assert c.get("/bp/error").data == b"bp-error"


def test_default_error_handler():
    bp = flask.Blueprint("bp", __name__)

    @bp.errorhandler(HTTPException)
    def bp_exception_handler(e):
        assert isinstance(e, HTTPException)
        assert isinstance(e, NotFound)
        return "bp-default"

    @bp.errorhandler(Forbidden)
    def bp_forbidden_handler(e):
        assert isinstance(e, Forbidden)
        return "bp-forbidden"

    @bp.route("/undefined")
    def bp_registered_test():
        raise NotFound()

    @bp.route("/forbidden")
    def bp_forbidden_test():
        raise Forbidden()

    app = flask.Flask(__name__)

    @app.errorhandler(HTTPException)
    def catchall_exception_handler(e):
        assert isinstance(e, HTTPException)
        assert isinstance(e, NotFound)
        return "default"

    @app.errorhandler(Forbidden)
    def catchall_forbidden_handler(e):
        assert isinstance(e, Forbidden)
        return "forbidden"

    @app.route("/forbidden")
    def forbidden():
        raise Forbidden()

    @app.route("/slash/")
    def slash():
        return "slash"

    app.register_blueprint(bp, url_prefix="/bp")

    c = app.test_client()
    assert c.get("/bp/undefined").data == b"bp-default"
    assert c.get("/bp/forbidden").data == b"bp-forbidden"
    assert c.get("/undefined").data == b"default"
    assert c.get("/forbidden").data == b"forbidden"
    # Don't handle RequestRedirect raised when adding slash.
    assert c.get("/slash", follow_redirects=True).data == b"slash"


class TestGenericHandlers:
    """Test how very generic handlers are dispatched to."""

    class Custom(Exception):
        pass

    @pytest.fixture()
    def app(self, app):
        @app.route("/custom")
        def do_custom():
            raise self.Custom()

        @app.route("/error")
        def do_error():
            raise KeyError()

        @app.route("/abort")
        def do_abort():
            flask.abort(500)

        @app.route("/raise")
        def do_raise():
            raise InternalServerError()

        app.config["PROPAGATE_EXCEPTIONS"] = False
        return app

    def report_error(self, e):
        original = getattr(e, "original_exception", None)

        if original is not None:
            return f"wrapped {type(original).__name__}"

        return f"direct {type(e).__name__}"

    @pytest.mark.parametrize("to_handle", (InternalServerError, 500))
    def test_handle_class_or_code(self, app, client, to_handle):
        """``InternalServerError`` and ``500`` are aliases, they should
        have the same behavior. Both should only receive
        ``InternalServerError``, which might wrap another error.
        """

        @app.errorhandler(to_handle)
        def handle_500(e):
            assert isinstance(e, InternalServerError)
            return self.report_error(e)

        assert client.get("/custom").data == b"wrapped Custom"
        assert client.get("/error").data == b"wrapped KeyError"
        assert client.get("/abort").data == b"direct InternalServerError"
        assert client.get("/raise").data == b"direct InternalServerError"

    def test_handle_generic_http(self, app, client):
        """``HTTPException`` should only receive ``HTTPException``
        subclasses. It will receive ``404`` routing exceptions.
        """

        @app.errorhandler(HTTPException)
        def handle_http(e):
            assert isinstance(e, HTTPException)
            return str(e.code)

        assert client.get("/error").data == b"500"
        assert client.get("/abort").data == b"500"
        assert client.get("/not-found").data == b"404"

    def test_handle_generic(self, app, client):
        """Generic ``Exception`` will handle all exceptions directly,
        including ``HTTPExceptions``.
        """

        @app.errorhandler(Exception)
        def handle_exception(e):
            return self.report_error(e)

        assert client.get("/custom").data == b"direct Custom"
        assert client.get("/error").data == b"direct KeyError"
        assert client.get("/abort").data == b"direct InternalServerError"
        assert client.get("/not-found").data == b"direct NotFound"


def test_trace_error_handler_selections(app, client):
    class BusinessError(Exception):
        pass

    class RejectedError(BusinessError):
        pass

    @app.errorhandler(BusinessError)
    def handle_business(error):
        return f"business {type(error).__name__}", 422

    @app.errorhandler(500)
    def handle_500(error):
        original = error.original_exception

        if isinstance(original, RuntimeError):
            raise ValueError("handler failure")

        if original is not None:
            return f"fallback {type(original).__name__}", 500

        return "direct 500", 500

    @app.route("/rejected")
    def rejected():
        raise RejectedError()

    @app.route("/unhandled")
    def unhandled():
        raise KeyError("missing")

    @app.route("/handler-failure")
    def handler_failure():
        raise RuntimeError("view failure")

    app.debug = False
    app.testing = False
    app.config["PROPAGATE_EXCEPTIONS"] = False
    app.config["TRACE_ERROR_HANDLERS"] = True
    handler = _attach_log_records(app)

    try:
        rejected_response = client.get("/rejected")
        unhandled_response = client.get("/unhandled")
        failure_response = client.get("/handler-failure")
    finally:
        app.logger.removeHandler(handler)

    assert rejected_response.status_code == 422
    assert rejected_response.data == b"business RejectedError"
    assert unhandled_response.status_code == 500
    assert unhandled_response.data == b"fallback KeyError"
    assert failure_response.status_code == 500
    assert failure_response.data == b"fallback ValueError"

    expected_paths = [
        "/rejected",
        "/unhandled",
        "/unhandled",
        "/unhandled",
        "/handler-failure",
        "/handler-failure",
        "/handler-failure",
        "/handler-failure",
        "/handler-failure",
    ]
    messages = [
        message
        for message in handler.records
        if any(path in message for path in set(expected_paths))
    ]
    event_messages = [message for message in messages if " on " in message]
    assert [
        message.split(" on ", 1)[1].split(" ", 1)[0] for message in event_messages
    ] == expected_paths
    assert "for RejectedError" in messages[0]
    assert (
        "selected=test_trace_error_handler_selections.<locals>.handle_business"
        in messages[0]
    )
    assert "for KeyError" in messages[1]
    assert "selected=none" in messages[1]
    selection_messages = [
        message for message in messages if "Error handler selection" in message
    ]
    assert "for InternalServerError" in selection_messages[2]
    assert "class=InternalServerError" in selection_messages[2]
    assert (
        "handler=test_trace_error_handler_selections.<locals>.handle_500"
        in selection_messages[2]
    )
    assert any("Exception on /unhandled [GET]" in message for message in messages)
    assert "for RuntimeError" in selection_messages[3]
    assert "selected=none" in selection_messages[3]
    assert "for InternalServerError" in selection_messages[4]
    assert (
        "selected=test_trace_error_handler_selections.<locals>.handle_500"
        in selection_messages[4]
    )
    assert any(
        "Error handler" in message and "handle_500 raised ValueError" in message
        for message in messages
    )
    assert "for InternalServerError" in selection_messages[5]
    assert (
        "selected=test_trace_error_handler_selections.<locals>.handle_500"
        in selection_messages[5]
    )


def test_trace_error_handler_blueprint_candidates(app, client):
    blueprint = flask.Blueprint("blueprint", __name__)

    @blueprint.errorhandler(Forbidden)
    def blueprint_forbidden(error):
        return "blueprint forbidden", 403

    @app.errorhandler(Forbidden)
    def app_forbidden(error):
        return "application forbidden", 403

    @blueprint.route("/forbidden")
    def forbidden():
        raise Forbidden()

    app.register_blueprint(blueprint)
    app.debug = False
    app.testing = False
    app.config["PROPAGATE_EXCEPTIONS"] = False
    app.config["TRACE_ERROR_HANDLERS"] = True
    handler = _attach_log_records(app)

    try:
        response = client.get("/forbidden")
    finally:
        app.logger.removeHandler(handler)

    assert response.data == b"blueprint forbidden"
    message = next(
        message for message in handler.records if "Error handler selection" in message
    )
    assert "blueprint 'blueprint' code=403 class=Forbidden" in message
    assert "application code=403 class=Forbidden" in message
    assert (
        "selected=test_trace_error_handler_blueprint_candidates.<locals>"
        ".blueprint_forbidden" in message
    )


def test_trace_error_handlers_disabled_by_default(app, client):
    @app.errorhandler(Forbidden)
    def forbidden(error):
        return "forbidden", 403

    @app.route("/forbidden")
    def raise_forbidden():
        raise Forbidden()

    app.debug = False
    app.testing = False
    app.config["PROPAGATE_EXCEPTIONS"] = False
    selections = []

    @app.teardown_request
    def capture_selections(exc):
        selections.extend(app_ctx._error_handler_selections)

    handler = _attach_log_records(app)

    try:
        response = client.get("/forbidden")
        assert selections == []
    finally:
        app.logger.removeHandler(handler)

    assert response.data == b"forbidden"
    assert not any("Error handler selection" in message for message in handler.records)


def test_trace_error_handlers_disabled_keeps_handler_raise(app, client):
    @app.errorhandler(500)
    def handle_500(error):
        raise ValueError("handler failure")

    @app.route("/error")
    def error():
        raise RuntimeError("view failure")

    app.debug = False
    app.testing = False
    app.config["PROPAGATE_EXCEPTIONS"] = False

    with pytest.raises(ValueError, match="handler failure"):
        client.get("/error")
