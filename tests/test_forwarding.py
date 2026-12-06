from __future__ import annotations

import typing as t
from io import BytesIO

import flask
from flask.testing import FlaskClient
from flask.wrappers import Request


class CountingRequest(Request):
    parse_count = 0

    def _load_form_data(self) -> None:
        type(self).parse_count += 1
        super()._load_form_data()


def _make_app(events: list[tuple[str, object]]) -> flask.Flask:
    app = flask.Flask("forwarding_test")
    app.config.update(TESTING=True, SECRET_KEY="test")
    app.request_class = CountingRequest

    outer = flask.Blueprint("outer", __name__)
    inner = flask.Blueprint("inner", __name__)

    @outer.teardown_request
    def outer_teardown(exc: BaseException | None) -> None:
        events.append(("outer_teardown", type(exc).__name__ if exc else None))

    @inner.teardown_request
    def inner_teardown(exc: BaseException | None) -> None:
        events.append(("inner_teardown", type(exc).__name__ if exc else None))

    @inner.post("/transcode")
    def transcode(fail: str | None = None) -> str:
        events.append(("transcode", flask.request.files.get("image") is not None))
        assert not hasattr(flask.g, "outer")
        flask.g.inner = True
        flask.session["inner"] = "set"

        if fail:
            raise RuntimeError("transcode failed")

        return "transcoded"

    @inner.post("/transcode-stream")
    def transcode_stream() -> flask.Response:
        events.append(
            ("transcode_stream", flask.request.files.get("image") is not None)
        )
        assert not hasattr(flask.g, "outer")
        flask.g.inner = True
        flask.session["inner"] = "stream"

        def generate() -> t.Iterator[str]:
            events.append(("stream_start", flask.request.endpoint))
            yield "transcoded"
            events.append(("stream_end", flask.request.endpoint))

        return flask.Response(flask.stream_with_context(generate()))

    @outer.post("/failure")
    def failure() -> str:
        assert flask.request.files.get("image") is not None
        flask.g.outer = True
        flask.session["outer"] = "set"

        try:
            flask.forward_request("inner.transcode", fail="1")
        except RuntimeError:
            events.append(("caught", None))

        assert not hasattr(flask.g, "inner")
        flask.session["after"] = "failure"
        return "failure handled"

    @outer.post("/stream")
    def stream() -> flask.Response:
        assert flask.request.files.get("image") is not None
        flask.g.outer = True
        flask.session["outer"] = "set"
        response = flask.request.forward("inner.transcode_stream")
        events.append(
            (
                "after_handoff",
                (
                    hasattr(flask.g, "inner"),
                    flask.session["inner"],
                    flask.request.endpoint,
                ),
            )
        )
        return response

    @app.get("/session")
    def get_session() -> dict[str, object]:
        return dict(flask.session)

    app.register_blueprint(outer)
    app.register_blueprint(inner)
    return app


def _post_upload(client: FlaskClient, path: str) -> flask.testing.TestResponse:
    return client.post(
        path,
        data={"image": (BytesIO(b"image bytes"), "image.png")},
        content_type="multipart/form-data",
    )


def test_forward_failure_reuses_upload_and_restores_session() -> None:
    events: list[tuple[str, object]] = []
    app = _make_app(events)
    client = app.test_client()
    CountingRequest.parse_count = 0

    response = _post_upload(client, "/failure")
    assert response.status_code == 200
    assert response.text == "failure handled"
    assert CountingRequest.parse_count == 1

    assert events == [
        ("transcode", True),
        ("inner_teardown", "RuntimeError"),
        ("caught", None),
        ("outer_teardown", None),
    ]

    assert client.get("/session").json == {
        "outer": "set",
        "inner": "set",
        "after": "failure",
    }


def test_forward_stream_reuses_upload_and_orders_teardown() -> None:
    events: list[tuple[str, object]] = []
    app = _make_app(events)
    client = app.test_client()
    CountingRequest.parse_count = 0

    response = _post_upload(client, "/stream")
    assert response.status_code == 200
    assert response.get_data() == b"transcoded"
    response.close()
    assert CountingRequest.parse_count == 1

    assert events == [
        ("transcode_stream", True),
        ("after_handoff", (False, "stream", "outer.stream")),
        ("stream_start", "inner.transcode_stream"),
        ("stream_end", "inner.transcode_stream"),
        ("inner_teardown", None),
        ("outer_teardown", None),
    ]

    assert client.get("/session").json == {"outer": "set", "inner": "stream"}
