from __future__ import annotations

from io import BytesIO

import flask
import pytest


def test_blueprint_body_dispatch_separates_new_and_old_uploads(
    app, client, monkeypatch
):
    bp = flask.Blueprint("rescue", __name__)
    handled: list[str] = []

    @bp.route(
        "/upload",
        methods=["POST"],
        endpoint="new_upload",
        content_type="multipart/form-data",
        form_fields=["device_id", "photo"],
    )
    def new_upload():
        handled.append("new")
        return "new"

    @bp.route(
        "/upload",
        methods=["POST"],
        endpoint="old_upload",
        content_type="multipart/form-data",
        file_fields=["photo"],
    )
    def old_upload():
        handled.append("old")
        return "old"

    app.register_blueprint(bp, url_prefix="/rescue")

    samples = 0
    original_load_form_data = flask.Request._load_form_data

    def counting_load_form_data(self):
        nonlocal samples
        samples += 1
        original_load_form_data(self)

    monkeypatch.setattr(flask.Request, "_load_form_data", counting_load_form_data)

    # The new device sends both fields as ordinary form values.
    response = client.post(
        "/rescue/upload",
        data={"device_id": "new-1", "photo": "base64-image"},
        content_type="multipart/form-data",
    )
    assert response.data == b"new"
    assert handled == ["new"]
    assert samples == 1

    # The old device sends a file with the same part name. It must not be
    # mistaken for the new device's required ``photo`` form field.
    response = client.post(
        "/rescue/upload",
        data={"photo": (BytesIO(b"jpeg-bytes"), "photo.jpg")},
        content_type="multipart/form-data",
    )
    assert response.data == b"old"
    assert handled == ["new", "old"]
    assert samples == 2


def test_blueprint_body_dispatch_reports_missing_field_stage(app, client):
    bp = flask.Blueprint("rescue", __name__)

    @bp.route(
        "/upload",
        methods=["POST"],
        endpoint="new_upload",
        content_type="multipart/form-data",
        form_fields=["device_id", "photo"],
    )
    def new_upload():
        return "new"

    @bp.route(
        "/upload",
        methods=["POST"],
        endpoint="old_upload",
        content_type="multipart/form-data",
        file_fields=["photo"],
    )
    def old_upload():
        return "old"

    app.register_blueprint(bp)

    response = client.post(
        "/upload",
        data={"photo": "base64-image"},
        content_type="multipart/form-data",
    )
    assert response.status_code == 400
    assert "form_fields" in response.text
    assert "device_id" in response.text

    response = client.post(
        "/upload",
        data="not multipart",
        content_type="application/octet-stream",
    )
    assert response.status_code == 415
    assert "content_type" in response.text


def test_dispatch_error_exposes_stage_and_missing_fields(app):
    dispatcher = flask.RequestDispatcher()
    dispatcher.add(
        lambda: "new",
        methods=["POST"],
        content_type="multipart/form-data",
        form_fields=["device_id"],
    )

    with app.test_request_context(
        "/upload",
        method="POST",
        data={"photo": (BytesIO(b"x"), "x.jpg")},
        content_type="multipart/form-data",
    ):
        with pytest.raises(flask.DispatchError) as exc_info:
            dispatcher.dispatch()

    assert exc_info.value.stage == flask.DispatchStage.FORM_FIELDS
    assert exc_info.value.missing_form_fields == {"device_id"}
