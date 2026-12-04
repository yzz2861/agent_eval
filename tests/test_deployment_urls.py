import pytest
from flask import Blueprint
from flask import Flask
from flask import internal_url_for
from flask import jsonify
from flask import public_url_for
from flask import request
from flask import url_for
from werkzeug.middleware.dispatcher import DispatcherMiddleware
from werkzeug.test import Client


@pytest.fixture
def dual_app() -> Flask:
    app = Flask(__name__)
    app.config["PUBLIC_URL_ROOT"] = "https://files.example.com/gateway"
    app.config["INTERNAL_URL_ROOT"] = "http://127.0.0.1:5000"

    api = Blueprint("api", __name__, url_prefix="/api")
    files = Blueprint("files", __name__, url_prefix="/files")

    @files.get("/download/<token>")
    def download(token: str) -> str:
        return f"data for {token}"

    @files.get("/verify/<token>")
    def verify(token: str):
        return jsonify(ok=True, token=token)

    @files.get("/self/<token>")
    def self_url(token: str) -> str:
        return public_url_for(".download", token=token)

    api.register_blueprint(files)
    app.register_blueprint(api)

    @app.post("/settlement/callback")
    def settlement_callback():
        token = request.form["token"]

        return jsonify(
            download_url=app.public_url_for("api.files.download", token=token),
            verify_url=app.internal_url_for("api.files.verify", token=token),
        )

    return app


def test_deployment_urls_outside_request(dual_app: Flask) -> None:
    """An ops process without any request can build both URLs."""
    assert (
        dual_app.public_url_for("api.files.download", token="abc")
        == "https://files.example.com/gateway/api/files/download/abc"
    )
    assert (
        dual_app.internal_url_for("api.files.verify", token="abc")
        == "http://127.0.0.1:5000/api/files/verify/abc"
    )


def test_deployment_urls_ignore_request_host(dual_app: Flask) -> None:
    """During a request, the configured roots win over the request host."""
    with dual_app.test_request_context(headers={"Host": "unrelated.example"}):
        assert (
            public_url_for("api.files.download", token="abc")
            == "https://files.example.com/gateway/api/files/download/abc"
        )
        assert (
            internal_url_for("api.files.verify", token="abc")
            == "http://127.0.0.1:5000/api/files/verify/abc"
        )


def test_deployment_urls_reuse_endpoint_building(dual_app: Flask) -> None:
    """Values fill rule variables, extras become the query string."""
    assert (
        dual_app.public_url_for(
            "api.files.download", token="a b", _anchor="top", page=2
        )
        == "https://files.example.com/gateway/api/files/download/a%20b?page=2#top"
    )


def test_relative_endpoint_during_request(dual_app: Flask) -> None:
    """A leading dot resolves against the current request's blueprint."""
    client = dual_app.test_client()
    res = client.get("/api/files/self/abc", headers={"Host": "unrelated.example"})
    assert res.text == "https://files.example.com/gateway/api/files/download/abc"


def test_callback_json_contains_both_urls(dual_app: Flask) -> None:
    client = dual_app.test_client()
    res = client.post("/settlement/callback", data={"token": "abc"})
    assert res.get_json() == {
        "download_url": "https://files.example.com/gateway/api/files/download/abc",
        "verify_url": "http://127.0.0.1:5000/api/files/verify/abc",
    }


def test_generated_urls_hit_routes_behind_proxy_prefix(dual_app: Flask) -> None:
    """The site runs under an optional proxy prefix; each generated URL
    reaches its own target route.
    """
    site = DispatcherMiddleware(dual_app, {"/gateway": dual_app})
    client = Client(site)

    download_url = dual_app.public_url_for("api.files.download", token="abc")
    verify_url = dual_app.internal_url_for("api.files.verify", token="abc")

    res = client.get(download_url)
    assert res.status_code == 200
    assert res.text == "data for abc"

    res = client.get(verify_url)
    assert res.status_code == 200
    assert res.get_json() == {"ok": True, "token": "abc"}


def test_fallback_without_config(app: Flask) -> None:
    """Without the new config, behavior matches url_for(_external=True)."""
    app.config["SERVER_NAME"] = "example.org"

    @app.get("/a")
    def a() -> str:
        return ""

    assert app.public_url_for("a") == "http://example.org/a"
    assert app.internal_url_for("a") == "http://example.org/a"

    with app.test_request_context(headers={"Host": "other.example"}):
        assert public_url_for("a") == url_for("a", _external=True)
        assert internal_url_for("a") == url_for("a", _external=True)


def test_blueprint_mount_root(dual_app: Flask) -> None:
    assert dual_app.blueprint_mount_root("api") == "/api"
    assert dual_app.blueprint_mount_root("api.files") == "/api/files"

    with pytest.raises(KeyError):
        dual_app.blueprint_mount_root("missing")


def test_blueprint_mount_root_no_prefix(app: Flask) -> None:
    bp = Blueprint("bp", __name__)
    app.register_blueprint(bp)
    assert app.blueprint_mount_root("bp") == "/"
