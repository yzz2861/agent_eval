from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

import pytest
from werkzeug.routing import BuildError
from werkzeug.routing import Rule

import flask


def _make_episode_app(app):
    app.config.update(
        SERVER_NAME="voice.example.test",
        APPLICATION_ROOT="/archive",
        PREFERRED_URL_SCHEME="https",
    )

    bp = flask.Blueprint("episodes", __name__, url_prefix="/episodes")

    @bp.route("/<int:episode>")
    def detail(episode):
        return f"episode {episode}"

    app.register_blueprint(bp)
    return bp


class MountMiddleware:
    """Act like a proxy that serves the app under a fixed path prefix."""

    def __init__(self, wsgi_app, prefix):
        self.wsgi_app = wsgi_app
        self.prefix = prefix

    def __call__(self, environ, start_response):
        path = environ.get("PATH_INFO", "")

        if path.startswith(self.prefix):
            environ["SCRIPT_NAME"] = self.prefix
            environ["PATH_INFO"] = path[len(self.prefix) :] or "/"

        return self.wsgi_app(environ, start_response)


def test_background_builder_records_deployment_and_context(app):
    _make_episode_app(app)
    builder = app.url_builder(label="background-worker")

    assert builder.deployment["server_name"] == "voice.example.test"
    assert builder.deployment["application_root"] == "/archive"
    assert builder.deployment["url_scheme"] == "https"
    assert builder.deployment["label"] == "background-worker"
    assert builder.context["kind"] == "configured"
    assert builder.context["source"] == "application_root"
    assert builder.context["script_name"] == "/archive"
    assert builder.script_name == "/archive"

    link = builder.build_with_provenance("episodes.detail", episode=7)

    assert link.url == "https://voice.example.test/archive/episodes/7"
    assert builder.build("episodes.detail", {"episode": 7}) == link.url
    assert link.deployment == builder.deployment
    assert link.context == builder.context
    assert link.as_dict()["values"] == {"episode": 7}
    assert str(link) == link.url


def test_app_context_builder_uses_application_root(app):
    _make_episode_app(app)

    with app.app_context():
        builder = flask.url_builder(label="cli")

    assert builder.context["kind"] == "app"
    assert builder.context["source"] == "application_root"
    assert builder.url_for("episodes.detail", episode=2) == (
        "https://voice.example.test/archive/episodes/2"
    )


def test_request_builder_records_script_name_and_blueprint(app, client):
    _make_episode_app(app)

    @app.route("/snapshot")
    def snapshot():
        builder = flask.url_builder()
        return builder.build_with_provenance(
            "episodes.detail", episode=3, _external=True
        ).as_dict()

    response = client.get("/snapshot", base_url="https://voice.example.test/edge")
    data = response.get_json()

    assert response.status_code == 200
    assert data["url"] == "https://voice.example.test/edge/episodes/3"
    assert data["context"]["kind"] == "request"
    assert data["context"]["source"] == "script_name"
    assert data["context"]["script_name"] == "/edge"


def test_request_builder_keeps_relative_blueprint_endpoint(app, client):
    app.config.update(
        SERVER_NAME="voice.example.test",
        APPLICATION_ROOT="/archive",
        PREFERRED_URL_SCHEME="https",
    )

    bp = flask.Blueprint("episodes", __name__, url_prefix="/episodes")

    @bp.route("/<int:episode>")
    def detail(episode):
        return f"episode {episode}"

    @bp.route("/snapshot")
    def snapshot():
        return flask.url_builder().url_for(".detail", episode=4)

    app.register_blueprint(bp)

    response = client.get(
        "/episodes/snapshot", base_url="https://voice.example.test/edge"
    )

    assert response.status_code == 200
    assert response.text == "/edge/episodes/4"


def test_explicit_builder_values_override_config(app):
    _make_episode_app(app)
    builder = app.url_builder(
        server_name="edge.example.test",
        application_root="/api",
        url_scheme="http",
        script_name="/edge/voice",
        label="edge-proxy",
    )

    assert builder.context["source"] == "explicit"
    assert builder.context["script_name"] == "/edge/voice"
    assert builder.url_for("episodes.detail", episode=5) == (
        "http://edge.example.test/edge/voice/episodes/5"
    )


def test_explicit_server_name_overrides_request_host(app):
    _make_episode_app(app)

    with app.test_request_context("/episodes/1", base_url="https://voice.example.test"):
        builder = app.url_builder(server_name="override.example.test")

    assert builder.host == "override.example.test"
    assert builder.url_for("episodes.detail", episode=5, _external=True) == (
        "https://override.example.test/episodes/5"
    )


def test_builder_uses_relative_links_without_server_name(app):
    app.config.update(APPLICATION_ROOT="/voice", PREFERRED_URL_SCHEME="https")

    @app.route("/episode/<int:episode>")
    def episode(episode):
        return str(episode)

    builder = app.url_builder()

    assert builder.url_for("episode", episode=6) == "/voice/episode/6"

    with pytest.raises(RuntimeError, match="server name"):
        builder.url_for("episode", episode=6, _external=True)


def test_late_blueprint_does_not_change_snapshot(app):
    _make_episode_app(app)
    builder = app.url_builder()
    original = builder.url_for("episodes.detail", episode=8)

    late = flask.Blueprint("late", __name__, url_prefix="/late")

    @late.route("/index")
    def index():
        return "late"

    app.register_blueprint(late)

    assert builder.url_for("episodes.detail", episode=8) == original

    with pytest.raises(BuildError):
        builder.url_for("late.index")

    assert app.url_builder().url_for("late.index") == (
        "https://voice.example.test/archive/late/index"
    )


def test_config_changes_do_not_change_snapshot(app):
    _make_episode_app(app)
    builder = app.url_builder()
    original = builder.url_for("episodes.detail", episode=9)

    app.config["APPLICATION_ROOT"] = "/new-root"
    app.config["SERVER_NAME"] = "new.example.test"

    assert builder.url_for("episodes.detail", episode=9) == original
    assert app.url_builder().url_for("episodes.detail", episode=9) == (
        "https://new.example.test/new-root/episodes/9"
    )


def test_snapshot_mapping_and_rule_copies_are_read_only(app):
    _make_episode_app(app)
    builder = app.url_builder()

    with pytest.raises(AttributeError, match="read-only"):
        builder.deployment = "other"

    with pytest.raises(TypeError):
        builder.provenance["deployment"] = "other"

    extra = builder.url_map
    extra.add(Rule("/extra", endpoint="extra"))

    with pytest.raises(BuildError):
        builder.url_for("extra")


def test_snapshot_builds_link_in_thread_and_link_resolves(app):
    _make_episode_app(app)
    builder = app.url_builder()
    original_wsgi_app = app.wsgi_app
    app.wsgi_app = MountMiddleware(original_wsgi_app, "/archive")

    with ThreadPoolExecutor(max_workers=1) as executor:
        link = executor.submit(
            flask.url_for, "episodes.detail", episode=42, _builder=builder
        ).result()

    with app.test_client() as client:
        response = client.get(link)

    assert response.status_code == 200
    assert response.text == "episode 42"


def test_proxy_and_background_prefixes_build_working_links(app):
    _make_episode_app(app)
    original_wsgi_app = app.wsgi_app
    background = app.url_builder()
    background_link = background.url_for("episodes.detail", episode=21)

    with app.test_request_context(
        "/episodes/22", base_url="https://voice.example.test/edge"
    ):
        proxy = app.url_builder()
        proxy_link = proxy.url_for("episodes.detail", episode=22, _external=True)

    assert background_link == "https://voice.example.test/archive/episodes/21"
    assert proxy_link == "https://voice.example.test/edge/episodes/22"
    assert background.context["script_name"] == "/archive"
    assert proxy.context["script_name"] == "/edge"

    for prefix, link, text in (
        ("/archive", background_link, "episode 21"),
        ("/edge", proxy_link, "episode 22"),
    ):
        app.wsgi_app = MountMiddleware(original_wsgi_app, prefix)

        with app.test_client() as client:
            response = client.get(link)

        assert response.status_code == 200
        assert response.text == text


def test_blueprint_endpoint_replays_in_background(app):
    _make_episode_app(app)

    with app.test_request_context(
        "/episodes/1", base_url="https://voice.example.test/edge"
    ):
        builder = app.url_builder()

    assert builder.context["blueprint"] == "episodes"

    with ThreadPoolExecutor(max_workers=1) as executor:
        link = executor.submit(
            builder.url_for, ".detail", episode=43, _external=True
        ).result()

    assert link == "https://voice.example.test/edge/episodes/43"
