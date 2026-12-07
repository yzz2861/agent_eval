from __future__ import annotations

import json
import os

from flask import Flask
from flask import render_template
from flask import render_template_string
from flask import stream_template_string
from flask.config_tracking import collect_config_views
from flask.config_tracking import config_dependency
from flask.config_tracking import ConfigView

TEMPLATE_NAME = "config_dependency_tracking.html"
TEST_ROOT = os.path.dirname(__file__)


@config_dependency("CDT_GREETING")
@config_dependency("CDT_TEMPLATE")
@config_dependency("CDT_INITIAL")
@config_dependency("CDT_LAZY")
class SharedConfigExtension:
    """Same extension instance attached to two independent app factories."""

    def __init__(self) -> None:
        self.init_values: dict[str, str] = {}
        self.lazy_values: dict[int, str] = {}
        self.lazy_reads: dict[int, int] = {}

    def init_app(self, app: Flask) -> None:
        app.extensions["cdt_shared"] = self
        app.config.usage.register_extension(self, name="cdt_shared")
        self.init_values[app.name] = app.config["CDT_INITIAL"]

    def initial_value(self, app: Flask) -> str:
        return self.init_values[app.name]

    def lazy_greeting(self, app: Flask) -> str:
        app_id = id(app)
        if app_id not in self.lazy_values:
            self.lazy_values[app_id] = app.config["CDT_LAZY"]
            self.lazy_reads[app_id] = self.lazy_reads.get(app_id, 0) + 1
        return self.lazy_values[app_id]


def make_factory(
    extension: SharedConfigExtension,
    name: str,
    *,
    greeting: str,
    template: str,
    initial: str,
    lazy: str,
) -> Flask:
    app = Flask(name, root_path=TEST_ROOT)
    app.config.update(
        TESTING=True,
        CDT_GREETING=greeting,
        CDT_TEMPLATE=template,
        CDT_INITIAL=initial,
        CDT_LAZY=lazy,
    )
    extension.init_app(app)

    @app.get("/first-use")
    def first_use() -> dict[str, str]:
        request_greeting = app.config["CDT_GREETING"]
        lazy_greeting = extension.lazy_greeting(app)
        rendered = render_template(TEMPLATE_NAME)
        return {
            "initial": extension.initial_value(app),
            "request_greeting": request_greeting,
            "lazy": lazy_greeting,
            "page": rendered,
        }

    return app


def shared_reads(
    app: Flask,
    *,
    key: str | None = None,
    stage: str | None = None,
) -> list:
    return app.config.usage.query(owner="cdt_shared", key=key, stage=stage)


def test_two_factories_record_extension_views_before_trial() -> None:
    extension = SharedConfigExtension()
    app_a = make_factory(
        extension,
        "cdt_factory_a",
        greeting="alpha-greeting",
        template="alpha-template",
        initial="alpha-init",
        lazy="alpha-lazy",
    )
    app_b = make_factory(
        extension,
        "cdt_factory_b",
        greeting="beta-greeting",
        template="beta-template",
        initial="beta-init",
        lazy="beta-lazy",
    )

    response_a = app_a.test_client().get("/first-use")
    response_b = app_b.test_client().get("/first-use")
    data_a = response_a.get_json()
    data_b = response_b.get_json()

    assert response_a.status_code == 200
    assert response_b.status_code == 200
    assert data_a == {
        "initial": "alpha-init",
        "request_greeting": "alpha-greeting",
        "lazy": "alpha-lazy",
        "page": "alpha-greeting|alpha-template",
    }
    assert data_b == {
        "initial": "beta-init",
        "request_greeting": "beta-greeting",
        "lazy": "beta-lazy",
        "page": "beta-greeting|beta-template",
    }

    with app_a.app_context():
        with app_b.app_context():
            assert app_a.config["CDT_GREETING"] == "alpha-greeting"
            assert app_b.config["CDT_GREETING"] == "beta-greeting"

    saved_views = collect_config_views([app_a, app_b])
    json.dumps(saved_views, ensure_ascii=False)
    saved_shared = [
        view
        for view in saved_views
        if view["owner"] == "cdt_shared"
        and view["app_name"] in {app_a.name, app_b.name}
    ]
    assert {view["app_name"] for view in saved_shared} == {app_a.name, app_b.name}

    view_a = app_a.config.usage.view_for("cdt_shared")
    view_b = app_b.config.usage.view_for("cdt_shared")
    assert isinstance(view_a, ConfigView)
    assert isinstance(view_b, ConfigView)
    assert view_a.app_name == app_a.name
    assert view_b.app_name == app_b.name
    assert set(view_a.dependencies) == {
        "CDT_GREETING",
        "CDT_TEMPLATE",
        "CDT_INITIAL",
        "CDT_LAZY",
    }

    assert view_a.stage_values["init"]["CDT_INITIAL"] == "alpha-init"
    assert view_a.stage_values["request"]["CDT_GREETING"] == "alpha-greeting"
    assert view_a.stage_values["request"]["CDT_LAZY"] == "alpha-lazy"
    assert view_a.stage_values["template"]["CDT_GREETING"] == "alpha-greeting"
    assert view_a.stage_values["template"]["CDT_TEMPLATE"] == "alpha-template"

    assert view_b.stage_values["init"]["CDT_INITIAL"] == "beta-init"
    assert view_b.stage_values["request"]["CDT_LAZY"] == "beta-lazy"
    assert view_b.stage_values["template"]["CDT_TEMPLATE"] == "beta-template"

    init_reads_a = shared_reads(app_a, key="CDT_INITIAL", stage="init")
    request_reads_a = shared_reads(app_a, key="CDT_LAZY", stage="request")
    template_reads_a = shared_reads(app_a, stage="template")

    assert len(init_reads_a) == 1
    assert init_reads_a[0].owner == "cdt_shared"
    assert init_reads_a[0].value == "alpha-init"
    assert init_reads_a[0].source is not None
    assert init_reads_a[0].source.function == "init_app"

    assert len(request_reads_a) == 1
    assert request_reads_a[0].owner == "cdt_shared"
    assert request_reads_a[0].value == "alpha-lazy"

    assert {(read.key, read.value, read.template) for read in template_reads_a} == {
        ("CDT_GREETING", "alpha-greeting", TEMPLATE_NAME),
        ("CDT_TEMPLATE", "alpha-template", TEMPLATE_NAME),
    }

    assert {read.app_id for read in view_a.reads} == {id(app_a)}
    assert {read.app_id for read in view_b.reads} == {id(app_b)}
    assert extension.init_values == {
        app_a.name: "alpha-init",
        app_b.name: "beta-init",
    }
    assert extension.lazy_reads[id(app_a)] == 1
    assert extension.lazy_reads[id(app_b)] == 1


def test_trial_replaces_one_value_and_only_revokes_that_evaluation() -> None:
    extension = SharedConfigExtension()
    app_a = make_factory(
        extension,
        "cdt_trial_a",
        greeting="alpha-greeting",
        template="alpha-template",
        initial="alpha-init",
        lazy="alpha-lazy",
    )
    app_b = make_factory(
        extension,
        "cdt_trial_b",
        greeting="beta-greeting",
        template="beta-template",
        initial="beta-init",
        lazy="beta-lazy",
    )
    app_a.test_client().get("/first-use")
    app_b.test_client().get("/first-use")

    with app_a.config.trial(
        {"CDT_GREETING": "drill-greeting"}, name="release-drill"
    ) as trial:
        assert trial.active
        assert app_a.config["CDT_GREETING"] == "drill-greeting"
        assert app_a.config.get("CDT_GREETING") == "drill-greeting"
        assert dict(app_a.config)["CDT_GREETING"] == "drill-greeting"

        drill_response = app_a.test_client().get("/first-use")
        drill_data = drill_response.get_json()
        assert drill_data["request_greeting"] == "drill-greeting"
        assert drill_data["page"] == "drill-greeting|alpha-template"

        with app_a.app_context():
            with app_b.app_context():
                assert app_a.config["CDT_GREETING"] == "drill-greeting"
                assert app_b.config["CDT_GREETING"] == "beta-greeting"

        trial_requests = [
            read
            for read in trial.records
            if read.owner == "cdt_shared" and read.stage == "request"
        ]
        trial_templates = [
            read
            for read in trial.records
            if read.owner == "cdt_shared" and read.stage == "template"
        ]
        assert [(read.key, read.value) for read in trial_requests] == [
            ("CDT_GREETING", "drill-greeting")
        ]
        assert [(read.key, read.value, read.template) for read in trial_templates] == [
            ("CDT_GREETING", "drill-greeting", TEMPLATE_NAME),
            ("CDT_TEMPLATE", "alpha-template", TEMPLATE_NAME),
        ]

    assert not trial.active
    assert app_a.config["CDT_GREETING"] == "alpha-greeting"
    assert dict.__getitem__(app_a.config, "CDT_GREETING") == "alpha-greeting"
    assert not app_a.config.usage.has_override("CDT_GREETING", app_a.config)

    canonical_greeting = app_a.config.usage.query(key="CDT_GREETING")
    assert canonical_greeting
    assert all(read.trial_id is None for read in canonical_greeting)
    assert all(read.value != "drill-greeting" for read in canonical_greeting)

    drill_reads = [
        read for read in app_a.config.usage.all_reads if read.value == "drill-greeting"
    ]
    assert drill_reads
    assert {read.trial_id for read in drill_reads} == {trial.trial_id}
    assert app_b.config.usage.trials == ()
    assert app_b.config["CDT_GREETING"] == "beta-greeting"
    assert trial.to_dict(json_safe=True)["changes"] == {
        "CDT_GREETING": "drill-greeting"
    }


def test_legacy_extension_keeps_working_without_declaration() -> None:
    app = Flask("cdt_legacy", root_path=TEST_ROOT)
    app.config.update(TESTING=True, LEGACY_CONFIG_VALUE="legacy-value")

    class LegacyExtension:
        def init_app(self, app: Flask) -> None:
            app.extensions["legacy"] = self
            self.init_value = app.config["LEGACY_CONFIG_VALUE"]

        def read_value(self, app: Flask) -> str:
            return app.config["LEGACY_CONFIG_VALUE"]

    legacy = LegacyExtension()
    legacy.init_app(app)

    @app.get("/legacy")
    def legacy_view() -> str:
        value = legacy.read_value(app)
        page = render_template_string("{{ config.LEGACY_CONFIG_VALUE }}")
        return f"{value}:{page}"

    response = app.test_client().get("/legacy")
    assert response.status_code == 200
    assert response.data == b"legacy-value:legacy-value"

    init_read = app.config.usage.query(
        owner="legacy", key="LEGACY_CONFIG_VALUE", stage="init"
    )[0]
    request_read = app.config.usage.query(
        owner="legacy", key="LEGACY_CONFIG_VALUE", stage="request"
    )[0]
    template_read = app.config.usage.query(key="LEGACY_CONFIG_VALUE", stage="template")[
        0
    ]

    assert init_read.value == "legacy-value"
    assert init_read.source is not None
    assert init_read.source.function == "init_app"
    assert request_read.value == "legacy-value"
    assert request_read.owner == "legacy"
    assert template_read.value == "legacy-value"
    assert template_read.template == "<template string>"


def test_config_dependency_declaration_accepts_mapping_and_string() -> None:
    app = Flask("cdt_declare")
    tracker = app.config.usage
    dependency = tracker.declare_dependency(
        {"key": "MAPPED_KEY", "required": True, "description": "mapped"},
        name="named-owner",
    )
    assert dependency.key == "MAPPED_KEY"
    assert dependency.required is True
    assert tracker.views(owner="named-owner") == []

    app.config["MAPPED_KEY"] = "mapped-value"
    tracker.declare_dependency("MAPPED_KEY", name="named-owner")
    assert app.config["MAPPED_KEY"] == "mapped-value"
    view = tracker.view_for("named-owner")
    assert view.owner == "named-owner"
    assert view.values["MAPPED_KEY"] == "mapped-value"


def test_stream_template_read_is_marked_as_template_stage() -> None:
    app = Flask("cdt_stream_template")
    app.config["STREAM_CONFIG_KEY"] = "streamed-value"

    @app.get("/stream")
    def stream_view() -> object:
        return stream_template_string("{{ config.STREAM_CONFIG_KEY }}")

    response = app.test_client().get("/stream")
    assert response.status_code == 200
    assert response.data == b"streamed-value"

    template_reads = app.config.usage.query(key="STREAM_CONFIG_KEY", stage="template")
    assert len(template_reads) == 1
    assert template_reads[0].value == "streamed-value"
    assert template_reads[0].template == "<template string>"
