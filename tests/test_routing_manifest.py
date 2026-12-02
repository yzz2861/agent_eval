from __future__ import annotations

import json

import pytest
from werkzeug import routing as r
from werkzeug.exceptions import MethodNotAllowed
from werkzeug.exceptions import NotFound
from werkzeug.routing import RouteManifest


def build_shared_map() -> r.Map:
    flask_options = r.Rule(
        "/flask-options",
        methods=["GET", "OPTIONS"],
        endpoint="flask-options",
    )
    flask_options.provide_automatic_options = True

    return r.Map(
        [
            r.Rule("/items", methods=["GET"], endpoint="items-get"),
            r.Rule("/items", methods=["POST"], endpoint="items-post"),
            r.Rule("/items", websocket=True, methods=["GET"], endpoint="items-ws"),
            r.Rule("/explicit-head", methods=["GET", "HEAD"], endpoint="explicit-head"),
            r.Rule("/options", methods=["GET", "OPTIONS"], endpoint="options"),
            flask_options,
            r.Rule("/auto-options", methods=["GET"], endpoint="auto-options"),
            r.Rule("/admin", subdomain="admin", methods=["GET"], endpoint="admin-sub"),
            r.Rule("/admin", methods=["POST"], endpoint="admin-default"),
            r.Rule("/old-items", redirect_to="/items", endpoint="old-items"),
            r.Rule("/teams/", methods=["GET"], endpoint="teams"),
            r.Rule("/items/<int:item_id>", methods=["GET"], endpoint="item-detail"),
        ]
    )


def test_rule_records_declared_head_provenance() -> None:
    implicit_head = r.Rule("/get", methods=["get"])
    explicit_head = r.Rule("/head", methods=["GET", "HEAD"])

    assert implicit_head.declared_methods == frozenset({"GET"})
    assert implicit_head.methods == {"GET", "HEAD"}
    assert explicit_head.declared_methods == frozenset({"GET", "HEAD"})
    assert explicit_head.methods == {"GET", "HEAD"}


def test_http_manifest_distinguishes_implicit_and_explicit_head() -> None:
    adapter = build_shared_map().bind("example.test")

    manifest = adapter.describe_operations("/items")
    assert isinstance(manifest, RouteManifest)
    assert manifest.protocol == "http"
    assert manifest.websocket is False
    assert manifest.status == "matched"
    assert manifest.methods == ["GET", "HEAD", "POST"]

    operations = {
        (operation.method, operation.endpoint): operation
        for operation in manifest.operations
    }
    implicit_head = operations[("HEAD", "items-get")]
    assert implicit_head.source == "implicit_head"
    assert implicit_head.implicit_head is True
    assert implicit_head.explicit is False
    assert implicit_head.dispatchable is True

    explicit_get = operations[("GET", "items-get")]
    assert explicit_get.source == "declared"
    assert explicit_get.explicit is True
    assert explicit_get.implicit_head is False

    post = operations[("POST", "items-post")]
    assert post.source == "declared"
    assert post.endpoint == "items-post"

    explicit_head_manifest = adapter.describe_operations("/explicit-head")
    explicit_head = next(
        operation
        for operation in explicit_head_manifest.operations
        if operation.method == "HEAD"
    )
    assert explicit_head.source == "declared"
    assert explicit_head.explicit is True
    assert explicit_head.implicit_head is False

    assert manifest["methods"] == ["GET", "HEAD", "POST"]
    assert json.loads(manifest.to_json())["reason_code"] == "PATH_MATCHED"
    assert "implicit HEAD fallback" in manifest.render()
    assert adapter.route_manifest("/items").methods == manifest.methods
    assert adapter.operations("/items").status == "matched"


def test_options_provenance_and_optional_gateway_collaboration() -> None:
    adapter = build_shared_map().bind("example.test")

    explicit_options = adapter.describe_operations("/options")
    options = next(
        operation
        for operation in explicit_options.operations
        if operation.method == "OPTIONS"
    )
    assert options.source == "declared"
    assert options.explicit is True
    assert options.automatic_options is False

    flask_options = adapter.describe_operations("/flask-options")
    options = next(
        operation
        for operation in flask_options.operations
        if operation.method == "OPTIONS"
    )
    assert options.source == "upper_automatic_options"
    assert options.automatic_options is True
    assert options.explicit is False
    assert options.dispatchable is True

    strict_auto = adapter.describe_operations("/auto-options")
    assert "OPTIONS" not in strict_auto.methods

    gateway_auto = adapter.describe_operations("/auto-options", automatic_options=True)
    options = next(
        operation
        for operation in gateway_auto.operations
        if operation.method == "OPTIONS"
    )
    assert options.source == "upper_automatic_options"
    assert options.automatic_options is True
    assert options.dispatchable is True
    assert gateway_auto.methods == ["GET", "HEAD", "OPTIONS"]


def test_http_and_websocket_manifests_are_separate() -> None:
    adapter = build_shared_map().bind("example.test")

    http_manifest = adapter.describe_operations("/items", websocket=False)
    ws_manifest = adapter.describe_operations("/items", websocket=True)
    both = adapter.manifests_by_protocol("/items")

    assert http_manifest.methods == ["GET", "HEAD", "POST"]
    assert [operation.endpoint for operation in http_manifest.operations] == [
        "items-get",
        "items-get",
        "items-post",
    ]

    assert ws_manifest.protocol == "websocket"
    assert ws_manifest.websocket is True
    assert ws_manifest.methods == ["GET", "HEAD"]
    assert [operation.endpoint for operation in ws_manifest.operations] == [
        "items-ws",
        "items-ws",
    ]
    assert all(operation.websocket for operation in ws_manifest.operations)
    assert not any(operation.method == "POST" for operation in ws_manifest.operations)

    assert set(both) == {"http", "websocket"}
    assert both["http"].methods == http_manifest.methods
    assert both["websocket"].methods == ws_manifest.methods

    assert list(adapter.allowed_methods("/items")) == ["GET", "HEAD", "POST"]
    assert list(adapter.allowed_methods("/items", websocket=True)) == ["GET", "HEAD"]

    with pytest.raises(MethodNotAllowed) as exc_info:
        adapter.match("/items", method="DELETE", websocket=False)
    assert set(exc_info.value.valid_methods) == {"GET", "HEAD", "POST"}

    with pytest.raises(MethodNotAllowed) as exc_info:
        adapter.match("/items", method="POST", websocket=True)
    assert set(exc_info.value.valid_methods) == {"GET", "HEAD"}

    denied = adapter.describe_operations("/items", method="DELETE")
    assert denied.status == "method_not_allowed"
    assert denied.method_allowed is False
    assert denied.request_method == "DELETE"
    assert denied.methods == ["GET", "HEAD", "POST"]


def test_redirect_and_not_found_are_distinct_path_outcomes() -> None:
    adapter = build_shared_map().bind("example.test")

    redirect = adapter.describe_operations("/old-items")
    assert redirect.status == "redirect"
    assert redirect.reason_code == "rule_redirect"
    assert redirect.redirect is not None
    assert redirect.redirect.url == "http://example.test/items"
    assert redirect.methods == []
    assert redirect.operations == []

    with pytest.raises(r.RequestRedirect) as exc_info:
        adapter.match("/old-items")
    assert exc_info.value.new_url == redirect.redirect.url
    assert exc_info.value.reason_code == "rule_redirect"

    slash_redirect = adapter.describe_operations("/teams")
    assert slash_redirect.status == "redirect"
    assert slash_redirect.reason_code == "trailing_slash_redirect"
    assert slash_redirect.redirect is not None
    assert slash_redirect.redirect.url == "http://example.test/teams/"

    with pytest.raises(r.RequestRedirect) as exc_info:
        adapter.match("/teams")
    assert exc_info.value.new_url == "http://example.test/teams/"
    assert exc_info.value.reason_code == "trailing_slash_redirect"

    missing = adapter.describe_operations("/does-not-exist")
    assert missing.status == "not_found"
    assert missing.reason_code == "NO_MATCHING_RULE"
    assert missing.redirect is None
    assert missing.methods == []

    with pytest.raises(NotFound):
        adapter.match("/does-not-exist")


def test_host_and_subdomain_bindings_filter_manifest() -> None:
    host_map = r.Map(
        [
            r.Rule(
                "/admin", host="admin.example.test", methods=["GET"], endpoint="admin"
            )
        ],
        host_matching=True,
    )
    admin_adapter = host_map.bind("admin.example.test")
    other_adapter = host_map.bind("other.example.test")

    admin_manifest = admin_adapter.describe_operations("/admin")
    assert admin_manifest.status == "matched"
    assert admin_manifest.methods == ["GET", "HEAD"]

    other_manifest = other_adapter.describe_operations("/admin")
    assert other_manifest.status == "not_found"
    with pytest.raises(NotFound):
        other_adapter.match("/admin")

    subdomain_adapter = build_shared_map().bind("example.test", subdomain="admin")
    default_adapter = build_shared_map().bind("example.test")

    assert subdomain_adapter.describe_operations("/admin").methods == ["GET", "HEAD"]
    assert default_adapter.describe_operations("/admin").methods == ["POST"]


def test_dynamic_path_manifest_still_dispatches() -> None:
    adapter = build_shared_map().bind("example.test")
    manifest = adapter.describe_operations("/items/42")
    assert manifest.status == "matched"
    assert manifest.methods == ["GET", "HEAD"]
    assert manifest.rules[0].endpoint == "item-detail"

    endpoint, values = adapter.match("/items/42")
    assert endpoint == "item-detail"
    assert values == {"item_id": 42}


def test_manifest_is_json_serializable_and_readable() -> None:
    adapter = build_shared_map().bind("example.test")
    manifest = adapter.describe_operations("/items")
    data = manifest.to_dict()

    assert data["path"] == "/items"
    assert data["protocol"] == "http"
    assert data["server_name"] == "example.test"
    assert data["rules"][0]["endpoint"] == "items-get"
    assert json.loads(manifest.to_json())["operations"][1]["method"] == "HEAD"

    text = manifest.render()
    assert "HTTP route manifest for /items" in text
    assert "Allow: GET, HEAD, POST" in text
    assert "implicit HEAD fallback" in text
