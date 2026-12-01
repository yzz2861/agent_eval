"""Tests for handshake subprotocol negotiation."""

from __future__ import annotations

import h11
import pytest

from wsproto import WSConnection
from wsproto.connection import CLIENT, SERVER
from wsproto.events import AcceptConnection, RejectConnection, Request
from wsproto.subprotocols import (
    Subprotocol,
    SubprotocolConfigurationError,
    SubprotocolOffer,
    SubprotocolRejection,
    SubprotocolSelection,
    SubprotocolSelector,
)
from wsproto.utilities import LocalProtocolError, normed_header_dict

OFFER = SubprotocolOffer("json.v2", "json.v1", "vendor.raw")


def _supported_versions() -> list[Subprotocol]:
    return [
        Subprotocol(
            name="json.v1",
            aliases=("json",),
            features=frozenset({"telemetry"}),
        ),
        Subprotocol(
            name="json.v2",
            aliases=("json-current",),
            features=frozenset({"telemetry", "commands"}),
        ),
        Subprotocol(
            name="vendor.raw",
            aliases=("factory-raw",),
            features=frozenset({"telemetry", "commands", "firmware"}),
        ),
    ]


def test_offer_preserves_request_order_and_builds_request() -> None:
    request = OFFER.to_request(host="factory.example", target="/subscribe")

    assert request.subprotocols == ["json.v2", "json.v1", "vendor.raw"]
    assert SubprotocolOffer.from_request(request) == OFFER


def test_selector_defaults_to_client_order() -> None:
    selector = SubprotocolSelector(_supported_versions())

    result = selector.select(OFFER)

    assert isinstance(result, SubprotocolSelection)
    assert result.subprotocol == "json.v2"
    assert result.version.name == "json.v2"
    assert [(item.subprotocol, item.reason) for item in result.exclusions] == [
        ("json.v1", "lower client preference"),
        ("vendor.raw", "lower client preference"),
    ]


def test_selector_uses_fixed_server_priority() -> None:
    selector = SubprotocolSelector(
        _supported_versions(),
        priority=("vendor.raw", "json.v2", "json.v1"),
    )

    result = selector.select(OFFER)

    assert isinstance(result, SubprotocolSelection)
    assert result.subprotocol == "vendor.raw"
    assert result.version.name == "vendor.raw"
    assert [(item.subprotocol, item.reason) for item in result.exclusions] == [
        ("json.v2", "lower server priority"),
        ("json.v1", "lower server priority"),
    ]


def test_selector_reports_unsupported_and_missing_features() -> None:
    selector = SubprotocolSelector(
        _supported_versions(),
        required_features=("telemetry", "firmware"),
    )

    result = selector.select(SubprotocolOffer("json.v2", "legacy", "json.v1"))

    assert isinstance(result, SubprotocolRejection)
    assert [(item.subprotocol, item.reason) for item in result.exclusions] == [
        ("json.v2", "missing required features"),
        ("legacy", "unsupported subprotocol"),
        ("json.v1", "missing required features"),
    ]
    assert result.exclusions[0].missing_features == frozenset({"firmware"})
    assert "legacy: unsupported subprotocol" in result.reason


def test_alias_resolves_to_version_but_keeps_offered_name() -> None:
    selector = SubprotocolSelector(_supported_versions())

    result = selector.select(SubprotocolOffer("json-current", "json"))

    assert isinstance(result, SubprotocolSelection)
    assert result.subprotocol == "json-current"
    assert result.version.name == "json.v2"


def test_duplicate_alias_across_versions_has_clear_diagnostic() -> None:
    versions = _supported_versions()
    versions[0] = Subprotocol(name="json.v1", aliases=("json-current",))

    with pytest.raises(SubprotocolConfigurationError) as excinfo:
        SubprotocolSelector(versions)

    assert str(excinfo.value) == ("Subprotocol alias 'json-current' is defined by both 'json.v1' and 'json.v2'")


def test_duplicate_alias_within_version_has_clear_diagnostic() -> None:
    with pytest.raises(SubprotocolConfigurationError) as excinfo:
        Subprotocol(name="json.v2", aliases=("json", "json"))

    assert str(excinfo.value) == "Subprotocol 'json.v2' declares a duplicate alias"


def test_rejection_builds_custom_http_rejection_event() -> None:
    selector = SubprotocolSelector(
        _supported_versions(),
        required_features=("firmware",),
    )
    result = selector.select(SubprotocolOffer("json.v2", "json.v1"))

    assert isinstance(result, SubprotocolRejection)
    event = result.reject_connection(
        status_code=406,
        headers=[(b"X-Reason", result.reason.encode("ascii"))],
    )

    assert event == RejectConnection(
        status_code=406,
        headers=[(b"X-Reason", b"json.v2: missing required features; json.v1: missing required features")],
    )


@pytest.mark.parametrize(
    ("priority", "expected"),
    [
        ((), "json.v2"),
        (("vendor.raw", "json.v2", "json.v1"), "vendor.raw"),
    ],
)
def test_same_offer_negotiates_different_handshake_events(
    priority: tuple[str, ...],
    expected: str,
) -> None:
    client = WSConnection(CLIENT)
    server = WSConnection(SERVER)
    request = OFFER.to_request(host="factory.example", target="/subscribe")

    request_data = client.send(request)
    server.receive_data(request_data)
    received_request = next(server.events())
    assert isinstance(received_request, Request)
    assert received_request.subprotocols == [
        "json.v2",
        "json.v1",
        "vendor.raw",
    ]

    selection = SubprotocolSelector(
        _supported_versions(),
        priority=priority,
    ).select(received_request)
    assert isinstance(selection, SubprotocolSelection)
    accept_event = selection.accept_connection()
    response_data = server.send(accept_event)

    client.receive_data(response_data)
    accepted = next(client.events())

    assert accept_event == AcceptConnection(subprotocol=expected)
    assert accepted == AcceptConnection(subprotocol=expected)
    h11_client = h11.Connection(h11.CLIENT)
    h11_client.send(
        h11.Request(
            method="GET",
            target="/subscribe",
            headers=[
                (b"Host", b"factory.example"),
                (b"Connection", b"Upgrade"),
                (b"Upgrade", b"websocket"),
                (b"Sec-WebSocket-Key", b"dGhlIHNhbXBsZSBub25jZQ=="),
                (b"Sec-WebSocket-Version", b"13"),
            ],
        ),
    )
    h11_client.receive_data(response_data)
    response = h11_client.next_event()
    response_headers = normed_header_dict(response.headers)
    assert response_headers[b"sec-websocket-protocol"] == expected.encode("ascii")
    parsed = SubprotocolSelection.from_accept_connection(
        accepted,
        OFFER,
        _supported_versions(),
    )
    assert parsed.version == selection.version


def test_selection_accept_event_must_use_an_offered_protocol() -> None:
    server = WSConnection(SERVER)
    client = WSConnection(CLIENT)
    server.receive_data(
        client.send(OFFER.to_request(host="factory.example", target="/")),
    )
    next(server.events())

    with pytest.raises(LocalProtocolError):
        server.send(AcceptConnection(subprotocol="legacy"))
