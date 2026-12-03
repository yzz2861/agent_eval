"""Tests for subscribable redirect-decision events.

The transport is stubbed at the adapter level so the full
``Session.send`` / ``resolve_redirects`` machinery runs without sockets.
"""

from __future__ import annotations

import io

import pytest

import requests
from requests import PreparedRequest, RedirectDecision
from requests.adapters import HTTPAdapter


def _make_response(
    request: PreparedRequest, status_code: int = 200
) -> requests.Response:
    response = requests.Response()
    response.status_code = status_code
    response.url = request.url
    response.request = request
    response.headers["location"] = "http://localhost/destination"
    response.raw = io.BytesIO(b"")
    response.raw.release_conn = lambda: None  # type: ignore[attr-defined]
    return response


class ScriptedAdapter:
    """Adapter stand-in returning a redirect once and 200 afterwards."""

    def __init__(self, redirect_status: int):
        self.redirect_status = redirect_status
        self.sent_requests: list[PreparedRequest] = []

    def send(self, request: PreparedRequest, **kwargs: object) -> requests.Response:
        self.sent_requests.append(request)
        if request.url.endswith("/start"):
            return _make_response(request, self.redirect_status)
        return _make_response(request)


def _install_adapter(monkeypatch: pytest.MonkeyPatch, adapter: ScriptedAdapter) -> None:
    monkeypatch.setattr(HTTPAdapter, "send", adapter.send)


@pytest.mark.parametrize(
    "status_code, expected_method, body_retained",
    [
        (303, "GET", False),
        (307, "POST", True),
    ],
)
def test_redirect_observer_records_303_and_307_decisions(
    monkeypatch, status_code, expected_method, body_retained
):
    adapter = ScriptedAdapter(status_code)
    _install_adapter(monkeypatch, adapter)
    decisions: list[RedirectDecision] = []

    session = requests.Session()
    session.add_redirect_observer(decisions.append)
    response = session.post("http://localhost/start", data={"field": "value"})

    assert response.status_code == 200
    assert len(decisions) == 1

    decision = decisions[0]
    assert decision.status_code == status_code
    assert decision.location == "http://localhost/destination"
    assert decision.previous_method == "POST"
    assert decision.method == expected_method
    assert decision.body_retained is body_retained
    assert decision.sent is True
    assert decision.request is adapter.sent_requests[1]
    assert decision.response is response.history[0]

    assert len(adapter.sent_requests) == 2
    first_request, next_request = adapter.sent_requests
    assert first_request.method == "POST"
    assert next_request.method == expected_method
    if body_retained:
        assert next_request.body == "field=value"
    else:
        assert next_request.body is None


def test_failing_redirect_observer_does_not_change_call_result(monkeypatch, caplog):
    adapter = ScriptedAdapter(303)
    _install_adapter(monkeypatch, adapter)
    decisions: list[RedirectDecision] = []

    def failing_observer(decision):
        raise RuntimeError("observer boom")

    session = requests.Session()
    session.add_redirect_observer(failing_observer)
    session.add_redirect_observer(decisions.append)

    response = session.post("http://localhost/start", data={"field": "value"})

    assert response.status_code == 200
    assert response.request.method == "GET"
    assert len(decisions) == 1
    assert decisions[0].method == "GET"
    assert "observer boom" in caplog.text


def test_redirect_observer_sees_unsent_next_hop_when_redirects_disabled(monkeypatch):
    adapter = ScriptedAdapter(303)
    _install_adapter(monkeypatch, adapter)
    decisions: list[RedirectDecision] = []

    session = requests.Session()
    session.add_redirect_observer(decisions.append)
    response = session.post(
        "http://localhost/start",
        data={"field": "value"},
        allow_redirects=False,
    )

    assert response.status_code == 303
    assert len(decisions) == 1
    decision = decisions[0]
    assert decision.sent is False
    assert decision.method == "GET"
    assert decision.body_retained is False
    assert decision.request is response.next
    assert len(adapter.sent_requests) == 1  # the next hop was never transmitted


def test_redirect_observer_can_be_removed():
    decisions: list[RedirectDecision] = []
    session = requests.Session()

    observer = session.add_redirect_observer(decisions.append)
    assert session.redirect_observers == [observer]

    session.add_redirect_observer(decisions.append)  # duplicate registration
    assert session.redirect_observers == [observer]

    session.remove_redirect_observer(observer)
    assert session.redirect_observers == []

    session.remove_redirect_observer(observer)  # unknown observer is a no-op
