"""Acceptance tests for explicit business-error presentation negotiation.

The scenario behind these tests: a shared repair blueprint uses one business
exception class and is mounted by two workshop applications. Each workshop
binds a different presentation provider; request preferences (Accept,
format selector, raw-attachment flag) and the instrument model jointly decide
the rendered report and the raw exception attachment. Every response keeps
the business error code and the per-request report ticket in one request's
attribution.
"""

from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor

import pytest
from flask import Blueprint
from flask import Flask
from flask.error_presentation import BusinessError
from flask.error_presentation import current_report_ticket
from flask.error_presentation import ErrorPresentation
from flask.error_presentation import HtmlErrorReportProvider
from flask.error_presentation import install_error_presentation
from flask.error_presentation import JsonErrorReportProvider
from flask.error_presentation import SequenceTicketIssuer
from flask.error_presentation import TextErrorReportProvider
from flask.error_presentation import UuidTicketIssuer

INSTRUMENT_GUIDES = {
    "spectrometer": "<p>光谱仪：检查光路与波长校准，清洁样品室。</p>",
    "oscilloscope": "<p>示波器：核对探头补偿与触发电平，重新采集波形。</p>",
}


class InstrumentFault(BusinessError):
    """The shared business exception used by the repair blueprint."""

    def __init__(self, instrument: str, **kwargs: object) -> None:
        kwargs.setdefault("error_code", "INSTRUMENT_FAULT")
        kwargs.setdefault("http_status", 422)
        kwargs.setdefault("details", {"repair_bay": "bay-3"})
        super().__init__(f"{instrument} 维修故障报告", instrument=instrument, **kwargs)


def ticket_from_html(body: str) -> str:
    match = re.search(r'data-ticket="([^"]+)"', body)
    assert match is not None, body
    return match.group(1)


def build_shared_blueprint(issuer: SequenceTicketIssuer) -> Blueprint:
    blueprint = Blueprint("repair_shared", __name__, url_prefix="/repair")

    @blueprint.route("/fault/<instrument>")
    def repair_fault(instrument: str) -> InstrumentFault:
        raise InstrumentFault(instrument)

    presentation = ErrorPresentation(
        providers=[
            HtmlErrorReportProvider(instrument_guides=INSTRUMENT_GUIDES),
            JsonErrorReportProvider(include_traceback=True),
            TextErrorReportProvider(),
        ],
        ticket_issuer=issuer,
        name="shared-repair",
    )
    install_error_presentation(blueprint, presentation)
    return blueprint


def build_workshop(
    name: str,
    blueprint: Blueprint,
    issuer: SequenceTicketIssuer,
    *,
    provider: object,
    media_type: str,
    workshop_label: str,
    allow_request_raw: bool = True,
) -> Flask:
    app = Flask(name)
    app.config["TESTING"] = True
    app.register_blueprint(blueprint)
    install_error_presentation(
        app,
        ErrorPresentation(
            providers=[provider],
            default_media_type=media_type,
            ticket_issuer=issuer,
            workshop=workshop_label,
            allow_request_raw=allow_request_raw,
            name=f"{name}-mount",
        ),
    )
    return app


def test_json_report_carries_code_and_request_ticket() -> None:
    issuer = SequenceTicketIssuer(prefix="T")
    app = Flask("json-workshop")
    app.config["TESTING"] = True
    tickets_seen: list[str | None] = []

    @app.after_request
    def record_ticket(response):
        tickets_seen.append(current_report_ticket())
        return response

    presentation = ErrorPresentation(
        providers=[JsonErrorReportProvider()], ticket_issuer=issuer
    )
    install_error_presentation(app, presentation, exception=InstrumentFault)

    @app.route("/fault")
    def fault() -> InstrumentFault:
        raise InstrumentFault("spectrometer")

    client = app.test_client()
    response = client.get("/fault")

    assert response.status_code == 422
    assert response.headers["X-Error-Code"] == "INSTRUMENT_FAULT"
    assert response.headers["X-Error-Presentation"] == "json"
    ticket = response.headers["X-Error-Report-Ticket"]
    assert ticket == "T-000001"

    payload = response.get_json()
    assert payload["report"]["error_code"] == "INSTRUMENT_FAULT"
    assert payload["report"]["instrument"] == "spectrometer"
    assert payload["report"]["ticket"] == ticket
    assert "raw_exception" not in payload
    assert tickets_seen == [ticket]

    second = client.get("/fault")
    second_ticket = second.headers["X-Error-Report-Ticket"]
    assert second_ticket != ticket
    assert second.get_json()["report"]["ticket"] == second_ticket


def test_accept_and_format_select_html_text_and_instrument_variation() -> None:
    issuer = SequenceTicketIssuer(prefix="H")
    app = Flask("html-workshop")
    app.config["TESTING"] = True
    install_error_presentation(
        app,
        ErrorPresentation(
            providers=[
                HtmlErrorReportProvider(instrument_guides=INSTRUMENT_GUIDES),
                JsonErrorReportProvider(),
                TextErrorReportProvider(),
            ],
            ticket_issuer=issuer,
        ),
        exception=InstrumentFault,
    )

    @app.route("/fault/<instrument>")
    def fault(instrument: str) -> InstrumentFault:
        raise InstrumentFault(instrument)

    client = app.test_client()

    html_response = client.get("/fault/spectrometer", headers={"Accept": "text/html"})
    assert html_response.status_code == 422
    assert html_response.headers["X-Error-Presentation"] == "html"
    assert html_response.headers["Content-Type"].startswith("text/html")
    html_body = html_response.get_data(as_text=True)
    assert ticket_from_html(html_body) == html_response.headers["X-Error-Report-Ticket"]
    assert 'data-error-code="INSTRUMENT_FAULT"' in html_body
    assert "光谱仪：检查光路与波长校准" in html_body
    assert "示波器：核对探头补偿" not in html_body

    other_html = client.get("/fault/oscilloscope", headers={"Accept": "text/html"})
    other_body = other_html.get_data(as_text=True)
    assert "示波器：核对探头补偿" in other_body
    assert "光谱仪：检查光路与波长校准" not in other_body
    assert ticket_from_html(other_body) != ticket_from_html(html_body)

    json_response = client.get(
        "/fault/spectrometer", headers={"Accept": "application/json"}
    )
    assert json_response.headers["X-Error-Presentation"] == "json"
    assert json_response.get_json()["report"]["instrument"] == "spectrometer"

    text_response = client.get("/fault/spectrometer?format=text")
    assert text_response.headers["X-Error-Presentation"] == "text"
    text_body = text_response.get_data(as_text=True)
    text_ticket = text_response.headers["X-Error-Report-Ticket"]
    assert text_body.startswith(f"Fault report {text_ticket}")

    header_format = client.get(
        "/fault/spectrometer", headers={"X-Error-Format": "json"}
    )
    assert header_format.headers["X-Error-Presentation"] == "json"


def test_request_preferences_decide_raw_exception_attachment() -> None:
    issuer = SequenceTicketIssuer(prefix="R")
    app = Flask("raw-workshop")
    app.config["TESTING"] = True
    install_error_presentation(
        app,
        ErrorPresentation(
            providers=[JsonErrorReportProvider(include_traceback=True)],
            ticket_issuer=issuer,
            attach_raw_exception=None,
            allow_request_raw=True,
        ),
        exception=InstrumentFault,
    )

    @app.route("/fault")
    def fault() -> InstrumentFault:
        raise InstrumentFault("spectrometer")

    client = app.test_client()

    plain = client.get("/fault")
    assert "raw_exception" not in plain.get_json()
    assert "X-Raw-Exception-Attached" not in plain.headers

    attached = client.get("/fault?raw=1")
    assert attached.headers["X-Raw-Exception-Attached"] == "1"
    payload = attached.get_json()
    raw = payload["raw_exception"]
    assert raw["type"] == "InstrumentFault"
    assert "spectrometer" in raw["message"]
    assert "InstrumentFault" in raw["traceback"]
    assert payload["report"]["ticket"] == attached.headers["X-Error-Report-Ticket"]

    suppressed = client.get("/fault?raw=0")
    assert "raw_exception" not in suppressed.get_json()

    header_attached = client.get("/fault", headers={"X-Attach-Exception": "yes"})
    assert "raw_exception" in header_attached.get_json()


def test_raw_attachment_gate_and_error_level_override() -> None:
    gated = Flask("gated-workshop")
    gated.config["TESTING"] = True
    install_error_presentation(
        gated,
        ErrorPresentation(
            providers=[JsonErrorReportProvider(include_traceback=True)],
            allow_request_raw=False,
        ),
        exception=InstrumentFault,
    )

    @gated.route("/fault")
    def gated_fault() -> InstrumentFault:
        raise InstrumentFault("spectrometer")

    gated_response = gated.test_client().get("/fault?raw=1")
    assert "raw_exception" not in gated_response.get_json()

    forced_on = Flask("forced-on")
    forced_on.config["TESTING"] = True
    install_error_presentation(
        forced_on,
        ErrorPresentation(providers=[JsonErrorReportProvider()]),
        exception=InstrumentFault,
    )

    @forced_on.route("/fault")
    def forced_on_fault() -> InstrumentFault:
        raise InstrumentFault("spectrometer", attach_raw_exception=True)

    forced_response = forced_on.test_client().get("/fault")
    assert "raw_exception" in forced_response.get_json()

    forced_off = Flask("forced-off")
    forced_off.config["TESTING"] = True
    install_error_presentation(
        forced_off,
        ErrorPresentation(providers=[JsonErrorReportProvider(include_traceback=True)]),
        exception=InstrumentFault,
    )

    @forced_off.route("/fault")
    def forced_off_fault() -> InstrumentFault:
        raise InstrumentFault("spectrometer", attach_raw_exception=False)

    off_response = forced_off.test_client().get("/fault?raw=1")
    assert "raw_exception" not in off_response.get_json()


def test_business_model_media_hint_is_used_without_request_preference() -> None:
    app = Flask("model-hint")
    app.config["TESTING"] = True
    install_error_presentation(
        app,
        ErrorPresentation(
            providers=[JsonErrorReportProvider(), HtmlErrorReportProvider()],
            default_media_type="application/json",
        ),
        exception=InstrumentFault,
    )

    class HtmlInstrumentFault(InstrumentFault):
        def __init__(self) -> None:
            super().__init__("spectrometer", media_type="text/html")

    @app.route("/fault")
    def fault() -> HtmlInstrumentFault:
        raise HtmlInstrumentFault()

    response = app.test_client().get("/fault")
    assert response.headers["X-Error-Presentation"] == "html"
    assert (
        ticket_from_html(response.get_data(as_text=True))
        == response.headers["X-Error-Report-Ticket"]
    )


def test_shared_blueprint_two_workshops_use_different_providers() -> None:
    issuer = SequenceTicketIssuer(prefix="RPT")
    blueprint = build_shared_blueprint(issuer)
    east = build_workshop(
        "workshop_east",
        blueprint,
        issuer,
        provider=HtmlErrorReportProvider(instrument_guides=INSTRUMENT_GUIDES),
        media_type="text/html",
        workshop_label="东车间维修端",
    )
    west = build_workshop(
        "workshop_west",
        blueprint,
        issuer,
        provider=JsonErrorReportProvider(include_traceback=True),
        media_type="application/json",
        workshop_label="西车间维修端",
    )

    east_response = east.test_client().get("/repair/fault/spectrometer")
    assert east_response.status_code == 422
    assert east_response.headers["X-Error-Code"] == "INSTRUMENT_FAULT"
    assert east_response.headers["X-Error-Presentation"] == "html"
    east_body = east_response.get_data(as_text=True)
    east_ticket = east_response.headers["X-Error-Report-Ticket"]
    assert ticket_from_html(east_body) == east_ticket
    assert 'data-workshop="东车间维修端"' in east_body
    assert "光谱仪：检查光路与波长校准" in east_body

    west_response = west.test_client().get("/repair/fault/oscilloscope")
    assert west_response.status_code == 422
    assert west_response.headers["X-Error-Code"] == "INSTRUMENT_FAULT"
    assert west_response.headers["X-Error-Presentation"] == "json"
    west_payload = west_response.get_json()
    west_ticket = west_response.headers["X-Error-Report-Ticket"]
    assert west_payload["report"]["error_code"] == "INSTRUMENT_FAULT"
    assert west_payload["report"]["instrument"] == "oscilloscope"
    assert west_payload["report"]["ticket"] == west_ticket
    assert west_payload["workshop"] == "西车间维修端"

    # The same shared exception class produced distinct, request-bound tickets.
    assert east_ticket == "RPT-000001"
    assert west_ticket == "RPT-000002"
    assert east_ticket != west_ticket

    # Accept on the East mount falls back to the shared blueprint JSON provider.
    fallback = east.test_client().get(
        "/repair/fault/spectrometer", headers={"Accept": "application/json"}
    )
    assert fallback.headers["X-Error-Presentation"] == "json"
    fallback_payload = fallback.get_json()
    assert (
        fallback_payload["report"]["ticket"]
        == fallback.headers["X-Error-Report-Ticket"]
    )
    assert fallback_payload["workshop"] == "东车间维修端"

    # Raw attachment negotiated on the West JSON mount stays in the same request.
    raw_response = west.test_client().get("/repair/fault/oscilloscope?raw=1")
    raw_payload = raw_response.get_json()
    assert raw_response.headers["X-Raw-Exception-Attached"] == "1"
    assert raw_payload["raw_exception"]["type"] == "InstrumentFault"
    assert "InstrumentFault" in raw_payload["raw_exception"]["traceback"]
    assert (
        raw_payload["report"]["ticket"] == raw_response.headers["X-Error-Report-Ticket"]
    )

    # The issuer ledger attributes every ticket to exactly the request/app that
    # produced the response; error code and ticket never cross requests.
    events_by_ticket = {event["ticket"]: event for event in issuer.events}
    assert events_by_ticket[east_ticket]["app"] == "workshop_east"
    assert events_by_ticket[east_ticket]["path"] == "/repair/fault/spectrometer"
    assert events_by_ticket[east_ticket]["error_code"] == "INSTRUMENT_FAULT"
    assert events_by_ticket[west_ticket]["app"] == "workshop_west"
    assert events_by_ticket[west_ticket]["path"] == "/repair/fault/oscilloscope"
    assert events_by_ticket[raw_response.headers["X-Error-Report-Ticket"]]["app"] == (
        "workshop_west"
    )
    assert len(issuer.events) == 4
    assert len(events_by_ticket) == 4


def test_concurrent_mount_requests_keep_ticket_attribution() -> None:
    issuer = SequenceTicketIssuer(prefix="CONC")
    blueprint = build_shared_blueprint(issuer)
    east = build_workshop(
        "conc_east",
        blueprint,
        issuer,
        provider=HtmlErrorReportProvider(instrument_guides=INSTRUMENT_GUIDES),
        media_type="text/html",
        workshop_label="东车间",
    )
    west = build_workshop(
        "conc_west",
        blueprint,
        issuer,
        provider=JsonErrorReportProvider(include_traceback=True),
        media_type="application/json",
        workshop_label="西车间",
    )

    instruments = ["spectrometer", "oscilloscope"]

    def hit(worker_index: int) -> tuple[str, str, str]:
        app = east if worker_index % 2 == 0 else west
        instrument = instruments[worker_index % 2]
        response = app.test_client().get(f"/repair/fault/{instrument}")
        ticket = response.headers["X-Error-Report-Ticket"]
        if response.headers["X-Error-Presentation"] == "html":
            assert ticket_from_html(response.get_data(as_text=True)) == ticket
        else:
            assert response.get_json()["report"]["ticket"] == ticket
        assert response.headers["X-Error-Code"] == "INSTRUMENT_FAULT"
        return app.name, f"/repair/fault/{instrument}", ticket

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(hit, range(40)))

    assert len({ticket for _, _, ticket in results}) == 40
    events_by_ticket = {event["ticket"]: event for event in issuer.events}
    assert len(events_by_ticket) == 40
    for app_name, path, ticket in results:
        event = events_by_ticket[ticket]
        assert event["app"] == app_name
        assert event["path"] == path
        assert event["error_code"] == "INSTRUMENT_FAULT"


def test_more_specific_blueprint_handler_still_overrides() -> None:
    issuer = SequenceTicketIssuer(prefix="OVR")
    blueprint = build_shared_blueprint(issuer)

    @blueprint.errorhandler(InstrumentFault)
    def specific_fault_handler(error: InstrumentFault) -> tuple[str, int]:
        return "specific-instrument-handler", 218

    app = Flask("override-app")
    app.config["TESTING"] = True
    app.register_blueprint(blueprint)

    response = app.test_client().get("/repair/fault/spectrometer")
    assert response.status_code == 218
    assert response.get_data(as_text=True) == "specific-instrument-handler"
    assert issuer.events == []


def test_uuid_issuer_and_direct_negotiation_errors() -> None:
    issuer = UuidTicketIssuer(prefix="FR")
    app = Flask("uuid-app")
    app.config["TESTING"] = True
    presentation = ErrorPresentation(
        providers=[JsonErrorReportProvider()], ticket_issuer=issuer
    )
    install_error_presentation(app, presentation, exception=InstrumentFault)

    @app.route("/fault")
    def fault() -> InstrumentFault:
        raise InstrumentFault("spectrometer")

    response = app.test_client().get("/fault")
    ticket = response.headers["X-Error-Report-Ticket"]
    assert ticket.startswith("FR-")
    assert len(ticket) == len("FR-") + 12
    assert all(char in "0123456789ABCDEF" for char in ticket[3:])

    empty = ErrorPresentation()
    with app.test_request_context("/"):
        with pytest.raises(RuntimeError, match="at least one"):
            empty.negotiate(InstrumentFault("x"))


def test_business_error_is_plain_exception_with_distinct_code() -> None:
    error = BusinessError(
        "boom", error_code="CUSTOM_CODE", http_status=503, instrument="meter"
    )
    assert str(error) == "boom"
    assert error.error_code == "CUSTOM_CODE"
    assert error.http_status == 503
    assert error.instrument == "meter"
