from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from io import StringIO

from django.core.management import call_command
from django.http import HttpResponse
from django.test import RequestFactory
from django.test.utils import override_settings

from csp.checks import check_csp_reporting_endpoints
from csp.constants import HEADER_REPORT_TO, HEADER_REPORTING_ENDPOINTS, SELF
from csp.middleware import CSPMiddleware
from csp.reporting import audit_reporting, build_reporting_headers

UTC = timezone.utc
NOW = datetime(2026, 11, 1, 12, 0, tzinfo=UTC)

REGISTRIES = {
    "report-to": {
        "csp-modern": {
            "url": "/csp-report/legacy-registration",
            "approved_at": "2026-10-01T00:00:00Z",
            "max_age": 60 * 24 * 60 * 60,
        }
    },
    "reporting-endpoints": {
        "csp-modern": {
            "url": "/csp-report/registration",
            "approved_at": "2026-11-01T00:00:00Z",
            "max_age": 45 * 24 * 60 * 60,
        }
    },
}

POLICY = {
    "DIRECTIVES": {
        "default-src": [SELF],
        "report-uri": ["/csp-report/direct"],
        "report-to": "csp-modern",
    },
    "REPORTING_COMPATIBILITY_UNTIL": "2027-01-01T00:00:00Z",
}

RELEASES = [
    {"version": "2026.11.2", "at": "2026-11-15T10:00:00Z"},
    {"version": "2026.12.1", "at": "2026-12-20T10:00:00Z"},
    {"version": "2027.1.1", "at": "2027-01-10T10:00:00Z"},
]

SETTINGS = {
    "CONTENT_SECURITY_POLICY": POLICY,
    "CONTENT_SECURITY_POLICY_REPORT_ONLY": None,
    "CSP_REPORTING_ENDPOINTS": REGISTRIES,
    "CSP_REPORTING_RELEASES": RELEASES,
    "CSP_REPORTING_NOW": NOW.isoformat(),
}


@override_settings(**SETTINGS)
def test_middleware_emits_both_registration_generations() -> None:
    request = RequestFactory().get("/")
    http_response = HttpResponse()
    CSPMiddleware(lambda req: HttpResponse()).process_response(request, http_response)

    assert HEADER_REPORTING_ENDPOINTS in http_response
    assert http_response[HEADER_REPORTING_ENDPOINTS] == 'csp-modern="/csp-report/registration"'

    assert HEADER_REPORT_TO in http_response
    report_to = json.loads(http_response[HEADER_REPORT_TO])
    assert report_to["group"] == "csp-modern"
    assert report_to["endpoints"] == [{"url": "/csp-report/legacy-registration"}]
    assert report_to["max_age"] == 28 * 24 * 60 * 60 + 12 * 60 * 60


@override_settings(**SETTINGS)
def test_audit_reports_references_and_effective_windows() -> None:
    plan = audit_reporting(now=NOW)
    enforced = next(policy for policy in plan.policies if policy.has_reporting)
    assert enforced.name == "enforced"
    assert enforced.report_uri == ("/csp-report/direct",)
    assert enforced.report_to_groups == ("csp-modern",)

    references = enforced.references()
    assert {reference["generation"] for reference in references} == {
        "legacy-client",
        "report-to",
        "reporting-endpoints",
    }

    modern = [item for item in plan.registrations if item.generation == "reporting-endpoints"]
    assert modern[0].effective_from == datetime(2026, 11, 1, tzinfo=UTC)
    assert modern[0].effective_until == datetime(2026, 11, 1, tzinfo=UTC) + timedelta(days=45)
    assert modern[0].active_at(NOW)


@override_settings(**SETTINGS)
def test_preview_identifies_first_release_that_can_lose_reports() -> None:
    plan = audit_reporting(now=NOW)
    assert plan.first_loss_release is not None
    assert plan.first_loss_release.release == "2026.12.1"
    assert plan.first_loss_release.release_at == datetime(2026, 12, 20, 10, tzinfo=UTC)
    assert plan.first_loss_release.client_generation == "report-to"
    assert plan.first_loss_at == datetime(2026, 11, 30, tzinfo=UTC)


@override_settings(
    CONTENT_SECURITY_POLICY={
        "DIRECTIVES": {"default-src": [SELF], "report-to": "unknown-group"},
        "REPORTING_COMPATIBILITY_UNTIL": "2027-01-01T00:00:00Z",
    },
    CONTENT_SECURITY_POLICY_REPORT_ONLY=None,
    CSP_REPORTING_ENDPOINTS=REGISTRIES,
    CSP_REPORTING_NOW=NOW.isoformat(),
)
def test_check_flags_unknown_report_to_group() -> None:
    messages = check_csp_reporting_endpoints(None)
    assert any(message.id == "csp.E004" for message in messages)
    assert any("unknown-group" in message.msg for message in messages)


@override_settings(
    CONTENT_SECURITY_POLICY={
        "DIRECTIVES": {"default-src": [SELF], "report-to": "csp-modern"},
        "REPORTING_COMPATIBILITY_UNTIL": "2027-01-01T00:00:00Z",
    },
    CONTENT_SECURITY_POLICY_REPORT_ONLY=None,
    CSP_REPORTING_ENDPOINTS=REGISTRIES,
    CSP_REPORTING_NOW=NOW.isoformat(),
)
def test_check_flags_missing_legacy_report_uri_fallback() -> None:
    messages = check_csp_reporting_endpoints(None)
    assert any(message.id == "csp.W002" and "report-uri" in message.msg for message in messages)


@override_settings(**SETTINGS)
def test_management_command_previews_loss() -> None:
    stdout = StringIO()
    call_command("csp_reporting_plan", stdout=stdout)
    payload = json.loads(stdout.getvalue())
    assert payload["first_loss_release"]["release"] == "2026.12.1"
    assert payload["registrations_by_generation"]["report-to"][0]["group"] == "csp-modern"


@override_settings(**SETTINGS)
def test_headers_skip_expired_authorization() -> None:
    registration = audit_reporting(now=NOW).registrations[0]
    assert build_reporting_headers([registration], at=datetime(2027, 2, 1, tzinfo=UTC)) == {}


@override_settings(
    CONTENT_SECURITY_POLICY=None,
    CONTENT_SECURITY_POLICY_REPORT_ONLY=None,
    CSP_REPORT_TO_ENDPOINTS={"csp-modern": {"url": "/old", "max_age": 3600}},
    CSP_REPORTING_ENDPOINTS={"csp-modern": {"url": "/new", "max_age": 3600}},
    CSP_REPORTING_NOW=NOW.isoformat(),
)
def test_separate_generation_settings_are_both_emitted() -> None:
    plan = audit_reporting(now=NOW)
    headers = plan.header_values()
    assert headers[HEADER_REPORTING_ENDPOINTS] == 'csp-modern="/new"'
    assert json.loads(headers[HEADER_REPORT_TO])["endpoints"] == [{"url": "/old"}]
