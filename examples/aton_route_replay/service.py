"""Navigation-aid material service with two Falcon client generations."""

from __future__ import annotations

import re
from typing import Any

import falcon
from falcon.routing.converters import BaseConverter

from .explain import explain_selection

ATON_CODE_CONVERTER = 'aton_code'
LEGACY_ROUTE_TEMPLATE = '/api/aton/legacy/{aton_code:aton_code}'
CURRENT_ROUTE_TEMPLATE = '/api/aton/v2/{aton_code:aton_code}'
DIAGNOSTIC_ROUTE_TEMPLATE = '/__route-selection/explain'
VALID_ATON_CODE = 'ATON-123456'

_ATON_CODE_PATTERN = re.compile(r'ATON-[0-9]{6}$')

MATERIAL_RECORDS: dict[str, dict[str, Any]] = {
    'ATON-123456': {
        'aton_code': 'ATON-123456',
        'name': '长江口 12 号灯浮',
        'english_name': 'Yangtze Estuary No. 12 Light Buoy',
        'aid_type': 'light_buoy',
        'position': {'latitude': 31.3712, 'longitude': 121.5208},
        'chart_number': 'CN313001',
        'geometry_revision': 17,
        'documents': ['light_characteristics.pdf', 'radar_reflector.pdf'],
    },
    'ATON-654321': {
        'aton_code': 'ATON-654321',
        'name': '舟山普陀东礁灯桩',
        'english_name': 'Zhoushan Putuo East Reef Beacon',
        'aid_type': 'beacon',
        'position': {'latitude': 29.9654, 'longitude': 122.3842},
        'chart_number': 'CN413008',
        'geometry_revision': 9,
        'documents': ['day_mark.pdf', 'inspection_2026.pdf'],
    },
}


class AtonCodeConverter(BaseConverter):
    """Validate and normalize six-digit navigation-aid codes."""

    def convert(self, value: str) -> str | None:
        """Return the normalized code, or None when the code is invalid."""
        normalized = value.upper() if isinstance(value, str) else ''
        if _ATON_CODE_PATTERN.fullmatch(normalized):
            return normalized
        return None


class AtonMaterialResource:
    """Serve navigation-aid material records to both client generations."""

    def __init__(self, records: dict[str, dict[str, Any]] | None = None) -> None:
        """Initialize the resource with an optional in-memory record set."""
        self._records = dict(MATERIAL_RECORDS if records is None else records)

    def _record(self, aton_code: str) -> dict[str, Any]:
        try:
            return self._records[aton_code]
        except KeyError as ex:
            raise falcon.HTTPNotFound(
                title='Navigation-aid material not found',
                description=f'No material record for {aton_code!r}.',
            ) from ex

    def _render(
        self,
        resp: falcon.Response,
        *,
        generation: str,
        target: str,
        aton_code: str,
        record: dict[str, Any],
        method: str,
        action: str,
        payload: Any = None,
    ) -> None:
        resp.media = {
            'service': 'aton-material',
            'generation': generation,
            'selected_target': target,
            'requested_method': method,
            'action': action,
            'aton_code': aton_code,
            'material': record,
            'request_payload': payload,
        }

    def on_get(
        self, req: falcon.Request, resp: falcon.Response, aton_code: str
    ) -> None:
        """Handle the current generation's material read."""
        record = self._record(aton_code)
        self._render(
            resp,
            generation='current-v2',
            target='on_get',
            aton_code=aton_code,
            record=record,
            method=req.method,
            action='read_material',
        )

    def on_post(
        self, req: falcon.Request, resp: falcon.Response, aton_code: str
    ) -> None:
        """Accept a current-generation material revision request."""
        record = self._record(aton_code)
        payload = req.get_media(default_when_empty=None)
        self._render(
            resp,
            generation='current-v2',
            target='on_post',
            aton_code=aton_code,
            record=record,
            method=req.method,
            action='request_revision',
            payload=payload,
        )

    def on_get_legacy(
        self, req: falcon.Request, resp: falcon.Response, aton_code: str
    ) -> None:
        """Handle the legacy client's suffixed material read."""
        record = self._record(aton_code)
        self._render(
            resp,
            generation='legacy-v1',
            target='on_get_legacy',
            aton_code=aton_code,
            record=record,
            method=req.method,
            action='read_material_legacy',
        )

    def on_post_legacy(
        self, req: falcon.Request, resp: falcon.Response, aton_code: str
    ) -> None:
        """Handle the legacy client's suffixed revision request."""
        record = self._record(aton_code)
        payload = req.get_media(default_when_empty=None)
        self._render(
            resp,
            generation='legacy-v1',
            target='on_post_legacy',
            aton_code=aton_code,
            record=record,
            method=req.method,
            action='request_revision_legacy',
            payload=payload,
        )


class RouteSelectionExplainResource:
    """Expose the replay explainer as an HTTP entry point on the service."""

    def __init__(self, app: falcon.App[Any, Any]) -> None:
        """Bind the diagnostic resource to the live Falcon application."""
        self._app = app

    def on_get(self, req: falcon.Request, resp: falcon.Response) -> None:
        """Explain the route and method selected for a request."""
        method = req.get_param('method', default='GET') or 'GET'
        path = req.get_param('path', default='/') or '/'
        resp.media = explain_selection(self._app, method, path)


def create_app() -> falcon.App[Any, Any]:
    """Create the AtoN service with both client-generation routes."""
    app = falcon.App()
    app.router_options.converters[ATON_CODE_CONVERTER] = AtonCodeConverter

    resource = AtonMaterialResource()
    app.add_route(CURRENT_ROUTE_TEMPLATE, resource)
    app.add_route(LEGACY_ROUTE_TEMPLATE, resource, suffix='legacy')
    app.add_route(DIAGNOSTIC_ROUTE_TEMPLATE, RouteSelectionExplainResource(app))
    return app
