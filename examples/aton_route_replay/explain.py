"""Replay Falcon route selection and explain matching and method resolution."""

from __future__ import annotations

from collections.abc import Mapping
from functools import partial
import importlib
import inspect
import json
from pathlib import Path
import re
from typing import Any
from urllib.parse import urlsplit

import falcon
from falcon.routing.compiled import CompiledRouter
import falcon.testing

TRACE_SCHEMA = 'aton-route-selection-trace/v1'
REPORT_SCHEMA = 'aton-route-selection-report/v1'
CREDENTIAL_SCHEMA = 'aton-route-selection-credentials/v1'
REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CREDENTIALS_PATH = Path(__file__).with_name('selection_credentials.json')

_PREDICTED_STATUSES = {
    'no_route_404': 404,
    'framework_405': 405,
    'framework_options': 200,
    'framework_bad_request': 400,
}


def _source_location(obj: Any) -> str | None:
    """Return a repository-relative source location for a callable."""
    try:
        source_file = inspect.getsourcefile(obj)
        if not source_file:
            return None
        _, first_line = inspect.findsource(obj)
        source_path = Path(source_file).resolve()
        try:
            display_path = str(source_path.relative_to(REPO_ROOT))
        except ValueError:
            display_path = str(source_path)
        return f'{display_path}:{first_line + 1}'
    except (OSError, TypeError):
        return None


def describe_target(target: Any) -> dict[str, Any]:
    """Describe the callable Falcon selected without invoking it."""
    if isinstance(target, partial):
        function = target.func
    else:
        function = getattr(target, '__func__', target)

    module = inspect.getmodule(function)
    module_name = getattr(module, '__name__', None)
    name = getattr(function, '__name__', type(target).__name__)
    qualname = getattr(function, '__qualname__', name)
    full_qualname = f'{module_name}.{qualname}' if module_name else qualname
    is_internal = bool(module_name and module_name.startswith('falcon.'))

    return {
        'kind': 'framework_responder' if is_internal else 'resource_method',
        'name': name,
        'qualname': full_qualname,
        'module': module_name,
        'source': _source_location(function),
        'is_internal': is_internal,
    }


def _iter_router_nodes(nodes: list[Any]):
    for node in nodes:
        yield node
        yield from _iter_router_nodes(node.children)


def _find_route_node(router: CompiledRouter, template: str | None) -> Any:
    if template is None:
        return None
    for node in _iter_router_nodes(router._roots):
        if node.uri_template == template:
            return node
    return None


def _field_segment_index(template: str, field_name: str) -> int | None:
    pattern = re.compile(r'\{[^{}]*\b' + re.escape(field_name) + r'\b[^{}]*\}')
    for index, segment in enumerate(template.lstrip('/').split('/')):
        if pattern.search(segment):
            return index
    return None


def _probe_converter(
    router: CompiledRouter,
    converter_name: str,
    argument_string: str | None,
    value: str,
) -> dict[str, Any]:
    """Exercise the registrar converter factory for an explanatory probe."""
    probe: dict[str, Any] = {
        'converter': converter_name,
        'arguments': argument_string,
        'input': value,
    }
    try:
        converter_class = router.options.converters[converter_name]
        converter = router._instantiate_converter(
            converter_class, argument_string or ''
        )
        output = converter.convert(value)
    except Exception as ex:
        probe.update(
            status='error',
            output=None,
            error=f'{type(ex).__name__}: {ex}',
        )
        return probe

    probe['output'] = output
    probe['status'] = 'converted' if output is not None else 'rejected'
    return probe


def _explain_failed_match(
    router: CompiledRouter, path_segments: list[str]
) -> list[dict[str, Any]]:
    """Inspect registered candidates after the real router returned no route."""
    candidates: list[dict[str, Any]] = []
    for node in _iter_router_nodes(router._roots):
        template = node.uri_template
        if node.resource is None or not template:
            continue

        template_segments = template.lstrip('/').split('/')
        if len(template_segments) != len(path_segments):
            continue

        checks: list[dict[str, Any]] = []
        shape_match = True
        conversion_ok = True
        for index, template_segment in enumerate(template_segments):
            actual_segment = path_segments[index]
            if '{' not in template_segment:
                matched = template_segment == actual_segment
                shape_match = shape_match and matched
                checks.append(
                    {
                        'segment_index': index,
                        'kind': 'literal',
                        'template': template_segment,
                        'actual': actual_segment,
                        'matched': matched,
                    }
                )
                continue

            if not node.var_converter_map:
                checks.append(
                    {
                        'segment_index': index,
                        'kind': 'variable',
                        'template': template_segment,
                        'actual': actual_segment,
                        'matched': True,
                    }
                )
                continue

            for field_name, converter_name, argument_string in node.var_converter_map:
                probe = _probe_converter(
                    router, converter_name, argument_string, actual_segment
                )
                converted = probe['status'] == 'converted'
                conversion_ok = conversion_ok and converted
                checks.append(
                    {
                        'segment_index': index,
                        'kind': 'converter',
                        'field': field_name,
                        'probe': probe,
                        'matched': converted,
                    }
                )

        candidates.append(
            {
                'uri_template': template,
                'resource_class': type(node.resource).__name__,
                'shape_match': shape_match,
                'conversion_ok': conversion_ok,
                'candidate_match': shape_match and conversion_ok,
                'checks': checks,
            }
        )
    return candidates


def _resolve_method(
    method: str, target: dict[str, Any], default_to_on_request: bool
) -> dict[str, Any]:
    """Explain the naming or fallback rule that produced the target."""
    method_name = method.lower()
    target_name = target.get('name', '')

    if target.get('kind') == 'framework_responder':
        framework_outcomes = {
            'method_not_allowed': (
                'framework_405',
                'The method is absent from the route map; Falcon installed '
                'its default 405 responder when the route was registered.',
            ),
            'options_responder': (
                'framework_options',
                'OPTIONS is handled by the Falcon default options responder.',
            ),
            'path_not_found': (
                'no_route_404',
                'No URI template matched; App falls back to path_not_found.',
            ),
            'bad_request': (
                'framework_bad_request',
                'The router returned an incomplete map and App used the '
                'bad-request fallback.',
            ),
        }
        outcome, rule = framework_outcomes.get(
            target_name,
            (
                'framework_default',
                'Falcon selected a framework-provided default responder.',
            ),
        )
        return {
            'outcome': outcome,
            'rule': rule,
            'candidate_name': target_name,
            'suffix': None,
            'default_to_on_request': default_to_on_request,
        }

    if target_name == f'on_{method_name}':
        return {
            'outcome': 'explicit_method',
            'rule': f'Route uses the ordinary responder name on_{method_name}.',
            'candidate_name': target_name,
            'suffix': None,
            'default_to_on_request': default_to_on_request,
        }

    suffixed_prefix = f'on_{method_name}_'
    if target_name.startswith(suffixed_prefix):
        suffix = target_name[len(suffixed_prefix) :]
        return {
            'outcome': 'suffix_method',
            'rule': (
                f'Route registered with suffix={suffix!r}; Falcon looked '
                f'for {suffixed_prefix}{suffix!r}.'
            ),
            'candidate_name': target_name,
            'suffix': suffix,
            'default_to_on_request': default_to_on_request,
        }

    if target_name == 'on_request':
        return {
            'outcome': 'default_request',
            'rule': (
                'router_options.default_to_on_request is enabled and the '
                'resource defines on_request as the method fallback.'
            ),
            'candidate_name': target_name,
            'suffix': None,
            'default_to_on_request': default_to_on_request,
        }

    if target_name.startswith('on_request_'):
        suffix = target_name[len('on_request_') :]
        return {
            'outcome': 'suffix_default_request',
            'rule': (
                f'Route suffix={suffix!r} selected the suffixed on_request '
                'default responder.'
            ),
            'candidate_name': target_name,
            'suffix': suffix,
            'default_to_on_request': default_to_on_request,
        }

    return {
        'outcome': 'resource_responder',
        'rule': f'Falcon selected resource callable {target_name!r}.',
        'candidate_name': target_name,
        'suffix': None,
        'default_to_on_request': default_to_on_request,
    }


def explain_selection(
    app: falcon.App[Any, Any],
    method: str,
    path: str,
    *,
    query_string: str | None = None,
    headers: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Replay one request through Falcon registrar and explain the choice.

    The route decision is obtained by calling the same _router_search bound
    to CompiledRouter.find and the same App._get_responder resolution used by
    a real Falcon request. Explanatory converter probes use the registrar
    converter registry and factory; they do not replace the router result.

    Args:
        app: A Falcon WSGI or ASGI application using the default router.
        method: HTTP method to resolve.
        path: Request path, optionally including a query string.
        query_string: Optional raw query string override.
        headers: Optional headers used to construct the probe Request.

    Returns:
        A JSON-serializable trace with matching, conversion, method
        resolution, and the exact selected callable descriptor.
    """
    method = method.upper()
    parsed_path = urlsplit(path)
    path_only = parsed_path.path or '/'
    if query_string is None:
        query_string = parsed_path.query or None
    path_segments = path_only.lstrip('/').split('/')

    router = getattr(app, '_router', None)
    if not isinstance(router, CompiledRouter):
        raise TypeError(
            'Selection replay currently supports the default CompiledRouter.'
        )

    probe_request = falcon.testing.create_req(
        method=method,
        path=path_only,
        query_string=query_string or '',
        headers=dict(headers) if headers else None,
    )

    registrar = {
        'class': type(router).__name__,
        'module': type(router).__module__,
        'search_entry': 'falcon.app.App._router_search -> CompiledRouter.find',
        'find_contract': (
            'find(uri: str, req: Request | None = None) -> '
            'tuple[resource, method_map, params, uri_template] | None'
        ),
        'converters': sorted(router.options.converters),
        'default_to_on_request': router.options.default_to_on_request,
    }

    route_error: str | None = None
    try:
        route = app._router_search(path_only, req=probe_request)
    except Exception as ex:
        route_error = f'{type(ex).__name__}: {ex}'
        route = None

    app_selection_error: str | None = None
    try:
        selected_responder, _, _, _ = app._get_responder(probe_request)
    except Exception as ex:
        app_selection_error = f'{type(ex).__name__}: {ex}'
        selected_responder = None

    route_resource: Any = None
    method_map: dict[str, Any] = {}
    params: dict[str, Any] = {}
    route_template: str | None = None
    if route is not None:
        try:
            route_resource, method_map, params, route_template = route
        except ValueError:
            route_resource, method_map, params = route

    node = _find_route_node(router, route_template)
    conversion_records: list[dict[str, Any]] = []
    if node is not None and route_template is not None:
        for field_name, converter_name, argument_string in node.var_converter_map:
            segment_index = _field_segment_index(route_template, field_name)
            raw_value = (
                path_segments[segment_index]
                if segment_index is not None and segment_index < len(path_segments)
                else None
            )
            probe = _probe_converter(
                router, converter_name, argument_string, raw_value or ''
            )
            conversion_records.append(
                {
                    'field': field_name,
                    'converter': converter_name,
                    'arguments': argument_string,
                    'segment_index': segment_index,
                    'input': raw_value,
                    'router_output': params.get(field_name),
                    'probe': probe,
                    'accepted': params.get(field_name) is not None,
                }
            )

    registered_routes = [
        {
            'template': leaf.uri_template,
            'resource_class': type(leaf.resource).__name__
            if leaf.resource is not None
            else None,
            'converters': [
                {
                    'field': field_name,
                    'name': converter_name,
                    'arguments': argument_string,
                }
                for field_name, converter_name, argument_string in (
                    leaf.var_converter_map
                )
            ],
        }
        for leaf in _iter_router_nodes(router._roots)
        if leaf.resource is not None and leaf.uri_template is not None
    ]

    resource_methods = sorted(
        method_name
        for method_name, responder in (method_map or {}).items()
        if getattr(responder, '__self__', None) is route_resource
    )

    target = describe_target(selected_responder) if selected_responder else {}
    resolution = _resolve_method(method, target, router.options.default_to_on_request)

    return {
        'schema': TRACE_SCHEMA,
        'request': {
            'method': method,
            'path': path_only,
            'query_string': query_string,
            'segments': path_segments,
        },
        'registrar': registrar,
        'matching': {
            'route_found': route is not None,
            'search_contract': 'App._router_search(path, req=probe_request)',
            'router_error': route_error,
            'app_selection_error': app_selection_error,
            'uri_template': route_template,
            'resource': {
                'class': type(route_resource).__name__,
                'module': type(route_resource).__module__,
                'source': _source_location(type(route_resource)),
                'methods': resource_methods,
            }
            if route_resource is not None
            else None,
            'path_params': params,
            'conversions': conversion_records,
            'registered_routes': registered_routes,
            'failed_candidates': _explain_failed_match(router, path_segments)
            if route is None
            else [],
        },
        'method_resolution': resolution,
        'selected_target': target,
        'predicted_status_code': _PREDICTED_STATUSES.get(resolution['outcome']),
    }


def compare_trace_with_result(trace: Mapping[str, Any], result: Any) -> dict[str, Any]:
    """Compare an explained target with a real Falcon test-client result."""
    checks: list[dict[str, Any]] = []
    predicted_status = trace.get('predicted_status_code')
    if predicted_status is not None:
        checks.append(
            {
                'name': 'status_code',
                'expected': predicted_status,
                'actual': result.status_code,
                'passed': result.status_code == predicted_status,
            }
        )

    client_media: Any = None
    try:
        client_media = result.json
    except Exception:
        client_media = None
    client_target = (
        client_media.get('selected_target')
        if isinstance(client_media, Mapping)
        else None
    )

    outcome = trace['method_resolution']['outcome']
    target_name = trace['selected_target'].get('name')
    resource_outcomes = {
        'explicit_method',
        'suffix_method',
        'default_request',
        'suffix_default_request',
        'resource_responder',
    }
    if outcome in resource_outcomes:
        checks.append(
            {
                'name': 'response_selected_target',
                'expected': target_name,
                'actual': client_target,
                'passed': client_target == target_name,
            }
        )
    elif outcome == 'framework_405':
        allow_header = result.headers.get('Allow', '')
        checks.append(
            {
                'name': 'allow_header',
                'expected': 'non-empty Allow header',
                'actual': allow_header,
                'passed': bool(allow_header),
            }
        )
    elif outcome == 'no_route_404':
        checks.append(
            {
                'name': 'error_title',
                'expected': '404 Not Found',
                'actual': client_media.get('title')
                if isinstance(client_media, Mapping)
                else None,
                'passed': isinstance(client_media, Mapping)
                and client_media.get('title') == '404 Not Found',
            }
        )

    return {
        'matched': all(check['passed'] for check in checks),
        'checks': checks,
        'client_target': client_target,
    }


def summarize_result(result: Any) -> dict[str, Any]:
    """Convert a Falcon test Result into a JSON-serializable summary."""
    headers = {key: value for key, value in result.headers.items()}
    client_json: Any = None
    content_type = result.headers.get('Content-Type', '')
    if 'application/json' in content_type:
        try:
            client_json = result.json
        except Exception:
            client_json = None
    return {
        'status_code': result.status_code,
        'status': result.status,
        'headers': headers,
        'content_type': content_type,
        'allow': result.headers.get('Allow', ''),
        'json': client_json,
    }


def run_selection_request(
    app: falcon.App[Any, Any],
    request_spec: Mapping[str, Any],
    client: falcon.testing.TestClient | None = None,
) -> dict[str, Any]:
    """Run one explained selection and one real client request."""
    method = str(request_spec.get('method', 'GET')).upper()
    path = str(request_spec['path'])
    trace = explain_selection(
        app,
        method,
        path,
        query_string=request_spec.get('query_string'),
        headers=request_spec.get('headers'),
    )

    active_client = client or falcon.testing.TestClient(app)
    call_kwargs: dict[str, Any] = {}
    for key in ('headers', 'content_type', 'body', 'json'):
        value = request_spec.get(key)
        if value is not None:
            call_kwargs[key] = value

    result = active_client.simulate_request(
        method,
        path,
        query_string=request_spec.get('query_string'),
        **call_kwargs,
    )
    comparison = compare_trace_with_result(trace, result)
    return {
        'request': {
            'method': method,
            'path': path,
            'query_string': request_spec.get('query_string'),
        },
        'trace': trace,
        'client_result': summarize_result(result),
        'comparison': comparison,
    }


def check_expectations(
    expected: Mapping[str, Any], row: Mapping[str, Any]
) -> tuple[list[dict[str, Any]], bool]:
    """Compare exported credential expectations with a replay row."""
    trace = row['trace']
    client_result = row['client_result']
    actual_values = {
        'route_found': trace['matching']['route_found'],
        'uri_template': trace['matching'].get('uri_template'),
        'outcome': trace['method_resolution']['outcome'],
        'target_kind': trace['selected_target'].get('kind'),
        'target_function': trace['selected_target'].get('name'),
        'target_qualname': trace['selected_target'].get('qualname'),
        'target_module': trace['selected_target'].get('module'),
        'suffix': trace['method_resolution'].get('suffix'),
        'status_code': client_result['status_code'],
        'response_target': row['comparison'].get('client_target'),
    }

    checks: list[dict[str, Any]] = []
    for expected_name, expected_value in expected.items():
        if expected_name == 'allowed_methods':
            allow_header = client_result.get('allow', '')
            actual_value = [
                method.strip() for method in allow_header.split(',') if method.strip()
            ]
            passed = set(expected_value) == set(actual_value)
        else:
            actual_value = actual_values.get(expected_name)
            passed = actual_value == expected_value
        checks.append(
            {
                'name': expected_name,
                'expected': expected_value,
                'actual': actual_value,
                'passed': passed,
            }
        )
    return checks, all(check['passed'] for check in checks)


def load_credentials(path: str | Path) -> dict[str, Any]:
    """Load an exported selection credential bundle from JSON."""
    credential_path = Path(path)
    with credential_path.open('r', encoding='utf-8') as handle:
        credentials = json.load(handle)
    if not isinstance(credentials, dict):
        raise ValueError('Selection credentials must contain a JSON object.')
    return credentials


def _resolve_app_factory(factory: str | None) -> falcon.App[Any, Any]:
    if not factory:
        from .service import create_app

        return create_app()
    module_name, attribute_name = factory.split(':', 1)
    module = importlib.import_module(module_name)
    app_factory = getattr(module, attribute_name)
    app = app_factory() if callable(app_factory) else app_factory
    if not isinstance(app, falcon.App):
        raise TypeError(f'{factory!r} did not return a Falcon App.')
    return app


def replay_credentials(
    credentials: Mapping[str, Any] | str | Path,
    app: falcon.App[Any, Any] | None = None,
    client: falcon.testing.TestClient | None = None,
) -> dict[str, Any]:
    """Replay all exported cases and the same-URI method matrix."""
    if isinstance(credentials, (str, Path)):
        bundle = load_credentials(credentials)
    else:
        bundle = dict(credentials)

    active_app = app or _resolve_app_factory(bundle.get('app_factory'))
    active_client = client or falcon.testing.TestClient(active_app)

    credential_rows: list[dict[str, Any]] = []
    for credential in bundle.get('credentials', []):
        row = run_selection_request(active_app, credential['request'], active_client)
        expectation_checks, expectations_matched = check_expectations(
            credential.get('expected', {}), row
        )
        row.update(
            {
                'credential_id': credential['id'],
                'title': credential.get('title', credential['id']),
                'category': credential.get('category'),
                'expectation_checks': expectation_checks,
                'expectations_matched': expectations_matched,
            }
        )
        credential_rows.append(row)

    matrix_rows: list[dict[str, Any]] = []
    matrix = bundle.get('method_matrix')
    if isinstance(matrix, Mapping):
        for method in matrix.get('methods', []):
            request_spec: dict[str, Any] = {
                'method': method,
                'path': matrix['uri'],
                'query_string': matrix.get('query_string'),
                'headers': matrix.get('headers'),
            }
            payload = (matrix.get('payloads') or {}).get(method)
            if isinstance(payload, Mapping):
                request_spec.update(payload)
            row = run_selection_request(active_app, request_spec, active_client)
            row['matrix_method'] = method
            matrix_rows.append(row)

    parity_rows: list[dict[str, Any]] = []
    for check in bundle.get('generation_parity', []):
        row = run_selection_request(active_app, check['request'], active_client)
        expectation_checks, expectations_matched = check_expectations(
            {
                'status_code': 200,
                'response_target': check['expected_response_target'],
            },
            row,
        )
        row.update(
            {
                'parity_id': check['id'],
                'expected_generation': check.get('expected_generation'),
                'expectation_checks': expectation_checks,
                'expectations_matched': expectations_matched,
            }
        )
        parity_rows.append(row)

    ok = (
        all(
            row['expectations_matched'] and row['comparison']['matched']
            for row in credential_rows
        )
        and all(row['comparison']['matched'] for row in matrix_rows)
        and all(
            row['expectations_matched'] and row['comparison']['matched']
            for row in parity_rows
        )
    )
    return {
        'schema': REPORT_SCHEMA,
        'ok': ok,
        'app_factory': bundle.get('app_factory'),
        'router_class': type(active_app._router).__name__,
        'credentials': credential_rows,
        'method_matrix': matrix_rows,
        'generation_parity': parity_rows,
    }


def render_trace_text(trace: Mapping[str, Any]) -> str:
    """Render one trace as a concise human-readable explanation."""
    request = trace['request']
    matching = trace['matching']
    resolution = trace['method_resolution']
    target = trace['selected_target']
    lines = [
        f'Request: {request["method"]} {request["path"]}',
        f'Registrar: {trace["registrar"]["class"]} '
        f'({trace["registrar"]["find_contract"]})',
    ]
    if matching['route_found']:
        resource = matching['resource'] or {}
        lines.append(
            f'Match: {matching["uri_template"]} -> '
            f'{resource.get("module")}.{resource.get("class")}'
        )
        params = json.dumps(matching['path_params'], ensure_ascii=False)
        lines.append(f'Params: {params}')
        for conversion in matching['conversions']:
            probe = conversion['probe']
            lines.append(
                f'Converter {conversion["converter"]}: '
                f'{conversion["input"]!r} -> {probe.get("output")!r} '
                f'({probe["status"]})'
            )
    else:
        lines.append('Match: no registered URI template passed the real router.')
        for candidate in matching['failed_candidates']:
            lines.append(
                f'  candidate {candidate["uri_template"]}: '
                f'shape={candidate["shape_match"]} '
                f'conversion={candidate["conversion_ok"]}'
            )
    lines.extend(
        [
            f'Method decision: {resolution["outcome"]} ({resolution["rule"]})',
            f'Call target: {target.get("qualname")} [{target.get("source")}]',
        ]
    )
    return '\n'.join(lines)


def render_report_text(report: Mapping[str, Any]) -> str:
    """Render a replay report as a scannable comparison table."""
    lines = [
        'Falcon AtoN route-selection replay',
        f'Router: {report.get("router_class")} | OK: {report["ok"]}',
        '',
        'Exported credentials:',
    ]
    for row in report['credentials']:
        passed = row['expectations_matched'] and row['comparison']['matched']
        status = 'PASS' if passed else 'FAIL'
        target = row['trace']['selected_target']
        lines.append(
            f'  [{status}] {row["credential_id"]} '
            f'({row["category"]}): {row["request"]["method"]} '
            f'{row["request"]["path"]}'
        )
        lines.append(
            f'         explained={row["trace"]["method_resolution"]["outcome"]} '
            f'target={target.get("name")} '
            f'client={row["client_result"]["status_code"]} '
            f'comparison={row["comparison"]["matched"]}'
        )

    lines.extend(['', 'Same-URI method matrix:'])
    lines.append(
        '  METHOD  EXPLAINED_TARGET                 DECISION          CLIENT  MATCH'
    )
    for row in report['method_matrix']:
        target = row['trace']['selected_target']
        lines.append(
            '  {method:<7} {target:<32} {decision:<17} {status:<7} {match}'.format(
                method=row['matrix_method'],
                target=target.get('name', ''),
                decision=row['trace']['method_resolution']['outcome'],
                status=row['client_result']['status_code'],
                match=row['comparison']['matched'],
            )
        )

    if report.get('generation_parity'):
        lines.extend(['', 'Two-generation parity:'])
        for row in report['generation_parity']:
            client_json = row['client_result'].get('json') or {}
            lines.append(
                f'  {row["parity_id"]}: client={row["client_result"]["status_code"]} '
                f'target={client_json.get("selected_target")} '
                f'generation={client_json.get("generation")} '
                f'parity={row["expectations_matched"]}'
            )
    return '\n'.join(lines)
