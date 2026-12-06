"""Tests for the AtoN route-selection replay example."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

import falcon.testing

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from examples.aton_route_replay import create_app  # noqa: E402
from examples.aton_route_replay import explain_selection  # noqa: E402
from examples.aton_route_replay import replay_credentials  # noqa: E402
from examples.aton_route_replay.cli import main as cli_main  # noqa: E402
from examples.aton_route_replay.explain import compare_trace_with_result  # noqa: E402

CREDENTIALS_PATH = (
    ROOT / 'examples' / 'aton_route_replay' / 'selection_credentials.json'
)
LEGACY_URI = '/api/aton/legacy/ATON-123456'
CURRENT_URI = '/api/aton/v2/ATON-123456'


@pytest.fixture(scope='module')
def credential_bundle() -> dict:
    """Load the exported selection credential bundle."""
    return json.loads(CREDENTIALS_PATH.read_text(encoding='utf-8'))


@pytest.fixture()
def app():
    """Create a fresh AtoN service application."""
    return create_app()


@pytest.fixture()
def client(app):
    """Create a Falcon test client for the service."""
    return falcon.testing.TestClient(app)


def test_exported_credentials_replay_three_cases(credential_bundle):
    """All three exported cases match explanation, expectations, and client."""
    report = replay_credentials(credential_bundle)

    assert report['ok'] is True
    rows = {row['credential_id']: row for row in report['credentials']}
    assert set(rows) == {
        'custom_converter_failure',
        'suffix_method',
        'default_method_resolution',
    }

    converter_failure = rows['custom_converter_failure']
    assert converter_failure['trace']['matching']['route_found'] is False
    assert converter_failure['trace']['method_resolution']['outcome'] == 'no_route_404'
    assert converter_failure['trace']['selected_target']['name'] == 'path_not_found'
    assert converter_failure['client_result']['status_code'] == 404
    assert converter_failure['expectations_matched'] is True
    assert converter_failure['comparison']['matched'] is True

    suffix_method = rows['suffix_method']
    assert suffix_method['trace']['matching']['uri_template'] == (
        '/api/aton/legacy/{aton_code:aton_code}'
    )
    assert suffix_method['trace']['method_resolution']['outcome'] == 'suffix_method'
    assert suffix_method['trace']['method_resolution']['suffix'] == 'legacy'
    assert suffix_method['trace']['selected_target']['name'] == 'on_get_legacy'
    assert suffix_method['client_result']['status_code'] == 200
    assert suffix_method['client_result']['json']['selected_target'] == (
        'on_get_legacy'
    )
    assert suffix_method['expectations_matched'] is True
    assert suffix_method['comparison']['matched'] is True

    default_handling = rows['default_method_resolution']
    assert default_handling['trace']['method_resolution']['outcome'] == 'framework_405'
    assert default_handling['trace']['selected_target']['name'] == 'method_not_allowed'
    assert default_handling['client_result']['status_code'] == 405
    assert set(default_handling['client_result']['allow'].split(', ')) == {
        'GET',
        'POST',
        'OPTIONS',
    }
    assert default_handling['expectations_matched'] is True
    assert default_handling['comparison']['matched'] is True


def test_same_uri_three_methods_match_explained_targets(app, client):
    """Compare GET, POST, and DELETE on one concrete legacy URI."""
    expected = {
        'GET': ('suffix_method', 'on_get_legacy', 200),
        'POST': ('suffix_method', 'on_post_legacy', 200),
        'DELETE': ('framework_405', 'method_not_allowed', 405),
    }

    for method, (outcome, target_name, status_code) in expected.items():
        trace = explain_selection(app, method, LEGACY_URI)
        assert trace['method_resolution']['outcome'] == outcome
        assert trace['selected_target']['name'] == target_name

        request_kwargs = {}
        if method == 'POST':
            request_kwargs['json'] = {'revision_requested': 18}
        result = client.simulate_request(method, LEGACY_URI, **request_kwargs)

        assert result.status_code == status_code
        comparison = compare_trace_with_result(trace, result)
        assert comparison['matched'] is True

        if method in {'GET', 'POST'}:
            assert result.json['selected_target'] == target_name
            assert result.json['aton_code'] == 'ATON-123456'
        else:
            assert set(result.headers['Allow'].split(', ')) == {
                'GET',
                'POST',
                'OPTIONS',
            }


def test_two_client_generations_route_to_same_resource(app, client):
    """Both versioned routes resolve to the same resource instance and data."""
    legacy_route = app._router.find(LEGACY_URI)
    current_route = app._router.find(CURRENT_URI)
    assert legacy_route is not None
    assert current_route is not None
    assert legacy_route[0] is current_route[0]

    legacy_response = client.get(LEGACY_URI)
    current_response = client.get(CURRENT_URI)

    assert legacy_response.status_code == 200
    assert current_response.status_code == 200
    assert legacy_response.json['material'] == current_response.json['material']
    assert legacy_response.json['generation'] == 'legacy-v1'
    assert current_response.json['generation'] == 'current-v2'
    assert legacy_response.json['selected_target'] == 'on_get_legacy'
    assert current_response.json['selected_target'] == 'on_get'


def test_diagnostic_http_entry_explains_live_request(client):
    """The service HTTP entry returns the same trace contract as the API."""
    response = client.get(
        '/__route-selection/explain',
        params={'method': 'GET', 'path': LEGACY_URI},
    )
    assert response.status_code == 200
    trace = response.json
    assert trace['selected_target']['name'] == 'on_get_legacy'
    assert trace['matching']['uri_template'] == (
        '/api/aton/legacy/{aton_code:aton_code}'
    )
    assert trace['matching']['conversions'][0]['probe']['status'] == 'converted'

    failure_response = client.get(
        '/__route-selection/explain',
        params={'method': 'GET', 'path': '/api/aton/v2/ATON-BAD'},
    )
    assert failure_response.status_code == 200
    failure_trace = failure_response.json
    assert failure_trace['matching']['route_found'] is False
    assert failure_trace['method_resolution']['outcome'] == 'no_route_404'


def test_cli_replay_writes_json_report(tmp_path, capsys):
    """The in-process CLI replay command writes a passing report."""
    report_path = tmp_path / 'replay-report.json'
    exit_code = cli_main(
        [
            'replay',
            '--credentials',
            str(CREDENTIALS_PATH),
            '--report',
            str(report_path),
        ]
    )

    assert exit_code == 0
    report = json.loads(report_path.read_text(encoding='utf-8'))
    assert report['ok'] is True
    captured = capsys.readouterr()
    assert 'Same-URI method matrix' in captured.out
    assert 'on_post_legacy' in captured.out


def test_cli_explain_exports_credential(tmp_path, capsys):
    """The explain command can export a reusable selection credential."""
    credential_path = tmp_path / 'explain-credential.json'
    exit_code = cli_main(
        [
            'explain',
            '--method',
            'DELETE',
            '--path',
            LEGACY_URI,
            '--format',
            'json',
            '--export',
            str(credential_path),
        ]
    )

    assert exit_code == 0
    exported = json.loads(credential_path.read_text(encoding='utf-8'))
    assert exported['schema'] == 'aton-route-selection-credential/v1'
    assert exported['trace']['selected_target']['name'] == 'method_not_allowed'
    assert 'method_not_allowed' in capsys.readouterr().out


def test_module_entry_replay_subprocess(tmp_path):
    """The python -m entry point reruns the exported bundle independently."""
    report_path = tmp_path / 'subprocess-report.json'
    environment = os.environ.copy()
    environment['PYTHONPATH'] = str(ROOT)
    process = subprocess.run(
        [
            sys.executable,
            '-m',
            'examples.aton_route_replay.cli',
            'replay',
            '--credentials',
            str(CREDENTIALS_PATH),
            '--report',
            str(report_path),
        ],
        cwd=ROOT,
        env=environment,
        text=True,
        capture_output=True,
        timeout=30,
        check=False,
    )

    assert process.returncode == 0, process.stderr
    assert 'OK: True' in process.stdout
    report = json.loads(report_path.read_text(encoding='utf-8'))
    assert report['ok'] is True
