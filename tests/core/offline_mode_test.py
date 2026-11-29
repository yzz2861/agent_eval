import contextlib
import io
import os
import re
import textwrap
from typing import Generator

import pytest
import requests
from requests.adapters import HTTPAdapter
from requests.models import Response

from detect_secrets import main as main_module
from detect_secrets import pre_commit_hook
from detect_secrets.audit import report
from detect_secrets.constants import VerifiedResult
from detect_secrets.core import baseline
from detect_secrets.core import scan
from detect_secrets.core.capabilities import get_gate_stats
from detect_secrets.core.capabilities import LOCAL_ANALYSIS
from detect_secrets.core.capabilities import LOCAL_ANALYSIS_ONLY
from detect_secrets.core.capabilities import may_execute
from detect_secrets.core.capabilities import OUTBOUND_VERIFICATION
from detect_secrets.core.capabilities import reset_gate_stats
from detect_secrets.core.secrets_collection import SecretsCollection
from detect_secrets.filters.common import is_ignored_due_to_verification_policies
from detect_secrets.plugins.base import BasePlugin
from detect_secrets.plugins.base import RegexBasedDetector
from detect_secrets.plugins.stripe import StripeDetector
from detect_secrets.settings import get_settings
from detect_secrets.settings import transient_settings
from detect_secrets.util.code_snippet import get_code_snippet
from testing.factories import potential_secret_factory
from testing.mocks import mock_named_temporary_file
from testing.mocks import mock_printer
from testing.plugins import register_plugin


STRIPE_SECRET = 'sk_live_' + 'a' * 24
VERIFICATION_FILTER = {
    'path': 'detect_secrets.filters.common.is_ignored_due_to_verification_policies',
    'min_level': VerifiedResult.UNVERIFIED.value,
}


class RecordingAdapter(HTTPAdapter):
    """A fake transport adapter; any use is observable and never leaves the process."""

    def __init__(self, status_code: int = 200) -> None:
        self.status_code = status_code
        self.requests = []
        super().__init__()

    def send(self, request, **kwargs):
        self.requests.append(request)
        response = Response()
        response.status_code = self.status_code
        response.url = request.url
        response.request = request
        response._content = b'{}'
        return response


@pytest.fixture
def network_adapter(monkeypatch) -> RecordingAdapter:
    adapter = RecordingAdapter()

    def send(session, request, **kwargs):
        return adapter.send(request, **kwargs)

    monkeypatch.setattr(requests.sessions.Session, 'send', send)
    return adapter


@pytest.fixture(autouse=True)
def reset_offline_stats():
    reset_gate_stats()
    yield
    reset_gate_stats()


def stripe_settings():
    return {
        'plugins_used': [{'name': 'StripeDetector'}],
        'filters_used': [VERIFICATION_FILTER],
    }


def offline_stripe_settings():
    config = stripe_settings()
    config['offline'] = True
    return config


class UndeclaredPlugin(BasePlugin):
    secret_type = 'Undeclared'

    def __init__(self) -> None:
        self.analyze_calls = 0
        self.verify_calls = 0

    def analyze_string(self, string: str) -> Generator[str, None, None]:
        self.analyze_calls += 1
        if 'UNDECLARED_SECRET' in string:
            yield 'UNDECLARED_SECRET'

    def verify(self, secret: str) -> VerifiedResult:
        self.verify_calls += 1
        return VerifiedResult.VERIFIED_TRUE


class LocalOnlyPlugin(RegexBasedDetector):
    secret_type = 'Local Only'
    capabilities = LOCAL_ANALYSIS_ONLY

    denylist = (re.compile(r'LOCAL_ONLY_SECRET'),)

    def __init__(self) -> None:
        self.verify_calls = 0

    def verify(self, secret: str) -> VerifiedResult:
        self.verify_calls += 1
        return VerifiedResult.VERIFIED_TRUE


def test_scan_line_offline_keeps_unverified_and_makes_no_outbound_call(network_adapter):
    with transient_settings(offline_stripe_settings()):
        secrets = list(scan.scan_line(f'stripe = {STRIPE_SECRET}'))

    assert [(secret.type, secret.is_verified) for secret in secrets] == [
        (StripeDetector.secret_type, False),
    ]
    assert network_adapter.requests == []
    assert get_gate_stats().outbound_calls == 0
    assert get_gate_stats().outbound_blocked


def test_scan_file_and_baseline_creation_offline(network_adapter):
    with mock_named_temporary_file(dir='test_data', suffix='.py') as f:
        f.write(f'stripe = {STRIPE_SECRET}\n'.encode())
        f.flush()

        with transient_settings(offline_stripe_settings()):
            file_secrets = list(scan.scan_file(f.name))
            collection = baseline.create(f.name)

    assert [(secret.type, secret.is_verified) for secret in file_secrets] == [
        (StripeDetector.secret_type, False),
    ]
    assert all(
        not secret.is_verified
        for _, secret in collection
    )
    assert network_adapter.requests == []
    assert get_gate_stats().outbound_calls == 0


def test_secrets_collection_scan_file_offline(network_adapter):
    with mock_named_temporary_file(suffix='.py') as f:
        f.write(f'stripe = {STRIPE_SECRET}\n'.encode())
        f.flush()

        with transient_settings(offline_stripe_settings()):
            secrets = SecretsCollection()
            secrets.scan_file(f.name)

    assert list(secrets)
    assert all(not secret.is_verified for _, secret in secrets)
    assert network_adapter.requests == []


def test_allowlisted_scan_entry_point_obeys_offline(network_adapter):
    with mock_named_temporary_file(suffix='.py') as f:
        f.write(
            f'stripe = {STRIPE_SECRET}  # pragma: allowlist secret\n'.encode(),
        )
        f.flush()

        with transient_settings(offline_stripe_settings()):
            secrets = list(scan.scan_for_allowlisted_secrets_in_file(f.name))

    assert [(secret.type, secret.is_verified) for secret in secrets] == [
        (StripeDetector.secret_type, False),
    ]
    assert network_adapter.requests == []


def test_diff_scan_entry_point_obeys_offline(network_adapter):
    pytest.importorskip('unidiff')

    diff = textwrap.dedent(f'''\
        diff --git a/example.py b/example.py
        new file mode 100644
        index 0000000..1111111
        --- /dev/null
        +++ b/example.py
        @@ -0,0 +1 @@
        +stripe = {STRIPE_SECRET}
    ''')

    with transient_settings(offline_stripe_settings()):
        secrets = list(scan.scan_diff(diff))

    assert [(secret.type, secret.is_verified) for secret in secrets] == [
        (StripeDetector.secret_type, False),
    ]
    assert network_adapter.requests == []


def test_pre_commit_entry_point_obeys_offline(network_adapter):
    with mock_named_temporary_file(dir='test_data', suffix='.py') as f:
        f.write(f'stripe = {STRIPE_SECRET}\n'.encode())
        f.flush()

        with contextlib.redirect_stdout(io.StringIO()):
            assert pre_commit_hook.main([f.name, '--offline']) == 1

    assert network_adapter.requests == []
    assert get_gate_stats().outbound_calls == 0


def test_filter_chain_obeys_the_same_offline_gate(network_adapter):
    context = get_code_snippet(lines=[f'stripe = {STRIPE_SECRET}'], line_number=1)
    with transient_settings(offline_stripe_settings()):
        ignored = is_ignored_due_to_verification_policies(
            secret=STRIPE_SECRET,
            plugin=StripeDetector(),
            context=context,
        )

    assert ignored is False
    assert network_adapter.requests == []
    assert get_gate_stats().outbound_calls == 0
    assert get_gate_stats().outbound_blocked == 1


def test_normal_plugin_still_verifies_online(network_adapter):
    with transient_settings(stripe_settings()):
        secrets = list(scan.scan_line(f'stripe = {STRIPE_SECRET}'))

    assert [(secret.type, secret.is_verified) for secret in secrets] == [
        (StripeDetector.secret_type, True),
    ]
    assert network_adapter.requests
    assert get_gate_stats().outbound_calls > 0


def test_offline_baseline_update_does_not_inherit_verified_status():
    with mock_named_temporary_file(dir='test_data', suffix='.py') as f:
        f.write(f'stripe = {STRIPE_SECRET}\n'.encode())
        f.flush()

        old = SecretsCollection()
        old[f.name].add(
            potential_secret_factory(
                type=StripeDetector.secret_type,
                filename=f.name,
                secret=STRIPE_SECRET,
                is_verified=True,
            ),
        )

        with transient_settings(offline_stripe_settings()):
            new = SecretsCollection()
            new.scan_file(f.name)
            new.merge(old)

    assert new[f.name]
    assert all(not secret.is_verified for secret in new[f.name])


def test_adhoc_cli_offline_reports_unverified(network_adapter):
    with mock_printer(main_module) as printer:
        assert main_module.main(['scan', '--offline', '--string', STRIPE_SECRET]) == 0

    stripe_lines = [
        line for line in printer.message.splitlines()
        if line.startswith('StripeDetector')
    ]
    assert stripe_lines == ['StripeDetector          : True  (unverified)']
    assert network_adapter.requests == []


def test_offline_baseline_reload_keeps_audit_offline(network_adapter):
    with mock_named_temporary_file(suffix='.py') as secret_file, \
            mock_named_temporary_file(suffix='.json') as baseline_file:
        secret_file.write(f'stripe = {STRIPE_SECRET}\n'.encode())
        secret_file.flush()

        with transient_settings(offline_stripe_settings()):
            secrets = SecretsCollection()
            secrets.scan_file(secret_file.name)
            output = baseline.format_for_output(secrets)

        assert output['offline'] is True
        baseline.save_to_file(output, baseline_file.name)

        # Loading reconfigures the plugin and verification filter from the baseline.
        loaded = baseline.load(baseline.load_from_file(baseline_file.name))
        assert get_settings().offline is True
        assert all(not secret.is_verified for _, secret in loaded)

        result = report.generate_report(baseline_file.name)

    assert result['results']
    assert {item['category'] for item in result['results']} == {'UNVERIFIED'}
    assert network_adapter.requests == []
    assert get_gate_stats().outbound_calls == 0


def test_undeclared_plugins_are_not_automatically_executed():
    plugin = UndeclaredPlugin()
    with transient_settings({'plugins_used': [{'name': 'UndeclaredPlugin'}]}), \
            register_plugin(plugin):
        assert not may_execute(plugin, LOCAL_ANALYSIS)
        assert not may_execute(plugin, OUTBOUND_VERIFICATION)
        assert list(scan.scan_line('UNDECLARED_SECRET')) == []

    assert plugin.analyze_calls == 0
    assert plugin.verify_calls == 0


def test_local_only_plugin_never_calls_out_even_online():
    plugin = LocalOnlyPlugin()
    with transient_settings({
        'plugins_used': [{'name': 'LocalOnlyPlugin'}],
        'filters_used': [VERIFICATION_FILTER],
    }), register_plugin(plugin):
        secrets = list(scan.scan_line('LOCAL_ONLY_SECRET'))

    assert [(secret.type, secret.is_verified) for secret in secrets] == [
        (LocalOnlyPlugin.secret_type, False),
    ]
    assert plugin.verify_calls == 0


def test_multiprocess_scheduler_propagates_offline_mode(tmpdir, network_adapter):
    probe = tmpdir.join('offline_probe_plugin.py')
    probe.write(textwrap.dedent('''
        import os
        import re

        from detect_secrets.constants import VerifiedResult
        from detect_secrets.core.capabilities import LOCAL_AND_OUTBOUND
        from detect_secrets.plugins.base import RegexBasedDetector


        class OfflineProbePlugin(RegexBasedDetector):
            secret_type = 'Offline Probe'
            capabilities = LOCAL_AND_OUTBOUND
            denylist = (re.compile(r'PROBE_[A-Za-z0-9]{8}'),)

            def verify(self, secret: str) -> VerifiedResult:
                with open(os.environ['OFFLINE_PROBE_MARKER'], 'a') as f:
                    f.write(secret + '\\n')
                return VerifiedResult.VERIFIED_TRUE
    '''))

    marker = tmpdir.join('outbound-call-marker')
    files = []
    for name in ('a.py', 'b.py'):
        filename = tmpdir.join(name)
        filename.write('value = PROBE_abcdef12\n')
        files.append(str(filename))

    config = {
        'plugins_used': [
            {
                'name': 'OfflineProbePlugin',
                'path': f'file://{probe}',
            },
        ],
        'filters_used': [VERIFICATION_FILTER],
        'offline': True,
    }

    os.environ['OFFLINE_PROBE_MARKER'] = str(marker)
    try:
        with transient_settings(config):
            secrets = SecretsCollection()
            secrets.scan_files(*files, num_processors=2)
    finally:
        os.environ.pop('OFFLINE_PROBE_MARKER', None)

    assert len(list(secrets)) == 2
    assert all(not secret.is_verified for _, secret in secrets)
    assert not marker.exists()
    assert network_adapter.requests == []
