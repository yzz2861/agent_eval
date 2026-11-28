#!/usr/bin/env python

from __future__ import (
    absolute_import,
    division,
    print_function,
    unicode_literals,
)

import io
import json
import os
import textwrap
import unittest

import dlint


FIXTURE_DIR = os.path.join(
    os.path.dirname(__file__), 'fixtures', 'registry'
)


def analyze_fixture(name, **kwargs):
    path = os.path.join(FIXTURE_DIR, name)
    with open(path, 'r') as file_handle:
        source = file_handle.read()
    kwargs.setdefault('registry_names', ('REGISTRY',))
    kwargs.setdefault('allow_constant', 'ALLOWED_PACKAGES')
    kwargs.setdefault('filename', path)
    return dlint.registry.analyze(source, **kwargs)


class TestRegistryAnalysis(unittest.TestCase):

    def test_constant_registrations_are_proven(self):
        report = analyze_fixture('proven_constants.py')

        assert report.status == dlint.registry.PROVEN
        assert len(report.registrations) == 2
        assert set(finding.value for finding in report.findings) == {
            'acme.billing',
            'acme.billing.invoices',
        }
        assert all(finding.status == dlint.registry.PROVEN
                   for finding in report.findings)

    def test_function_flow_is_proven(self):
        report = analyze_fixture('proven_function_flow.py')

        assert report.status == dlint.registry.PROVEN
        assert len(report.registrations) == 3
        assert set(finding.value for finding in report.findings) == {
            'acme.billing',
            'acme.billing.exports',
            'acme.billing.reports',
        }
        base_finding = next(
            finding for finding in report.findings
            if finding.value == 'acme.billing'
        )
        source_kinds = [source.kind for source in base_finding.sources]
        assert 'assignment' in source_kinds
        assert 'parameter' in source_kinds
        assert 'call' in source_kinds

    def test_dynamic_registration_needs_review(self):
        report = analyze_fixture('needs_review_dynamic.py')

        assert report.status == dlint.registry.NEEDS_REVIEW
        assert report.counts[dlint.registry.NEEDS_REVIEW] >= 2
        reasons = ' '.join(finding.reason for finding in report.findings)
        assert 'imported values are opaque' in reasons
        assert 'outside the inferable subset' in reasons

    def test_out_of_contract_registration_is_a_violation(self):
        report = analyze_fixture('violation_extra_package.py')

        assert report.status == dlint.registry.VIOLATION
        violations = [
            finding for finding in report.findings
            if finding.status == dlint.registry.VIOLATION
        ]
        assert len(violations) == 1
        assert violations[0].value == 'acme.payments'

    def test_dynamic_contract_needs_review(self):
        report = analyze_fixture('needs_review_contract.py')

        assert report.status == dlint.registry.NEEDS_REVIEW
        assert not report.contract.proven
        assert all(finding.status == dlint.registry.NEEDS_REVIEW
                   for finding in report.findings)
        assert 'contract is not fully provable' in report.findings[0].reason

    def test_no_registration_point_needs_review(self):
        report = dlint.registry.analyze(
            "ALLOWED_PACKAGES = ('acme.billing',)\n",
            allowed=('acme.billing',),
        )

        assert report.status == dlint.registry.NEEDS_REVIEW
        assert report.registrations == ()

    def test_missing_contract_needs_review(self):
        report = dlint.registry.analyze(
            "register('acme.billing')\n"
        )

        assert report.status == dlint.registry.NEEDS_REVIEW
        assert 'no allowlist contract was supplied' in report.notes[0]

    def test_registry_mutation_is_a_registration_point(self):
        report = dlint.registry.analyze(
            textwrap.dedent("""
            ALLOWED_PACKAGES = ('acme.billing',)
            REGISTRY = []
            REGISTRY.add('acme.billing')
            REGISTRY['auth'] = 'acme.auth'
            """),
            registry_names=('REGISTRY',),
            allow_constant='ALLOWED_PACKAGES',
        )

        assert report.status == dlint.registry.VIOLATION
        assert set(finding.value for finding in report.findings) == {
            'acme.billing',
            'acme.auth',
        }

    def test_unreached_wrapper_needs_review(self):
        report = dlint.registry.analyze(
            textwrap.dedent("""
            ALLOWED_PACKAGES = ('acme.billing',)

            def install_for_tenant(package):
                register(package)
            """),
            allowed=('acme.billing',),
        )

        assert report.status == dlint.registry.NEEDS_REVIEW
        assert 'no statically known call site' in report.findings[0].reason

    def test_comprehension_registration_needs_review(self):
        report = dlint.registry.analyze(
            textwrap.dedent("""
            ALLOWED_PACKAGES = ('acme.billing',)
            [register(package) for package in ALLOWED_PACKAGES]
            """),
            allowed=('acme.billing',),
        )

        assert report.status == dlint.registry.NEEDS_REVIEW
        assert report.counts[dlint.registry.NEEDS_REVIEW] == 1

    def test_dynamic_registration_dispatch_needs_review(self):
        report = dlint.registry.analyze(
            textwrap.dedent("""
            ALLOWED_PACKAGES = ('acme.billing',)
            policy = object()
            getattr(policy, 'register')('acme.billing')
            """),
            allowed=('acme.billing',),
        )

        assert report.status == dlint.registry.NEEDS_REVIEW
        assert any(
            'selected dynamically' in finding.reason
            for finding in report.findings
        )

    def test_contract_allows_package_prefixes(self):
        contract = dlint.registry.Contract.explicit(('acme.billing',))

        assert contract.allows('acme.billing')
        assert contract.allows('acme.billing.invoices')
        assert not contract.allows('acme.billing_extra')
        assert not contract.allows('acme.auth')

    def test_wildcard_contract_entry(self):
        contract = dlint.registry.Contract.explicit(('acme.*',))

        assert contract.allows('acme.billing')
        assert not contract.allows('other.billing')

    def test_starred_registration_is_expanded(self):
        report = dlint.registry.analyze(
            textwrap.dedent("""
            ALLOWED_PACKAGES = ('acme.billing', 'acme.billing.exports')

            def register(package):
                pass

            register(*ALLOWED_PACKAGES)
            """),
            allow_constant='ALLOWED_PACKAGES',
        )

        assert report.status == dlint.registry.PROVEN
        assert set(finding.value for finding in report.findings) == {
            'acme.billing',
            'acme.billing.exports',
        }

    def test_augmented_constant_is_resolved(self):
        report = dlint.registry.analyze(
            textwrap.dedent("""
            ALLOWED_PACKAGES = ('acme.billing',)
            ALLOWED_PACKAGES += ('acme.billing.exports',)

            def register(package):
                pass

            register('acme.billing.exports')
            """),
            allow_constant='ALLOWED_PACKAGES',
        )

        assert report.status == dlint.registry.PROVEN

    def test_zero_argument_contract_helper_is_resolved(self):
        report = dlint.registry.analyze(
            textwrap.dedent("""
            PACKAGES = ('acme.billing',)

            def allowed_packages():
                return PACKAGES

            def register(package):
                pass

            register('acme.billing')
            """),
            allow_constant='allowed_packages',
        )

        assert report.status == dlint.registry.PROVEN
        assert report.contract.allowed == ('acme.billing',)

    def test_literal_registry_container_is_a_registration_point(self):
        report = dlint.registry.analyze(
            textwrap.dedent("""
            ALLOWED_PACKAGES = ('acme.billing',)
            REGISTRY = ['acme.billing', 'acme.auth']
            """),
            registry_names=('REGISTRY',),
            allow_constant='ALLOWED_PACKAGES',
        )

        assert report.status == dlint.registry.VIOLATION
        assert set(finding.value for finding in report.findings) == {
            'acme.billing',
            'acme.auth',
        }

    def test_report_json_contains_status_and_sources(self):
        report = analyze_fixture('violation_extra_package.py')
        payload = json.loads(json.dumps(report.as_dict()))

        assert payload['status'] == dlint.registry.VIOLATION
        assert payload['counts'][dlint.registry.VIOLATION] == 1
        assert any(
            finding['status'] == dlint.registry.VIOLATION
            and finding['value'] == 'acme.payments'
            and finding['sources']
            for finding in payload['findings']
        )


class TestRegistryCommandLine(unittest.TestCase):

    def run_main(self, arguments):
        output = io.StringIO()
        old_stdout = __import__('sys').stdout
        try:
            __import__('sys').stdout = output
            exit_code = dlint.registry.main(arguments)
        finally:
            __import__('sys').stdout = old_stdout
        return exit_code, output.getvalue()

    def fixture_path(self, name):
        return os.path.join(FIXTURE_DIR, name)

    def test_cli_proven_exits_zero(self):
        exit_code, output = self.run_main([
            '--allow-const', 'ALLOWED_PACKAGES',
            '--registry', 'REGISTRY',
            self.fixture_path('proven_function_flow.py'),
        ])

        assert exit_code == 0
        assert 'proven' in output

    def test_cli_violation_exits_one(self):
        exit_code, _ = self.run_main([
            '--allow-const', 'ALLOWED_PACKAGES',
            '--registry', 'REGISTRY',
            self.fixture_path('violation_extra_package.py'),
        ])

        assert exit_code == 1

    def test_cli_review_exits_two(self):
        exit_code, _ = self.run_main([
            '--allow-const', 'ALLOWED_PACKAGES',
            '--registry', 'REGISTRY',
            self.fixture_path('needs_review_dynamic.py'),
        ])

        assert exit_code == 2

    def test_cli_exit_zero_override(self):
        exit_code, _ = self.run_main([
            '--allow', 'acme.billing',
            '--registry', 'REGISTRY',
            '--exit-zero',
            self.fixture_path('violation_extra_package.py'),
        ])

        assert exit_code == 0

    def test_cli_json_output(self):
        exit_code, output = self.run_main([
            '--allow-const', 'ALLOWED_PACKAGES',
            '--registry', 'REGISTRY',
            '--json',
            self.fixture_path('proven_constants.py'),
        ])

        payload = json.loads(output)
        assert exit_code == 0
        assert payload[0]['status'] == dlint.registry.PROVEN
        assert payload[0]['registration_count'] == 2
        assert len(payload[0]['registrations']) == 2


if __name__ == '__main__':
    unittest.main()
