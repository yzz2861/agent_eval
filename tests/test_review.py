# coding: utf-8
from __future__ import unicode_literals, division, absolute_import, print_function

from datetime import datetime
import unittest

from asn1crypto.util import timezone

from certvalidator import CertificateValidator, ValidationContext
from certvalidator.review import review_certificate, review_path

from ._synthetic import dns_constraints, dns_name, make_chain


class ReviewTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.moment = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)

        cls.root, cls.intermediate, cls.end_entity = make_chain(
            intermediate_constraints=dns_constraints(
                permitted=['.example.com'],
                excluded=['blocked.example.com']
            ),
            end_entity_eku=['server_auth'],
            end_entity_names=[dns_name('*.example.com')]
        )
        cls.context = ValidationContext(
            trust_roots=[cls.root],
            other_certs=[cls.intermediate],
            moment=cls.moment
        )
        paths = cls.context.certificate_registry.build_paths(cls.end_entity)
        cls.path = paths[0]

    def test_same_chain_two_names_get_different_conclusions(self):
        report = review_path(
            self.context,
            self.path,
            candidates=[
                {'name': 'api.example.com', 'purpose': 'server_auth'},
                {'name': 'api.blocked.example.com', 'purpose': 'server_auth'},
            ]
        )

        self.assertTrue(report.chain_valid)
        allowed = report.candidate('api.example.com')
        denied = report.candidate('api.blocked.example.com')

        self.assertTrue(allowed.allowed)
        self.assertTrue(allowed.name_allowed)
        self.assertTrue(allowed.purpose_allowed)

        self.assertFalse(denied.allowed)
        self.assertFalse(denied.name_allowed)
        self.assertFalse(denied.constraints_allowed)
        self.assertTrue(denied.purpose_allowed)

        exclusion_findings = [
            finding for finding in denied.findings
            if finding.kind == 'name_constraint' and finding.rule == 'excluded_subtree'
        ]
        self.assertEqual(1, len(exclusion_findings))
        self.assertEqual('violated', exclusion_findings[0].outcome)
        self.assertEqual('2b', exclusion_findings[0].step)
        self.assertEqual('2c', exclusion_findings[0].applied_at_step)

    def test_valid_chain_does_not_imply_requested_purpose(self):
        report = review_path(
            self.context,
            self.path,
            candidates=['api.example.com'],
            extended_key_usage={'client_auth'}
        )

        candidate = report.candidates[0]
        self.assertTrue(report.chain_valid)
        self.assertTrue(candidate.name_allowed)
        self.assertTrue(candidate.purpose_checked)
        self.assertFalse(candidate.purpose_allowed)
        self.assertFalse(candidate.allowed)
        self.assertIn('client_auth', candidate.missing_extended_key_usage)

        eku_findings = [
            finding for finding in candidate.findings
            if finding.kind == 'extended_key_usage' and finding.outcome == 'violated'
        ]
        self.assertEqual(1, len(eku_findings))
        self.assertEqual('4f', eku_findings[0].step)

    def test_leaf_coverage_can_distinguish_names_when_no_constraint_does(self):
        root, intermediate, end_entity = make_chain(
            end_entity_eku=['server_auth'],
            end_entity_names=[dns_name('api.example.com')]
        )
        context = ValidationContext(
            trust_roots=[root],
            other_certs=[intermediate],
            moment=self.moment
        )
        path = context.certificate_registry.build_paths(end_entity)[0]

        report = review_path(
            context,
            path,
            candidates=['api.example.com', 'other.example.com'],
            extended_key_usage={'server_auth'}
        )

        self.assertTrue(report.chain_valid)
        self.assertTrue(report.candidate('api.example.com').allowed)
        denied = report.candidate('other.example.com')
        self.assertFalse(denied.allowed)
        self.assertTrue(denied.leaf_name_checked)
        self.assertFalse(denied.leaf_name_allowed)

    def test_intermediate_narrows_names_from_the_same_chain(self):
        root, intermediate, end_entity = make_chain(
            root_constraints=dns_constraints(permitted=['.example.com']),
            intermediate_constraints=dns_constraints(permitted=['.dev.example.com']),
            end_entity_eku=['server_auth'],
            end_entity_names=[dns_name('*.example.com')]
        )
        context = ValidationContext(
            trust_roots=[root],
            other_certs=[intermediate],
            moment=self.moment
        )
        path = context.certificate_registry.build_paths(end_entity)[0]

        report = review_path(
            context,
            path,
            candidates=['api.dev.example.com', 'api.ops.example.com'],
            extended_key_usage={'server_auth'}
        )

        self.assertTrue(report.chain_valid)
        self.assertTrue(report.candidate('api.dev.example.com').allowed)
        denied = report.candidate('api.ops.example.com')
        self.assertFalse(denied.allowed)
        self.assertFalse(denied.constraints_allowed)

        violated_sets = [
            finding for finding in denied.findings
            if finding.kind == 'name_constraint_set' and finding.outcome == 'violated'
        ]
        self.assertEqual(1, len(violated_sets))
        self.assertEqual(1, violated_sets[0].cert_index)

    def test_ca_eku_restriction_is_recorded_before_application_usage(self):
        root, intermediate, end_entity = make_chain(
            intermediate_eku=['server_auth'],
            end_entity_eku=['server_auth', 'client_auth'],
            end_entity_names=[dns_name('*.example.com')]
        )
        context = ValidationContext(
            trust_roots=[root],
            other_certs=[intermediate],
            moment=self.moment
        )
        path = context.certificate_registry.build_paths(end_entity)[0]

        report = review_path(
            context,
            path,
            candidates=['api.example.com'],
            extended_key_usage={'client_auth'}
        )

        candidate = report.candidates[0]
        self.assertTrue(report.chain_valid)
        self.assertFalse(candidate.purpose_allowed)
        ca_findings = [
            finding for finding in candidate.findings
            if finding.kind == 'extended_key_usage' and finding.step == '3g'
        ]
        self.assertEqual(1, len(ca_findings))
        self.assertIn('client_auth', ca_findings[0].missing)

    def test_review_certificate_and_validator_entry_points(self):
        report = review_certificate(
            self.end_entity,
            [self.intermediate],
            trust_roots=[self.root],
            candidates=['api.example.com', 'api.blocked.example.com'],
            extended_key_usage={'server_auth'}
        )
        self.assertTrue(report.chain_valid)
        self.assertFalse(report.candidate('api.blocked.example.com').allowed)

        validator = CertificateValidator(
            self.end_entity,
            [self.intermediate],
            self.context
        )
        validator_report = validator.review(
            ['api.example.com', 'api.blocked.example.com'],
            extended_key_usage={'server_auth'}
        )
        self.assertTrue(validator_report.chain_valid)
        self.assertTrue(validator_report.candidate('api.example.com').allowed)
        self.assertFalse(validator_report.candidate('api.blocked.example.com').allowed)

    def test_report_is_mapping_compatible(self):
        report = review_path(
            self.context,
            self.path,
            candidates=['api.example.com', 'api.blocked.example.com'],
            extended_key_usage={'server_auth'}
        )
        output = report.as_dict()
        self.assertTrue(output['chain_valid'])
        self.assertTrue(output['candidates'][0]['allowed'])
        self.assertFalse(output['candidates'][1]['allowed'])
        self.assertEqual('2b', output['candidates'][1]['findings'][1]['step'])


if __name__ == '__main__':
    unittest.main()
