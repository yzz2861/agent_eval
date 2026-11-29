# coding: utf-8
from __future__ import unicode_literals, division, absolute_import, print_function

from datetime import datetime, timedelta
import base64
import os
import unittest

from asn1crypto import crl, ocsp
from asn1crypto.util import timezone

from certvalidator.context import ValidationContext
from certvalidator.revocation import (
    EVIDENCE_TYPE_CRL,
    EVIDENCE_TYPE_OCSP,
    OVERALL_CONFLICTING,
    OVERALL_GOOD,
    OVERALL_REVOKED,
    OVERALL_UNKNOWN,
    RevocationEvidence,
    STATUS_GOOD,
    STATUS_REVOKED,
    evaluate_revocation_evidence,
    revocation_evidence_from_crl,
    revocation_evidence_from_ocsp,
)


tests_root = os.path.dirname(__file__)
fixtures_dir = os.path.join(tests_root, 'fixtures')
utc = timezone.utc


def moment(year, month, day, hour=0, minute=0, second=0):
    return datetime(year, month, day, hour, minute, second, tzinfo=utc)


class RevocationEvaluationTests(unittest.TestCase):

    def test_no_evidence_cannot_prove_a_status(self):
        evaluation = evaluate_revocation_evidence([], moment(2026, 1, 10, 12))

        self.assertEqual(OVERALL_UNKNOWN, evaluation.status)
        self.assertEqual([], evaluation.results)

    def test_expired_good_and_newer_revoked_keep_their_own_intervals(self):
        review_time = moment(2026, 1, 10, 12)
        expired_good = RevocationEvidence(
            EVIDENCE_TYPE_OCSP,
            'expired-good',
            'cert-1',
            STATUS_GOOD,
            moment(2026, 1, 1, 0),
            moment(2026, 1, 5, 0),
            produced_at=moment(2026, 1, 1, 0),
            signature_valid=True,
            signer_authorized=True,
            target_matches=True
        )
        newer_revoked = RevocationEvidence(
            EVIDENCE_TYPE_CRL,
            'newer-revoked',
            'cert-1',
            STATUS_REVOKED,
            moment(2026, 1, 8, 0),
            moment(2026, 1, 15, 0),
            revocation_time=moment(2026, 1, 9, 0),
            signature_valid=True,
            signer_authorized=True,
            target_matches=True
        )

        evaluation = evaluate_revocation_evidence([expired_good, newer_revoked], review_time)

        self.assertEqual(OVERALL_REVOKED, evaluation.status)
        self.assertFalse(evaluation.results[0].adopted)
        self.assertEqual(
            ['evidence expired before the validation time'],
            evaluation.results[0].reasons
        )
        self.assertEqual(moment(2026, 1, 1, 0), evaluation.results[0].supported_from)
        self.assertEqual(moment(2026, 1, 5, 0), evaluation.results[0].supported_until)
        self.assertTrue(evaluation.results[1].adopted)
        self.assertEqual([], evaluation.results[1].reasons)
        self.assertEqual(moment(2026, 1, 9, 0), evaluation.results[1].supported_from)
        self.assertEqual(moment(2026, 1, 15, 0), evaluation.results[1].supported_until)

    def test_validation_context_holds_allowed_time_difference(self):
        allowed_time_difference = timedelta(minutes=5)
        context = ValidationContext(allowed_time_difference=allowed_time_difference)

        self.assertEqual(allowed_time_difference, context.allowed_time_difference)

        with self.assertRaises(ValueError):
            ValidationContext(allowed_time_difference=timedelta(minutes=-1))

    def test_future_response_is_rejected_even_when_signature_facts_are_valid(self):
        review_time = moment(2026, 1, 10, 12)
        future_response = RevocationEvidence(
            EVIDENCE_TYPE_OCSP,
            'future-good',
            'cert-1',
            STATUS_GOOD,
            moment(2026, 1, 11, 0),
            moment(2026, 1, 15, 0),
            produced_at=moment(2026, 1, 11, 0),
            signature_valid=True,
            signer_authorized=True,
            target_matches=True
        )

        evaluation = evaluate_revocation_evidence([future_response], review_time)

        self.assertEqual(OVERALL_UNKNOWN, evaluation.status)
        self.assertFalse(evaluation.results[0].adopted)
        self.assertEqual(
            [
                'OCSP response was produced after the validation time',
                'evidence becomes valid after the validation time'
            ],
            evaluation.results[0].reasons
        )

    def test_allowed_time_difference_widens_future_this_update(self):
        review_time = moment(2026, 1, 10, 11, 59, 55)
        response = RevocationEvidence(
            EVIDENCE_TYPE_OCSP,
            'future-this-update-within-tolerance',
            'cert-1',
            STATUS_GOOD,
            moment(2026, 1, 10, 12),
            moment(2026, 1, 10, 12, 5, 0),
            produced_at=moment(2026, 1, 10, 12),
            signature_valid=True,
            signer_authorized=True,
            target_matches=True
        )

        evaluation = evaluate_revocation_evidence(
            [response],
            review_time,
            allowed_time_difference=timedelta(seconds=10)
        )

        self.assertEqual(OVERALL_GOOD, evaluation.status)
        self.assertTrue(evaluation.results[0].adopted)

    def test_future_revocation_time_cannot_prove_revocation_yet(self):
        review_time = moment(2026, 1, 10, 12)
        response = RevocationEvidence(
            EVIDENCE_TYPE_CRL,
            'future-revocation',
            'cert-1',
            STATUS_REVOKED,
            moment(2026, 1, 10, 0),
            moment(2026, 1, 11, 0),
            revocation_time=moment(2026, 1, 10, 13),
            signature_valid=True,
            signer_authorized=True,
            target_matches=True
        )

        evaluation = evaluate_revocation_evidence([response], review_time)

        self.assertEqual(OVERALL_UNKNOWN, evaluation.status)
        self.assertFalse(evaluation.results[0].adopted)
        self.assertEqual(
            [
                'evidence becomes valid after the validation time',
                'revocation time is after the validation time'
            ],
            evaluation.results[0].reasons
        )
        self.assertEqual(moment(2026, 1, 10, 13), evaluation.results[0].supported_from)

    def test_past_revocation_time_does_not_extend_support_before_this_update(self):
        response = RevocationEvidence(
            EVIDENCE_TYPE_CRL,
            'past-revocation',
            'cert-1',
            STATUS_REVOKED,
            moment(2026, 1, 10, 0),
            moment(2026, 1, 11, 0),
            revocation_time=moment(2026, 1, 9, 0),
            signature_valid=True,
            signer_authorized=True,
            target_matches=True
        )

        evaluation = evaluate_revocation_evidence([response], moment(2026, 1, 10, 12))

        self.assertEqual(OVERALL_REVOKED, evaluation.status)
        self.assertEqual(moment(2026, 1, 10, 0), evaluation.results[0].supported_from)

    def test_allowed_time_difference_only_widens_accepted_boundary(self):
        review_time = moment(2026, 1, 10, 12, 0, 10)
        almost_expired = RevocationEvidence(
            EVIDENCE_TYPE_CRL,
            'almost-expired',
            'cert-1',
            STATUS_GOOD,
            moment(2026, 1, 1, 0),
            moment(2026, 1, 10, 12),
            signature_valid=True,
            signer_authorized=True,
            target_matches=True
        )

        strict = evaluate_revocation_evidence([almost_expired], review_time)
        tolerant = evaluate_revocation_evidence(
            [almost_expired],
            review_time,
            allowed_time_difference=timedelta(seconds=10)
        )

        self.assertEqual(OVERALL_UNKNOWN, strict.status)
        self.assertEqual(
            ['evidence expired before the validation time'],
            strict.results[0].reasons
        )
        self.assertEqual(OVERALL_GOOD, tolerant.status)
        self.assertTrue(tolerant.results[0].adopted)

    def test_allowed_time_difference_applies_to_future_produced_at(self):
        review_time = moment(2026, 1, 10, 11, 59, 55)
        response = RevocationEvidence(
            EVIDENCE_TYPE_OCSP,
            'five-seconds-in-the-future',
            'cert-1',
            STATUS_GOOD,
            moment(2026, 1, 10, 11, 59, 50),
            moment(2026, 1, 10, 12, 5, 0),
            produced_at=moment(2026, 1, 10, 12),
            signature_valid=True,
            signer_authorized=True,
            target_matches=True
        )

        strict = evaluate_revocation_evidence([response], review_time)
        tolerant = evaluate_revocation_evidence(
            [response],
            review_time,
            allowed_time_difference=timedelta(seconds=5)
        )

        self.assertEqual(OVERALL_UNKNOWN, strict.status)
        self.assertEqual(
            ['OCSP response was produced after the validation time'],
            strict.results[0].reasons
        )
        self.assertEqual(OVERALL_GOOD, tolerant.status)
        self.assertTrue(tolerant.results[0].adopted)

    def test_missing_times_do_not_become_indefinite_validity(self):
        review_time = moment(2026, 1, 10, 12)
        missing_next_update = RevocationEvidence(
            EVIDENCE_TYPE_OCSP,
            'missing-next-update',
            'cert-1',
            STATUS_GOOD,
            moment(2026, 1, 1, 0),
            None,
            produced_at=moment(2026, 1, 1, 0),
            signature_valid=True,
            signer_authorized=True,
            target_matches=True
        )
        missing_produced_at = RevocationEvidence(
            EVIDENCE_TYPE_OCSP,
            'missing-produced-at',
            'cert-1',
            STATUS_GOOD,
            moment(2026, 1, 1, 0),
            moment(2026, 1, 15, 0),
            signature_valid=True,
            signer_authorized=True,
            target_matches=True
        )

        evaluation = evaluate_revocation_evidence(
            [missing_next_update, missing_produced_at],
            review_time
        )

        self.assertEqual(OVERALL_UNKNOWN, evaluation.status)
        self.assertEqual(
            ['nextUpdate is missing'],
            evaluation.results[0].reasons
        )
        self.assertIsNone(evaluation.results[0].supported_until)
        self.assertEqual(
            ['producedAt is missing'],
            evaluation.results[1].reasons
        )

    def test_contradictory_adopted_evidence_is_not_resolved_by_arrival_order(self):
        review_time = moment(2026, 1, 10, 12)
        good = RevocationEvidence(
            EVIDENCE_TYPE_OCSP,
            'good',
            'cert-1',
            STATUS_GOOD,
            moment(2026, 1, 9, 0),
            moment(2026, 1, 11, 0),
            produced_at=moment(2026, 1, 9, 0),
            signature_valid=True,
            signer_authorized=True,
            target_matches=True
        )
        revoked = RevocationEvidence(
            EVIDENCE_TYPE_CRL,
            'revoked',
            'cert-1',
            STATUS_REVOKED,
            moment(2026, 1, 8, 0),
            moment(2026, 1, 12, 0),
            revocation_time=moment(2026, 1, 9, 12),
            signature_valid=True,
            signer_authorized=True,
            target_matches=True
        )

        good_first = evaluate_revocation_evidence([good, revoked], review_time)
        revoked_first = evaluate_revocation_evidence([revoked, good], review_time)

        self.assertEqual(OVERALL_CONFLICTING, good_first.status)
        self.assertEqual(OVERALL_CONFLICTING, revoked_first.status)
        self.assertEqual([result.evidence.identifier for result in good_first.adopted_results], ['good', 'revoked'])
        self.assertEqual([result.evidence.identifier for result in revoked_first.adopted_results], ['revoked', 'good'])

    def test_authorization_target_and_signature_facts_are_separate_rejections(self):
        review_time = moment(2026, 1, 10, 12)
        evidence = RevocationEvidence(
            EVIDENCE_TYPE_OCSP,
            'invalid-facts',
            'cert-1',
            STATUS_GOOD,
            moment(2026, 1, 9, 0),
            moment(2026, 1, 11, 0),
            produced_at=moment(2026, 1, 9, 0),
            signature_valid=False,
            signer_authorized=False,
            target_matches=False
        )

        evaluation = evaluate_revocation_evidence([evidence], review_time)

        self.assertEqual(OVERALL_UNKNOWN, evaluation.status)
        self.assertEqual(
            [
                'signature is invalid',
                'signer is not authorized',
                'evidence target does not match the certificate'
            ],
            evaluation.results[0].reasons
        )

    def test_unverified_facts_are_not_treated_as_invalid_or_accepted(self):
        evidence = RevocationEvidence(
            EVIDENCE_TYPE_CRL,
            'unverified',
            'cert-1',
            STATUS_GOOD,
            moment(2026, 1, 9, 0),
            moment(2026, 1, 11, 0),
            signature_valid=None,
            signer_authorized=None,
            target_matches=None
        )

        evaluation = evaluate_revocation_evidence([evidence], moment(2026, 1, 10, 12))

        self.assertEqual(OVERALL_UNKNOWN, evaluation.status)
        self.assertFalse(evaluation.results[0].adopted)
        self.assertEqual(
            [
                'signature has not been verified',
                'signer authorization has not been verified',
                'evidence target match has not been verified'
            ],
            evaluation.results[0].reasons
        )

    def test_ocsp_and_crl_adapters_use_the_same_fact_representation(self):
        ocsp_path = os.path.join(fixtures_dir, 'openssl-ocsp', 'ND3.ors')
        with open(ocsp_path, 'rb') as file_handle:
            ocsp_response = ocsp.OCSPResponse.load(base64.b64decode(file_handle.read()))

        ocsp_evidence = revocation_evidence_from_ocsp(
            ocsp_response,
            'cert-1',
            signature_valid=True,
            signer_authorized=True,
            target_matches=True,
            identifier='ocsp-fixture'
        )

        crl_path = os.path.join(fixtures_dir, 'nist_pkits', 'crls', 'onlySomeReasonsCA4compromiseCRL.crl')
        with open(crl_path, 'rb') as file_handle:
            certificate_list = crl.CertificateList.load(file_handle.read())

        crl_evidence = revocation_evidence_from_crl(
            certificate_list,
            2,
            signature_valid=True,
            signer_authorized=True,
            target_matches=True,
            identifier='crl-fixture'
        )

        self.assertIsInstance(ocsp_evidence, RevocationEvidence)
        self.assertEqual(EVIDENCE_TYPE_OCSP, ocsp_evidence.evidence_type)
        self.assertEqual(STATUS_GOOD, ocsp_evidence.status)
        self.assertEqual(moment(2012, 10, 11, 11, 36, 47), ocsp_evidence.this_update)
        self.assertEqual(moment(2012, 10, 15, 11, 36, 47), ocsp_evidence.next_update)
        self.assertEqual(moment(2012, 10, 11, 11, 36, 47), ocsp_evidence.produced_at)

        self.assertIsInstance(crl_evidence, RevocationEvidence)
        self.assertEqual(EVIDENCE_TYPE_CRL, crl_evidence.evidence_type)
        self.assertEqual(STATUS_REVOKED, crl_evidence.status)
        self.assertEqual(moment(2010, 1, 1, 8, 30), crl_evidence.revocation_time)
        self.assertIsNone(crl_evidence.produced_at)


if __name__ == '__main__':
    unittest.main()
