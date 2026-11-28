# coding: utf-8
from __future__ import unicode_literals, division, absolute_import, print_function

import base64
from datetime import datetime
import hashlib
import json
import os
import unittest

from asn1crypto import core, crl, ocsp, pem, x509
from asn1crypto.util import timezone

from certvalidator import (
    INCOMPLETE,
    REVALIDATABLE,
    RetentionPlanner,
    ValidationContext,
    plan_retention,
)
from certvalidator.errors import RetentionProofError
from certvalidator.retention import (
    MISSING_NO_EVIDENCE,
    MISSING_NOT_COVERING,
    MISSING_REVOKED,
)


tests_root = os.path.dirname(__file__)
fixtures_dir = os.path.join(tests_root, 'fixtures')


def _load_nist_cert(filename):
    with open(os.path.join(fixtures_dir, 'nist_pkits', 'certs', filename), 'rb') as f:
        return x509.Certificate.load(f.read())


def _load_nist_crl(filename):
    with open(os.path.join(fixtures_dir, 'nist_pkits', 'crls', filename), 'rb') as f:
        return crl.CertificateList.load(f.read())


def _load_openssl_cert(filename):
    with open(os.path.join(fixtures_dir, 'openssl-ocsp', filename), 'rb') as f:
        cert_bytes = f.read()
    if pem.detect(cert_bytes):
        _, _, cert_bytes = pem.unarmor(cert_bytes)
    return x509.Certificate.load(cert_bytes)


def _load_openssl_ocsp(filename):
    with open(os.path.join(fixtures_dir, 'openssl-ocsp', filename), 'rb') as f:
        return ocsp.OCSPResponse.load(base64.b64decode(f.read()))


def _with_next_update(certificate_list, value):
    copy = certificate_list.copy()
    copy['tbs_cert_list']['next_update'] = core.UTCTime(value)
    return crl.CertificateList.load(copy.dump())


class RetentionTests(unittest.TestCase):

    def _nist_chain(self):
        root = _load_nist_cert('TrustAnchorRootCertificate.crt')
        intermediate = _load_nist_cert('GoodCACert.crt')
        early_ee = _load_nist_cert('InvalidEEnotAfterDateTest6EE.crt')
        late_ee = _load_nist_cert('ValidGeneralizedTimenotAfterDateTest8EE.crt')
        root_crl = _load_nist_crl('TrustAnchorRootCRL.crl')
        ca_crl = _load_nist_crl('GoodCACRL.crl')
        return root, intermediate, early_ee, late_ee, root_crl, ca_crl

    def test_shared_materials_have_distinct_case_deadlines(self):
        root, intermediate, early_ee, late_ee, root_crl, ca_crl = self._nist_chain()
        moment = datetime(2010, 6, 1, tzinfo=timezone.utc)

        planner = RetentionPlanner(
            crls=[root_crl, ca_crl],
            moment=moment,
            revocation_mode='require'
        )
        early = planner.add_case('early', [root, intermediate, early_ee])
        late = planner.add_case('late', [root, intermediate, late_ee])
        plan = planner.plan()

        self.assertEqual(REVALIDATABLE, early.status)
        self.assertEqual(REVALIDATABLE, late.status)
        self.assertEqual(datetime(2011, 1, 1, 8, 30, tzinfo=timezone.utc), early.deadline)
        self.assertEqual(datetime(2030, 12, 31, 8, 30, tzinfo=timezone.utc), late.deadline)
        root_key = 'sha256:' + hashlib.sha256(root.dump()).hexdigest()
        self.assertIn(root_key, early.best_route.unbounded_keys)
        self.assertIsNone(early.best_route.limits[root_key])
        self.assertTrue(early.can_reverify_at(datetime(2010, 12, 1, tzinfo=timezone.utc)))
        self.assertFalse(early.can_reverify_at(datetime(2011, 2, 1, tzinfo=timezone.utc)))
        self.assertTrue(plan.can_reverify('late', datetime(2029, 12, 1, tzinfo=timezone.utc)))

        crl_keys = [key for key, material in plan.materials.items() if material.kind == 'crl']
        self.assertEqual(2, len(crl_keys))
        for key in crl_keys:
            self.assertEqual(('early', 'late'), plan.shared_materials[key])

        self.assertLess(plan.total_size, plan.naive_size)
        self.assertGreater(plan.saved_bytes, 0)

        plan.assert_provable('early')
        plan.assert_provable('late')
        self.assertEqual(
            '2011-01-01T08:30:00Z',
            plan.proof('early')['route']['deadline']
        )
        self.assertEqual(
            '2030-12-31T08:30:00Z',
            plan.proof('late')['route']['deadline']
        )

        for key in crl_keys:
            loss = plan.loss_impact(key)
            self.assertEqual(('early', 'late'), loss.unverifiable_case_ids)

        selection = plan.select(['early', 'late'])
        self.assertEqual(6, len(selection.materials))
        self.assertLess(selection.total_size, selection.naive_size)
        self.assertEqual(
            '2011-01-01T08:30:00Z',
            selection.cases['early']['route']['deadline']
        )
        self.assertEqual(
            '2030-12-31T08:30:00Z',
            selection.cases['late']['route']['deadline']
        )

        json.dumps(plan.manifest())
        json.dumps(selection.manifest())

    def test_alternative_route_degrades_instead_of_disappearing(self):
        root, intermediate, _, _, root_crl, _ = self._nist_chain()
        moment = datetime(2010, 6, 1, tzinfo=timezone.utc)
        short_crl = _with_next_update(
            root_crl,
            datetime(2028, 1, 1, tzinfo=timezone.utc)
        )

        planner = RetentionPlanner(
            crls=[root_crl, short_crl],
            moment=moment,
            revocation_mode='require'
        )
        case = planner.add_case('case', [root, intermediate])
        plan = planner.plan()

        self.assertEqual(REVALIDATABLE, case.status)
        self.assertEqual(2, len(case.routes))
        self.assertEqual(datetime(2030, 12, 31, 8, 30, tzinfo=timezone.utc), case.deadline)

        long_material = None
        short_material = None
        for key, material in plan.materials.items():
            if material.kind != 'crl':
                continue
            if material.not_after == datetime(2030, 12, 31, 8, 30, tzinfo=timezone.utc):
                long_material = material
            elif material.not_after == datetime(2028, 1, 1, tzinfo=timezone.utc):
                short_material = material

        self.assertIsNotNone(long_material)
        self.assertIsNotNone(short_material)

        long_loss = plan.loss_impact(long_material.key)
        self.assertEqual(tuple(), long_loss.unverifiable_case_ids)
        self.assertEqual(
            {'case': datetime(2028, 1, 1, tzinfo=timezone.utc)},
            long_loss.degraded
        )

        short_loss = plan.loss_impact(short_material.key)
        self.assertEqual(tuple(), short_loss.unverifiable_case_ids)
        self.assertEqual({}, short_loss.degraded)

        single_points = plan.single_points_of_failure('case')
        self.assertTrue(single_points)
        for key in single_points:
            self.assertEqual('certificate', plan.materials[key].kind)

        selection = plan.select(['case'])
        self.assertNotIn(short_material.key, selection.materials)

    def test_missing_and_revoked_evidence_are_classified(self):
        root, intermediate, early_ee, _, root_crl, ca_crl = self._nist_chain()
        revoked_ee = _load_nist_cert('InvalidRevokedEETest3EE.crt')
        moment = datetime(2010, 6, 1, tzinfo=timezone.utc)

        missing_plan = plan_retention(
            [('missing', [root, intermediate, early_ee])],
            moment=moment,
            revocation_mode='require'
        )
        missing = missing_plan.cases['missing']
        self.assertEqual(INCOMPLETE, missing.status)
        self.assertIsNone(missing.deadline)
        self.assertIn(MISSING_NO_EVIDENCE, [entry['reason'] for entry in missing.missing])
        self.assertEqual(('missing',), missing_plan.missing_cases)

        revoked_plan = plan_retention(
            [('revoked', [root, intermediate, revoked_ee])],
            crls=[root_crl, ca_crl],
            moment=moment,
            revocation_mode='require'
        )
        revoked = revoked_plan.cases['revoked']
        self.assertEqual(INCOMPLETE, revoked.status)
        self.assertIn(MISSING_REVOKED, [entry['reason'] for entry in revoked.missing])

        stale_crl = _with_next_update(
            ca_crl,
            datetime(2010, 6, 15, tzinfo=timezone.utc)
        )
        stale_plan = plan_retention(
            [('stale', [root, intermediate, early_ee])],
            crls=[root_crl, stale_crl],
            moment=datetime(2010, 7, 1, tzinfo=timezone.utc),
            revocation_mode='require'
        )
        stale = stale_plan.cases['stale']
        self.assertEqual(INCOMPLETE, stale.status)
        self.assertIn(MISSING_NOT_COVERING, [entry['reason'] for entry in stale.missing])

    def test_ocsp_evidence_and_shared_response(self):
        root = _load_openssl_cert('ND2_Issuer_Root.pem')
        intermediate = _load_openssl_cert('ND1_Issuer_ICA.pem')
        end_entity = _load_openssl_cert('ND1_Cert_EE.pem')
        end_entity_ocsp = _load_openssl_ocsp('ND1.ors')
        intermediate_ocsp = _load_openssl_ocsp('ND2.ors')
        moment = datetime(2012, 10, 12, tzinfo=timezone.utc)

        plan = plan_retention(
            [
                ('end_entity', [root, intermediate, end_entity]),
                ('intermediate', [root, intermediate]),
            ],
            ocsps=[end_entity_ocsp, intermediate_ocsp],
            moment=moment
        )

        expected = datetime(2012, 10, 14, 23, 3, 19, tzinfo=timezone.utc)
        self.assertEqual(REVALIDATABLE, plan.cases['end_entity'].status)
        self.assertEqual(REVALIDATABLE, plan.cases['intermediate'].status)
        self.assertEqual(expected, plan.cases['end_entity'].deadline)
        self.assertEqual(expected, plan.cases['intermediate'].deadline)

        ocsp_keys = [key for key, material in plan.materials.items() if material.kind == 'ocsp']
        self.assertEqual(2, len(ocsp_keys))

        shared_ocsp = None
        for key in ocsp_keys:
            if plan.shared_materials.get(key) == ('end_entity', 'intermediate'):
                shared_ocsp = key
                break
        self.assertIsNotNone(shared_ocsp)
        self.assertEqual(
            ('end_entity', 'intermediate'),
            plan.loss_impact(shared_ocsp).unverifiable_case_ids
        )
        plan.assert_provable('end_entity')
        plan.assert_provable('intermediate')

    def test_validation_context_builds_plan(self):
        root, intermediate, early_ee, _, root_crl, ca_crl = self._nist_chain()
        moment = datetime(2010, 6, 1, tzinfo=timezone.utc)
        context = ValidationContext(
            trust_roots=[root],
            moment=moment,
            crls=[root_crl, ca_crl],
            revocation_mode='require'
        )
        plan = context.retention_plan([('early', [root, intermediate, early_ee])])
        self.assertEqual(REVALIDATABLE, plan.cases['early'].status)
        self.assertEqual(datetime(2011, 1, 1, 8, 30, tzinfo=timezone.utc), plan.cases['early'].deadline)

    def test_tampered_material_breaks_the_proof(self):
        root, intermediate, early_ee, _, root_crl, ca_crl = self._nist_chain()
        moment = datetime(2010, 6, 1, tzinfo=timezone.utc)
        planner = RetentionPlanner(
            crls=[root_crl, ca_crl],
            moment=moment,
            revocation_mode='require'
        )
        case = planner.add_case('early', [root, intermediate, early_ee])
        plan = planner.plan()

        key = case.best_route.material_keys[0]
        plan.materials[key].not_after = datetime(2010, 6, 2, tzinfo=timezone.utc)
        with self.assertRaises(RetentionProofError):
            plan.assert_provable('early')
