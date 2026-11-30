# coding: utf-8
from __future__ import unicode_literals, division, absolute_import, print_function

import unittest
import sys
from datetime import datetime

from asn1crypto import core, keys, util, x509
from asn1crypto.cert_bridge import (
    CertificateExtensionBridge,
    ExtensionDisposition,
    PurposePolicy,
)

from ._unittest_compat import patch

patch()

if sys.version_info < (3,):
    byte_cls = str
else:
    byte_cls = bytes


def _public_key_info():
    return {
        'algorithm': {'algorithm': 'rsa'},
        'public_key': keys.RSAPublicKey({
            'modulus': 2 ** 255 + 19,
            'public_exponent': 65537,
        }),
    }


def _make_cert(extensions):
    """
    Builds a synthetic certificate around the given extensions and
    round-trips it through DER so the bridge is exercised against parsed,
    generic structures.
    """

    tbs = x509.TbsCertificate({
        'version': 'v3',
        'serial_number': 1,
        'signature': {'algorithm': 'sha256_rsa'},
        'issuer': x509.Name.build({'common_name': 'bridge issuer'}),
        'validity': {
            'not_before': x509.Time({'utc_time': datetime(2020, 1, 1, tzinfo=util.timezone.utc)}),
            'not_after': x509.Time({'utc_time': datetime(2030, 1, 1, tzinfo=util.timezone.utc)}),
        },
        'subject': x509.Name.build({'common_name': 'bridge subject'}),
        'subject_public_key_info': _public_key_info(),
        'extensions': extensions,
    })
    cert = x509.Certificate({
        'tbs_certificate': tbs,
        'signature_algorithm': {'algorithm': 'sha256_rsa'},
        'signature_value': b'\x01' * 32,
    })
    return x509.Certificate.load(cert.dump())


def _malformed_extension(oid, raw):
    """
    Builds an extension whose extn_value does not parse according to the
    spec for the OID. The value is set before the OID so construction does
    not apply the OID-based nested spec eagerly.
    """

    extension = x509.Extension()
    extension['extn_value'] = core.ParsableOctetString(raw)
    extension['extn_id'] = oid
    return extension


def _good_extensions():
    return [
        x509.Extension({
            'extn_id': 'key_usage',
            'critical': True,
            'extn_value': x509.KeyUsage({'digital_signature', 'key_encipherment'}),
        }),
        x509.Extension({
            'extn_id': 'extended_key_usage',
            'extn_value': x509.ExtKeyUsageSyntax(['server_auth']),
        }),
        x509.Extension({
            'extn_id': 'basic_constraints',
            'extn_value': x509.BasicConstraints({'ca': False}),
        }),
    ]


class CertBridgeTests(unittest.TestCase):

    def test_understood_permitted(self):
        cert = _make_cert(_good_extensions())
        bridge = CertificateExtensionBridge(cert)

        self.assertEqual(3, len(bridge.extensions))
        for extension in bridge.extensions:
            self.assertEqual(ExtensionDisposition.UNDERSTOOD_PERMITTED, extension.understanding)
            self.assertTrue(extension.is_understood)
            self.assertIsInstance(extension.raw, byte_cls)

        policy = PurposePolicy(
            'document signing',
            required_key_usage={'digital_signature'},
            required_extended_key_usage={'server_auth'},
            require_ca=False,
        )
        decision = bridge.authorize(policy)

        self.assertTrue(decision.permitted)
        self.assertEqual((), decision.reasons)
        for evaluation in decision.evaluations:
            self.assertEqual(ExtensionDisposition.UNDERSTOOD_PERMITTED, evaluation.disposition)

    def test_understood_forbidden_key_usage(self):
        cert = _make_cert([
            x509.Extension({
                'extn_id': 'key_usage',
                'critical': True,
                'extn_value': x509.KeyUsage({'digital_signature'}),
            }),
        ])
        bridge = CertificateExtensionBridge(cert)
        policy = PurposePolicy('encryption', required_key_usage={'key_encipherment'})
        decision = bridge.authorize(policy)

        self.assertFalse(decision.permitted)
        self.assertEqual(1, len(decision.evaluations))
        evaluation = decision.evaluations[0]
        self.assertEqual(ExtensionDisposition.UNDERSTOOD_FORBIDDEN, evaluation.disposition)
        self.assertIn('key_encipherment', evaluation.reason)
        # The extension itself was fully understood - only the purpose is forbidden
        self.assertTrue(evaluation.extension.is_understood)

    def test_understood_forbidden_extension_type(self):
        cert = _make_cert([
            x509.Extension({
                'extn_id': 'subject_alt_name',
                'extn_value': x509.GeneralNames([
                    x509.GeneralName('dns_name', 'example.com'),
                ]),
            }),
        ])
        bridge = CertificateExtensionBridge(cert)
        policy = PurposePolicy('issuance', forbidden_extensions={'subject_alt_name'})
        decision = bridge.authorize(policy)

        self.assertFalse(decision.permitted)
        self.assertEqual(
            ExtensionDisposition.UNDERSTOOD_FORBIDDEN,
            decision.evaluations[0].disposition,
        )

    def test_preserved_unknown(self):
        cert = _make_cert([
            x509.Extension({
                'extn_id': '1.2.3.4.5.6.7',
                'critical': True,
                'extn_value': b'\x05\x00',
            }),
        ])
        bridge = CertificateExtensionBridge(cert)
        extension = bridge.extensions[0]

        self.assertEqual(ExtensionDisposition.PRESERVED_UNKNOWN, extension.understanding)
        self.assertFalse(extension.is_understood)
        self.assertIsNone(extension.parsed)
        self.assertIsNone(extension.native)
        # The raw value is preserved for generic handling
        self.assertEqual(b'\x05\x00', extension.raw)
        self.assertEqual('1.2.3.4.5.6.7', extension.oid)

        # A critical unrecognized extension must never silently permit
        decision = bridge.authorize(PurposePolicy('anything', tolerate_unrecognized=True))
        self.assertFalse(decision.permitted)
        self.assertEqual(
            ExtensionDisposition.PRESERVED_UNKNOWN,
            decision.evaluations[0].disposition,
        )

    def test_preserved_unknown_noncritical_is_explicit(self):
        cert = _make_cert([
            x509.Extension({
                'extn_id': '1.2.3.4.5.6.7',
                'extn_value': b'\x05\x00',
            }),
        ])
        bridge = CertificateExtensionBridge(cert)

        # No silent fallback to a default permission
        decision = bridge.authorize(PurposePolicy('anything'))
        self.assertFalse(decision.permitted)

        # Only an explicit policy choice tolerates the unrecognized extension
        decision = bridge.authorize(PurposePolicy('anything', tolerate_unrecognized=True))
        self.assertTrue(decision.permitted)
        self.assertEqual(
            ExtensionDisposition.PRESERVED_UNKNOWN,
            decision.evaluations[0].disposition,
        )

    def test_parse_incomplete(self):
        # A key_usage bit string missing its contents byte
        cert = _make_cert([
            _malformed_extension('key_usage', b'\x03\x02\x01'),
        ])
        bridge = CertificateExtensionBridge(cert)
        extension = bridge.extensions[0]

        self.assertEqual(ExtensionDisposition.PARSE_INCOMPLETE, extension.understanding)
        self.assertFalse(extension.is_understood)
        self.assertIsNone(extension.parsed)
        self.assertIsNotNone(extension.error)
        # The raw bytes are still preserved for generic handling
        self.assertEqual(b'\x03\x02\x01', extension.raw)

        decision = bridge.authorize(PurposePolicy('anything'))
        self.assertFalse(decision.permitted)
        self.assertEqual(
            ExtensionDisposition.PARSE_INCOMPLETE,
            decision.evaluations[0].disposition,
        )

    def test_parse_incomplete_blocks_required_extension(self):
        cert = _make_cert([
            _malformed_extension('key_usage', b'\x03\x02\x01'),
        ])
        bridge = CertificateExtensionBridge(cert)

        # Even explicit tolerance of incomplete values can not satisfy a
        # requirement that depends on the broken extension
        policy = PurposePolicy(
            'signing',
            required_key_usage={'digital_signature'},
            tolerate_incomplete=True,
        )
        decision = bridge.authorize(policy)
        self.assertFalse(decision.permitted)
        self.assertTrue(any('key_usage' in reason for reason in decision.reasons))

    def test_missing_required_extension_is_explicit(self):
        cert = _make_cert([
            x509.Extension({
                'extn_id': 'basic_constraints',
                'extn_value': x509.BasicConstraints({'ca': False}),
            }),
        ])
        bridge = CertificateExtensionBridge(cert)
        policy = PurposePolicy('signing', required_key_usage={'digital_signature'})
        decision = bridge.authorize(policy)

        self.assertFalse(decision.permitted)
        self.assertTrue(any('absent' in reason for reason in decision.reasons))

    def test_require_ca(self):
        cert = _make_cert([
            x509.Extension({
                'extn_id': 'basic_constraints',
                'extn_value': x509.BasicConstraints({'ca': False}),
            }),
        ])
        bridge = CertificateExtensionBridge(cert)

        decision = bridge.authorize(PurposePolicy('sub-ca issuance', require_ca=True))
        self.assertFalse(decision.permitted)
        self.assertEqual(
            ExtensionDisposition.UNDERSTOOD_FORBIDDEN,
            decision.evaluations[0].disposition,
        )

        decision = bridge.authorize(PurposePolicy('end entity', require_ca=False))
        self.assertTrue(decision.permitted)

    def test_extended_key_usage_by_oid(self):
        cert = _make_cert(_good_extensions())
        bridge = CertificateExtensionBridge(cert)
        policy = PurposePolicy(
            'tls',
            required_extended_key_usage={'1.3.6.1.5.5.7.3.1'},
        )
        self.assertTrue(bridge.authorize(policy).permitted)

    def test_generic_structure_preserved(self):
        original_extensions = _good_extensions() + [
            x509.Extension({
                'extn_id': '1.2.3.4.5.6.7',
                'extn_value': b'\x05\x00',
            }),
        ]
        cert = _make_cert(original_extensions)
        bridge = CertificateExtensionBridge(cert)

        # The bridged extensions are the original generic ASN.1 objects
        for index, extension in enumerate(bridge.extensions):
            self.assertIsInstance(extension.extension, x509.Extension)
            self.assertEqual(
                cert['tbs_certificate']['extensions'][index].dump(),
                extension.extension.dump(),
            )

        # The certificate as a whole remains a usable generic structure
        reloaded = x509.Certificate.load(cert.dump())
        self.assertEqual(cert.dump(), reloaded.dump())
        self.assertEqual(
            '1.2.3.4.5.6.7',
            reloaded['tbs_certificate']['extensions'][3]['extn_id'].native,
        )

    def test_accepts_tbs_and_extensions(self):
        cert = _make_cert(_good_extensions())
        from_tbs = CertificateExtensionBridge(cert['tbs_certificate'])
        from_exts = CertificateExtensionBridge(cert['tbs_certificate']['extensions'])
        self.assertEqual(3, len(from_tbs.extensions))
        self.assertEqual(3, len(from_exts.extensions))

    def test_invalid_source_type(self):
        with self.assertRaises(TypeError):
            CertificateExtensionBridge(object())
