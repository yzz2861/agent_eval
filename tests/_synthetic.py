# coding: utf-8
"""
Offline X.509 certificate chain construction for review tests.

No network, CA store or external certificate fixtures are involved.  The
helper only uses the project's existing asn1crypto/oscrypto dependencies.
"""
from __future__ import unicode_literals, division, absolute_import, print_function

from datetime import datetime
import binascii
import os

from asn1crypto import keys, x509
from asn1crypto.util import timezone
from oscrypto import asymmetric


NOT_BEFORE = datetime(2025, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
NOT_AFTER = datetime(2030, 1, 1, 0, 0, 0, tzinfo=timezone.utc)


def build_name(common_name):
    return x509.Name.build({
        'organization_name': 'Synthetic Review CA',
        'common_name': common_name,
    })


def new_key_pair():
    public_key, private_key = asymmetric.generate_pair('rsa', bit_size=2048)
    public_key_info = keys.PublicKeyInfo.load(
        asymmetric.dump_public_key(public_key, 'der')
    )
    return public_key_info, private_key


def _serial_number():
    return int(binascii.hexlify(os.urandom(8)), 16) & 0x7fffffffffffffff


def build_certificate(subject_name, issuer_name, subject_public_key,
                      issuer_private_key, ca, path_length=None,
                      subject_alt_names=None, name_constraints=None,
                      extended_key_usage=None):
    """
    Builds one DER-loadable certificate signed by issuer_private_key.
    """

    extensions = [
        x509.Extension({
            'extn_id': 'basic_constraints',
            'critical': True,
            'extn_value': x509.BasicConstraints({
                'ca': ca,
                'path_len_constraint': path_length,
            }),
        }),
    ]

    if ca:
        key_usage = set(['digital_signature', 'key_cert_sign', 'crl_sign'])
    else:
        key_usage = set(['digital_signature', 'key_encipherment'])

    extensions.append(x509.Extension({
        'extn_id': 'key_usage',
        'critical': True,
        'extn_value': x509.KeyUsage(key_usage),
    }))

    if extended_key_usage is not None:
        extensions.append(x509.Extension({
            'extn_id': 'extended_key_usage',
            'critical': False,
            'extn_value': x509.ExtKeyUsageSyntax(extended_key_usage),
        }))

    if subject_alt_names is not None:
        extensions.append(x509.Extension({
            'extn_id': 'subject_alt_name',
            'critical': False,
            'extn_value': x509.GeneralNames(subject_alt_names),
        }))

    if name_constraints is not None:
        extensions.append(x509.Extension({
            'extn_id': 'name_constraints',
            'critical': True,
            'extn_value': name_constraints,
        }))

    tbs_certificate = x509.TbsCertificate({
        'version': 'v3',
        'serial_number': _serial_number(),
        'signature': {'algorithm': 'sha256_rsa'},
        'issuer': issuer_name,
        'validity': {
            'not_before': x509.Time({'utc_time': NOT_BEFORE}),
            'not_after': x509.Time({'utc_time': NOT_AFTER}),
        },
        'subject': subject_name,
        'subject_public_key_info': subject_public_key,
        'extensions': extensions,
    })

    signature = asymmetric.rsa_pkcs1v15_sign(
        issuer_private_key,
        tbs_certificate.dump(),
        'sha256'
    )

    return x509.Certificate({
        'tbs_certificate': tbs_certificate,
        'signature_algorithm': {'algorithm': 'sha256_rsa'},
        'signature_value': signature,
    })


def dns_constraints(permitted=None, excluded=None):
    """
    Builds a NameConstraints extension with DNS subtrees.
    """

    value = {}
    if permitted is not None:
        value['permitted_subtrees'] = [
            x509.GeneralSubtree({
                'base': x509.GeneralName({'dns_name': item})
            })
            for item in permitted
        ]
    if excluded is not None:
        value['excluded_subtrees'] = [
            x509.GeneralSubtree({
                'base': x509.GeneralName({'dns_name': item})
            })
            for item in excluded
        ]
    return x509.NameConstraints(value)


def make_chain(intermediate_constraints=None, root_constraints=None,
               intermediate_eku=None, end_entity_eku=None,
               end_entity_names=None):
    """
    Creates a three-certificate root -> intermediate -> end-entity chain.
    """

    root_key = new_key_pair()
    intermediate_key = new_key_pair()
    end_entity_key = new_key_pair()

    root_name = build_name('Synthetic Root')
    intermediate_name = build_name('Synthetic Issuing CA')
    end_entity_name = build_name('Synthetic Caller')

    root = build_certificate(
        root_name,
        root_name,
        root_key[0],
        root_key[1],
        True,
        1,
        name_constraints=root_constraints
    )
    intermediate = build_certificate(
        intermediate_name,
        root_name,
        intermediate_key[0],
        root_key[1],
        True,
        0,
        name_constraints=intermediate_constraints,
        extended_key_usage=intermediate_eku
    )
    end_entity = build_certificate(
        end_entity_name,
        intermediate_name,
        end_entity_key[0],
        intermediate_key[1],
        False,
        None,
        subject_alt_names=end_entity_names,
        extended_key_usage=end_entity_eku
    )

    return root, intermediate, end_entity


def dns_name(value):
    return x509.GeneralName({'dns_name': value})
