from __future__ import print_function

import hashlib

from pyasn1.codec.ber import decoder
from pyasn1.codec.der import encoder
from pyasn1_modules import rfc2459

from .jks import PrivateKeyEntry, TrustedCertEntry
from .util import (
    BadKeystoreFormatException,
    UnsupportedKeystoreEntryTypeException,
    py23basestring,
)


class DeleteImpact(object):
    """Result of a read-only JKS alias deletion impact analysis."""

    def __init__(self, requested_aliases, remaining_aliases, violations,
                 alias_public_keys, trust_edges, purpose_impacts):
        self.requested_aliases = list(requested_aliases)
        self.remaining_aliases = list(remaining_aliases)
        self.violations = list(violations)
        self.alias_public_keys = dict(alias_public_keys)
        self.trust_edges = list(trust_edges)
        self.purpose_impacts = dict(purpose_impacts)

    @property
    def authorized(self):
        return not self.violations

    def __nonzero__(self):
        return self.authorized

    __bool__ = __nonzero__

    def __repr__(self):
        return "DeleteImpact(authorized=%r, violations=%r)" % (
            self.authorized, self.violations)


def preview_delete_aliases(keystore, aliases, purposes, trust_relations):
    """
    Evaluate the impact of deleting aliases without modifying the keystore.

    :param keystore: A loaded :class:`~jks.jks.KeyStore`.
    :param aliases: Iterable of aliases that the caller wants to delete.
    :param purposes: Mapping of purpose name to a mapping containing
      ``aliases`` and ``independent_backups``. ``aliases`` contains the
      aliases allowed to satisfy that purpose and ``independent_backups``
      is the minimum number of distinct public keys that must remain.
    :param trust_relations: Iterable of offline trust edges. Each edge is a
      mapping containing ``subject`` and ``issuer`` public key fingerprints,
      or a two-element tuple in the same order.
    """
    requested = _dedupe_aliases(aliases)
    unknown = [alias for alias in requested if alias not in keystore.entries]
    if unknown:
        raise KeyError("Aliases not found in keystore: %s" % ", ".join(unknown))

    alias_public_keys = _collect_public_keys(keystore)
    edges = _normalized_trust_relations(trust_relations)
    normalized_purposes = _normalized_purposes(purposes, keystore)
    requested_set = set(requested)
    remaining_aliases = sorted([alias for alias in keystore.entries
                                if alias not in requested_set])
    remaining_public_keys = set([alias_public_keys[alias]
                                 for alias in remaining_aliases])

    violations = []
    purpose_impacts = dict()
    for purpose_name in sorted(normalized_purposes):
        purpose = normalized_purposes[purpose_name]
        remaining_purpose_aliases = [alias for alias in purpose["aliases"]
                                     if alias in remaining_aliases]
        remaining_purpose_keys = set([alias_public_keys[alias]
                                      for alias in remaining_purpose_aliases])
        required = purpose["independent_backups"]
        purpose_impacts[purpose_name] = dict([
            ("required", required),
            ("remaining", len(remaining_purpose_keys)),
            ("remaining_aliases", remaining_purpose_aliases),
            ("remaining_public_keys", sorted(remaining_purpose_keys)),
        ])
        if len(remaining_purpose_keys) < required:
            violations.append(dict([
                ("type", "insufficient_independent_backups"),
                ("purpose", purpose_name),
                ("required", required),
                ("remaining", len(remaining_purpose_keys)),
                ("remaining_aliases", remaining_purpose_aliases),
                ("remaining_public_keys", sorted(remaining_purpose_keys)),
                ("deleted_aliases", [alias for alias in requested
                                     if alias in purpose["aliases"]]),
            ]))

    for edge in edges:
        subject = edge["subject"]
        issuer = edge["issuer"]
        if (subject not in remaining_public_keys or
                issuer not in remaining_public_keys):
            violations.append(dict([
                ("type", "broken_trust_relation"),
                ("subject", subject),
                ("issuer", issuer),
                ("missing_public_keys", sorted(
                    key for key in (subject, issuer)
                    if key not in remaining_public_keys)),
                ("deleted_aliases", sorted(
                    alias for alias in requested
                    if alias_public_keys[alias] in (subject, issuer))),
            ]))

    return DeleteImpact(requested, remaining_aliases, violations,
                        alias_public_keys, edges, purpose_impacts)


def public_key_fingerprint(certificate_der):
    """Return a stable fingerprint for the public key in an X.509 certificate."""
    try:
        certificate, _ = decoder.decode(certificate_der,
                                        asn1Spec=rfc2459.Certificate())
        spki = certificate["tbsCertificate"]["subjectPublicKeyInfo"]
        spki_der = encoder.encode(spki)
    except Exception as exc:
        message = "Failed to read X.509 certificate: %s" % exc
        raise BadKeystoreFormatException(message)
    return hashlib.sha256(spki_der).hexdigest()


def _collect_public_keys(keystore):
    result = dict()
    for alias, entry in keystore.entries.items():
        certificates = _entry_certificates(entry)
        if not certificates:
            raise BadKeystoreFormatException(
                "Entry '%s' contains no certificate for deletion analysis" % alias)
        result[alias] = public_key_fingerprint(certificates[0])
    return result


def _entry_certificates(entry):
    if isinstance(entry, TrustedCertEntry):
        return [entry.cert]
    if isinstance(entry, PrivateKeyEntry):
        return [cert for cert_type, cert in entry.cert_chain]
    raise UnsupportedKeystoreEntryTypeException(
        "Deletion analysis supports trusted certificate and private key entries")


def _dedupe_aliases(aliases):
    result = list()
    seen = set()
    for alias in aliases:
        _require_alias(alias)
        if alias not in seen:
            result.append(alias)
            seen.add(alias)
    return result


def _normalized_purposes(purposes, keystore):
    result = dict()
    for purpose_name, spec in purposes.items():
        if not isinstance(purpose_name, py23basestring):
            raise ValueError("Purpose names must be strings")
        if isinstance(spec, dict):
            purpose_aliases = spec.get("aliases", [])
            required = spec.get("independent_backups")
        else:
            purpose_aliases, required = spec
        if required is None or int(required) < 0:
            message = "Purpose '%s' requires a non-negative backup count" % purpose_name
            raise ValueError(message)
        aliases = _dedupe_aliases(purpose_aliases)
        missing = [alias for alias in aliases if alias not in keystore.entries]
        if missing:
            raise KeyError("Purpose '%s' references unknown aliases: %s" %
                           (purpose_name, ", ".join(missing)))
        result[purpose_name] = dict([
            ("aliases", aliases),
            ("independent_backups", int(required)),
        ])
    return result


def _normalized_trust_relations(trust_relations):
    result = list()
    seen = set()
    for edge in trust_relations:
        if isinstance(edge, dict):
            subject = edge["subject"]
            issuer = edge["issuer"]
        else:
            subject, issuer = edge
        _require_public_key(subject)
        _require_public_key(issuer)
        normalized = (subject, issuer)
        if normalized not in seen:
            result.append(dict(subject=subject, issuer=issuer))
            seen.add(normalized)
    return result


def _require_alias(value):
    if not isinstance(value, py23basestring) or not value:
        raise ValueError("Aliases must be non-empty strings")


def _require_public_key(value):
    if not isinstance(value, py23basestring) or not value:
        raise ValueError("Public key fingerprints must be non-empty strings")
