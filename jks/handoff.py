# vim: set et ai ts=4 sts=4 sw=4:
"""Public-only handoff reconciliation for certificate rotation.

This module deliberately avoids private key material.  It projects a
keystore down to the public facts that a receiver can independently check:

* the ordered public alias set,
* the certificate chain order under every alias, and
* a raw SHA-256 fingerprint of the source keystore file.

Those facts are bound to a target format and an ordered approval sequence in
a :class:`HandoffPlan`.  A receiver-side projection can then be compared with
the plan.  Any alias/order conflict voids the whole plan, not just the
offending entry.  Receipts are additionally tied to the exact source snapshot
that was presented at handoff time, so a source mutation after approval makes
the old receipt stale and requires a fresh receipt.

All audit records produced here are public material: aliases, certificate
SHA-256 fingerprints, approval identifiers and opaque digests.  Certificate
bytes and private key bytes are never written to the ledger.
"""

from __future__ import print_function

import hashlib
import json
import os
import uuid

from .util import (
    DuplicateAliasException,
    KeystoreException,
    UnsupportedKeystoreTypeException,
    py23basestring,
)
from .jks import (
    KeyStore,
    PrivateKeyEntry,
    TrustedCertEntry,
    MAGIC_NUMBER_JKS,
    MAGIC_NUMBER_JCEKS,
)


__all__ = [
    "PLAN_DRAFT",
    "PLAN_APPROVED",
    "PLAN_ISSUED",
    "PLAN_VOID",
    "RECEIPT_ACTIVE",
    "RECEIPT_STALE",
    "HandoffException",
    "AliasDisputeException",
    "ApprovalSequenceException",
    "ApprovalReplayException",
    "PlanVoidedException",
    "PlanNotApprovedException",
    "SourceChangedException",
    "SourceAliasDisputeException",
    "TargetFormatMismatchException",
    "CertificateOrderMismatchException",
    "ReceiptVerificationException",
    "LedgerIntegrityException",
    "PublicAlias",
    "PublicProjection",
    "Approval",
    "HandoffReceipt",
    "HandoffPlan",
    "HandoffVerification",
    "HandoffLedger",
    "HandoffAudit",
    "audit_public_records",
    "audit_handoff_records",
    "audit_receipts",
    "build_handoff_plan",
    "create_handoff_plan",
    "build_plan",
    "verify_handoff",
    "load_public_projection",
    "public_projection",
]


PLAN_DRAFT = "draft"
PLAN_APPROVED = "approved"
PLAN_ISSUED = "issued"
PLAN_VOID = "void"

RECEIPT_ACTIVE = "active"
RECEIPT_STALE = "stale"

_LEDGER_KIND = "pyjks-handoff-ledger-v1"
_PROJECTION_KIND = "pyjks-public-projection-v1"
_SUBJECT_KIND = "pyjks-handoff-subject-v1"
_PLAN_KIND = "pyjks-handoff-plan-v1"
_RECEIPT_KIND = "pyjks-handoff-receipt-v1"


# --------------------------------------------------------------------------
# Exceptions

class HandoffException(KeystoreException):
    """Superclass for public handoff reconciliation errors."""
    pass


class AliasDisputeException(HandoffException):
    """The approved public alias set/order is not what the receiver has.

    A plan is voided as a whole when this is raised.  When available, the
    affected plan is attached as ``plan`` and the conflicting aliases as
    ``disputed_aliases``.
    """
    def __init__(self, message, plan=None, disputed_aliases=None, details=None):
        HandoffException.__init__(self, message)
        self.plan = plan
        self.disputed_aliases = tuple(disputed_aliases or ())
        self.details = details or {}


class ApprovalSequenceException(HandoffException):
    """An approval is duplicated, out of order, or otherwise unusable."""
    pass


class ApprovalReplayException(HandoffException):
    """An approval already bound to another plan was offered again."""
    pass


class PlanVoidedException(HandoffException):
    """The plan has been voided and can no longer approve or issue receipts."""
    pass


class PlanNotApprovedException(HandoffException):
    """A receipt was requested before the required approvals were collected."""
    pass


class SourceChangedException(HandoffException):
    """The source keystore changed after approval/receipt issuance."""
    pass


class SourceAliasDisputeException(AliasDisputeException, SourceChangedException):
    """A source mutation changed the approved public alias/certificate object.

    This is both an alias dispute (the whole plan is void) and a source change
    (the old receipt can no longer describe the presented source).
    """
    pass


class TargetFormatMismatchException(HandoffException):
    """The receiver material is in a format other than the approved one."""
    pass


class CertificateOrderMismatchException(AliasDisputeException):
    """The approved certificate order does not match the receiver material."""
    pass


class ReceiptVerificationException(HandoffException):
    """A receipt is malformed, was altered, or does not belong to the plan."""
    pass


class LedgerIntegrityException(HandoffException):
    """The public ledger hash chain or a record is invalid."""
    pass


# --------------------------------------------------------------------------
# Canonicalisation helpers

def _as_bytes(value):
    if isinstance(value, bytearray):
        return bytes(value)
    if isinstance(value, bytes):
        return value
    raise TypeError("expected bytes, got %s" % type(value).__name__)


def _sha256_bytes(value):
    return hashlib.sha256(_as_bytes(value)).hexdigest()


def _canonical_json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False)


def _digest(value):
    text = _canonical_json(value)
    if isinstance(text, bytes):
        return hashlib.sha256(text).hexdigest()
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _require_text(value, label, allow_empty=False):
    if not isinstance(value, py23basestring):
        raise TypeError("%s must be a string" % label)
    if not allow_empty and not value:
        raise ValueError("%s must not be empty" % label)
    return value


def _casefold(value):
    # Python 2 has no str.casefold().  lower() is sufficient for the JKS
    # alias-collision check and keeps this module importable on old pyjks
    # supported interpreters.
    try:
        return value.casefold()
    except AttributeError:
        return value.lower()


def _unique(values):
    result = []
    for value in values:
        if value not in result:
            result.append(value)
    return result


_FORMAT_ALIASES = {
    "jks": "jks",
    "jceks": "jceks",
    "bks": "bks",
    "uber": "uber",
    "pem": "pem",
    "pkcs12": "pkcs12",
    "pkcs#12": "pkcs12",
    "p12": "pkcs12",
    "der": "der",
    "crt": "der",
}


def _normalise_format(target_format):
    _require_text(target_format, "target_format")
    key = target_format.strip().lower()
    return _FORMAT_ALIASES.get(key, key)


def _public_text(value):
    """Recursively ensure a value is JSON-safe and contains no byte blobs."""
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, py23basestring):
        return value
    if isinstance(value, (list, tuple)):
        return [_public_text(item) for item in value]
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            result[_public_text(key)] = _public_text(item)
        return result
    raise TypeError("public material must be JSON-safe, got %s" % type(value).__name__)


# --------------------------------------------------------------------------
# Public projection

class PublicAlias(object):
    """A single alias and its certificate chain, represented publicly.

    Certificate bodies are retained in memory so callers can compare or hash
    them, but only names, lengths and SHA-256 fingerprints enter public
    serialisations.
    """

    def __init__(self, alias, certificates=(), entry_type="certificate",
                 fingerprints=None, certificate_lengths=None):
        self.alias = _require_text(alias, "alias")
        self.entry_type = _require_text(entry_type or "certificate", "entry_type")
        if isinstance(certificates, (bytes, bytearray)):
            certificates = (certificates,)
        self.certificates = tuple(_as_bytes(cert) for cert in certificates)
        if fingerprints is None:
            self._fingerprints = None
        else:
            if isinstance(fingerprints, py23basestring):
                fingerprints = (fingerprints,)
            self._fingerprints = tuple(_require_text(item, "certificate fingerprint").lower()
                                       for item in fingerprints)
        self._certificate_lengths = (tuple(certificate_lengths)
                                     if certificate_lengths is not None else None)

    @property
    def certificate_fingerprints(self):
        if self._fingerprints is not None:
            return self._fingerprints
        return tuple(_sha256_bytes(cert) for cert in self.certificates)

    @property
    def certificate_order(self):
        return tuple((self.alias, index, fingerprint)
                     for index, fingerprint in enumerate(self.certificate_fingerprints))

    def to_public_dict(self):
        lengths = self._certificate_lengths
        if lengths is None:
            lengths = tuple(len(cert) for cert in self.certificates)
        return {
            "alias": self.alias,
            "entry_type": self.entry_type,
            "certificates": [
                {"sha256": fingerprint,
                 "length": lengths[index] if index < len(lengths) else None}
                for index, fingerprint in enumerate(self.certificate_fingerprints)
            ],
        }

    @classmethod
    def from_public_dict(cls, value, certificates=()):
        value = dict(value)
        if certificates:
            return cls(value.get("alias"), certificates=certificates,
                       entry_type=value.get("entry_type", "certificate"))
        certificate_records = value.get("certificates") or []
        if isinstance(certificate_records, (bytes, bytearray)):
            certificate_records = [certificate_records]
        certificate_blobs = [item for item in certificate_records
                             if isinstance(item, (bytes, bytearray))]
        if certificate_blobs:
            return cls(value.get("alias"), certificates=certificate_blobs,
                       entry_type=value.get("entry_type", "certificate"))
        valid_records = [item for item in certificate_records
                         if isinstance(item, dict) and item.get("sha256")]
        fingerprints = [item.get("sha256") for item in valid_records]
        lengths = [item.get("length") for item in valid_records]
        return cls(value.get("alias"), entry_type=value.get("entry_type", "certificate"),
                   fingerprints=fingerprints or None,
                   certificate_lengths=lengths)

    @classmethod
    def from_keystore_entry(cls, alias, entry):
        """Build a public alias without touching private key attributes.

        Only ``cert`` and ``cert_chain`` are read.  In particular, this
        never accesses ``pkey``, ``pkey_pkcs8`` or calls ``decrypt``.
        """
        if isinstance(entry, TrustedCertEntry):
            return cls(alias, (entry.cert,), "trusted_cert")

        chain = entry.__dict__.get("cert_chain")
        if chain is not None and (len(chain) > 0 or isinstance(entry, PrivateKeyEntry)):
            certificates = []
            for item in chain:
                if isinstance(item, tuple):
                    certificates.append(item[1])
                elif isinstance(item, (bytes, bytearray)):
                    certificates.append(item)
                elif isinstance(item, TrustedCertEntry):
                    certificates.append(item.cert)
                else:
                    certificates.append(item.cert)
            certificates = tuple(certificates)
            if isinstance(entry, PrivateKeyEntry):
                entry_type = "private_key"
            else:
                entry_type = "key"
            return cls(alias, certificates, entry_type)

        # Reaching here means the entry has no public certificate material
        # (for example a secret-key entry).
        return None

    def __eq__(self, other):
        return (isinstance(other, PublicAlias) and
                self.alias == other.alias and
                self.entry_type == other.entry_type and
                self.certificate_fingerprints == other.certificate_fingerprints)

    def __ne__(self, other):
        return not self == other

    def __repr__(self):
        return "PublicAlias(%r, %d certificate(s), entry_type=%r)" % (
            self.alias, len(self.certificates), self.entry_type)


class PublicProjection(object):
    """The public part of a keystore: certificate aliases and chain order.

    A projection never contains private key bytes.  Use :meth:`from_bytes` or
    :meth:`from_file` for a raw source snapshot; those also record a SHA-256
    digest of the complete source file so later mutations are detectable.
    :meth:`from_keystore` accepts an already-loaded keystore and records a
    digest of the public projection only.
    """

    def __init__(self, aliases, store_type=None, source_digest=None,
                 source_size=None, other_aliases=(), source_digest_kind="public"):
        alias_map = {}
        alias_order = []
        if isinstance(aliases, PublicAlias):
            aliases = [aliases]
        if isinstance(aliases, dict):
            aliases = list(aliases.values())
        elif isinstance(aliases, (set, frozenset)):
            aliases = sorted(aliases, key=lambda item: getattr(item, "alias", item))
        for item in aliases:
            if isinstance(item, dict):
                item = PublicAlias.from_public_dict(item)
            if not isinstance(item, PublicAlias):
                raise TypeError("aliases must contain PublicAlias objects")
            alias_map[item.alias] = item
            alias_order.append(item.alias)

        self.aliases = alias_map
        self.alias_order = tuple(alias_order)
        self.store_type = store_type.lower() if isinstance(store_type, py23basestring) else store_type
        if isinstance(other_aliases, py23basestring):
            other_aliases = (other_aliases,)
        self.other_aliases = tuple(other_aliases or ())
        self.source_size = source_size
        self.source_digest_kind = source_digest_kind
        self.source_digest = source_digest or self.public_view_digest()

    @classmethod
    def from_aliases(cls, aliases, store_type=None, source_digest=None,
                     source_size=None, other_aliases=(), source_digest_kind="public"):
        return cls(aliases, store_type=store_type, source_digest=source_digest,
                   source_size=source_size, other_aliases=other_aliases,
                   source_digest_kind=source_digest_kind)

    @classmethod
    def from_public_dict(cls, value):
        value = dict(value)
        aliases = []
        alias_items = value.get("aliases", []) or []
        if isinstance(alias_items, dict):
            alias_items = [dict(item, alias=alias) for alias, item in alias_items.items()]
        for item in alias_items:
            if isinstance(item, PublicAlias):
                aliases.append(item)
            else:
                aliases.append(PublicAlias.from_public_dict(item))
        return cls(aliases, store_type=value.get("store_type"),
                   source_digest=value.get("source_digest"),
                   source_size=value.get("source_size"),
                   other_aliases=value.get("other_aliases") or (),
                   source_digest_kind=value.get("source_digest_kind", "public"))

    @classmethod
    def from_keystore(cls, keystore, source_digest=None, source_size=None):
        aliases = []
        other_aliases = []
        for alias, entry in keystore.entries.items():
            public_alias = PublicAlias.from_keystore_entry(alias, entry)
            if public_alias is None:
                other_aliases.append(alias)
            else:
                aliases.append(public_alias)
        return cls(aliases, store_type=getattr(keystore, "store_type", None),
                   source_digest=source_digest, source_size=source_size,
                   other_aliases=other_aliases,
                   source_digest_kind="public" if source_digest is None else "raw")

    @classmethod
    def coerce(cls, source, store_password=None, try_decrypt_keys=False):
        """Coerce bytes, a path, a loaded keystore or a projection."""
        if hasattr(source, "__fspath__"):
            source = os.fspath(source)
        if isinstance(source, PublicProjection):
            return source
        if isinstance(source, dict) and "aliases" in source:
            return cls.from_public_dict(source)
        if isinstance(source, (bytes, bytearray)):
            return cls.from_bytes(source, store_password=store_password,
                                  try_decrypt_keys=try_decrypt_keys)
        if isinstance(source, py23basestring) and os.path.exists(source):
            return cls.from_file(source, store_password=store_password,
                                 try_decrypt_keys=try_decrypt_keys)
        if hasattr(source, "entries"):
            return cls.from_keystore(source)
        raise TypeError("cannot create a public projection from %s" % type(source).__name__)

    @classmethod
    def from_bytes(cls, data, store_password=None, try_decrypt_keys=False):
        raw = _as_bytes(data)
        magic = raw[:4]
        if magic in (MAGIC_NUMBER_JKS, MAGIC_NUMBER_JCEKS):
            try:
                keystore = KeyStore.loads(raw, None, try_decrypt_keys=False)
            except DuplicateAliasException as exc:
                raise AliasDisputeException(
                    "source keystore contains duplicate aliases: %s" % exc,
                    details={"reason": "duplicate-alias"})
        else:
            # BKS/UBER integrity checks need a password.  Even with one, do
            # not ask pyjks to decrypt any sealed entries.
            if store_password is None:
                raise UnsupportedKeystoreTypeException(
                    "BKS/UBER public projections require the store password; "
                    "private key entries will still not be decrypted")
            try:
                from .bks import BksKeyStore, UberKeyStore
            except ImportError:
                raise UnsupportedKeystoreTypeException(
                    "BouncyCastle keystore support is not available")
            try:
                keystore = BksKeyStore.loads(raw, store_password,
                                             try_decrypt_keys=False)
            except DuplicateAliasException as exc:
                raise AliasDisputeException(
                    "source keystore contains duplicate aliases: %s" % exc,
                    details={"reason": "duplicate-alias"})
            except Exception:
                try:
                    keystore = UberKeyStore.loads(raw, store_password,
                                                  try_decrypt_keys=False)
                except DuplicateAliasException as exc:
                    raise AliasDisputeException(
                        "source keystore contains duplicate aliases: %s" % exc,
                        details={"reason": "duplicate-alias"})

        return cls.from_keystore(keystore, source_digest=_sha256_bytes(raw),
                                 source_size=len(raw))

    @classmethod
    def from_file(cls, filename, store_password=None, try_decrypt_keys=False):
        with open(filename, "rb") as handle:
            return cls.from_bytes(handle.read(), store_password=store_password,
                                  try_decrypt_keys=try_decrypt_keys)

    def ordered(self, alias_order=None):
        order = tuple(self.alias_order if alias_order is None else alias_order)
        return tuple(self.aliases[alias] for alias in order)

    def reordered(self, alias_order, store_type=None):
        """Return a projection with the same public facts in a chosen order."""
        return PublicProjection(
            [self.aliases[alias] for alias in alias_order],
            store_type=self.store_type if store_type is None else store_type,
            source_digest=self.source_digest,
            source_size=self.source_size,
            other_aliases=self.other_aliases,
            source_digest_kind=self.source_digest_kind)

    @property
    def alias_set(self):
        return frozenset(self.alias_order)

    @property
    def certificate_fingerprints(self):
        return tuple(fingerprint for _alias, _index, fingerprint in self.certificate_order())

    def certificate_order(self, alias_order=None):
        result = []
        for alias in (self.alias_order if alias_order is None else tuple(alias_order)):
            result.extend(self.aliases[alias].certificate_order)
        return tuple(result)

    def public_view_digest(self, alias_order=None):
        order = tuple(self.alias_order if alias_order is None else alias_order)
        payload = {
            "kind": _PROJECTION_KIND,
            "aliases": [self.aliases[alias].to_public_dict() for alias in order],
        }
        return _digest(payload)

    def alias_conflicts(self):
        """Return case-insensitive alias collisions inside this projection."""
        groups = {}
        for alias in self.alias_order:
            groups.setdefault(_casefold(alias), []).append(alias)
        conflicts = []
        for group in groups.values():
            if len(group) > 1:
                conflicts.append(tuple(group))
        return tuple(conflicts)

    def to_public_dict(self):
        return {
            "kind": _PROJECTION_KIND,
            "store_type": self.store_type,
            "source_digest": self.source_digest,
            "source_digest_kind": self.source_digest_kind,
            "source_size": self.source_size,
            "alias_order": list(self.alias_order),
            "aliases": [self.aliases[alias].to_public_dict()
                        for alias in self.alias_order],
            "other_aliases": list(self.other_aliases),
        }

    def same_public_view(self, other, alias_order=None):
        if not isinstance(other, PublicProjection):
            other = PublicProjection.coerce(other)
        order = tuple(self.alias_order if alias_order is None else alias_order)
        if set(order) != set(other.alias_order) or len(order) != len(other.alias_order):
            return False
        ours = tuple((alias, self.aliases[alias].certificate_fingerprints)
                     for alias in order)
        theirs = tuple((alias, other.aliases[alias].certificate_fingerprints)
                       for alias in order)
        return ours == theirs

    def __eq__(self, other):
        if not (isinstance(other, PublicProjection) and
                self.store_type == other.store_type and
                self.alias_order == other.alias_order):
            return False
        return all(self.aliases[alias].certificate_fingerprints ==
                   other.aliases[alias].certificate_fingerprints
                   for alias in self.alias_order)

    def __ne__(self, other):
        return not self == other

    def __repr__(self):
        return "PublicProjection(%d alias(es), store_type=%r)" % (
            len(self.alias_order), self.store_type)


# --------------------------------------------------------------------------
# Approval and receipt records

class Approval(object):
    """One signer's approval, bound to a plan subject when recorded."""

    def __init__(self, approval_id, approver, role=None, approved_at=None,
                 sequence=None, subject_digest=None, source_digest=None,
                 plan_id=None):
        self.approval_id = _require_text(approval_id, "approval_id")
        self.approver = _require_text(approver, "approver")
        self.role = role
        self.approved_at = approved_at
        self.sequence = sequence
        self.subject_digest = subject_digest
        self.source_digest = source_digest
        self.plan_id = plan_id
        self.voided = False

    def to_public_dict(self):
        return {
            "approval_id": self.approval_id,
            "approver": self.approver,
            "role": self.role,
            "approved_at": self.approved_at,
            "sequence": self.sequence,
            "subject_digest": self.subject_digest,
            "source_digest": self.source_digest,
            "plan_id": self.plan_id,
        }

    @classmethod
    def from_public_dict(cls, value):
        value = dict(value)
        return cls(value.get("approval_id"), value.get("approver"),
                   role=value.get("role"), approved_at=value.get("approved_at"),
                   sequence=value.get("sequence"),
                   subject_digest=value.get("subject_digest"),
                   source_digest=value.get("source_digest"),
                   plan_id=value.get("plan_id"))

    @property
    def digest(self):
        return _digest(self.to_public_dict())

    def __eq__(self, other):
        return (isinstance(other, Approval) and
                self.to_public_dict() == other.to_public_dict())

    def __ne__(self, other):
        return not self == other

    def __repr__(self):
        return "Approval(%r by %r, sequence=%r)" % (
            self.approval_id, self.approver, self.sequence)


class HandoffReceipt(object):
    """A public receipt for one exact source snapshot.

    Receipts are deterministic: the same plan, approvals and source digest
    always produce the same ``receipt_id``.  They include no certificate
    bodies and no private key material.
    """

    def __init__(self, receipt_id, plan_id, plan_digest, subject_digest,
                 source_digest, target_format, alias_order, certificate_order,
                 approval_sequence, issued_at=None, previous_receipt_id=None):
        self.receipt_id = _require_text(receipt_id, "receipt_id")
        self.plan_id = _require_text(plan_id, "plan_id")
        self.plan_digest = _require_text(plan_digest, "plan_digest")
        self.subject_digest = _require_text(subject_digest, "subject_digest")
        self.source_digest = _require_text(source_digest, "source_digest")
        self.target_format = _normalise_format(target_format)
        self.alias_order = tuple(alias_order)
        self.certificate_order = tuple(tuple(item) for item in certificate_order)
        normalized_approvals = []
        for item in approval_sequence:
            if isinstance(item, Approval):
                normalized_approvals.append(
                    Approval.from_public_dict(item.to_public_dict()))
            elif isinstance(item, dict):
                normalized_approvals.append(Approval.from_public_dict(item))
            else:
                normalized_approvals.append(item)
        self.approval_sequence = tuple(normalized_approvals)
        self.issued_at = issued_at
        self.previous_receipt_id = previous_receipt_id
        self.status = RECEIPT_ACTIVE
        self.stale_reason = None

    @classmethod
    def issue(cls, plan, source_digest, receipt_id=None, issued_at=None,
              previous_receipt_id=None):
        payload = plan._receipt_payload(source_digest)
        payload["kind"] = _RECEIPT_KIND
        payload["previous_receipt_id"] = previous_receipt_id
        if receipt_id is None:
            receipt_id = "rcpt-" + _digest(payload)[:32]
        return cls(
            receipt_id=receipt_id,
            plan_id=payload["plan_id"],
            plan_digest=payload["plan_digest"],
            subject_digest=payload["subject_digest"],
            source_digest=payload["source_digest"],
            target_format=payload["target_format"],
            alias_order=payload["alias_order"],
            certificate_order=payload["certificate_order"],
            approval_sequence=plan.approval_sequence,
            issued_at=issued_at,
            previous_receipt_id=previous_receipt_id,
        )

    def _digest_payload(self):
        return {
            "kind": _RECEIPT_KIND,
            "receipt_id": self.receipt_id,
            "plan_id": self.plan_id,
            "plan_digest": self.plan_digest,
            "subject_digest": self.subject_digest,
            "source_digest": self.source_digest,
            "target_format": self.target_format,
            "alias_order": list(self.alias_order),
            "certificate_order": [list(item) for item in self.certificate_order],
            "approval_sequence": [approval.to_public_dict()
                                  for approval in self.approval_sequence],
            "previous_receipt_id": self.previous_receipt_id,
        }

    @property
    def digest(self):
        return _digest(self._digest_payload())

    def to_public_dict(self):
        value = self._digest_payload()
        value["receipt_digest"] = self.digest
        value["issued_at"] = self.issued_at
        value["status"] = self.status
        value["stale_reason"] = self.stale_reason
        return value

    @classmethod
    def from_public_dict(cls, value):
        value = dict(value)
        record = cls(
            receipt_id=value.get("receipt_id"),
            plan_id=value.get("plan_id"),
            plan_digest=value.get("plan_digest"),
            subject_digest=value.get("subject_digest"),
            source_digest=value.get("source_digest"),
            target_format=value.get("target_format"),
            alias_order=value.get("alias_order") or (),
            certificate_order=value.get("certificate_order") or (),
            approval_sequence=[Approval.from_public_dict(item)
                               for item in value.get("approval_sequence") or ()],
            issued_at=value.get("issued_at"),
            previous_receipt_id=value.get("previous_receipt_id"),
        )
        if value.get("receipt_digest") and value["receipt_digest"] != record.digest:
            raise ReceiptVerificationException("receipt digest does not match its contents")
        record.status = value.get("status", RECEIPT_ACTIVE)
        record.stale_reason = value.get("stale_reason")
        return record

    def verify(self):
        expected = "rcpt-" + _digest(self._digest_payload_without_id())[:32]
        if self.receipt_id.startswith("rcpt-") and len(self.receipt_id) == 37 and self.receipt_id != expected:
            raise ReceiptVerificationException("receipt id does not match its contents")
        return True

    def is_valid(self):
        try:
            return self.verify()
        except ReceiptVerificationException:
            return False

    def _digest_payload_without_id(self):
        payload = self._digest_payload()
        payload.pop("receipt_id")
        return payload

    def mark_stale(self, reason):
        if self.status != RECEIPT_STALE:
            self.status = RECEIPT_STALE
            self.stale_reason = reason

    def __eq__(self, other):
        return (isinstance(other, HandoffReceipt) and
                self.receipt_id == other.receipt_id and
                self.digest == other.digest)

    def __ne__(self, other):
        return not self == other

    def __repr__(self):
        return "HandoffReceipt(%r, status=%r)" % (self.receipt_id, self.status)


# --------------------------------------------------------------------------
# Plan

class HandoffVerification(object):
    """Result of comparing a receiver projection with an approved plan."""

    def __init__(self, plan, receiver, receipt=None, differences=()):
        self.plan = plan
        self.receiver = receiver
        self.receipt = receipt
        self.differences = tuple(differences)
        self.ok = not self.differences

    def to_public_dict(self):
        return {
            "ok": self.ok,
            "plan_id": self.plan.plan_id if self.plan else None,
            "receipt_id": self.receipt.receipt_id if self.receipt else None,
            "differences": list(self.differences),
        }

    def __bool__(self):
        return self.ok

    __nonzero__ = __bool__

    def __repr__(self):
        return "HandoffVerification(ok=%r, plan_id=%r)" % (
            self.ok, self.plan.plan_id if self.plan else None)


class HandoffPlan(object):
    """A public, private-key-free certificate handoff plan.

    A plan binds three things together:

    * ``target_format`` (for example ``jks`` or ``pem``),
    * the exact ordered public alias/certificate set, and
    * an ordered, distinct two-party approval sequence.

    Plans create/approve receipts but never decrypt or expose private keys.
    """

    def __init__(self, source, target_format, alias_order=None, approvals=None,
                 approval_sequence=None,
                 required_approvers=2, allow_case_variants=False,
                 plan_id=None, created_at=None, ledger=None,
                 raise_on_dispute=True, instance_id=None, store_password=None):
        self.projection = PublicProjection.coerce(source, store_password=store_password)
        self._observed_projection = self.projection
        if approvals is None:
            approvals = approval_sequence
        if isinstance(approvals, (Approval, dict)):
            approvals = [approvals]
        elif (isinstance(approvals, (tuple, list)) and
              len(approvals) in (2, 3) and
              all(isinstance(item, py23basestring) for item in approvals)):
            approvals = [approvals]
        self.target_format = _normalise_format(target_format)
        self.required_approvers = int(required_approvers)
        if self.required_approvers < 2:
            raise ValueError("at least two distinct approvers are required")
        self.allow_case_variants = bool(allow_case_variants)
        self.created_at = created_at
        self.state = PLAN_DRAFT
        self.void_reason = None
        self.void_details = None
        self.ledger = ledger if ledger is not None else HandoffLedger()
        self.receipts = []
        self.latest_receipt = None
        self.approval_sequence = []
        self._approval_ids = set()
        self._approver_keys = set()
        self._verification = None

        if alias_order is None:
            alias_order = self.projection.alias_order
        elif isinstance(alias_order, (set, frozenset)):
            alias_order = tuple(sorted(alias_order))
        self.alias_order = tuple(item.alias if isinstance(item, PublicAlias) else item
                                 for item in alias_order)

        self.source_digest_at_creation = self.projection.source_digest
        self.subject_digest = self._compute_subject_digest()
        if plan_id is None:
            plan_id = "hop-" + _digest({
                "kind": _PLAN_KIND,
                "subject_digest": self.subject_digest,
                "source_digest": self.source_digest_at_creation,
            })[:32]
        self.plan_id = _require_text(plan_id, "plan_id")
        if instance_id is None:
            instance_id = "hopi-" + _digest({
                "kind": "pyjks-handoff-plan-instance-v1",
                "plan_id": self.plan_id,
                "nonce": uuid.uuid4().hex,
            })[:24]
        self.instance_id = _require_text(instance_id, "instance_id")

        self.ledger.record_plan(self)

        disputes = self._find_disputes(self.projection, self.alias_order)
        if disputes:
            self.void(disputes[0]["reason"],
                      disputed_aliases=disputes[0].get("aliases"),
                      details=disputes[0], record=False)
            self.ledger.record_void(self, disputes[0]["reason"],
                                    disputes[0].get("aliases"), disputes[0])
            if raise_on_dispute:
                raise AliasDisputeException(
                    "public alias dispute: %s" % disputes[0]["reason"],
                    plan=self,
                    disputed_aliases=disputes[0].get("aliases"),
                    details=disputes[0])

        for approval in approvals or ():
            self.approve(approval)

    @classmethod
    def create(cls, source, target_format, alias_order=None, approvals=None,
               **kwargs):
        """Create a plan and return it even if a dispute immediately voids it.

        The returned plan records the dispute in its ledger and exposes
        ``state == 'void'``.  Use the constructor directly if an exception is
        preferred.
        """
        kwargs["raise_on_dispute"] = False
        return cls(source, target_format, alias_order=alias_order,
                   approvals=approvals, **kwargs)

    def _compute_subject_digest(self):
        payload = {
            "kind": _SUBJECT_KIND,
            "target_format": self.target_format,
            "aliases": [self._alias_subject_record(alias)
                        for alias in self.alias_order],
        }
        return _digest(payload)

    def _alias_subject_record(self, alias):
        public_alias = self.projection.aliases.get(alias)
        if public_alias is None:
            return {"alias": alias, "missing_from_source": True}
        return {
            "alias": alias,
            "certificate_fingerprints": list(public_alias.certificate_fingerprints),
        }

    @property
    def aliases(self):
        return self.projection.aliases

    def expected_projection(self):
        """Return the approved public facts in the plan's target order."""
        return self.projection.reordered(self.alias_order,
                                         store_type=self.target_format)

    expected_public_projection = expected_projection

    @property
    def certificate_order(self):
        result = []
        for alias in self.alias_order:
            public_alias = self.projection.aliases.get(alias)
            if public_alias is not None:
                result.extend(public_alias.certificate_order)
        return tuple(result)

    @property
    def certificate_fingerprint_order(self):
        return tuple(item[2] for item in self.certificate_order)

    @property
    def public_alias_set(self):
        return frozenset(self.alias_order)

    alias_set = public_alias_set

    @property
    def approval_ids(self):
        return tuple(item.approval_id for item in self.approval_sequence)

    @property
    def approvals(self):
        return tuple(self.approval_sequence)

    @property
    def receipt(self):
        return self.latest_receipt

    @property
    def approved(self):
        return (self.state != PLAN_VOID and
                len(self.approval_sequence) >= self.required_approvers)

    @property
    def ready(self):
        return self.approved and self.state != PLAN_VOID

    @property
    def voided(self):
        return self.state == PLAN_VOID

    is_voided = voided

    @property
    def plan_digest(self):
        return _digest({
            "kind": _PLAN_KIND,
            "plan_id": self.plan_id,
            "target_format": self.target_format,
            "subject_digest": self.subject_digest,
            "source_digest_at_creation": self.source_digest_at_creation,
            "alias_order": list(self.alias_order),
            "certificate_order": [list(item) for item in self.certificate_order],
            "approval_sequence": [approval.to_public_dict()
                                  for approval in self.approval_sequence],
        })

    def _find_disputes(self, projection, alias_order):
        disputes = []
        seen = {}
        for alias in alias_order:
            if not isinstance(alias, py23basestring) or not alias:
                disputes.append({"reason": "invalid-alias", "aliases": (alias,),
                                 "details": {"alias": repr(alias)}})
                continue
            if alias in seen:
                disputes.append({"reason": "duplicate-approved-alias",
                                 "aliases": (alias,),
                                 "details": {"alias": alias}})
            seen[alias] = True

        if not self.allow_case_variants:
            case_seen = {}
            for alias in alias_order:
                if not isinstance(alias, py23basestring):
                    continue
                key = _casefold(alias)
                if key in case_seen and case_seen[key] != alias:
                    disputes.append({"reason": "case-insensitive-alias-collision",
                                     "aliases": (case_seen[key], alias),
                                     "details": {"aliases": [case_seen[key], alias]}})
                case_seen[key] = alias
            for group in projection.alias_conflicts():
                disputes.append({"reason": "source-alias-collision",
                                 "aliases": group,
                                 "details": {"aliases": list(group)}})

        unknown = [alias for alias in alias_order if alias not in projection.aliases]
        missing = [alias for alias in projection.alias_order if alias not in seen]
        if unknown:
            disputes.append({"reason": "alias-not-in-source",
                             "aliases": tuple(unknown),
                             "details": {"aliases": list(unknown)}})
        if missing:
            disputes.append({"reason": "source-alias-not-approved",
                             "aliases": tuple(missing),
                             "details": {"aliases": list(missing)}})

        for alias in alias_order:
            public_alias = projection.aliases.get(alias)
            if public_alias is not None and not public_alias.certificate_fingerprints:
                disputes.append({"reason": "alias-has-no-public-certificate",
                                 "aliases": (alias,),
                                 "details": {"alias": alias}})
        return disputes

    def _assert_not_void(self):
        if self.state == PLAN_VOID:
            error = PlanVoidedException(
                "plan %s is void: %s" % (self.plan_id, self.void_reason))
            error.plan = self
            raise error

    def approve(self, approval, approver=None, role=None, approved_at=None,
                ledger=None, source=None):
        """Append the next approval in the sequence.

        ``approval`` may be an :class:`Approval` object or an approval id
        string, in which case ``approver`` is required.  Identifiers and
        approvers must be distinct; exactly the configured minimum (two by
        default) makes the plan ready for receipt issuance.
        """
        self._assert_not_void()
        if self.state == PLAN_ISSUED:
            raise ApprovalSequenceException(
                "cannot add approvals after a receipt has been issued")
        approval_source_digest = self.source_digest_at_creation
        if source is not None:
            current = self._check_current_source(source, ledger=ledger)
            approval_source_digest = current.source_digest
        if isinstance(approval, Approval):
            item = approval
        elif isinstance(approval, dict):
            item = Approval.from_public_dict(approval)
        elif isinstance(approval, (tuple, list)) and approver is None:
            if len(approval) < 2 or len(approval) > 3:
                raise TypeError("approval tuples must contain (approval_id, approver[, role])")
            item = Approval(approval[0], approval[1],
                            role=approval[2] if len(approval) == 3 else None,
                            approved_at=approved_at)
        else:
            if approver is None:
                raise TypeError("an approver is required when passing an approval id")
            item = Approval(approval, approver, role=role,
                            approved_at=approved_at)

        if item.approval_id in self._approval_ids:
            raise ApprovalSequenceException(
                "approval id %r already appears in this plan" % item.approval_id)
        key = _casefold(item.approver.strip())
        if key in self._approver_keys:
            raise ApprovalSequenceException(
                "approver %r has already approved this plan" % item.approver)
        if item.subject_digest is not None and item.subject_digest != self.subject_digest:
            raise ApprovalSequenceException(
                "approval %r is bound to a different plan subject" % item.approval_id)
        if item.plan_id is not None and item.plan_id != self.plan_id:
            raise ApprovalSequenceException(
                "approval %r is bound to a different plan" % item.approval_id)

        item.sequence = len(self.approval_sequence) + 1
        item.subject_digest = self.subject_digest
        item.source_digest = approval_source_digest
        item.plan_id = self.plan_id
        self.approval_sequence.append(item)
        self._approval_ids.add(item.approval_id)
        self._approver_keys.add(key)
        if self.state == PLAN_DRAFT and self.approved:
            self.state = PLAN_APPROVED
        active_ledger = self.ledger if ledger is None else ledger
        active_ledger.record_approval(self, item)
        return item

    add_approval = approve

    def _diff_projection(self, other, target_format=None, check_format=False,
                         check_alias_order=True):
        differences = []
        order_differs = other.alias_order != self.alias_order
        set_differs = set(other.alias_order) != set(self.alias_order)
        if check_alias_order and order_differs:
            ours = list(self.alias_order)
            theirs = list(other.alias_order)
            differences.append({
                "kind": "alias-order-or-set",
                "approved": ours,
                "received": theirs,
                "missing": [alias for alias in ours if alias not in other.aliases],
                "extra": [alias for alias in theirs if alias not in self.aliases],
            })
        elif not check_alias_order and set_differs:
            ours = list(self.alias_order)
            theirs = list(other.alias_order)
            differences.append({
                "kind": "alias-set",
                "approved": ours,
                "received": theirs,
                "missing": [alias for alias in ours if alias not in other.aliases],
                "extra": [alias for alias in theirs if alias not in self.aliases],
            })
        else:
            for alias in self.alias_order:
                approved = self.aliases[alias]
                received = other.aliases.get(alias)
                if received is None:
                    differences.append({"kind": "missing-alias", "alias": alias})
                    continue
                if approved.certificate_fingerprints != received.certificate_fingerprints:
                    differences.append({
                        "kind": "certificate-order-or-value",
                        "alias": alias,
                        "approved": list(approved.certificate_fingerprints),
                        "received": list(received.certificate_fingerprints),
                    })

        expected_format = _normalise_format(target_format or self.target_format)
        received_format = other.store_type
        if check_format and isinstance(received_format, py23basestring) and received_format:
            if _normalise_format(received_format) != expected_format:
                differences.append({"kind": "target-format",
                                    "approved": expected_format,
                                    "received": received_format})
        return differences

    def verify_receiver(self, receiver, receipt=None, target_format=None,
                        current_source=None, ledger=None, source=None):
        """Compare receiver material with the approved public object.

        Alias/order/certificate conflicts void the entire plan before raising
        :class:`AliasDisputeException` or
        :class:`CertificateOrderMismatchException`.  A format mismatch raises
        :class:`TargetFormatMismatchException` without voiding the plan.
        """
        self._assert_not_void()
        if current_source is None:
            current_source = source
        if isinstance(receipt, dict):
            receipt = HandoffReceipt.from_public_dict(receipt)
        receiver_projection = PublicProjection.coerce(receiver)
        differences = self._diff_projection(receiver_projection,
                                            target_format=target_format,
                                            check_format=True,
                                            check_alias_order=True)
        if differences:
            kinds = set(item["kind"] for item in differences)
            aliases = []
            for item in differences:
                if "alias" in item:
                    aliases.append(item["alias"])
                aliases.extend(item.get("missing", []))
                aliases.extend(item.get("extra", []))
            aliases = _unique(aliases)
            if kinds == set(["target-format"]):
                error = TargetFormatMismatchException(
                    "receiver format %r does not match approved format %r" % (
                        differences[0]["received"], differences[0]["approved"]))
                error.plan = self
                error.details = {"differences": differences}
                raise error
            reason = "receiver alias/certificate order differs from approved plan"
            self.void(reason, disputed_aliases=aliases, details={"differences": differences})
            if "certificate-order-or-value" in kinds and not (kinds & set([
                    "alias-order-or-set", "missing-alias"])):
                raise CertificateOrderMismatchException(
                    reason, plan=self, disputed_aliases=aliases,
                    details={"differences": differences})
            raise AliasDisputeException(reason, plan=self,
                                        disputed_aliases=aliases,
                                        details={"differences": differences})

        if current_source is not None:
            self._check_current_source(current_source, ledger=ledger,
                                       require_receipt=False)
        if receipt is not None:
            self.verify_receipt(receipt, current_source=current_source,
                                ledger=ledger)
        self._verification = HandoffVerification(self, receiver_projection, receipt)
        return self._verification

    # Kept short and explicit for field scripts.
    verify = verify_receiver
    check_receiver = verify_receiver

    def matches_receiver(self, receiver, target_format=None):
        try:
            differences = self._diff_projection(PublicProjection.coerce(receiver),
                                                target_format=target_format,
                                                check_format=True)
            return not differences
        except Exception:
            return False

    def _check_current_source(self, current_source, ledger=None,
                              require_receipt=False):
        current = PublicProjection.coerce(current_source)
        differences = self._diff_projection(current, check_alias_order=False)
        if differences:
            aliases = []
            for item in differences:
                if "alias" in item:
                    aliases.append(item["alias"])
                aliases.extend(item.get("missing", []))
                aliases.extend(item.get("extra", []))
            aliases = _unique(aliases)
            self.void("source public alias/certificate set changed after approval",
                      disputed_aliases=aliases,
                      details={"differences": differences}, ledger=ledger)
            raise SourceAliasDisputeException(
                "source public alias/certificate set changed after approval",
                plan=self, disputed_aliases=aliases,
                details={"differences": differences})
        self._observed_projection = current
        if current.source_digest != self.projection.source_digest:
            if require_receipt:
                raise SourceChangedException(
                    "source keystore changed after approval; issue a new receipt")
            return current
        return current

    def check_source(self, source, ledger=None):
        """Validate the presented source against the plan's public object."""
        return self._check_current_source(source, ledger=ledger)

    def source_changed(self, source):
        """Return True if the presented snapshot differs from the last seen one."""
        return (PublicProjection.coerce(source).source_digest !=
                self._observed_projection.source_digest)

    def _receipt_payload(self, source_digest):
        return {
            "plan_id": self.plan_id,
            "plan_digest": self.plan_digest,
            "subject_digest": self.subject_digest,
            "source_digest": source_digest,
            "target_format": self.target_format,
            "alias_order": list(self.alias_order),
            "certificate_order": [list(item) for item in self.certificate_order],
            "approval_sequence": [approval.to_public_dict()
                                  for approval in self.approval_sequence],
        }

    def issue_receipt(self, current_source=None, ledger=None, receipt_id=None,
                      issued_at=None, source=None, receiver=None):
        """Issue a receipt for the current source snapshot.

        When ``current_source`` differs from the approved source only by
        non-public bytes (a re-save, for example), the public object is still
        the approved one: the old receipt is superseded and a new receipt is
        issued.  If public aliases or certificate order changed, the plan is
        voided instead.
        """
        self._assert_not_void()
        if current_source is None:
            current_source = source
        if not self.approved:
            error = PlanNotApprovedException(
                "plan %s needs %d distinct approvals before a receipt can be issued" % (
                    self.plan_id, self.required_approvers))
            error.plan = self
            raise error
        current = (self._observed_projection if current_source is None
                   else PublicProjection.coerce(current_source))
        self._check_current_source(current, ledger=ledger)
        if receiver is not None:
            self.verify_receiver(receiver, target_format=self.target_format,
                                 current_source=current, ledger=ledger)

        # Idempotent re-issue of exactly the same snapshot and approvals.
        for existing in self.receipts:
            if (existing.status != RECEIPT_STALE and
                    existing.source_digest == current.source_digest and
                    existing.approval_sequence == tuple(self.approval_sequence)):
                return existing

        previous = self.latest_receipt
        if previous is None and current.source_digest != self.source_digest_at_creation:
            (self.ledger if ledger is None else ledger).append("source-changed-after-approval", {
                "plan_id": self.plan_id,
                "plan_instance_id": self.instance_id,
                "subject_digest": self.subject_digest,
                "approved_source_digest": self.source_digest_at_creation,
                "current_source_digest": current.source_digest,
            })
        if previous is not None and previous.source_digest != current.source_digest:
            previous.mark_stale("source-keystore-changed")
            (self.ledger if ledger is None else ledger).record_receipt_stale(
                self, previous, current.source_digest,
                reason="source-keystore-changed")

        receipt = HandoffReceipt.issue(
            self, current.source_digest, receipt_id=receipt_id,
            issued_at=issued_at,
            previous_receipt_id=previous.receipt_id if previous else None)

        active_ledger = self.ledger if ledger is None else ledger
        active_ledger.check_and_record_receipt(self, receipt)
        self.receipts.append(receipt)
        self.latest_receipt = receipt
        self.state = PLAN_ISSUED
        return receipt

    issue = issue_receipt

    def verify_receipt(self, receipt, current_source=None, ledger=None, source=None):
        self._assert_not_void()
        if current_source is None:
            current_source = source
        if isinstance(receipt, dict):
            receipt = HandoffReceipt.from_public_dict(receipt)
        if not isinstance(receipt, HandoffReceipt):
            raise TypeError("receipt must be a HandoffReceipt")
        if receipt.status == RECEIPT_STALE:
            raise SourceChangedException(
                "receipt %s is stale (%s); issue a new receipt" % (
                    receipt.receipt_id, receipt.stale_reason or "superseded"))
        if receipt.plan_id != self.plan_id or receipt.subject_digest != self.subject_digest:
            raise ReceiptVerificationException("receipt does not belong to this plan")
        if receipt.plan_digest != self.plan_digest:
            raise ReceiptVerificationException("receipt plan digest does not match the plan")
        if receipt.target_format != self.target_format:
            raise ReceiptVerificationException("receipt target format does not match the plan")
        if tuple(receipt.alias_order) != self.alias_order:
            raise ReceiptVerificationException("receipt alias order does not match the plan")
        if tuple(receipt.certificate_order) != self.certificate_order:
            raise ReceiptVerificationException("receipt certificate order does not match the plan")
        if tuple(receipt.approval_sequence) != tuple(self.approval_sequence):
            raise ReceiptVerificationException(
                "receipt approval sequence does not match the plan")
        matched = None
        for item in self.receipts:
            if receipt.receipt_id == item.receipt_id and receipt.digest == item.digest:
                matched = item
                break
        if matched is None:
            raise ReceiptVerificationException("receipt was not issued by this plan")
        if matched.status == RECEIPT_STALE:
            raise SourceChangedException(
                "receipt %s is stale (%s); issue a new receipt" % (
                    matched.receipt_id, matched.stale_reason or "superseded"))
        receipt.verify()

        if current_source is not None:
            current = PublicProjection.coerce(current_source)
            self._check_current_source(current, ledger=ledger)
            if current.source_digest != receipt.source_digest:
                receipt.mark_stale("source-keystore-changed")
                (self.ledger if ledger is None else ledger).record_receipt_stale(
                    self, receipt, current.source_digest,
                    reason="source-keystore-changed")
                raise SourceChangedException(
                    "source keystore changed after receipt issuance; issue a new receipt")
        return True

    def void(self, reason, disputed_aliases=None, details=None, ledger=None,
             record=True):
        if self.state == PLAN_VOID:
            return
        self.state = PLAN_VOID
        self.void_reason = reason
        self.void_details = details or {}
        for approval in self.approval_sequence:
            approval.voided = True
        for receipt in self.receipts:
            receipt.mark_stale("plan-voided")
        if record:
            (self.ledger if ledger is None else ledger).record_void(
                self, reason, disputed_aliases, details)

    def to_public_dict(self):
        return {
            "kind": _PLAN_KIND,
            "plan_id": self.plan_id,
            "plan_instance_id": self.instance_id,
            "plan_digest": self.plan_digest,
            "target_format": self.target_format,
            "subject_digest": self.subject_digest,
            "source_digest_at_creation": self.source_digest_at_creation,
            "alias_order": list(self.alias_order),
            "certificate_order": [list(item) for item in self.certificate_order],
            "approval_sequence": [approval.to_public_dict()
                                  for approval in self.approval_sequence],
            "state": self.state,
            "void_reason": self.void_reason,
            "receipts": [receipt.to_public_dict() for receipt in self.receipts],
        }

    def __repr__(self):
        return "HandoffPlan(%r, %d alias(es), state=%r)" % (
            self.plan_id, len(self.alias_order), self.state)


# --------------------------------------------------------------------------
# Public audit ledger

class HandoffLedger(object):
    """Append-only, hash-chained, public material ledger.

    Only JSON-safe public facts are accepted.  Certificate bodies and private
    key bytes are rejected by :func:`_public_text`, which keeps exported
    records safe to hand to a reviewer or publish independently.
    """

    def __init__(self, records=None):
        self.records = []
        if records:
            for record in records:
                self.records.append(json.loads(_canonical_json(record)))

    @property
    def last_hash(self):
        if not self.records:
            return None
        return self.records[-1].get("record_hash")

    def append(self, kind, payload=None, recorded_at=None):
        payload = _public_text(payload or {})
        body = {
            "seq": len(self.records) + 1,
            "kind": _require_text(kind, "ledger kind"),
            "payload": payload,
            "previous_hash": self.last_hash,
        }
        if recorded_at is not None:
            body["recorded_at"] = _public_text(recorded_at)
        record = dict(body)
        record["record_hash"] = _digest(body)
        self.records.append(record)
        return record

    def record_plan(self, plan):
        return self.append("plan-created", {
            "plan_id": plan.plan_id,
            "plan_instance_id": plan.instance_id,
            "plan_digest": plan.plan_digest,
            "target_format": plan.target_format,
            "subject_digest": plan.subject_digest,
            "source_digest": plan.source_digest_at_creation,
            "alias_order": list(plan.alias_order),
            "certificate_order": [list(item) for item in plan.certificate_order],
        })

    def record_approval(self, plan, approval):
        previous_uses = []
        previous_instances = []
        voided_plans = set()
        voided_instances = set()
        for record in self.records:
            kind = record.get("kind")
            payload = record.get("payload", {}) or {}
            if kind == "approval-recorded" and payload.get("approval_id") == approval.approval_id:
                previous_instance = payload.get("plan_instance_id")
                if (previous_instance and previous_instance != plan.instance_id) or \
                        (not previous_instance and payload.get("plan_id") != plan.plan_id):
                    previous_uses.append(payload.get("plan_id"))
                    previous_instances.append(previous_instance)
            elif kind == "plan-voided":
                voided_plans.add(payload.get("plan_id"))
                voided_instances.add(payload.get("plan_instance_id"))
        if previous_uses:
            self.append("approval-id-reused", {
                "plan_id": plan.plan_id,
                "plan_instance_id": plan.instance_id,
                "subject_digest": plan.subject_digest,
                "approval_id": approval.approval_id,
                "approver": approval.approver,
                "previous_plan_ids": _unique(previous_uses),
                "previous_plan_instance_ids": _unique(previous_instances),
                "previous_plan_voided": any(
                    (instance and instance in voided_instances) or
                    (not instance and item in voided_plans)
                    for item, instance in zip(previous_uses, previous_instances)),
            })
        return self.append("approval-recorded", {
            "plan_id": plan.plan_id,
            "plan_instance_id": plan.instance_id,
            "subject_digest": plan.subject_digest,
            "approval_id": approval.approval_id,
            "approver": approval.approver,
            "role": approval.role,
            "sequence": approval.sequence,
            "source_digest": approval.source_digest,
        })

    def record_void(self, plan, reason, disputed_aliases=None, details=None):
        return self.append("plan-voided", {
            "plan_id": plan.plan_id,
            "plan_instance_id": plan.instance_id,
            "subject_digest": plan.subject_digest,
            "reason": reason,
            "disputed_aliases": list(disputed_aliases or ()),
            "details": _public_text(details or {}),
        })

    def record_receipt_stale(self, plan, receipt, current_source_digest, reason):
        return self.append("receipt-stale", {
            "plan_id": plan.plan_id,
            "plan_instance_id": plan.instance_id,
            "receipt_id": receipt.receipt_id,
            "receipt_digest": receipt.digest,
            "previous_source_digest": receipt.source_digest,
            "current_source_digest": current_source_digest,
            "reason": reason,
        })

    def _approval_bindings(self):
        bindings = {}
        for record in self.records:
            kind = record.get("kind")
            if kind not in ("receipt-issued", "approval-recorded"):
                continue
            payload = record.get("payload", {})
            if kind == "approval-recorded":
                approvals = [{
                    "approval_id": payload.get("approval_id"),
                    "approver": payload.get("approver"),
                }]
            else:
                approvals = payload.get("approval_sequence", ())
            for approval in approvals:
                approval_id = approval.get("approval_id")
                bindings.setdefault(approval_id, []).append({
                    "plan_id": payload.get("plan_id"),
                    "plan_instance_id": payload.get("plan_instance_id"),
                    "subject_digest": payload.get("subject_digest"),
                    "receipt_id": payload.get("receipt_id"),
                    "source_digest": payload.get("source_digest"),
                })
        return bindings

    def check_and_record_receipt(self, plan, receipt):
        bindings = self._approval_bindings()
        for approval in receipt.approval_sequence:
            uses = bindings.get(approval.approval_id, [])
            for use in uses:
                same_instance = (use.get("plan_instance_id") == plan.instance_id or
                                 not use.get("plan_instance_id"))
                if (same_instance and use["plan_id"] == plan.plan_id and
                        use["subject_digest"] == plan.subject_digest):
                    continue
                self.append("approval-replay", {
                    "plan_id": plan.plan_id,
                    "plan_instance_id": plan.instance_id,
                    "subject_digest": plan.subject_digest,
                    "approval_id": approval.approval_id,
                    "approver": approval.approver,
                    "receipt_id": receipt.receipt_id,
                    "conflicts_with_plan_id": use["plan_id"],
                    "conflicts_with_plan_instance_id": use.get("plan_instance_id"),
                    "conflicts_with_receipt_id": use["receipt_id"],
                })
                if use.get("receipt_id"):
                    detail = "receipt %r" % use["receipt_id"]
                else:
                    detail = "plan instance %r" % use.get("plan_instance_id")
                error = ApprovalReplayException(
                    "approval %r is already bound to plan %r (%s)" % (
                        approval.approval_id, use["plan_id"], detail))
                error.plan = plan
                error.approval_id = approval.approval_id
                raise error

        record = self.append("receipt-issued", {
            "plan_id": plan.plan_id,
            "plan_instance_id": plan.instance_id,
            "plan_digest": receipt.plan_digest,
            "subject_digest": receipt.subject_digest,
            "source_digest": receipt.source_digest,
            "receipt_id": receipt.receipt_id,
            "receipt_digest": receipt.digest,
            "target_format": receipt.target_format,
            "alias_order": list(receipt.alias_order),
            "certificate_order": [list(item) for item in receipt.certificate_order],
            "approval_sequence": [item.to_public_dict()
                                  for item in receipt.approval_sequence],
        })
        for approval in receipt.approval_sequence:
            self.append("approval-redeemed", {
                "plan_id": plan.plan_id,
                "plan_instance_id": plan.instance_id,
                "subject_digest": receipt.subject_digest,
                "approval_id": approval.approval_id,
                "approver": approval.approver,
                "receipt_id": receipt.receipt_id,
                "source_digest": receipt.source_digest,
            })
        return record

    def to_public_dict(self):
        return {"kind": _LEDGER_KIND, "records": self.public_records()}

    def public_records(self):
        return [json.loads(_canonical_json(record)) for record in self.records]

    def dumps(self, **kwargs):
        if kwargs:
            return json.dumps(self.to_public_dict(), **kwargs)
        return _canonical_json(self.to_public_dict())

    @classmethod
    def loads(cls, text):
        value = text if isinstance(text, dict) else json.loads(text)
        if isinstance(value, dict):
            if value.get("kind") not in (None, _LEDGER_KIND):
                raise LedgerIntegrityException("unknown ledger kind")
            value = value.get("records", [])
        return cls(value)

    @classmethod
    def from_public_dict(cls, value):
        if isinstance(value, cls):
            return value
        if isinstance(value, (list, tuple)):
            return cls(value)
        value = dict(value)
        return cls(value.get("records", []))

    def verify(self):
        previous = None
        for index, record in enumerate(self.records):
            if record.get("seq") != index + 1:
                raise LedgerIntegrityException("ledger sequence is not contiguous")
            if record.get("previous_hash") != previous:
                raise LedgerIntegrityException("ledger previous_hash chain is broken")
            body = dict(record)
            found = body.pop("record_hash", None)
            if found != _digest(body):
                raise LedgerIntegrityException("ledger record hash mismatch")
            previous = found
        return True

    def is_valid(self):
        try:
            return self.verify()
        except LedgerIntegrityException:
            return False

    def audit(self):
        return HandoffAudit.from_records(self.records)

    def find_replayed_approvals(self):
        return self.audit().replayed_approvals

    def __len__(self):
        return len(self.records)

    def __iter__(self):
        return iter(self.public_records())


class HandoffAudit(object):
    """Findings computed from public ledger records only."""

    def __init__(self, findings=(), replayed_approvals=()):
        self.findings = list(findings)
        self.replayed_approvals = list(replayed_approvals)

    @classmethod
    def from_records(cls, records):
        if isinstance(records, HandoffLedger):
            records = records.records
        elif isinstance(records, (py23basestring, bytes, bytearray)):
            records = json.loads(records)
        if isinstance(records, dict):
            if records.get("kind") == _RECEIPT_KIND:
                return cls.from_receipts([records])
            else:
                records = records.get("records", [])
        if not isinstance(records, (list, tuple)):
            records = list(records or [])
        if records and isinstance(records[0], dict) and records[0].get("kind") == _RECEIPT_KIND:
            return cls.from_receipts(records)
        records = list(records or [])
        findings = []
        redeemed = {}
        receipt_uses = {}
        voided_instances = set()
        voided_plan_ids = set()

        if records and all(isinstance(record, dict) for record in records) and \
                any("record_hash" in record for record in records):
            try:
                HandoffLedger(records).verify()
            except LedgerIntegrityException as exc:
                findings.append({
                    "code": "ledger-integrity",
                    "severity": "critical",
                    "message": str(exc),
                })

        for record in records:
            kind = record.get("kind")
            payload = record.get("payload", {}) or {}
            if kind == "approval-redeemed":
                approval_id = payload.get("approval_id")
                redeemed.setdefault(approval_id, []).append(payload)
            elif kind == "receipt-issued":
                receipt_id = payload.get("receipt_id")
                receipt_uses.setdefault(receipt_id, []).append(payload)
                instance = payload.get("plan_instance_id")
                was_voided = ((instance and instance in voided_instances) or
                              (not instance and payload.get("plan_id") in voided_plan_ids))
                if was_voided:
                    findings.append({
                        "code": "receipt-after-plan-void",
                        "severity": "critical",
                        "receipt_id": receipt_id,
                        "plan_id": payload.get("plan_id"),
                    })
                receipt_source = payload.get("source_digest")
                for approval in payload.get("approval_sequence", ()):
                    if (approval.get("source_digest") and
                            approval.get("source_digest") != receipt_source):
                        findings.append({
                            "code": "receipt-source-differs-from-approval",
                            "severity": "notice",
                            "receipt_id": receipt_id,
                            "approval_id": approval.get("approval_id"),
                            "approved_source_digest": approval.get("source_digest"),
                            "receipt_source_digest": receipt_source,
                        })
            elif kind == "plan-voided":
                if payload.get("plan_instance_id"):
                    voided_instances.add(payload.get("plan_instance_id"))
                else:
                    voided_plan_ids.add(payload.get("plan_id"))

        replayed = []
        for approval_id, uses in redeemed.items():
            receipt_ids = []
            for use in uses:
                if use.get("receipt_id") not in receipt_ids:
                    receipt_ids.append(use.get("receipt_id"))
            if len(receipt_ids) > 1:
                plan_ids = []
                instance_ids = []
                subjects = []
                sources = []
                for use in uses:
                    if use.get("plan_id") not in plan_ids:
                        plan_ids.append(use.get("plan_id"))
                    if use.get("plan_instance_id") not in instance_ids:
                        instance_ids.append(use.get("plan_instance_id"))
                    if use.get("subject_digest") not in subjects:
                        subjects.append(use.get("subject_digest"))
                    if use.get("source_digest") not in sources:
                        sources.append(use.get("source_digest"))
                cross_plan = (len(plan_ids) > 1 or
                              len([item for item in instance_ids if item]) > 1 or
                              len(subjects) > 1 or len(sources) == 1)
                finding = {
                    "code": "approval-redeemed-multiple-times",
                    "severity": "critical" if cross_plan else "notice",
                    "approval_id": approval_id,
                    "receipt_ids": receipt_ids,
                    "plan_ids": plan_ids,
                    "plan_instance_ids": instance_ids,
                    "subject_digests": subjects,
                    "source_digests": sources,
                }
                replayed.append(finding)
                findings.append(finding)

        for receipt_id, uses in receipt_uses.items():
            digests = []
            for use in uses:
                if use.get("receipt_digest") not in digests:
                    digests.append(use.get("receipt_digest"))
            if len(digests) > 1:
                findings.append({
                    "code": "receipt-id-reused-with-different-content",
                    "severity": "critical",
                    "receipt_id": receipt_id,
                    "receipt_digests": digests,
                })
            elif len(uses) > 1:
                findings.append({
                    "code": "receipt-issued-multiple-times",
                    "severity": "notice",
                    "receipt_id": receipt_id,
                    "count": len(uses),
                })

        for record in records:
            if record.get("kind") == "approval-replay":
                findings.append({
                    "code": "approval-replay-blocked",
                    "severity": "critical",
                    "approval_id": record.get("payload", {}).get("approval_id"),
                    "plan_id": record.get("payload", {}).get("plan_id"),
                    "plan_instance_id": record.get("payload", {}).get("plan_instance_id"),
                    "conflicts_with_plan_id": record.get("payload", {}).get("conflicts_with_plan_id"),
                    "conflicts_with_plan_instance_id": record.get("payload", {}).get("conflicts_with_plan_instance_id"),
                })
            elif record.get("kind") == "approval-id-reused":
                findings.append({
                    "code": "approval-id-reused-across-plans",
                    "severity": "critical",
                    "approval_id": record.get("payload", {}).get("approval_id"),
                    "plan_id": record.get("payload", {}).get("plan_id"),
                    "plan_instance_id": record.get("payload", {}).get("plan_instance_id"),
                    "previous_plan_ids": record.get("payload", {}).get("previous_plan_ids"),
                    "previous_plan_voided": record.get("payload", {}).get("previous_plan_voided"),
                })

        return cls(findings, replayed)

    @classmethod
    def from_receipts(cls, receipts):
        if isinstance(receipts, dict):
            receipts = [receipts]
        records = []
        for receipt in receipts:
            if isinstance(receipt, dict):
                receipt = HandoffReceipt.from_public_dict(receipt)
            if not isinstance(receipt, HandoffReceipt):
                raise TypeError("receipts must contain HandoffReceipt objects")
            records.append({
                "kind": "receipt-issued",
                "payload": {
                    "plan_id": receipt.plan_id,
                    "plan_digest": receipt.plan_digest,
                    "subject_digest": receipt.subject_digest,
                    "source_digest": receipt.source_digest,
                    "receipt_id": receipt.receipt_id,
                    "receipt_digest": receipt.digest,
                    "target_format": receipt.target_format,
                    "alias_order": list(receipt.alias_order),
                    "certificate_order": [list(item) for item in receipt.certificate_order],
                    "approval_sequence": [item.to_public_dict()
                                          for item in receipt.approval_sequence],
                },
            })
            for approval in receipt.approval_sequence:
                records.append({
                    "kind": "approval-redeemed",
                    "payload": {
                        "plan_id": receipt.plan_id,
                        "subject_digest": receipt.subject_digest,
                        "approval_id": approval.approval_id,
                        "approver": approval.approver,
                        "receipt_id": receipt.receipt_id,
                        "source_digest": receipt.source_digest,
                    },
                })
        return cls.from_records(records)

    @property
    def ok(self):
        return not any(item.get("severity") == "critical" for item in self.findings)

    @property
    def critical(self):
        return [item for item in self.findings if item.get("severity") == "critical"]

    @property
    def notices(self):
        return [item for item in self.findings if item.get("severity") != "critical"]

    def to_public_dict(self):
        return {
            "ok": self.ok,
            "findings": list(self.findings),
            "replayed_approvals": list(self.replayed_approvals),
        }

    def find_replayed_approvals(self):
        return list(self.replayed_approvals)

    @property
    def replays(self):
        return list(self.replayed_approvals)

    def has_replays(self):
        return bool(self.replayed_approvals)


def audit_public_records(records):
    """Audit exported public records without access to the source keystore."""
    if isinstance(records, HandoffLedger):
        records = records.records
    elif isinstance(records, (py23basestring, bytes, bytearray)):
        records = json.loads(records)
        if isinstance(records, dict):
            records = records.get("records", [])
    elif isinstance(records, dict):
        if records.get("kind") == _RECEIPT_KIND:
            records = [records]
        else:
            records = records.get("records", [])
    if not isinstance(records, (list, tuple)):
        records = list(records or [])
    if records and isinstance(records[0], HandoffReceipt):
        return HandoffAudit.from_receipts(records)
    if records and isinstance(records[0], dict) and records[0].get("kind") == _RECEIPT_KIND:
        return HandoffAudit.from_receipts(records)
    return HandoffAudit.from_records(records)


# Friendly alias used by callers that describe the ledger as a handoff log.
audit_handoff_records = audit_public_records


def audit_receipts(receipts):
    """Group public receipts and expose repeated redemption of approvals."""
    return HandoffAudit.from_receipts(receipts)


def build_handoff_plan(source, target_format, alias_order=None, approvals=None,
                       **kwargs):
    """Convenience wrapper around :class:`HandoffPlan`."""
    return HandoffPlan(source, target_format, alias_order=alias_order,
                       approvals=approvals, **kwargs)


create_handoff_plan = build_handoff_plan
build_plan = build_handoff_plan


def verify_handoff(plan, receiver, receipt=None, **kwargs):
    """Convenience wrapper around :meth:`HandoffPlan.verify_receiver`."""
    if not isinstance(plan, HandoffPlan):
        raise TypeError("plan must be a HandoffPlan")
    return plan.verify_receiver(receiver, receipt=receipt, **kwargs)


def load_public_projection(source, store_password=None):
    """Load only the public projection of a keystore source."""
    return PublicProjection.coerce(source, store_password=store_password,
                                   try_decrypt_keys=False)


public_projection = load_public_projection
