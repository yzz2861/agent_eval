# vim: set et ai ts=4 sts=4 sw=4:
"""
Forensic receipts for JKS/JCEKS entry catalogs.

Historical JKS manifests were produced by two kinds of legacy archival
tools: some verified the whole-store integrity digest, others merely
counted the entries.  This module produces *re-verifiable* forensic
receipts for the entry catalog of a keystore, recording exactly which
capabilities the producing tool had and which read phases were
performed, so that receipts from different tools can be compared and
the missing classes of evidence can be identified precisely.

Core semantics:

* **Source capability** -- each receipt declares the evidence classes
  its producing tool is *able* to gather (tool.capability) and the
  read phases it actually went through (tool.read_phases).

* **Store trust is store-level only** -- the store trust level is
  derived exclusively from store-level evidence classes.  A single
  entry read (e.g. a public certificate whose content happens to match
  across two tools) is entry-level evidence and can never raise the
  trust level of the whole store.

* **Re-verifiable** -- a receipt is a deterministic function of the
  keystore bytes, the store password and the tool profile.  Anyone
  holding the same keystore can regenerate the receipt and compare
  receipt_sha256 (or call verify_receipt()).
"""

from __future__ import print_function
import hashlib
import json

from .jks import KeyStore, MAGIC_NUMBER_JKS, MAGIC_NUMBER_JCEKS
from .jks import PrivateKeyEntry, SecretKeyEntry, TrustedCertEntry
from .util import KeystoreSignatureException, BadKeystoreFormatException
from .util import b4

RECEIPT_FORMAT = "jks-forensic-receipt/1"
COMPARISON_FORMAT = "jks-forensic-comparison/1"

# ---------------------------------------------------------------------------
# Evidence classes
# ---------------------------------------------------------------------------

#: The whole-store integrity digest was verified against the password.
EVIDENCE_STORE_INTEGRITY = "store-integrity"
#: Every entry was parsed; alias/type/timestamp metadata is known.
EVIDENCE_ENTRY_CATALOG = "entry-catalog"
#: Cryptographic fingerprints of (public) entry content were computed.
EVIDENCE_ENTRY_FINGERPRINTS = "entry-fingerprints"
#: At least one key entry was decrypted and its material fingerprinted.
EVIDENCE_ENTRY_DECRYPTION = "entry-decryption"
#: Only the number of entries is known.
EVIDENCE_ENTRY_COUNT = "entry-count"

ALL_EVIDENCE_CLASSES = (
    EVIDENCE_STORE_INTEGRITY,
    EVIDENCE_ENTRY_CATALOG,
    EVIDENCE_ENTRY_FINGERPRINTS,
    EVIDENCE_ENTRY_DECRYPTION,
    EVIDENCE_ENTRY_COUNT,
)

#: Subsumption between evidence classes: gathering the key class
#: necessarily yields the value classes as well.  Used when computing
#: missing evidence, so that e.g. a cataloged store is not reported as
#: "missing" the entry count it trivially implies.
_EVIDENCE_IMPLIES = {
    EVIDENCE_ENTRY_CATALOG: (EVIDENCE_ENTRY_COUNT,),
}


def _evidence_closure(evidence):
    """Expands a set of evidence classes with everything they imply."""
    closure = set(evidence)
    changed = True
    while changed:
        changed = False
        for cls in list(closure):
            for implied in _EVIDENCE_IMPLIES.get(cls, ()):
                if implied not in closure:
                    closure.add(implied)
                    changed = True
    return closure

# ---------------------------------------------------------------------------
# Store trust levels (ordered, weakest first)
# ---------------------------------------------------------------------------

TRUST_UNKNOWN = "unknown"
TRUST_COUNTED = "counted"
TRUST_CATALOGED = "cataloged"
TRUST_INTEGRITY_VERIFIED = "integrity-verified"

TRUST_LEVELS = (
    TRUST_UNKNOWN,
    TRUST_COUNTED,
    TRUST_CATALOGED,
    TRUST_INTEGRITY_VERIFIED,
)

# ---------------------------------------------------------------------------
# Read phases
# ---------------------------------------------------------------------------

PHASE_COUNT = "count"              # header read, entries counted only
PHASE_PARSE = "parse"              # entry structures parsed
PHASE_DECRYPT = "decrypt"          # key entries decrypted with a password
PHASE_VERIFY = "verify"            # whole-store integrity digest checked
PHASE_FINGERPRINT = "fingerprint"  # per-entry content fingerprints taken

# ---------------------------------------------------------------------------
# Tool profiles (the two legacy archival tool lineages, plus a middle one)
# ---------------------------------------------------------------------------

TOOL_PROFILES = {
    # Legacy archivist A: verifies the whole-store integrity digest,
    # catalogs every entry and fingerprints all (public) content.
    "integrity": {
        "capability": [EVIDENCE_STORE_INTEGRITY, EVIDENCE_ENTRY_CATALOG,
                       EVIDENCE_ENTRY_FINGERPRINTS, EVIDENCE_ENTRY_DECRYPTION],
    },
    # Parses and fingerprints the catalog, but never checks the
    # whole-store integrity digest.
    "catalog": {
        "capability": [EVIDENCE_ENTRY_CATALOG, EVIDENCE_ENTRY_FINGERPRINTS],
    },
    # Legacy archivist B: only counts the entries.
    "count": {
        "capability": [EVIDENCE_ENTRY_COUNT],
    },
}

DEFAULT_TOOL_NAMES = {
    "integrity": "pyjks-forensic/integrity",
    "catalog": "pyjks-forensic/catalog",
    "count": "pyjks-forensic/count",
}


def _sha256(data):
    return hashlib.sha256(data).hexdigest()


def _canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def receipt_digest(receipt):
    """Returns the SHA-256 hex digest of a receipt's canonical form,
    excluding any previously computed receipt_sha256 field."""
    body = dict((k, v) for k, v in receipt.items() if k != "receipt_sha256")
    return _sha256(_canonical(body))


def derive_store_trust(store_evidence):
    """Derives the whole-store trust level from *store-level* evidence
    classes only.

    Entry-level agreement (e.g. one public certificate whose content
    matches across tools) is deliberately not an input here: a single
    entry read can never raise the trust level of the whole store.
    """
    evidence = set(store_evidence)
    if EVIDENCE_STORE_INTEGRITY in evidence:
        return TRUST_INTEGRITY_VERIFIED
    if EVIDENCE_ENTRY_CATALOG in evidence and \
       EVIDENCE_ENTRY_FINGERPRINTS in evidence:
        return TRUST_CATALOGED
    if EVIDENCE_ENTRY_COUNT in evidence:
        return TRUST_COUNTED
    return TRUST_UNKNOWN


def _fingerprint_entry(entry):
    """Returns (fingerprints, entry_evidence) for a parsed entry.

    Only public material is fingerprinted unless the entry has been
    decrypted; encrypted key material is never claimed as evidence.
    """
    fingerprints = {}
    evidence = [EVIDENCE_ENTRY_CATALOG]

    if isinstance(entry, TrustedCertEntry):
        fingerprints["cert_sha256"] = _sha256(entry.cert)
        evidence.append(EVIDENCE_ENTRY_FINGERPRINTS)
    elif isinstance(entry, PrivateKeyEntry):
        chain = entry.cert_chain or []
        fingerprints["cert_chain_sha256"] = [_sha256(cert) for _type, cert in chain]
        evidence.append(EVIDENCE_ENTRY_FINGERPRINTS)
        if entry.is_decrypted():
            fingerprints["pkey_pkcs8_sha256"] = _sha256(entry.pkey_pkcs8)
            evidence.append(EVIDENCE_ENTRY_DECRYPTION)
    elif isinstance(entry, SecretKeyEntry):
        if entry.is_decrypted():
            fingerprints["key_sha256"] = _sha256(entry.key)
            evidence.append(EVIDENCE_ENTRY_FINGERPRINTS)
            evidence.append(EVIDENCE_ENTRY_DECRYPTION)

    return fingerprints, evidence


def _entry_record(entry):
    fingerprints, evidence = _fingerprint_entry(entry)
    return {
        "alias": entry.alias,
        "entry_type": type(entry).__name__,
        "timestamp": entry.timestamp,
        "is_decrypted": bool(entry.is_decrypted()),
        "fingerprints": fingerprints,
        "evidence": evidence,
    }


def _read_header(data):
    """Minimal read: magic, format version and entry count only."""
    if len(data) < 12:
        raise BadKeystoreFormatException("Insufficient data for keystore header")
    magic = data[:4]
    if magic == MAGIC_NUMBER_JKS:
        store_type = "jks"
    elif magic == MAGIC_NUMBER_JCEKS:
        store_type = "jceks"
    else:
        raise BadKeystoreFormatException("Not a JKS or JCEKS keystore"
                                         " (magic number wrong; expected"
                                         " FEEDFEED or CECECECE)")
    version = b4.unpack_from(data, 4)[0]
    entry_count = b4.unpack_from(data, 8)[0]
    return store_type, version, entry_count


def generate_receipt(path, store_password=None, profile="integrity",
                     tool_name=None):
    """Generates a forensic receipt for the entry catalog of the JKS/JCEKS
    keystore at *path*.

    :param str path: Path to the keystore file.
    :param str store_password: Store password; required for the
      'integrity' profile to actually verify the store digest.  If
      None, the integrity check is honestly recorded as skipped.
    :param str profile: One of 'integrity', 'catalog' or 'count';
      selects which legacy tool capability is exercised.
    :param str tool_name: Name recorded as the receipt's source tool.
    :returns: The receipt as a dict (JSON-serializable).
    """
    if profile not in TOOL_PROFILES:
        raise ValueError("Unknown tool profile %r; expected one of %s"
                         % (profile, sorted(TOOL_PROFILES)))

    with open(path, "rb") as f:
        data = f.read()

    capability = list(TOOL_PROFILES[profile]["capability"])
    read_phases = []
    store_evidence = []
    entries = []
    integrity = {"algorithm": None, "status": "not-attempted", "detail": ""}
    entry_count = None
    store_type = None
    format_version = None

    if profile == "count":
        # Legacy counter: header only, no entry parsing, no integrity.
        store_type, format_version, entry_count = _read_header(data)
        read_phases.append(PHASE_COUNT)
        store_evidence.append(EVIDENCE_ENTRY_COUNT)
        integrity = {"algorithm": "SHA-1", "status": "skipped",
                     "detail": "tool capability limited to counting entries"}
    else:
        _magic_type, format_version, _count = _read_header(data)
        if profile == "integrity":
            password_for_load = store_password
            # decrypting with a None password is meaningless; only try
            # when a password was actually supplied
            try_decrypt = store_password is not None
        else:  # catalog
            password_for_load = None  # skip integrity check entirely
            try_decrypt = False
            integrity = {"algorithm": "SHA-1", "status": "skipped",
                         "detail": "tool capability does not include"
                                   " integrity verification"}

        try:
            ks = KeyStore.loads(data, password_for_load,
                                try_decrypt_keys=try_decrypt)
            integrity_failed = None
        except KeystoreSignatureException as e:
            # A failed verification is itself forensic evidence; fall back
            # to an unverified parse so the catalog is still recorded.
            integrity_failed = str(e)
            ks = KeyStore.loads(data, None, try_decrypt_keys=False)

        store_type = ks.store_type
        entry_count = len(ks.entries)
        read_phases.append(PHASE_PARSE)
        store_evidence.append(EVIDENCE_ENTRY_CATALOG)

        if profile == "integrity":
            if store_password is None:
                integrity = {"algorithm": "SHA-1", "status": "skipped",
                             "detail": "no store password supplied"}
            elif integrity_failed is not None:
                integrity = {"algorithm": "SHA-1", "status": "failed",
                             "detail": integrity_failed}
            else:
                integrity = {"algorithm": "SHA-1", "status": "verified",
                             "detail": "whole-store digest matches password"}
                store_evidence.append(EVIDENCE_STORE_INTEGRITY)
                read_phases.append(PHASE_VERIFY)
            if try_decrypt and any(e.is_decrypted() for e in ks.entries.values()):
                read_phases.append(PHASE_DECRYPT)

        for alias in sorted(ks.entries):
            entries.append(_entry_record(ks.entries[alias]))

        if any(EVIDENCE_ENTRY_FINGERPRINTS in e["evidence"] for e in entries):
            store_evidence.append(EVIDENCE_ENTRY_FINGERPRINTS)
            read_phases.append(PHASE_FINGERPRINT)
        if any(EVIDENCE_ENTRY_DECRYPTION in e["evidence"] for e in entries):
            store_evidence.append(EVIDENCE_ENTRY_DECRYPTION)

    receipt = {
        "receipt_format": RECEIPT_FORMAT,
        "tool": {
            "name": tool_name or DEFAULT_TOOL_NAMES[profile],
            "profile": profile,
            "capability": capability,
            "read_phases": read_phases,
        },
        "store": {
            "file_sha256": _sha256(data),
            "file_size": len(data),
            "store_type": store_type,
            "format_version": format_version,
            "entry_count": entry_count,
            "integrity": integrity,
            "evidence": store_evidence,
            "trust_level": derive_store_trust(store_evidence),
        },
        "entries": entries,
    }
    receipt["receipt_sha256"] = receipt_digest(receipt)
    return receipt


def verify_receipt(receipt, path, store_password=None):
    """Re-verifies a forensic receipt against the keystore at *path*.

    Regenerates the receipt with the same tool profile and compares the
    evidence-bearing content.  Returns a dict with a boolean 'valid'
    flag and a list of human-readable 'problems'.
    """
    problems = []
    if receipt.get("receipt_format") != RECEIPT_FORMAT:
        problems.append("unsupported receipt format %r"
                        % receipt.get("receipt_format"))
    if receipt.get("receipt_sha256") != receipt_digest(receipt):
        problems.append("receipt is not self-consistent:"
                        " receipt_sha256 does not match its content")

    profile = receipt.get("tool", {}).get("profile", "integrity")
    tool_name = receipt.get("tool", {}).get("name")
    regenerated = generate_receipt(path, store_password=store_password,
                                   profile=profile, tool_name=tool_name)

    for section in ("store", "entries"):
        if regenerated[section] != receipt.get(section):
            problems.append("section %r does not match the keystore at %s"
                            % (section, path))
    return {"valid": not problems, "problems": problems,
            "regenerated_receipt_sha256": regenerated["receipt_sha256"]}


def _entry_fingerprint_index(receipt):
    """Maps alias -> comparable fingerprint dict for a receipt."""
    index = {}
    for entry in receipt.get("entries", []):
        index[entry["alias"]] = entry.get("fingerprints", {})
    return index


def compare_receipts(receipt_a, receipt_b):
    """Compares two forensic receipts, typically produced by different
    archival tools, and identifies exactly which classes of evidence are
    missing on each side.

    Store trust levels are reported as recorded on each receipt; they
    are never re-derived from entry-level agreement.  Where public
    certificate content happens to match for an entry, an explicit
    finding notes that this single-entry read does not raise the
    whole-store trust level.
    """
    store_a = receipt_a.get("store", {})
    store_b = receipt_b.get("store", {})
    evidence_a = _evidence_closure(store_a.get("evidence", []))
    evidence_b = _evidence_closure(store_b.get("evidence", []))
    evidence_union = evidence_a | evidence_b

    fps_a = _entry_fingerprint_index(receipt_a)
    fps_b = _entry_fingerprint_index(receipt_b)
    aliases_a = set(fps_a)
    aliases_b = set(fps_b)
    common = sorted(aliases_a & aliases_b)

    fingerprint_match, fingerprint_mismatch, unverifiable = [], [], []
    for alias in common:
        # compare on the fingerprint keys both sides actually gathered;
        # extra evidence on one side (e.g. decryption proof) does not
        # turn an otherwise matching public entry into a mismatch
        shared_keys = set(fps_a[alias]) & set(fps_b[alias])
        if not shared_keys:
            unverifiable.append(alias)
        elif all(fps_a[alias][k] == fps_b[alias][k] for k in shared_keys):
            fingerprint_match.append(alias)
        else:
            fingerprint_mismatch.append(alias)

    findings = []
    pairs = (("A", receipt_a, sorted(evidence_union - evidence_a)),
             ("B", receipt_b, sorted(evidence_union - evidence_b)))
    for label, receipt, missing in pairs:
        for cls in missing:
            findings.append("receipt %s (%s) lacks evidence class '%s'"
                            % (label, receipt.get("tool", {}).get("name"), cls))
    if EVIDENCE_STORE_INTEGRITY in evidence_union - evidence_a:
        findings.append("receipt A cannot attest whole-store integrity;"
                        " its catalog may be incomplete or altered")
    if EVIDENCE_STORE_INTEGRITY in evidence_union - evidence_b:
        findings.append("receipt B cannot attest whole-store integrity;"
                        " its catalog may be incomplete or altered")
    for alias in unverifiable:
        findings.append("entry '%s': content cannot be compared; at least"
                        " one side lacks '%s' evidence"
                        % (alias, EVIDENCE_ENTRY_FINGERPRINTS))
    for alias in fingerprint_match:
        findings.append("entry '%s': public content matches across tools,"
                        " but a single-entry read does not raise the"
                        " whole-store trust level" % alias)

    return {
        "comparison_format": COMPARISON_FORMAT,
        "tools": {
            "a": receipt_a.get("tool", {}),
            "b": receipt_b.get("tool", {}),
        },
        "stores": {
            "same_file": store_a.get("file_sha256") is not None
                         and store_a.get("file_sha256") == store_b.get("file_sha256"),
            "store_type": {"a": store_a.get("store_type"),
                           "b": store_b.get("store_type")},
            "entry_count": {"a": store_a.get("entry_count"),
                            "b": store_b.get("entry_count"),
                            "match": store_a.get("entry_count") == store_b.get("entry_count")},
            "trust_level": {"a": store_a.get("trust_level"),
                            "b": store_b.get("trust_level")},
            "evidence": {"a": sorted(evidence_a), "b": sorted(evidence_b)},
            "missing_evidence": {
                "a": sorted(evidence_union - evidence_a),
                "b": sorted(evidence_union - evidence_b),
            },
        },
        "entries": {
            "only_in_a": sorted(aliases_a - aliases_b),
            "only_in_b": sorted(aliases_b - aliases_a),
            "fingerprint_match": fingerprint_match,
            "fingerprint_mismatch": fingerprint_mismatch,
            "unverifiable": unverifiable,
        },
        "findings": findings,
    }
