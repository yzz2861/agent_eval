"""Secure, policy-driven pcap-ng export.

This module is intentionally conservative: a capture file is untrusted input,
and an outbound copy is only produced after its blocks have been classified
and the freshly written output has been scanned again independently.

The important defaults are:

* Decryption Secrets Blocks (DSB, type ``0x0000000A``) are *secret* and are
  never copied to a public output.
* Unknown / custom block types are *review required* and are not copied to a
  public output unless the policy explicitly approves their numeric type.
* Only known, non-comment options are copied by default. Custom/unknown
  options must be explicitly approved as well.
* The source stream is opened read-only and never rewritten.
"""

import hashlib
import io
import json
import os
import tempfile
from enum import Enum

try:
    from collections.abc import Mapping
except ImportError:  # pragma: no cover - Python 2 compatibility
    from collections import Mapping

import pcapng.blocks as blocks
from pcapng.constants.block_types import BLK_DECRYPTION_SECRETS
from pcapng.exceptions import (
    PcapngExportError,
    RestrictedBlockError,
    RestrictedOutputError,
    UnapprovedBlockError,
    UnsafeDestinationError,
)
from pcapng.scanner import FileScanner
from pcapng.structs import Options, write_bytes_padded, write_int
from pcapng.writer import FileWriter

# Convenient re-exports for policy users.
DecryptionSecrets = blocks.DecryptionSecrets
UnknownBlock = blocks.UnknownBlock


class BlockClassification(str, Enum):
    """Security classification assigned to a pcap-ng block."""

    SAFE = "safe"
    SECRET = "secret"
    UNKNOWN = "unknown"
    RESTRICTED = "unknown"
    CUSTOM = "unknown"


class ExportMode(str, Enum):
    """Supported outbound dispositions.

    ``CLEANUP`` removes restricted blocks from the public output. ``REJECT``
    aborts if any restricted block is present. ``PRESERVE`` keeps restricted
    blocks in a separate quarantine artifact while the public output remains
    clean. The aliases make the intent readable at call sites.
    """

    CLEANUP = "cleanup"
    REJECT = "reject"
    PRESERVE = "preserve"

    # Common synonyms used by callers / CLIs.
    SANITIZE = "cleanup"
    CLEAN = "cleanup"
    SCRUB = "cleanup"
    STRICT = "reject"
    REFUSE = "reject"
    RETAIN = "preserve"
    QUARANTINE = "preserve"
    KEEP = "preserve"

    @classmethod
    def _missing_(cls, value):
        aliases = {
            "clean": "cleanup",
            "sanitize": "cleanup",
            "sanitised": "cleanup",
            "sanitized": "cleanup",
            "scrub": "cleanup",
            "strict": "reject",
            "refuse": "reject",
            "deny": "reject",
            "retain": "preserve",
            "keep": "preserve",
            "quarantine": "preserve",
        }
        target = aliases.get(str(value).lower(), str(value).lower())
        for member in cls:
            if member.value == target:
                return member
        return None


# Explicit classification table. Keeping block types here (rather than
# inferring from a class name) makes the security decision stable even when a
# new block class is added to the library.
SECRET_BLOCK_TYPES = frozenset({BLK_DECRYPTION_SECRETS})

# Explicit, public classification table for the block types this library
# understands. Anything not in this table is review-required (unknown).
BLOCK_CLASSIFICATIONS = {
    0x00000001: BlockClassification.SAFE,
    0x00000002: BlockClassification.SAFE,
    0x00000003: BlockClassification.SAFE,
    0x00000004: BlockClassification.SAFE,
    0x00000005: BlockClassification.SAFE,
    0x00000006: BlockClassification.SAFE,
    0x00000007: BlockClassification.SAFE,
    0x00000008: BlockClassification.SAFE,
    BLK_DECRYPTION_SECRETS: BlockClassification.SECRET,
    0x0A0D0D0A: BlockClassification.SAFE,
}

BLOCK_TYPE_NAMES = {
    BLK_DECRYPTION_SECRETS: "Decryption Secrets Block",
    0x00000000: "Reserved",
    0x00000001: "Interface Description Block",
    0x00000002: "Packet Block",
    0x00000003: "Simple Packet Block",
    0x00000004: "Name Resolution Block",
    0x00000005: "Interface Statistics Block",
    0x00000006: "Enhanced Packet Block",
    0x00000007: "IRIG Timestamp Block",
    0x00000008: "ARINC 429 Block",
    0x0A0D0D0A: "Section Header Block",
}

# Options that are never copied implicitly. Comments often contain operational
# context; custom options are opaque and may contain secrets.
SENSITIVE_OPTION_NAMES = frozenset(
    {
        "opt_comment",
        "custom_str_safe",
        "custom_bytes_safe",
        "custom_str",
        "custom_bytes",
    }
)


def block_type_of(block_or_type):
    if isinstance(block_or_type, int):
        return block_or_type
    magic = getattr(block_or_type, "magic_number", None)
    if magic is None:
        magic = getattr(block_or_type, "block_type", None)
    return magic


def block_type_name(block_or_type):
    btype = block_type_of(block_or_type)
    if btype is None:
        return "Unknown Block"
    if btype in BLOCK_TYPE_NAMES:
        return BLOCK_TYPE_NAMES[btype]
    return "Unknown/Custom Block 0x{0:08X}".format(btype)


def classify_block(block_or_type):
    """Return the :class:`BlockClassification` for a block or type value."""

    btype = block_type_of(block_or_type)
    if btype in BLOCK_CLASSIFICATIONS:
        return BLOCK_CLASSIFICATIONS[btype]
    if btype in SECRET_BLOCK_TYPES:
        return BlockClassification.SECRET
    if isinstance(block_or_type, blocks.UnknownBlock):
        return BlockClassification.UNKNOWN
    if getattr(block_or_type, "security_classification", None) == "secret":
        return BlockClassification.SECRET
    if btype is None:
        return BlockClassification.UNKNOWN
    if btype in blocks.KNOWN_BLOCKS or btype == 0x0A0D0D0A:
        return BlockClassification.SAFE
    return BlockClassification.UNKNOWN


def is_secret_block(block_or_type):
    return classify_block(block_or_type) == BlockClassification.SECRET


is_secret_block_type = is_secret_block


def is_unknown_block(block_or_type):
    return classify_block(block_or_type) == BlockClassification.UNKNOWN


def is_restricted_block(block_or_type, approved_block_types=()):
    """Whether a block must not be copied to a public output."""

    classification = classify_block(block_or_type)
    if classification == BlockClassification.SECRET:
        return True
    if classification == BlockClassification.UNKNOWN:
        approved = set(approved_block_types)
        return not (
            "*" in approved or block_type_of(block_or_type) in approved
        )
    return False


def _mode_value(mode):
    if isinstance(mode, ExportMode):
        return mode.value
    if mode is None:
        return ExportMode.CLEANUP.value
    value = str(mode).lower()
    aliases = {
        "clean": "cleanup",
        "sanitize": "cleanup",
        "sanitised": "cleanup",
        "sanitized": "cleanup",
        "scrub": "cleanup",
        "strict": "reject",
        "refuse": "reject",
        "deny": "reject",
        "retain": "preserve",
        "keep": "preserve",
        "quarantine": "preserve",
    }
    value = aliases.get(value, value)
    if value not in ("cleanup", "reject", "preserve"):
        raise ValueError("unknown export mode: {0!r}".format(mode))
    return value


class ExportPolicy(object):
    """Policy controlling what may cross the outbound boundary.

    :param mode:
        One of ``"cleanup"``, ``"reject"`` or ``"preserve"`` (or an
        :class:`ExportMode`).
    :param allow_unknown_blocks:
        Explicitly approve unknown/custom block types for public copying.
        This is deliberately opt-in; without it they are review-required.
    :param approved_block_types:
        Additional numeric block types approved for public copying (useful for
        a reviewed custom block).
    :param allowed_options:
        Optional iterable of option names or numeric codes to preserve. If not
        given, all known non-comment options are allowed. Custom options still
        require ``allow_unknown_options=True``.
    :param allow_unknown_options:
        Preserve options whose codes are not in the block's schema.
    :param include_comments:
        Preserve ``opt_comment`` (disabled by default).
    :param quarantine:
        Optional path/file-like destination for restricted block copies in
        preserve mode (or cleanup mode when explicitly requested).
    """

    def __init__(
        self,
        mode=ExportMode.CLEANUP,
        allow_unknown_blocks=False,
        approved_block_types=None,
        allowed_options=None,
        allowed_option_names=None,
        allow_unknown_options=False,
        include_comments=False,
        quarantine=None,
        secret_action=None,
        unknown_action=None,
        retain_restricted_in_output=False,
        allow_unknown=None,
        preserve_secrets=False,
        quarantine_secrets=None,
        quarantine_path=None,
        secret_policy=None,
        unknown_policy=None,
        secret_mode=None,
        unknown_mode=None,
        allow_comments=None,
        strip_comments=True,
    ):
        if allow_unknown is not None:
            allow_unknown_blocks = allow_unknown
        if preserve_secrets and _mode_value(mode) == "cleanup":
            mode = ExportMode.PRESERVE
        if secret_policy is not None:
            secret_action = secret_policy
        if unknown_policy is not None:
            unknown_action = unknown_policy
        if secret_mode is not None:
            secret_action = secret_mode
        if unknown_mode is not None:
            unknown_action = unknown_mode
        if allow_comments is not None:
            include_comments = allow_comments
        elif not strip_comments:
            include_comments = True
        self.mode = _mode_value(mode)
        self.allow_unknown_blocks = bool(allow_unknown_blocks)
        if approved_block_types is None:
            approved = set()
        elif isinstance(approved_block_types, int):
            approved = {approved_block_types}
        else:
            approved = set(approved_block_types)
        if self.allow_unknown_blocks:
            # Approval of "all unknown" is explicit but still only applies to
            # unknown blocks, never to secret blocks.
            approved.add("*")
        self.approved_block_types = frozenset(approved)
        if allowed_options is None:
            allowed_options = allowed_option_names
        if isinstance(allowed_options, (str, int)):
            allowed_options = {allowed_options}
        self.allowed_options = allowed_options
        self.allow_unknown_options = bool(allow_unknown_options)
        self.include_comments = bool(include_comments)
        self.quarantine = quarantine
        if self.quarantine is None and quarantine_path is not None:
            self.quarantine = quarantine_path
        if self.quarantine is None and quarantine_secrets is not None:
            self.quarantine = quarantine_secrets
        if self.quarantine is False:
            self.quarantine = None
        self.secret_action = secret_action
        self.unknown_action = unknown_action
        # Retaining restricted blocks in the public output is intentionally
        # possible only for forensic tooling and disables publication.
        self.retain_restricted_in_output = bool(retain_restricted_in_output)

    def is_approved_block_type(self, block_or_type):
        btype = block_type_of(block_or_type)
        return "*" in self.approved_block_types or btype in self.approved_block_types

    def is_public_block(self, block):
        classification = classify_block(block)
        if classification == BlockClassification.SECRET:
            return self.retain_restricted_in_output
        if classification == BlockClassification.UNKNOWN:
            return self.is_approved_block_type(block)
        return True

    def disposition(self, block):
        """Return ``copy``, ``drop``, ``quarantine`` or ``reject``."""

        classification = classify_block(block)
        if classification == BlockClassification.SAFE:
            return "copy"
        if classification == BlockClassification.SECRET:
            if self.retain_restricted_in_output:
                return "copy"
            if self.secret_action is not None:
                return self._normalise_action(self.secret_action)
            if self.mode == "reject":
                return "reject"
            return "quarantine"

        # Unknown/custom block.
        if self.is_approved_block_type(block):
            return "copy"
        if self.retain_restricted_in_output:
            return "copy"
        if self.unknown_action is not None:
            return self._normalise_action(self.unknown_action)
        if self.mode == "reject":
            return "reject"
        return "quarantine" if self.mode == "preserve" else "drop"

    @staticmethod
    def _normalise_action(action):
        value = str(action).lower()
        aliases = {
            "strip": "drop",
            "remove": "drop",
            "omit": "drop",
            "fail": "reject",
            "error": "reject",
            "retain": "copy",
            "keep": "copy",
            "isolate": "quarantine",
            "save": "quarantine",
        }
        value = aliases.get(value, value)
        if value not in ("copy", "drop", "quarantine", "reject"):
            raise ValueError("unknown block action: {0!r}".format(action))
        return value

    def allowed_option_codes(self, options):
        """Resolve the option-code allowlist for an :class:`Options` object."""

        if self.allowed_options is None:
            codes = set()
            for code, option in options.schema.items():
                if option.name in SENSITIVE_OPTION_NAMES:
                    continue
                codes.add(code)
            if self.allow_unknown_options:
                codes.update(c for c in options.data if c not in options.schema)
        else:
            codes = set()
            for item in self.allowed_options:
                if isinstance(item, int):
                    codes.add(item)
                else:
                    code = options._field_names.get(item)
                    if code is not None:
                        codes.add(code)
        if self.include_comments:
            codes.add(1)
        return codes

    def as_dict(self):
        return {
            "mode": self.mode,
            "allow_unknown_blocks": self.allow_unknown_blocks,
            "approved_block_types": sorted(
                x for x in self.approved_block_types if isinstance(x, int)
            ),
            "allow_unknown_options": self.allow_unknown_options,
            "include_comments": self.include_comments,
            "retain_restricted_in_output": self.retain_restricted_in_output,
            "secret_action": self.secret_action,
            "unknown_action": self.unknown_action,
        }

    def export(self, source, destination=None, **kwargs):
        return export_capture(source, destination, policy=self, **kwargs)

    sanitize = export

    def scan(self, source):
        return scan_restricted(source, self)


class ExportAudit(Mapping):
    """Public audit data.

    It contains only block classifications, counts, lengths and opaque
    fingerprints. Secret payload bytes are never stored in the audit.
    """

    def __init__(self, data):
        self._data = data

    def __getitem__(self, key):
        return self._data[key]

    def __iter__(self):
        return iter(self._data)

    def __len__(self):
        return len(self._data)

    def __getattr__(self, name):
        try:
            return self._data[name]
        except KeyError as exc:
            raise AttributeError(name) from exc

    def to_dict(self):
        return dict(self._data)

    as_dict = to_dict

    @property
    def data(self):
        return self._data

    def to_json(self, **kwargs):
        kwargs.setdefault("sort_keys", True)
        return json.dumps(self._data, **kwargs)

    def __repr__(self):
        return "<ExportAudit {0}>".format(self.to_json())


class ExportResult(object):
    """Result returned by :func:`export_capture`."""

    def __init__(
        self, audit, destination=None, quarantine_path=None, content=None
    ):
        self.audit = audit
        self.destination = destination
        self.quarantine_path = quarantine_path
        self._content = content

    @property
    def mode(self):
        return self.audit["mode"]

    @property
    def published(self):
        return self.audit["published"]

    @property
    def readback_verified(self):
        return self.audit["readback_verified"]

    @property
    def sections(self):
        return self.audit["sections"]

    @property
    def packets(self):
        return self.audit["packets"]

    @property
    def interfaces(self):
        return self.audit["interfaces"]

    @property
    def secret_blocks(self):
        return self.audit["secret_blocks"]

    @property
    def unknown_blocks(self):
        return self.audit["unknown_blocks"]

    @property
    def removed_blocks(self):
        return self.audit["removed_blocks"]

    @property
    def quarantined_blocks(self):
        return self.audit["quarantined_blocks"]

    @property
    def content(self):
        return self._content

    @property
    def output_path(self):
        return self.destination

    published_path = output_path

    @property
    def audit_report(self):
        return self.audit

    @property
    def secrets(self):
        return self.secret_blocks

    @property
    def unknown(self):
        return self.unknown_blocks

    @property
    def quarantined(self):
        return self.quarantined_blocks

    @property
    def removed(self):
        return self.removed_blocks

    @property
    def restricted(self):
        return self.audit["restricted_blocks"]

    @property
    def is_published(self):
        return self.published

    @property
    def verified(self):
        return self.readback_verified

    def __bool__(self):
        return bool(self.published)

    __nonzero__ = __bool__

    def __repr__(self):
        return "<ExportResult published={0} destination={1!r} sections={2}>".format(
            self.published, self.destination, self.sections
        )


class CaptureSanitizer(object):
    """Reusable sanitizer wrapper around :func:`export_capture`."""

    def __init__(self, policy=None, **kwargs):
        self.policy = policy or ExportPolicy(**kwargs)

    def export(self, source, destination=None, **kwargs):
        return export_capture(source, destination, policy=self.policy, **kwargs)

    sanitize = export
    __call__ = export


def _is_path(value):
    return isinstance(value, (str, bytes, os.PathLike))


def _open_source(source):
    if _is_path(source):
        return open(source, "rb"), True
    return source, False


def _normalise_approved(policy):
    return set(policy.approved_block_types)


def _filter_options(options, policy, counters):
    """Copy only allowlisted options, preserving their raw bytes."""

    if options is None:
        return None
    allowed = policy.allowed_option_codes(options)
    raw_data = []
    removed = []
    for code, values in options.data.items():
        if code not in allowed:
            name = options._get_name_alias(code)
            removed.append(name)
            counters["options_removed"] += len(values)
            continue
        option_schema = options.schema.get(code)
        ftype = option_schema.ftype if option_schema is not None else None
        for value in values:
            if option_schema is None:
                if not isinstance(value, (bytes, bytearray)):
                    value = bytes(value)
                raw = value
            else:
                raw = options._encode_value(value, ftype)
            raw_data.append((code, raw))
    if removed:
        counters["removed_option_names"].update(str(x) for x in removed)
    schema = [opt for code, opt in options.schema.items() if code != 0]
    return Options(schema=schema, data=raw_data, endianness=options.endianness)


def _new_section_header(source_shb, policy, counters):
    shb = blocks.SectionHeader(
        endianness=source_shb.endianness,
        version_major=source_shb.version_major,
        version_minor=source_shb.version_minor,
        section_length=-1,
    )
    shb.options = _filter_options(source_shb.options, policy, counters)
    return shb


def _member_kwargs(source):
    kwargs = {}
    for name, field, default in source.schema:
        if name in ("options", "captured_len"):
            continue
        kwargs[name] = getattr(source, name)
    return kwargs


def _copy_member(source, new_section, policy, counters):
    """Build a filtered copy of a known, non-secret member block."""

    # The obsolete Packet Block is converted to an Enhanced Packet Block so a
    # sanitized export does not propagate an obsolete/forbidden block form.
    if isinstance(source, blocks.ObsoletePacket):
        kwargs = _member_kwargs(source)
        kwargs.pop("drops_count", None)
        target = new_section.new_member(blocks.EnhancedPacket, **kwargs)
        target.options = _filter_options(source.options, policy, counters)
        return target

    cls = blocks.KNOWN_BLOCKS[source.magic_number]
    target = new_section.new_member(cls, **_member_kwargs(source))
    if any(name == "options" for name, field, default in source.schema):
        target.options = _filter_options(source.options, policy, counters)
    return target


def _raw_block_bytes(block):
    endianness = getattr(block, "endianness", None)
    if endianness is None and getattr(block, "section", None) is not None:
        endianness = block.section.endianness
    if endianness is None:
        endianness = "="
    payload = block.data
    block_length = 12 + len(payload)
    if len(payload) % 4:
        block_length += 4 - (len(payload) % 4)
    out = io.BytesIO()
    write_int(block.block_type, out, 32, endianness=endianness)
    write_int(block_length, out, 32, endianness=endianness)
    write_bytes_padded(out, payload)
    write_int(block_length, out, 32, endianness=endianness)
    return out.getvalue()


def _secret_fingerprint(block):
    data = getattr(block, "secrets_data", b"") or b""
    return hashlib.sha256(bytes(data)).hexdigest()


def _observation(block, classification, action, section_index, ordinal):
    btype = block_type_of(block)
    item = {
        "section": section_index,
        "index": ordinal,
        "block_type": "0x{0:08X}".format(btype) if btype is not None else None,
        "name": block_type_name(block),
        "classification": classification.value,
        "action": action,
    }
    if classification == BlockClassification.SECRET:
        item["secrets_length"] = int(getattr(block, "secrets_length", 0) or 0)
        item["secrets_type"] = "0x{0:08X}".format(
            int(getattr(block, "secrets_type", 0) or 0)
        )
        item["secrets_fingerprint_sha256"] = _secret_fingerprint(block)
    else:
        data = getattr(block, "data", b"") or b""
        item["payload_length"] = len(data)
        item["payload_fingerprint_sha256"] = hashlib.sha256(bytes(data)).hexdigest()
    return item


def _new_quarantine_shb(source_shb):
    # Quarantine headers intentionally carry no source options: they are an
    # evidence container, not another copy of the capture metadata.
    return blocks.SectionHeader(
        endianness=source_shb.endianness,
        version_major=source_shb.version_major,
        version_minor=source_shb.version_minor,
        section_length=-1,
    )


def _write_restricted_to_quarantine(qstream, source_shb, block, state):
    if qstream is None:
        return
    if state["current_source_shb"] is not source_shb:
        _new_quarantine_shb(source_shb)._write(qstream)
        state["current_source_shb"] = source_shb
    if isinstance(block, blocks.UnknownBlock):
        qstream.write(_raw_block_bytes(block))
    else:
        block._write(qstream)


def _rescan_for_restrictions(stream, policy):
    """Independently scan the written artifact from byte zero."""

    stream.seek(0)
    found = []
    parsed = []
    approved = _normalise_approved(policy)
    for block in FileScanner(stream):
        parsed.append(block)
        if is_restricted_block(block, approved):
            found.append(block)
    return parsed, found


def _fsync_directory(path):
    directory = os.path.dirname(os.path.abspath(path)) or "."
    try:
        fd = os.open(directory, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _publish_temp_file(tmp_path, destination):
    os.replace(tmp_path, destination)
    _fsync_directory(destination)


def _write_quarantine(qdestination, writer_callback):
    """Write quarantine bytes to a path or file-like object."""

    if qdestination is None:
        return None
    if not _is_path(qdestination):
        writer_callback(qdestination)
        return qdestination

    directory = os.path.dirname(os.path.abspath(qdestination)) or "."
    fd, tmp_path = tempfile.mkstemp(
        prefix=".pcapng-quarantine-", suffix=".tmp", dir=directory
    )
    try:
        with os.fdopen(fd, "wb") as qstream:
            writer_callback(qstream)
            qstream.flush()
            os.fsync(qstream.fileno())
        _publish_temp_file(tmp_path, qdestination)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
    return qdestination


def _default_quarantine_path(destination):
    if _is_path(destination):
        return str(destination) + ".quarantine"
    return None


def export_capture(
    source,
    destination=None,
    policy=None,
    mode=ExportMode.CLEANUP,
    quarantine=None,
    **policy_kwargs
):
    """Securely export a pcap-ng capture.

    The source may be a path or a binary file-like object and is only ever
    opened for reading. ``destination`` may be a path (published atomically
    after a clean read-back) or a binary file-like object.

    :returns: an :class:`ExportResult` containing the public audit.
    :raises RestrictedBlockError:
        in reject mode when a secret or unapproved unknown block is present.
    :raises RestrictedOutputError:
        if the independently re-scanned output still contains a restricted
        block; in that case nothing is published.
    """

    if policy is None:
        policy = ExportPolicy(mode=mode, **policy_kwargs)
    elif policy_kwargs:
        raise TypeError("pass either policy or policy keyword arguments")

    if quarantine is not None:
        policy.quarantine = quarantine

    if policy.quarantine is True:
        policy.quarantine = _default_quarantine_path(destination)

    if policy.mode == "preserve" and policy.quarantine is None:
        policy.quarantine = _default_quarantine_path(destination)

    # A source must never be replaced by its own sanitized output.
    if _is_path(source) and _is_path(destination):
        if os.path.realpath(os.fspath(source)) == os.path.realpath(
            os.fspath(destination)
        ):
            raise UnsafeDestinationError(
                "source and destination must be different paths"
            )
    if _is_path(source) and _is_path(policy.quarantine):
        if os.path.realpath(os.fspath(source)) == os.path.realpath(
            os.fspath(policy.quarantine)
        ):
            raise UnsafeDestinationError(
                "quarantine path must not overwrite the read-only source"
            )

    counters = {
        "options_removed": 0,
        "removed_option_names": set(),
    }
    audit_data = {
        "mode": policy.mode,
        "source_read_only": True,
        "published": False,
        "readback_verified": False,
        "sections": 0,
        "packets": 0,
        "interfaces": 0,
        "blocks_read": 0,
        "blocks_copied": 0,
        "secret_blocks": [],
        "unknown_blocks": [],
        "removed_blocks": [],
        "quarantined_blocks": [],
        "restricted_blocks": [],
        "restricted_in_output": 0,
        "quarantine_path": None,
        "destination": os.fspath(destination) if _is_path(destination) else None,
        "options_removed": 0,
        "removed_option_names": [],
        "policy": policy.as_dict(),
    }

    source_stream, close_source = _open_source(source)
    try:
        source_stream.seek(0)

        destination_is_path = _is_path(destination)
        if destination_is_path:
            dest_dir = os.path.dirname(os.path.abspath(destination)) or "."
            fd, tmp_path = tempfile.mkstemp(
                prefix=".pcapng-export-", suffix=".tmp", dir=dest_dir
            )
            out = os.fdopen(fd, "w+b")
        else:
            tmp_path = None
            out = io.BytesIO()

        qdestination = policy.quarantine
        qstate = {"current_source_shb": None}
        restricted_for_quarantine = []
        current_source_shb = None
        current_new_shb = None
        writer = None
        section_index = -1
        ordinal = 0

        try:
            for block in FileScanner(source_stream):
                ordinal += 1
                audit_data["blocks_read"] += 1

                if isinstance(block, blocks.SectionHeader):
                    section_index += 1
                    current_source_shb = block
                    audit_data["sections"] += 1
                    current_new_shb = _new_section_header(block, policy, counters)
                    writer = FileWriter(out, current_new_shb)
                    continue

                if current_source_shb is None:
                    raise PcapngExportError(
                        "capture does not begin with a section header"
                    )

                classification = classify_block(block)
                action = policy.disposition(block)
                if classification == BlockClassification.SAFE:
                    observation = None
                else:
                    observation = _observation(
                        block,
                        classification,
                        action,
                        section_index,
                        ordinal,
                    )
                    audit_data["restricted_blocks"].append(observation)
                    if classification == BlockClassification.SECRET:
                        audit_data["secret_blocks"].append(observation)
                    else:
                        audit_data["unknown_blocks"].append(observation)

                if action == "reject":
                    error_cls = (
                        UnapprovedBlockError
                        if classification == BlockClassification.UNKNOWN
                        else RestrictedBlockError
                    )
                    raise error_cls(
                        "{0} is restricted by export policy (section {1}); "
                        "no output was published".format(
                            block_type_name(block), section_index
                        )
                    )

                if action in ("drop", "quarantine"):
                    if observation is not None:
                        audit_data["removed_blocks"].append(observation)
                    if action == "quarantine":
                        restricted_for_quarantine.append((current_source_shb, block))
                        if observation is not None:
                            audit_data["quarantined_blocks"].append(observation)
                    continue

                # action == copy
                if classification == BlockClassification.UNKNOWN:
                    if not policy.is_approved_block_type(block):
                        # retain_restricted_in_output is the only way to reach
                        # this; keep the audit explicit.
                        audit_data["restricted_in_output"] += 1
                    out.write(_raw_block_bytes(block))
                    audit_data["blocks_copied"] += 1
                    continue

                if isinstance(block, blocks.DecryptionSecrets):
                    # Only reachable with the explicit forensic escape hatch.
                    block.section = current_new_shb
                    block._write(out)
                    audit_data["restricted_in_output"] += 1
                    audit_data["blocks_copied"] += 1
                    continue

                if isinstance(block, blocks.InterfaceDescription):
                    audit_data["interfaces"] += 1
                if isinstance(block, blocks.BasePacketBlock):
                    audit_data["packets"] += 1
                target = _copy_member(block, current_new_shb, policy, counters)
                writer.write_block(target)
                audit_data["blocks_copied"] += 1

            if current_source_shb is None:
                raise PcapngExportError("empty capture: no section header")

            out.flush()
            if destination_is_path:
                os.fsync(out.fileno())

            # Write restricted material only to the quarantine artifact.
            if restricted_for_quarantine:
                if qdestination is None:
                    # No raw quarantine sink: metadata-only isolation.
                    pass
                else:
                    def _write_all_quarantine(qstream):
                        for source_shb, restricted in restricted_for_quarantine:
                            _write_restricted_to_quarantine(
                                qstream, source_shb, restricted, qstate
                            )

                    qpath = _write_quarantine(qdestination, _write_all_quarantine)
                    if _is_path(qpath):
                        audit_data["quarantine_path"] = os.fspath(qpath)
                    elif qpath is not None:
                        audit_data["quarantine_path"] = getattr(
                            qpath, "name", None
                        )

            # Independent read-back from byte zero; never trust the writer's
            # in-memory state for the publication decision. For path outputs
            # open a separate file descriptor so the bytes on disk are what get
            # verified, not a writable stream's cache.
            try:
                if destination_is_path:
                    with open(tmp_path, "rb") as verify_stream:
                        parsed, restricted = _rescan_for_restrictions(
                            verify_stream, policy
                        )
                else:
                    verify_stream = io.BytesIO(out.getvalue())
                    parsed, restricted = _rescan_for_restrictions(
                        verify_stream, policy
                    )
            except Exception as exc:
                raise RestrictedOutputError(
                    "independent read-back failed; output not published: "
                    "{0}".format(type(exc).__name__)
                ) from exc
            audit_data["readback_verified"] = True
            audit_data["restricted_in_output"] = len(restricted)
            section_headers = sum(
                1 for parsed_block in parsed
                if isinstance(parsed_block, blocks.SectionHeader)
            )
            if not parsed or section_headers != audit_data["sections"]:
                raise RestrictedOutputError(
                    "read-back did not reproduce the exported section structure; "
                    "output not published"
                )
            if restricted:
                raise RestrictedOutputError(
                    "read-back found {0} restricted block(s); output not "
                    "published".format(len(restricted))
                )

            audit_data["options_removed"] = counters["options_removed"]
            audit_data["removed_option_names"] = sorted(
                counters["removed_option_names"]
            )
            # Short aliases keep the audit easy to consume in reports.
            audit_data["secrets"] = audit_data["secret_blocks"]
            audit_data["unknown"] = audit_data["unknown_blocks"]
            audit_data["removed"] = audit_data["removed_blocks"]
            audit_data["quarantined"] = audit_data["quarantined_blocks"]
            audit_data["restricted"] = audit_data["restricted_blocks"]
            audit_data["secret_block_count"] = len(audit_data["secret_blocks"])
            audit_data["unknown_block_count"] = len(audit_data["unknown_blocks"])
            audit_data["removed_block_count"] = len(audit_data["removed_blocks"])
            audit_data["quarantined_block_count"] = len(
                audit_data["quarantined_blocks"]
            )
            audit_data["restricted_block_count"] = len(
                audit_data["restricted_blocks"]
            )
            audit_data["verified"] = audit_data["readback_verified"]
            audit_data["source"] = (
                os.fspath(source) if _is_path(source) else None
            )

            if destination_is_path:
                _publish_temp_file(tmp_path, destination)
                tmp_path = None  # ownership transferred to destination
                path_value = os.fspath(destination)
                audit_data["published"] = True
            else:
                payload = out.getvalue()
                if destination is not None:
                    destination.seek(0)
                    destination.write(payload)
                    destination.truncate()
                path_value = getattr(destination, "name", None)
                audit_data["published"] = destination is not None

            audit = ExportAudit(audit_data)
            return ExportResult(
                audit,
                destination=path_value,
                quarantine_path=audit_data["quarantine_path"],
                content=payload if destination is None else None,
            )
        finally:
            try:
                out.close()
            except Exception:
                pass
            if tmp_path is not None:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
    finally:
        if close_source:
            source_stream.close()


# Friendly aliases for callers using export/sanitization terminology.
sanitize_capture = export_capture
sanitize_file = export_capture
sanitize_pcapng = export_capture
sanitize_pcapng_file = export_capture
sanitize_capture_file = export_capture
clean_capture = export_capture
clean_pcapng = export_capture
scrub_capture = export_capture
export_pcapng = export_capture
sanitize = export_capture
secure_export = export_capture
redact_capture = export_capture
strip_secrets = export_capture
export_sanitized = export_capture
outbound_export = export_capture
prepare_export = export_capture

# Name variants used by downstream tooling.
ExportAction = ExportMode
OutboundMode = ExportMode
OutboundPolicy = ExportPolicy
SecretPolicy = ExportPolicy
block_is_secret = is_secret_block
block_is_unknown = is_unknown_block


def scan_restricted(source, approved_block_types=()):
    """Return restricted block observations without writing anything.

    This is useful as a preflight check. The returned observations contain no
    secret payload bytes.
    """

    if isinstance(approved_block_types, ExportPolicy):
        policy = approved_block_types
    else:
        policy = ExportPolicy(approved_block_types=approved_block_types)
    source_stream, close_source = _open_source(source)
    found = []
    try:
        source_stream.seek(0)
        section_index = -1
        ordinal = 0
        for block in FileScanner(source_stream):
            ordinal += 1
            if isinstance(block, blocks.SectionHeader):
                section_index += 1
                continue
            if is_restricted_block(block, policy.approved_block_types):
                classification = classify_block(block)
                found.append(
                    _observation(
                        block, classification, "review", section_index, ordinal
                    )
                )
    finally:
        if close_source:
            source_stream.close()
    return found


def iter_restricted_blocks(source, approved_block_types=()):
    """Yield restricted block objects from a capture (no copying/writing)."""

    if isinstance(approved_block_types, ExportPolicy):
        approved = approved_block_types.approved_block_types
    else:
        approved = approved_block_types
    source_stream, close_source = _open_source(source)
    try:
        source_stream.seek(0)
        for block in FileScanner(source_stream):
            if is_restricted_block(block, approved):
                yield block
    finally:
        if close_source:
            source_stream.close()


preflight = scan_restricted
check_capture = scan_restricted


__all__ = [
    "BlockClassification",
    "DecryptionSecrets",
    "UnknownBlock",
    "ExportMode",
    "ExportAction",
    "OutboundMode",
    "OutboundPolicy",
    "SecretPolicy",
    "ExportPolicy",
    "ExportAudit",
    "ExportResult",
    "CaptureSanitizer",
    "SECRET_BLOCK_TYPES",
    "BLOCK_CLASSIFICATIONS",
    "BLOCK_TYPE_NAMES",
    "SENSITIVE_OPTION_NAMES",
    "block_type_name",
    "block_type_of",
    "block_is_secret",
    "block_is_unknown",
    "classify_block",
    "is_secret_block",
    "is_secret_block_type",
    "is_unknown_block",
    "is_restricted_block",
    "export_capture",
    "export_pcapng",
    "export_sanitized",
    "outbound_export",
    "prepare_export",
    "secure_export",
    "redact_capture",
    "strip_secrets",
    "sanitize",
    "sanitize_capture",
    "sanitize_file",
    "sanitize_pcapng",
    "sanitize_pcapng_file",
    "sanitize_capture_file",
    "clean_capture",
    "clean_pcapng",
    "scrub_capture",
    "scan_restricted",
    "iter_restricted_blocks",
    "preflight",
    "check_capture",
]
