"""Bounded revalidation helpers for safe, chunked XML intake.

The helpers in this module do not implement another XML parser.  They compose
the existing defused ElementTree entry points with a small receipt ledger.  A
consumer can observe a prefix without treating it as accepted, distinguish the
secure parser's read-complete boundary from its own receipt time, and issue at
most one official receipt per controlled document.
"""

import hashlib
import os
import time
from xml.etree.ElementTree import TreeBuilder

from .ElementTree import DefusedXMLParser, fromstringlist, tostring
from .common import DefusedXmlException

PREFIX = "prefix"
END = "end"
VALIDATED = "validated"
REJECTED = "rejected"


class IntakeError(DefusedXmlException):
    """Base error for the bounded intake helpers."""


class DocumentConflict(IntakeError):
    """The same document id was used for two different XML documents."""


class RevalidationLimitExceeded(IntakeError):
    """The finite revalidation allowance for a receipt has been exhausted."""


class ReceiptValidationError(IntakeError):
    """An upper-layer validation rejected an otherwise parsed document."""

    def __init__(self, message, reason=None):
        super().__init__(message)
        self.reason = reason


class IntakeReceipt(object):
    """Result of one complete, securely parsed intake path.

    ``received_at`` belongs to the consumer and is normally the time its first
    chunk arrived.  ``parsed_at`` is the secure parser's read-complete time.
    ``effective_at`` is only populated once upper-layer validation has passed.
    """

    __slots__ = (
        "token",
        "document_id",
        "content_digest",
        "root",
        "phase",
        "received_at",
        "parsed_at",
        "validated_at",
        "last_validated_at",
        "revalidations",
        "revalidation_attempts",
        "paths",
    )

    def __init__(
        self,
        token,
        document_id,
        content_digest,
        root,
        phase,
        received_at,
        parsed_at,
        validated_at=None,
    ):
        self.token = token
        self.document_id = document_id
        self.content_digest = content_digest
        self.root = root
        self.phase = phase
        self.received_at = received_at
        self.parsed_at = parsed_at
        self.validated_at = validated_at
        self.last_validated_at = validated_at
        self.revalidations = 0
        self.revalidation_attempts = 0
        self.paths = []

    @property
    def official(self):
        return self.phase == VALIDATED

    @property
    def accepted(self):
        return self.official

    @property
    def effective_at(self):
        if self.official:
            return self.validated_at
        return None

    @property
    def state(self):
        return self.phase

    @property
    def is_official(self):
        return self.official

    @property
    def accepted_at(self):
        return self.effective_at

    @property
    def document(self):
        return self.root

    @property
    def receipt_id(self):
        return self.token

    def add_path(self, path):
        if path is not None and path not in self.paths:
            self.paths.append(path)

    def as_dict(self):
        return {
            "token": self.token,
            "document_id": self.document_id,
            "content_digest": self.content_digest,
            "phase": self.phase,
            "official": self.official,
            "received_at": self.received_at,
            "parsed_at": self.parsed_at,
            "validated_at": self.validated_at,
            "effective_at": self.effective_at,
            "revalidations": self.revalidations,
            "revalidation_attempts": self.revalidation_attempts,
            "paths": list(self.paths),
        }

    def __getitem__(self, key):
        return self.as_dict()[key]

    def get(self, key, default=None):
        return self.as_dict().get(key, default)

    def __repr__(self):
        return "IntakeReceipt(token={!r}, phase={!r}, official={!r})".format(
            self.token, self.phase, self.official
        )


def _digest(root):
    return hashlib.sha256(tostring(root, encoding="utf-8")).hexdigest()


def _document_id(explicit_id, digest):
    if explicit_id is not None:
        return explicit_id
    return "sha256:" + digest


def _make_receipt(root, document_id, received_at, parsed_at, path):
    digest = _digest(root)
    document_id = _document_id(document_id, digest)
    receipt = IntakeReceipt(
        token="receipt:" + digest,
        document_id=document_id,
        content_digest=digest,
        root=root,
        phase=END,
        received_at=received_at,
        parsed_at=parsed_at,
    )
    receipt.add_path(path)
    return receipt


def _coerce_source(source, path=None):
    if isinstance(source, os.PathLike):
        source_path = os.fspath(source)
        with open(source_path, "rb") as handle:
            return [handle.read()], path or source_path
    if isinstance(source, (str, bytes, bytearray)):
        return [source], path or "buffer"
    if hasattr(source, "read"):
        data = source.read()
        if not isinstance(data, (str, bytes, bytearray)):
            raise TypeError("source.read() must return str or bytes")
        return [data], path or "stream"
    try:
        chunks = list(source)
    except TypeError:
        raise TypeError("source must be XML text, a stream, a path, or chunks")
    for chunk in chunks:
        if not isinstance(chunk, (str, bytes, bytearray)):
            raise TypeError("each XML chunk must be str or bytes")
    return chunks, path or "chunks"


class SafeIntake(object):
    """Ledger for chunked safe intake with finite revalidation.

    ``max_revalidations`` is a hard upper bound on explicit revalidation calls
    after the first successful receipt.  Duplicate complete paths return the
    existing receipt unless ``revalidate=True`` is requested, or unless the
    ledger was created with ``revalidate_duplicates=True``.
    """

    def __init__(
        self,
        max_revalidations=1,
        revalidate_duplicates=False,
        clock=None,
        forbid_dtd=False,
        forbid_entities=True,
        forbid_external=True,
    ):
        if isinstance(max_revalidations, bool) or not isinstance(max_revalidations, int):
            raise TypeError("max_revalidations must be an integer")
        if max_revalidations < 0:
            raise ValueError("max_revalidations must be non-negative")
        self.max_revalidations = max_revalidations
        self.revalidate_duplicates = bool(revalidate_duplicates)
        self.clock = time.monotonic if clock is None else clock
        self.forbid_dtd = forbid_dtd
        self.forbid_entities = forbid_entities
        self.forbid_external = forbid_external
        self._receipts = {}
        self._tokens = {}

    @property
    def receipts(self):
        return tuple(self._receipts.values())

    def get(self, document_id=None, token=None):
        if token is not None:
            return self._tokens.get(token)
        return self._receipts.get(document_id)

    def receipt_for(self, document_id=None, token=None):
        return self.get(document_id=document_id, token=token)

    def session(self, document_id=None, path=None, received_at=None):
        return SafeIntakeSession(
            self,
            document_id=document_id,
            path=path,
            received_at=received_at,
        )

    def ingest(
        self,
        source,
        document_id=None,
        path=None,
        validator=None,
        received_at=None,
        validate=True,
        revalidate=None,
    ):
        if revalidate is None:
            revalidate = self.revalidate_duplicates
        chunks, label = _coerce_source(source, path)
        if received_at is None:
            received_at = self.clock()
        root = fromstringlist(
            chunks,
            forbid_dtd=self.forbid_dtd,
            forbid_entities=self.forbid_entities,
            forbid_external=self.forbid_external,
        )
        parsed_at = self.clock()
        receipt = _make_receipt(
            root,
            document_id,
            received_at,
            parsed_at,
            label,
        )
        if not validate:
            return receipt
        return self._accept(receipt, validator=validator, revalidate=revalidate)

    def _accept(self, receipt, validator=None, revalidate=False):
        existing = self._receipts.get(receipt.document_id)
        if existing is not None:
            if existing.content_digest != receipt.content_digest:
                raise DocumentConflict(
                    "document id {!r} is already bound to different XML".format(
                        receipt.document_id
                    )
                )
            for path in receipt.paths:
                existing.add_path(path)
            if revalidate:
                return self.revalidate(existing, validator=validator)
            return existing

        _run_validator(receipt.root, validator)
        validated_at = self.clock()
        receipt.phase = VALIDATED
        receipt.validated_at = validated_at
        receipt.last_validated_at = validated_at
        self._receipts[receipt.document_id] = receipt
        self._tokens[receipt.token] = receipt
        return receipt

    def revalidate(self, target, validator=None):
        receipt = self._resolve(target)
        if receipt.revalidation_attempts >= self.max_revalidations:
            raise RevalidationLimitExceeded(
                "receipt {!r} has no revalidation allowance left".format(receipt.token)
            )
        receipt.revalidation_attempts += 1
        _run_validator(receipt.root, validator)
        receipt.revalidations += 1
        receipt.last_validated_at = self.clock()
        return receipt

    def _resolve(self, target):
        if isinstance(target, IntakeReceipt):
            receipt = self._receipts.get(target.document_id)
            if receipt is target:
                return receipt
            raise IntakeError("receipt does not belong to this intake ledger")
        if isinstance(target, str):
            receipt = self._receipts.get(target)
            if receipt is None:
                receipt = self._tokens.get(target)
            if receipt is not None:
                return receipt
        raise IntakeError("unknown receipt {!r}".format(target))


def _run_validator(root, validator):
    if validator is None:
        return
    try:
        result = validator(root)
    except Exception as exc:
        raise ReceiptValidationError("upper-layer validation failed", exc) from exc
    if result is False:
        raise ReceiptValidationError("upper-layer validation rejected the document")


class SafeIntakeSession(object):
    """One chunk-by-chunk intake path.

    The session keeps ``PREFIX``, ``END``, and ``VALIDATED`` observable as
    separate phases.  A prefix never exposes an official receipt, completing
    the secure parser only creates a provisional receipt, and the official
    receipt becomes effective after upper-layer validation.
    """

    def __init__(self, ledger, document_id=None, path=None, received_at=None):
        self.ledger = ledger
        self.document_id = document_id
        self.path = path
        self.received_at = received_at
        self._parser = DefusedXMLParser(
            target=TreeBuilder(),
            forbid_dtd=ledger.forbid_dtd,
            forbid_entities=ledger.forbid_entities,
            forbid_external=ledger.forbid_external,
        )
        self._chunks = []
        self._provisional = None
        self._official = None
        self._closed = False
        self._rejected = False

    @property
    def phase(self):
        if self._rejected:
            return REJECTED
        if self._official is not None:
            return VALIDATED
        if self._provisional is not None:
            return END
        return PREFIX

    @property
    def state(self):
        return self.phase

    @property
    def receipt(self):
        return self._official

    @property
    def provisional_receipt(self):
        return self._provisional

    @property
    def root(self):
        if self._provisional is None:
            return None
        return self._provisional.root

    @property
    def parsed(self):
        return self._provisional is not None

    @property
    def can_commit(self):
        return self._official is not None

    def snapshot(self):
        return {
            "phase": self.phase,
            "parsed": self.parsed,
            "official": self.can_commit,
            "receipt": self._official,
        }

    def feed(self, chunk, received_at=None):
        if self._closed:
            raise IntakeError("cannot feed a closed intake session")
        if not chunk:
            return
        if self.received_at is None:
            self.received_at = received_at
        if self.received_at is None:
            self.received_at = self.ledger.clock()
        self._chunks.append(chunk)
        try:
            self._parser.feed(chunk)
        except Exception:
            self._rejected = True
            self._closed = True
            raise

    def finish(self, validator=None, validate=True):
        if self._closed:
            if self._provisional is None:
                raise IntakeError("intake session is already closed")
            if validate and not self._provisional.official:
                return self.validate(validator=validator)
            return self._official or self._provisional
        try:
            root = self._parser.close()
        except Exception:
            self._rejected = True
            self._closed = True
            raise
        self._closed = True
        parsed_at = self.ledger.clock()
        if self.received_at is None:
            self.received_at = parsed_at
        self._provisional = _make_receipt(
            root,
            self.document_id,
            self.received_at,
            parsed_at,
            self.path or "session",
        )
        if not validate:
            return self._provisional
        return self.validate(validator=validator)

    def validate(self, validator=None):
        if self._provisional is None:
            raise IntakeError("the secure parser has not completed yet")
        try:
            self._official = self.ledger._accept(
                self._provisional,
                validator=validator,
                revalidate=False,
            )
        except Exception:
            self._rejected = True
            raise
        return self._official

    def cancel(self):
        if not self._closed:
            self._closed = True
            self._rejected = True
        return None


Receipt = IntakeReceipt
BoundedIntake = SafeIntake
IntakeLedger = SafeIntake


def ingest(source, **kwargs):
    """Convenience wrapper that creates a short-lived intake ledger."""
    ledger_keys = ("max_revalidations", "revalidate_duplicates", "clock")
    ledger_kwargs = {}
    for key in ledger_keys:
        if key in kwargs:
            ledger_kwargs[key] = kwargs.pop(key)
    for key in ("forbid_dtd", "forbid_entities", "forbid_external"):
        if key in kwargs:
            ledger_kwargs[key] = kwargs.pop(key)
    return SafeIntake(**ledger_kwargs).ingest(source, **kwargs)


__all__ = [
    "BoundedIntake",
    "DocumentConflict",
    "END",
    "IntakeError",
    "IntakeLedger",
    "IntakeReceipt",
    "ingest",
    "PREFIX",
    "REJECTED",
    "Receipt",
    "ReceiptValidationError",
    "RevalidationLimitExceeded",
    "SafeIntake",
    "SafeIntakeSession",
    "VALIDATED",
]
