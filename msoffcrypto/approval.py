"""Offline, time-limited approval checks for guarded Office file delivery.

A records desk issues signed, time-limited approvals for a batch of Office
files circulated for reading.  Each approval is bound to the SHA-256 digest
of the protected file and to the approved format, and is verified offline
(HMAC-SHA256 with a shared key) by the receiving backend.

The backend enforces the approval at two points:

* ApprovalGateway.begin_read -- before the protected file is opened for
  reading;
* ApprovalGateway.deliver -- before the decrypted result is handed out.

The actual open action may be queued or retried: reads may be re-attempted
freely while the approval is valid, but each approval allows exactly one
delivery.  Once an approval expires, the receiver revokes any read grants
whose results were never delivered, either proactively via
ApprovalGateway.revoke_expired or lazily on the next operation.
"""

import hashlib
import hmac
import json
import os
import time
import uuid
from dataclasses import dataclass, field

from msoffcrypto import exceptions

#: Hash algorithm binding an approval to a file.
DIGEST_ALGORITHM = "sha256"


def _canonical_payload(approval_id, file_digest, format, issued_at, expires_at):
    return json.dumps(
        {
            "approval_id": approval_id,
            "file_digest": file_digest,
            "format": format,
            "issued_at": issued_at,
            "expires_at": expires_at,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _sign(key, payload):
    return hmac.new(key, payload, hashlib.sha256).hexdigest()


def digest_file(fileobj):
    """Return the hex digest of the file content, restoring the position.

    The file object must be seekable; it is rewound to its original position
    after hashing so the backend can read it normally.
    """
    pos = fileobj.tell()
    fileobj.seek(0)
    try:
        h = hashlib.new(DIGEST_ALGORITHM)
        for chunk in iter(lambda: fileobj.read(1 << 20), b""):
            h.update(chunk)
        return h.hexdigest()
    finally:
        fileobj.seek(pos)


def _infer_format(fileobj, format):
    if format:
        return format.lower().lstrip(".")
    name = getattr(fileobj, "name", "") or ""
    ext = os.path.splitext(name)[1]
    return ext.lower().lstrip(".")


@dataclass(frozen=True)
class Approval:
    """A signed, time-limited approval bound to a file digest and format."""

    approval_id: str
    file_digest: str
    format: str
    issued_at: float
    expires_at: float
    signature: str

    def payload(self):
        return _canonical_payload(
            self.approval_id, self.file_digest, self.format, self.issued_at, self.expires_at
        )

    def verify(self, key, now=None):
        """Verify the signature and expiry offline; raise on failure."""
        expected = _sign(key, self.payload())
        if not hmac.compare_digest(expected, self.signature):
            raise exceptions.ApprovalSignatureError("approval signature does not verify")
        if now is None:
            now = time.time()
        if now >= self.expires_at:
            raise exceptions.ApprovalExpiredError(
                "approval {!r} expired at {}".format(self.approval_id, self.expires_at)
            )


def issue_approval(key, file_digest, format, ttl, now=None, approval_id=None):
    """Issue a signed approval for a file digest and format (issuer side)."""
    if now is None:
        now = time.time()
    if approval_id is None:
        approval_id = uuid.uuid4().hex
    issued_at = float(now)
    expires_at = float(now) + float(ttl)
    payload = _canonical_payload(approval_id, file_digest, format, issued_at, expires_at)
    return Approval(
        approval_id=approval_id,
        file_digest=file_digest,
        format=format,
        issued_at=issued_at,
        expires_at=expires_at,
        signature=_sign(key, payload),
    )


@dataclass
class ReadGrant:
    """A checked-out read session; its result is delivered through it once."""

    approval: Approval
    file_digest: str
    format: str
    grant_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    revoked: bool = False
    delivered: bool = False


class ApprovalGateway:
    """Receiver-side gateway enforcing offline approvals around a backend.

    Args:
        key (bytes): Shared HMAC key used to verify approvals offline.
        clock: Zero-argument callable returning the current time in seconds;
            defaults to time.time.  Tests may inject a fake clock.
    """

    def __init__(self, key, clock=None):
        self._key = key
        self._clock = clock or time.time
        self._delivered = set()
        self._pending = {}

    def begin_read(self, approval, fileobj, format=None):
        """Check the approval and open a read grant for the file.

        May be called repeatedly (queued or retried opens) while the
        approval is valid; each call returns an independent grant.
        """
        self.revoke_expired()
        approval.verify(self._key, now=self._clock())
        file_digest = digest_file(fileobj)
        if not hmac.compare_digest(file_digest, approval.file_digest):
            raise exceptions.ApprovalDigestMismatchError(
                "file digest {} does not match approved digest {}".format(file_digest, approval.file_digest)
            )
        file_format = _infer_format(fileobj, format)
        if file_format != approval.format:
            raise exceptions.ApprovalFormatMismatchError(
                "file format {!r} does not match approved format {!r}".format(file_format, approval.format)
            )
        grant = ReadGrant(approval=approval, file_digest=file_digest, format=file_format)
        self._pending[grant.grant_id] = grant
        return grant

    def deliver(self, grant, result=None):
        """Re-check the approval and hand out the protected result once.

        Raises if the grant was revoked, the approval expired, or a result
        was already delivered under the same approval.
        """
        self.revoke_expired()
        if grant.revoked:
            raise exceptions.ReadGrantRevokedError("read grant {} was revoked".format(grant.grant_id))
        if grant.delivered or grant.approval.approval_id in self._delivered:
            raise exceptions.ApprovalAlreadyDeliveredError(
                "approval {!r} already delivered a result".format(grant.approval.approval_id)
            )
        grant.approval.verify(self._key, now=self._clock())
        grant.delivered = True
        self._delivered.add(grant.approval.approval_id)
        self._pending.pop(grant.grant_id, None)
        return result

    def revoke_expired(self):
        """Revoke pending grants whose approvals have expired.

        Returns the number of grants revoked in this sweep.  Called lazily
        by begin_read and deliver; the receiver may also call it
        proactively to drop unsubmitted results.
        """
        now = self._clock()
        revoked = 0
        for grant_id, grant in list(self._pending.items()):
            if now >= grant.approval.expires_at:
                grant.revoked = True
                del self._pending[grant_id]
                revoked += 1
        return revoked

    @property
    def pending_grants(self):
        return tuple(self._pending.values())
