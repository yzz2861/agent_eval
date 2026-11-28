"""Offline approval gateway checks, demonstrated with a fake clock.

One approval may retry reading (queued/retried opens) but can deliver its
protected result only once; after expiry the receiver revokes undelivered
results itself.
"""

import io
import unittest
from dataclasses import replace
from os.path import dirname, join

from msoffcrypto import OfficeFile, exceptions
from msoffcrypto.approval import ApprovalGateway, digest_file, issue_approval

DATA_DIR = join(dirname(__file__), "inputs")

PASSWORD = "Password1234_"

#: shared offline key between the issuing desk and the receiving backend
KEY = b"records-desk-shared-key"


class FakeClock:
    """Deterministic clock standing in for time.time."""

    def __init__(self, now=1_000_000.0):
        self.now = now

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


def _decrypt(fileobj):
    ofile = OfficeFile(fileobj)
    ofile.load_key(password=PASSWORD, verify_password=True)
    out = io.BytesIO()
    ofile.decrypt(out)
    return out.getvalue()


class ApprovalGatewayTest(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        self.gateway = ApprovalGateway(KEY, clock=self.clock)
        self.path = join(DATA_DIR, "example_password.xlsx")
        with open(self.path, "rb") as f:
            digest = digest_file(f)
        self.approval = issue_approval(KEY, digest, "xlsx", ttl=60, now=self.clock())

    def _begin_read(self):
        f = open(self.path, "rb")
        self.addCleanup(f.close)
        return self.gateway.begin_read(self.approval, f), f

    def test_retry_read_but_single_delivery(self):
        # the open action is queued/retried: several read grants are fine
        grant1, f1 = self._begin_read()
        grant2, f2 = self._begin_read()
        self.assertNotEqual(grant1.grant_id, grant2.grant_id)

        # the first attempt stalls (e.g. backend restart); the retry decrypts
        plaintext = _decrypt(f2)
        result = self.gateway.deliver(grant2, plaintext)
        self.assertEqual(result, plaintext)

        # the stalled first attempt may not deliver a second copy
        with self.assertRaises(exceptions.ApprovalAlreadyDeliveredError):
            self.gateway.deliver(grant1, _decrypt(f1))

        # nor may a fresh read under the same approval
        grant3, f3 = self._begin_read()
        with self.assertRaises(exceptions.ApprovalAlreadyDeliveredError):
            self.gateway.deliver(grant3, _decrypt(f3))

    def test_expiry_revokes_undelivered_results(self):
        grant, f = self._begin_read()
        plaintext = _decrypt(f)

        self.clock.advance(61)  # approval lapses before the result is handed out

        # the receiver revokes the unsubmitted result itself
        self.assertEqual(self.gateway.revoke_expired(), 1)
        self.assertTrue(grant.revoked)
        self.assertEqual(self.gateway.pending_grants, ())
        with self.assertRaises(exceptions.ReadGrantRevokedError):
            self.gateway.deliver(grant, plaintext)

        # and no new read may start under the expired approval
        with self.assertRaises(exceptions.ApprovalExpiredError):
            self._begin_read()

    def test_delivery_rechecks_expiry_lazily(self):
        grant, f = self._begin_read()
        plaintext = _decrypt(f)
        self.clock.advance(61)
        # no explicit sweep: deliver still refuses the expired approval
        with self.assertRaises(exceptions.ReadGrantRevokedError):
            self.gateway.deliver(grant, plaintext)

    def test_digest_binding(self):
        with open(join(DATA_DIR, "example_password.docx"), "rb") as f:
            with self.assertRaises(exceptions.ApprovalDigestMismatchError):
                self.gateway.begin_read(self.approval, f, format="xlsx")

    def test_format_binding(self):
        with open(self.path, "rb") as f:
            with self.assertRaises(exceptions.ApprovalFormatMismatchError):
                self.gateway.begin_read(self.approval, f, format="docx")

    def test_tampered_approval_rejected(self):
        tampered = replace(self.approval, expires_at=self.approval.expires_at + 3600)
        with open(self.path, "rb") as f:
            with self.assertRaises(exceptions.ApprovalSignatureError):
                self.gateway.begin_read(tampered, f)

    def test_wrong_key_rejected(self):
        other = ApprovalGateway(b"another-key", clock=self.clock)
        with open(self.path, "rb") as f:
            with self.assertRaises(exceptions.ApprovalSignatureError):
                other.begin_read(self.approval, f)


if __name__ == "__main__":
    unittest.main()
