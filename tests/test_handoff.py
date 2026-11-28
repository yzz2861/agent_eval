# -*- coding: utf-8 -*-

from __future__ import absolute_import

import json
import os
import shutil
import tempfile
import unittest

from filetype.handoff import (
    HandoffEntry, HandoffError, AuthorizationTicket, QuarantinedReader,
    QUARANTINE, TENTATIVE, VERIFIED, SEALED,
    QUARANTINED_READ, INSPECT_METADATA, READ_CONTENT, RELEASE_ARCHIVE,
)

# Absolute path to fixtures directory
FIXTURES = os.path.dirname(os.path.abspath(__file__)) + '/fixtures'

PNG_PATH = FIXTURES + '/sample.png'
JPG_PATH = FIXTURES + '/sample.jpg'

PLAIN_FRAGMENT = b'just an ordinary text fragment, not a document'


def read_bytes(path, limit=None):
    with open(path, 'rb') as fp:
        return fp.read(limit) if limit else fp.read()


class TestHandoffReceive(unittest.TestCase):
    def setUp(self):
        self.entry = HandoffEntry()

    def test_legit_prefix_only_supports_tentative(self):
        ticket = self.entry.receive(read_bytes(PNG_PATH, 261))
        self.assertEqual(ticket.state, TENTATIVE)
        self.assertEqual(ticket.extension, 'png')
        self.assertTrue(self.entry.authorize(ticket, INSPECT_METADATA))
        self.assertFalse(self.entry.authorize(ticket, READ_CONTENT))
        self.assertFalse(self.entry.authorize(ticket, RELEASE_ARCHIVE))
        self.assertFalse(self.entry.authorize(ticket, QUARANTINED_READ))

    def test_plain_fragment_goes_to_quarantine(self):
        ticket = self.entry.receive(PLAIN_FRAGMENT)
        self.assertEqual(ticket.state, QUARANTINE)
        self.assertTrue(self.entry.authorize(ticket, QUARANTINED_READ))
        self.assertFalse(self.entry.authorize(ticket, INSPECT_METADATA))
        self.assertFalse(self.entry.authorize(ticket, READ_CONTENT))
        self.assertFalse(self.entry.authorize(ticket, RELEASE_ARCHIVE))

    def test_empty_prefix_goes_to_quarantine(self):
        ticket = self.entry.receive(b'')
        self.assertEqual(ticket.state, QUARANTINE)

    def test_quarantine_is_terminal(self):
        ticket = self.entry.receive(PLAIN_FRAGMENT)
        with self.assertRaises(HandoffError):
            self.entry.verify(ticket, read_bytes(PNG_PATH))
        with self.assertRaises(HandoffError):
            self.entry.seal(ticket, read_bytes(PNG_PATH))


class TestHandoffPromotions(unittest.TestCase):
    def setUp(self):
        self.entry = HandoffEntry()

    def test_verify_continuous_content(self):
        ticket = self.entry.receive(read_bytes(PNG_PATH, 261))
        ticket = self.entry.verify(ticket, read_bytes(PNG_PATH, 4096))
        self.assertEqual(ticket.state, VERIFIED)
        self.assertTrue(self.entry.authorize(ticket, INSPECT_METADATA))
        self.assertTrue(self.entry.authorize(ticket, READ_CONTENT))
        self.assertFalse(self.entry.authorize(ticket, RELEASE_ARCHIVE))

    def test_verify_contradiction_quarantines(self):
        ticket = self.entry.receive(read_bytes(PNG_PATH, 261))
        ticket = self.entry.verify(ticket, read_bytes(JPG_PATH))
        self.assertEqual(ticket.state, QUARANTINE)
        self.assertTrue(self.entry.authorize(ticket, QUARANTINED_READ))
        self.assertFalse(self.entry.authorize(ticket, READ_CONTENT))

    def test_seal_complete_content(self):
        ticket = self.entry.receive(read_bytes(PNG_PATH, 261))
        ticket = self.entry.verify(ticket, read_bytes(PNG_PATH, 4096))
        ticket = self.entry.seal(ticket, read_bytes(PNG_PATH))
        self.assertEqual(ticket.state, SEALED)
        self.assertTrue(self.entry.authorize(ticket, INSPECT_METADATA))
        self.assertTrue(self.entry.authorize(ticket, READ_CONTENT))
        self.assertTrue(self.entry.authorize(ticket, RELEASE_ARCHIVE))
        self.assertEqual(self.entry.release_content(ticket),
                         read_bytes(PNG_PATH))

    def test_seal_requires_verified(self):
        ticket = self.entry.receive(read_bytes(PNG_PATH, 261))
        with self.assertRaises(HandoffError):
            self.entry.seal(ticket, read_bytes(PNG_PATH))

    def test_metadata_release(self):
        ticket = self.entry.receive(read_bytes(PNG_PATH, 261))
        meta = self.entry.inspect_metadata(ticket)
        self.assertEqual(meta['extension'], 'png')
        self.assertEqual(meta['mime'], 'image/png')


class TestQuarantinedReading(unittest.TestCase):
    def setUp(self):
        self.entry = HandoffEntry()
        self.ticket = self.entry.receive(PLAIN_FRAGMENT)

    def test_unconfirmed_content_only_enters_quarantined_reading(self):
        reader = self.entry.open_quarantined_reader(self.ticket)
        self.assertIsInstance(reader, QuarantinedReader)
        self.assertTrue(reader.quarantined)
        self.assertEqual(reader.read(), PLAIN_FRAGMENT)

    def test_quarantine_releases_nothing_else(self):
        with self.assertRaises(HandoffError):
            self.entry.release_content(self.ticket)
        with self.assertRaises(HandoffError):
            self.entry.inspect_metadata(self.ticket)
        with self.assertRaises(HandoffError):
            self.entry.require(self.ticket, RELEASE_ARCHIVE)


class TestHandoffRecovery(unittest.TestCase):
    def setUp(self):
        self.handoff_dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.handoff_dir, True)

    def _recover_states(self):
        entry = HandoffEntry(self.handoff_dir)
        return {t.upload_id: t for t in entry.recover()}

    def test_classifier_loss_recomputes_states(self):
        receiver = HandoffEntry(self.handoff_dir)
        receiver.receive(read_bytes(PNG_PATH, 261), upload_id='legit')
        receiver.receive(PLAIN_FRAGMENT, upload_id='plain')

        classifier = HandoffEntry(self.handoff_dir)
        legit = classifier.load_ticket('legit')
        self.assertEqual(legit.state, TENTATIVE)
        classifier.verify(legit, read_bytes(PNG_PATH))

        # Simulate classifier process loss: a brand new entry recomputes.
        tickets = self._recover_states()
        self.assertEqual(tickets['legit'].state, VERIFIED)
        self.assertEqual(tickets['plain'].state, QUARANTINE)

        # The recomputed ticket can be promoted further.
        entry = HandoffEntry(self.handoff_dir)
        sealed = entry.seal(tickets['legit'], read_bytes(PNG_PATH))
        self.assertEqual(sealed.state, SEALED)

    def test_recovery_does_not_trust_persisted_state(self):
        receiver = HandoffEntry(self.handoff_dir)
        receiver.receive(read_bytes(PNG_PATH, 261), upload_id='legit')

        # Tamper with the persisted record: claim the upload is sealed.
        record_path = os.path.join(self.handoff_dir, 'legit.json')
        with open(record_path) as fp:
            record = json.load(fp)
        record['state'] = SEALED
        with open(record_path, 'w') as fp:
            json.dump(record, fp)

        tickets = self._recover_states()
        self.assertEqual(tickets['legit'].state, TENTATIVE)

    def test_recovery_recomputes_contradiction_as_quarantine(self):
        receiver = HandoffEntry(self.handoff_dir)
        ticket = receiver.receive(read_bytes(PNG_PATH, 261),
                                  upload_id='mixed')
        receiver.verify(ticket, read_bytes(JPG_PATH))
        tickets = self._recover_states()
        self.assertEqual(tickets['mixed'].state, QUARANTINE)

    def test_recover_requires_handoff_dir(self):
        with self.assertRaises(HandoffError):
            HandoffEntry().recover()


class TestTicketSerialization(unittest.TestCase):
    def test_roundtrip(self):
        ticket = AuthorizationTicket('up-1', state=VERIFIED,
                                   extension='png', mime='image/png',
                                   stage='verify', reason='ok')
        clone = AuthorizationTicket.from_dict(ticket.to_dict())
        self.assertEqual(clone.upload_id, ticket.upload_id)
        self.assertEqual(clone.state, ticket.state)
        self.assertEqual(clone.extension, ticket.extension)
        self.assertEqual(clone.mime, ticket.mime)
        self.assertEqual(clone.stage, ticket.stage)
        self.assertEqual(clone.reason, ticket.reason)


if __name__ == '__main__':
    unittest.main()
