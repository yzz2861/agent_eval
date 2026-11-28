# -*- coding: utf-8 -*-

"""
Authorization handoff entry for upload receive / classify pipelines.

Upload receiving and type classification usually run in separate
processes. This module provides the handoff entry between them: the
receiver process deposits a prefix fragment and gets back an
authorization ticket, the classifier process later promotes the ticket
through a strictly ordered clearance ladder:

* TENTATIVE  - a prefix from a legitimate document matched a known
  signature, but a prefix alone can only support a tentative type.
* VERIFIED   - continuous content re-confirmed the tentative type.
* SEALED     - the complete content was archived and re-confirmed.
* QUARANTINE - the type could not be confirmed. This state is
  terminal: the content may only ever be read through an isolated
  quarantined reader.

Every transition is persisted into a handoff directory (JSON ticket +
raw fragment), so a replacement classifier process can recompute all
ticket states from the persisted bytes after the original classifier
is lost. Recomputation never trusts the persisted state field; it
re-derives the state from the stored fragment and the tentative claim.
"""

from __future__ import absolute_import

import io
import json
import os
import uuid

from .match import match

__all__ = [
    'QUARANTINE', 'TENTATIVE', 'VERIFIED', 'SEALED',
    'QUARANTINED_READ', 'INSPECT_METADATA', 'READ_CONTENT',
    'RELEASE_ARCHIVE', 'STATE_CAPABILITIES',
    'HandoffError', 'AuthorizationTicket', 'QuarantinedReader',
    'HandoffEntry',
]

# Clearance states.
QUARANTINE = 'quarantine'
TENTATIVE = 'tentative'
VERIFIED = 'verified'
SEALED = 'sealed'

# Release capabilities.
QUARANTINED_READ = 'quarantined_read'
INSPECT_METADATA = 'inspect_metadata'
READ_CONTENT = 'read_content'
RELEASE_ARCHIVE = 'release_archive'

# Release rules per state.
STATE_CAPABILITIES = {
    QUARANTINE: frozenset([QUARANTINED_READ]),
    TENTATIVE: frozenset([INSPECT_METADATA]),
    VERIFIED: frozenset([INSPECT_METADATA, READ_CONTENT]),
    SEALED: frozenset([INSPECT_METADATA, READ_CONTENT, RELEASE_ARCHIVE]),
}

# Pipeline stages recorded on the ticket for recomputation.
_STAGE_RECEIVE = 'receive'
_STAGE_VERIFY = 'verify'
_STAGE_SEAL = 'seal'

# Clearance granted when a stage completes with a confirmed type.
_STAGE_STATES = {
    _STAGE_RECEIVE: TENTATIVE,
    _STAGE_VERIFY: VERIFIED,
    _STAGE_SEAL: SEALED,
}


class HandoffError(Exception):
    """Raised when a release rule or a state transition is violated."""


class AuthorizationTicket(object):
    """
    Serializable authorization record exchanged between the receiver
    and the classifier processes.
    """

    def __init__(self, upload_id, state=QUARANTINE, extension=None,
                 mime=None, stage=_STAGE_RECEIVE, reason=''):
        self.upload_id = upload_id
        self.state = state
        self.extension = extension
        self.mime = mime
        self.stage = stage
        self.reason = reason

    @property
    def capabilities(self):
        return STATE_CAPABILITIES.get(self.state, frozenset())

    def to_dict(self):
        return {
            'upload_id': self.upload_id,
            'state': self.state,
            'extension': self.extension,
            'mime': self.mime,
            'stage': self.stage,
            'reason': self.reason,
        }

    @classmethod
    def from_dict(cls, record):
        return cls(
            upload_id=record['upload_id'],
            state=record.get('state', QUARANTINE),
            extension=record.get('extension'),
            mime=record.get('mime'),
            stage=record.get('stage', _STAGE_RECEIVE),
            reason=record.get('reason', ''),
        )

    def __repr__(self):
        return ('AuthorizationTicket(upload_id=%r, state=%r, '
                'extension=%r)') % (self.upload_id, self.state,
                                    self.extension)


class QuarantinedReader(object):
    """
    Isolated read-only view over a private copy of quarantined bytes.

    This is the only way unconfirmed content can be read: the data
    lives in a detached in-memory buffer and cannot be released,
    exported or written back through this object.
    """

    quarantined = True

    def __init__(self, data):
        self._buffer = io.BytesIO(bytes(bytearray(data or b'')))

    def read(self, size=-1):
        return self._buffer.read(size)

    def seek(self, pos, whence=0):
        return self._buffer.seek(pos, whence)

    def tell(self):
        return self._buffer.tell()

    def close(self):
        self._buffer.close()


class HandoffEntry(object):
    """
    Authorization handoff entry shared by the receiver process and
    the classifier process.

    Args:
        handoff_dir: directory used to persist tickets and fragments
            so another process can pick them up and a restarted
            classifier can recompute states. When omitted, fragments
            are kept in memory only.
    """

    def __init__(self, handoff_dir=None):
        self.handoff_dir = handoff_dir
        self._fragments = {}
        if handoff_dir and not os.path.isdir(handoff_dir):
            os.makedirs(handoff_dir)

    def receive(self, prefix, upload_id=None):
        """
        Receiver-process entry: deposits an upload prefix and returns
        a ticket. A matching prefix only supports a tentative type;
        an unconfirmed prefix is quarantined immediately.
        """
        upload_id = upload_id or uuid.uuid4().hex
        kind = match(prefix) if prefix else None
        if kind is None:
            ticket = AuthorizationTicket(
                upload_id, state=QUARANTINE, stage=_STAGE_RECEIVE,
                reason='prefix type could not be confirmed; quarantined')
        else:
            ticket = AuthorizationTicket(
                upload_id, state=TENTATIVE, extension=kind.extension,
                mime=kind.mime, stage=_STAGE_RECEIVE,
                reason='prefix matched; type is tentative only')
        self._persist(ticket, prefix)
        return ticket

    def verify(self, ticket, content):
        """
        Promotes a tentative ticket with continuous content. The
        content must re-confirm the tentative type, otherwise the
        ticket is quarantined.
        """
        self._require_transition(ticket, TENTATIVE)
        return self._advance(ticket, content, _STAGE_VERIFY)

    def seal(self, ticket, content):
        """
        Promotes a verified ticket with the complete content, sealing
        the upload. The content must re-confirm the tentative type,
        otherwise the ticket is quarantined.
        """
        self._require_transition(ticket, VERIFIED)
        return self._advance(ticket, content, _STAGE_SEAL)

    def authorize(self, ticket, capability):
        """Checks whether the ticket state releases a capability."""
        return capability in STATE_CAPABILITIES.get(ticket.state,
                                                    frozenset())

    def require(self, ticket, capability):
        """Raises HandoffError unless the capability is released."""
        if not self.authorize(ticket, capability):
            raise HandoffError(
                'capability %r is not released in state %r'
                % (capability, ticket.state))

    def inspect_metadata(self, ticket):
        """Releases the tentative/confirmed type metadata."""
        self.require(ticket, INSPECT_METADATA)
        return {
            'upload_id': ticket.upload_id,
            'state': ticket.state,
            'extension': ticket.extension,
            'mime': ticket.mime,
        }

    def release_content(self, ticket):
        """Releases stored content bytes for verified/sealed tickets."""
        self.require(ticket, READ_CONTENT)
        return self._load_fragment(ticket.upload_id)

    def open_quarantined_reader(self, ticket):
        """
        Opens the isolated reader. This is the only read path
        available when the type could not be confirmed.
        """
        self.require(ticket, QUARANTINED_READ)
        return QuarantinedReader(self._load_fragment(ticket.upload_id))

    def load_ticket(self, upload_id):
        """Loads a persisted ticket, e.g. in the classifier process."""
        record = self._read_record(upload_id)
        return AuthorizationTicket.from_dict(record)

    def recover(self):
        """
        Recomputes every persisted ticket from its stored fragment.

        Used when the classifier process was lost: the persisted
        state field is treated as untrusted and the clearance is
        re-derived from the raw bytes and the tentative claim.
        """
        if not self.handoff_dir:
            raise HandoffError('recover() requires a handoff_dir')
        tickets = []
        for name in sorted(os.listdir(self.handoff_dir)):
            if not name.endswith('.json'):
                continue
            with open(os.path.join(self.handoff_dir, name)) as fp:
                record = json.load(fp)
            fragment = self._load_fragment(record['upload_id'])
            tickets.append(self._recompute(record, fragment))
        return tickets

    def _advance(self, ticket, content, stage):
        kind = match(content) if content else None
        if kind is None or kind.extension != ticket.extension:
            ticket.state = QUARANTINE
            ticket.stage = stage
            ticket.reason = ('content contradicts the tentative type; '
                             'quarantined')
        else:
            ticket.state = _STAGE_STATES[stage]
            ticket.stage = stage
            ticket.mime = kind.mime
            ticket.reason = 'type re-confirmed at stage %s' % stage
        self._persist(ticket, content)
        return ticket

    def _require_transition(self, ticket, expected):
        if ticket.state == QUARANTINE:
            raise HandoffError(
                'upload %r is quarantined; only quarantined reading '
                'is allowed' % (ticket.upload_id,))
        if ticket.state != expected:
            raise HandoffError(
                'invalid transition from state %r, expected %r'
                % (ticket.state, expected))

    def _recompute(self, record, fragment):
        tentative = record.get('extension')
        kind = match(fragment) if fragment else None
        ticket = AuthorizationTicket(
            record['upload_id'], stage=record.get('stage',
                                                  _STAGE_RECEIVE))
        if not tentative or kind is None or kind.extension != tentative:
            ticket.state = QUARANTINE
            ticket.extension = tentative
            ticket.reason = ('recomputed: type could not be confirmed; '
                             'quarantined')
        else:
            ticket.state = _STAGE_STATES[ticket.stage]
            ticket.extension = kind.extension
            ticket.mime = kind.mime
            ticket.reason = 'recomputed from persisted fragment'
        return ticket

    def _persist(self, ticket, fragment):
        fragment = bytes(bytearray(fragment or b''))
        if not self.handoff_dir:
            self._fragments[ticket.upload_id] = fragment
            return
        record_path = os.path.join(self.handoff_dir,
                                   ticket.upload_id + '.json')
        fragment_path = os.path.join(self.handoff_dir,
                                     ticket.upload_id + '.bin')
        with open(record_path + '.tmp', 'w') as fp:
            json.dump(ticket.to_dict(), fp, indent=2, sort_keys=True)
        os.replace(record_path + '.tmp', record_path)
        with open(fragment_path + '.tmp', 'wb') as fp:
            fp.write(fragment)
        os.replace(fragment_path + '.tmp', fragment_path)

    def _load_fragment(self, upload_id):
        if not self.handoff_dir:
            return self._fragments.get(upload_id, b'')
        fragment_path = os.path.join(self.handoff_dir, upload_id + '.bin')
        if not os.path.isfile(fragment_path):
            return b''
        with open(fragment_path, 'rb') as fp:
            return fp.read()

    def _read_record(self, upload_id):
        if not self.handoff_dir:
            raise HandoffError('load_ticket() requires a handoff_dir')
        record_path = os.path.join(self.handoff_dir, upload_id + '.json')
        if not os.path.isfile(record_path):
            raise HandoffError('no persisted ticket for %r' % (upload_id,))
        with open(record_path) as fp:
            return json.load(fp)
