"""
Handover batch registry for repairing headless captures.

When a capture loses its beginning, the surviving bytes start mid-stream and
cannot be decoded without the original Section Header Block / Interface
Description Block prefix.  The collection device stores that prefix as a
*fragment* keyed by the handover batch number.

The fragment is never handed out directly: registration returns an opaque
:class:`Credential`.  The same credential can be presented again from the new
handover batch to retrieve the exact raw prefix needed to repair the
truncated capture (see :func:`pcapng.recovery.load_capture`).  Credentials
are unguessable and not bound to a particular caller identity, so one
credential keeps working across batch changes.
"""

import hashlib
import os

from pcapng.recovery import SHB_MAGIC_BYTES


class Credential(object):
    """Opaque, hashable token granting access to one stored fragment."""

    __slots__ = ["token"]

    def __init__(self, token):
        self.token = token

    def __eq__(self, other):
        return isinstance(other, Credential) and self.token == other.token

    def __hash__(self):
        return hash(self.token)

    def __repr__(self):
        return "<Credential {0}>".format(self.token[:8])


class FragmentRegistry(object):
    """
    In-memory registry of recoverable capture fragments.

    Each handover batch can register a fragment (typically the
    ``SHB + IDB`` prefix of a capture) and receive a credential.  The
    credential is the only thing required to read the fragment back, so when
    the handover moves on to another batch number the same credential still
    resolves the previously stored, and now missing, prefix.
    """

    def __init__(self):
        self._entries = {}

    def register_fragment(self, batch_number, fragment, description=""):
        """
        Store a raw capture fragment for a handover batch.

        :param batch_number: identifier of the registering handover batch.
        :param fragment: raw pcap-ng bytes, normally beginning with an SHB.
        :param description: optional free-form note kept with the fragment.
        :return: a :class:`Credential` valid for this fragment.
        """
        if not isinstance(fragment, (bytes, bytearray)):
            raise TypeError("fragment must be raw bytes")
        fragment = bytes(fragment)
        if not fragment:
            raise ValueError("refusing to register an empty fragment")

        token = hashlib.sha256(
            os.urandom(32) + fragment + repr(batch_number).encode("utf-8")
        ).hexdigest()
        credential = Credential(token)
        self._entries[token] = FragmentEntry(
            batch_number=batch_number,
            fragment=fragment,
            description=description,
            credential=credential,
        )
        return credential

    def retrieve_fragment(self, credential):
        """
        Return the raw fragment behind a credential.

        The current handover batch number is intentionally irrelevant: the
        same credential issued by an earlier batch keeps resolving the
        fragment after the batch changes.

        :raises KeyError: if the credential is unknown.
        """
        return self._entry_for(credential).fragment

    def describe(self, credential):
        """Return the metadata recorded for a credential's fragment."""
        entry = self._entry_for(credential)
        return {
            "batch_number": entry.batch_number,
            "description": entry.description,
            "size": len(entry.fragment),
            "starts_with_section_header": entry.fragment.startswith(
                SHB_MAGIC_BYTES
            ),
        }

    def credentials_for_batch(self, batch_number):
        """All credentials originally issued by a given handover batch."""
        return [
            entry.credential
            for entry in self._entries.values()
            if entry.batch_number == batch_number
        ]

    def __len__(self):
        return len(self._entries)

    def _entry_for(self, credential):
        if not isinstance(credential, Credential):
            raise TypeError("a Credential is required")
        try:
            return self._entries[credential.token]
        except KeyError:
            raise KeyError("unknown handover credential")


class FragmentEntry(object):
    """A stored fragment and its metadata."""

    __slots__ = ["batch_number", "fragment", "description", "credential"]

    def __init__(self, batch_number, fragment, description, credential):
        self.batch_number = batch_number
        self.fragment = fragment
        self.description = description
        self.credential = credential

    def __repr__(self):
        return "<FragmentEntry batch={0!r} size={1}>".format(
            self.batch_number, len(self.fragment)
        )
