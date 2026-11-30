"""Handoff checkpoints for migrating TAXII collectors between endpoints.

TAXII page tokens (the `next` parameter) are opaque and only valid on the
server that issued them.  Replaying one against a different endpoint after
a migration silently loses objects.  This module keeps the resumption
state of a collector in a :class:`HandoffCheckpoint`, which tracks three
things separately:

* the server page identifier (the `next` token, scoped to its issuer),
* the acknowledged evidence time (a high-water mark), and
* the object versions already acknowledged at that mark.

Rolling back to a checkpoint re-reads the boundary safely: objects sharing
the watermark timestamp are requested again and de-duplicated by
`(id, modified)` rather than skipped wholesale by timestamp.  When the
old and new endpoints do not share an ordering guarantee, the checkpoint
reports that the look-back range must be widened.
"""
from __future__ import unicode_literals

import datetime
import logging

import pytz

from .common import _format_datetime
from .exceptions import InvalidArgumentsError

# Module-level logger
log = logging.getLogger(__name__)

# Step this far behind the watermark so objects sharing the boundary
# timestamp are re-read and de-duplicated instead of skipped.
_BOUNDARY_EPSILON = datetime.timedelta(microseconds=1)


def _parse_timestamp(value):
    """Parse a STIX timestamp string (or datetime) into an aware datetime."""
    if isinstance(value, datetime.datetime):
        dttm = value
    else:
        text = value
        if text.endswith("Z"):
            text = text[:-1]
        if "." in text:
            dttm = datetime.datetime.strptime(text, "%Y-%m-%dT%H:%M:%S.%f")
        else:
            dttm = datetime.datetime.strptime(text, "%Y-%m-%dT%H:%M:%S")
    if dttm.tzinfo is None or dttm.tzinfo.utcoffset(dttm) is None:
        dttm = pytz.utc.localize(dttm)
    return dttm.astimezone(pytz.utc)


def _object_timestamp(obj):
    """Best-effort evidence timestamp for an object, as an aware datetime."""
    value = obj.get("modified") or obj.get("created")
    if value is None:
        return None
    return _parse_timestamp(value)


def _object_version(obj):
    """Return the (id, version) pair identifying one version of an object."""
    version = obj.get("modified") or obj.get("created")
    if isinstance(version, datetime.datetime):
        version = _format_datetime(version)
    return obj.get("id"), version


class HandoffCheckpoint(object):
    """Resumption state for a TAXII collector that may change endpoints.

    Args:
        server_id (str): identifier of the endpoint the state belongs to
        page_token (str): opaque `next` token issued by that endpoint
        acknowledged_added_after: high-water mark; every object with an
            earlier timestamp is acknowledged
        boundary_versions: iterable of `(id, version)` pairs acknowledged
            exactly at the high-water mark

    """

    def __init__(self, server_id=None, page_token=None,
                 acknowledged_added_after=None, boundary_versions=None):
        self.server_id = server_id
        self.page_token = page_token
        if acknowledged_added_after is not None:
            acknowledged_added_after = _parse_timestamp(
                acknowledged_added_after)
        self.acknowledged_added_after = acknowledged_added_after
        self.boundary_versions = set(
            tuple(version) for version in boundary_versions or ())

    def is_acknowledged(self, obj):
        """True if the object is already covered by this checkpoint."""
        if _object_version(obj) in self.boundary_versions:
            return True
        timestamp = _object_timestamp(obj)
        return (timestamp is not None and
                self.acknowledged_added_after is not None and
                timestamp < self.acknowledged_added_after)

    def acknowledge_object(self, obj):
        """Record one processed object, advancing the high-water mark."""
        timestamp = _object_timestamp(obj)
        if timestamp is None:
            return
        if (self.acknowledged_added_after is None or
                timestamp > self.acknowledged_added_after):
            self.acknowledged_added_after = timestamp
            self.boundary_versions = set()
        if timestamp == self.acknowledged_added_after:
            self.boundary_versions.add(_object_version(obj))

    def acknowledge_page(self, envelope, server_id):
        """Record the paging state from a returned envelope."""
        self.server_id = server_id
        if envelope.get("more", False):
            self.page_token = envelope.get("next", "")
        else:
            self.page_token = None

    def acknowledge(self, envelope, server_id):
        """Record a whole envelope: every object plus the paging state."""
        for obj in envelope.get("objects", []):
            self.acknowledge_object(obj)
        self.acknowledge_page(envelope, server_id)

    def needs_wider_lookback(self, server_id, shared_ordering=False):
        """True when resuming on a different endpoint that does not share
        the old endpoint's ordering guarantee."""
        return (self.server_id is not None and
                server_id != self.server_id and
                not shared_ordering)

    def resume_params(self, server_id, lookback=None, shared_ordering=True):
        """Query params to resume collection from this checkpoint.

        A stored page token is only ever sent back to the endpoint that
        issued it; any other endpoint gets a time-based resume instead, so
        a foreign token can never silently drop objects.

        Args:
            server_id (str): endpoint the params will be sent to
            lookback (timedelta): how far behind the watermark to re-read
            shared_ordering (bool): whether the previous and current
                endpoints share an ordering guarantee

        Returns:
            query_params (dict): `next` and/or `added_after` params

        """
        if server_id == self.server_id and self.page_token:
            return {"next": self.page_token}
        if self.acknowledged_added_after is None:
            return {}
        if lookback is None:
            lookback = datetime.timedelta(0)
        if self.needs_wider_lookback(server_id, shared_ordering):
            log.warning(
                "Switching from TAXII endpoint '%s' to '%s' without a "
                "shared ordering guarantee: widen the look-back range to "
                "avoid losing objects.", self.server_id, server_id)
            if lookback <= datetime.timedelta(0):
                raise InvalidArgumentsError(
                    "A positive lookback is required when resuming on an "
                    "endpoint without a shared ordering guarantee")
        start = self.acknowledged_added_after - lookback
        if self.boundary_versions:
            # Safe re-read: objects at the watermark are requested again
            # and de-duplicated by version instead of being skipped by the
            # timestamp filter.
            start -= _BOUNDARY_EPSILON
        return {"added_after": _format_datetime(start)}

    def to_dict(self):
        """Serialize the checkpoint so it can be persisted."""
        return {
            "server_id": self.server_id,
            "page_token": self.page_token,
            "acknowledged_added_after": (
                _format_datetime(self.acknowledged_added_after)
                if self.acknowledged_added_after else None),
            "boundary_versions": sorted(
                list(version) for version in self.boundary_versions),
        }

    @classmethod
    def from_dict(cls, data):
        """Restore a checkpoint serialized with :meth:`to_dict`."""
        return cls(
            server_id=data.get("server_id"),
            page_token=data.get("page_token"),
            acknowledged_added_after=data.get("acknowledged_added_after"),
            boundary_versions=data.get("boundary_versions"),
        )


def iter_handoff_objects(get_objects, checkpoint, server_id, per_request=0,
                         lookback=None, shared_ordering=True,
                         **filter_kwargs):
    """Yield objects from a paged TAXII endpoint, maintaining a checkpoint.

    Args:
        get_objects (callable): e.g. `Collection.get_objects`; must accept
            `limit`, `next` and `added_after` keyword arguments and
            return a TAXII envelope dict
        checkpoint (HandoffCheckpoint): resumption state, updated in place
        server_id (str): identifier of the endpoint being queried
        per_request (int): page size; 0 lets the server decide
        lookback (timedelta): how far behind the watermark to re-read
        shared_ordering (bool): whether the previous and current endpoints
            share an ordering guarantee
        filter_kwargs: additional filters forwarded to `get_objects`

    Each object is acknowledged only after the consumer resumes the
    generator, so abandoning it mid-stream safely re-reads any object that
    was not yet acknowledged.

    """
    params = checkpoint.resume_params(
        server_id, lookback=lookback, shared_ordering=shared_ordering)
    params.update(filter_kwargs)
    if per_request:
        params["limit"] = per_request
    envelope = get_objects(**params)
    while True:
        for obj in envelope.get("objects", []):
            if checkpoint.is_acknowledged(obj):
                continue
            yield obj
            checkpoint.acknowledge_object(obj)
        checkpoint.acknowledge_page(envelope, server_id)
        if not envelope.get("more", False):
            break
        params["next"] = envelope.get("next", "")
        envelope = get_objects(**params)
