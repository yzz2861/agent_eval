import datetime
import logging

import pytest

from taxii2client.exceptions import InvalidArgumentsError
from taxii2client.handoff import (
    HandoffCheckpoint, _parse_timestamp, iter_handoff_objects
)

T1 = "2026-11-30T00:00:01Z"
T2 = "2026-11-30T00:00:02Z"  # two records share this timestamp
T3 = "2026-11-30T00:00:03Z"


def make_object(obj_id, modified):
    return {
        "type": "indicator",
        "id": obj_id,
        "modified": modified,
        "pattern": "[file:hashes.MD5 = 'd41d8cd98f00b204e9800998ecf8427e']",
    }


OBJECTS = [
    make_object("indicator--0001", T1),
    make_object("indicator--0002", T2),
    make_object("indicator--0003", T2),
    make_object("indicator--0004", T3),
]


class FakeObjectsService(object):
    """Fake TAXII Get Objects endpoint with server-specific page tokens."""

    def __init__(self, objects, token_prefix):
        self.objects = list(objects)
        self.token_prefix = token_prefix
        self.requests = []

    def get_objects(self, limit=0, next="", added_after=None, **kwargs):
        self.requests.append({
            "limit": limit,
            "next": next,
            "added_after": added_after,
        })
        if next:
            prefix, _, index = next.rpartition(":")
            if prefix != self.token_prefix:
                raise InvalidArgumentsError("Unknown page token: " + next)
            start = int(index)
        else:
            start = 0
        if added_after is not None:
            threshold = _parse_timestamp(added_after)
            matched = [obj for obj in self.objects
                       if _parse_timestamp(obj["modified"]) > threshold]
        else:
            matched = list(self.objects)
        size = limit or len(matched)
        page = matched[start:start + size]
        envelope = {"objects": page}
        if start + len(page) < len(matched):
            envelope["more"] = True
            envelope["next"] = "%s:%d" % (self.token_prefix,
                                          start + len(page))
        return envelope


class DyingObjectsService(FakeObjectsService):
    """Fails permanently once the first page has been served."""

    def get_objects(self, **kwargs):
        if self.requests:
            raise ConnectionError("endpoint went away")
        return super(DyingObjectsService, self).get_objects(**kwargs)


def test_handoff_does_not_skip_second_record_at_same_timestamp():
    checkpoint = HandoffCheckpoint()
    server_a = DyingObjectsService(OBJECTS, token_prefix="a")
    server_b = FakeObjectsService(OBJECTS, token_prefix="b")

    collected = []
    with pytest.raises(ConnectionError):
        for obj in iter_handoff_objects(server_a.get_objects, checkpoint,
                                        server_id="A", per_request=2):
            collected.append(obj)

    assert [obj["id"] for obj in collected] == [
        "indicator--0001", "indicator--0002",
    ]
    assert checkpoint.page_token == "a:2"

    resumed = list(iter_handoff_objects(server_b.get_objects, checkpoint,
                                        server_id="B", per_request=2))

    # The foreign page token was never replayed against the new endpoint.
    assert all(not req["next"].startswith("a:")
               for req in server_b.requests)
    # The resume re-reads the boundary safely instead of skipping it.
    assert server_b.requests[0]["added_after"] == "2026-11-30T00:00:01.999999Z"
    # The second record at the boundary timestamp is not skipped.
    assert [obj["id"] for obj in resumed] == [
        "indicator--0003", "indicator--0004",
    ]
    # Nothing was collected twice across the migration.
    assert len({obj["id"] for obj in collected + resumed}) == 4
    # The stream is complete, so no page token remains.
    assert checkpoint.page_token is None


def test_same_server_resume_reuses_page_token():
    checkpoint = HandoffCheckpoint(server_id="A", page_token="a:2",
                                   acknowledged_added_after=T2)
    assert checkpoint.resume_params("A") == {"next": "a:2"}


def test_resume_without_shared_ordering_reports_wider_lookback(caplog):
    checkpoint = HandoffCheckpoint(
        server_id="A", page_token="a:2",
        acknowledged_added_after=T2,
        boundary_versions=[("indicator--0002", T2)],
    )

    assert checkpoint.needs_wider_lookback("B", shared_ordering=False)
    assert not checkpoint.needs_wider_lookback("B", shared_ordering=True)
    assert not checkpoint.needs_wider_lookback("A", shared_ordering=False)

    with caplog.at_level(logging.WARNING, logger="taxii2client.handoff"):
        with pytest.raises(InvalidArgumentsError):
            checkpoint.resume_params("B", shared_ordering=False)
    assert "look-back" in caplog.text

    params = checkpoint.resume_params(
        "B", lookback=datetime.timedelta(minutes=5), shared_ordering=False)
    assert params["added_after"] == "2026-11-29T23:55:01.999999Z"


def test_checkpoint_serialization_round_trip():
    checkpoint = HandoffCheckpoint(
        server_id="A", page_token="a:2",
        acknowledged_added_after=T2,
        boundary_versions=[("indicator--0002", T2)],
    )

    clone = HandoffCheckpoint.from_dict(checkpoint.to_dict())

    assert clone.server_id == "A"
    assert clone.page_token == "a:2"
    assert clone.acknowledged_added_after == _parse_timestamp(T2)
    assert clone.boundary_versions == {("indicator--0002", T2)}
