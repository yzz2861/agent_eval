import asyncio
import io

import pytest

from ijson import common
from ijson.adapters import from_iter
from ijson.scoped import ScopedAggregator, ScopeStatus

from .support.async_ import AsyncReader


# A huge root object holding many independent survey profiles. Each profile
# is an independent scope whose statistics the display side wants to publish
# as soon as the profile has been read.
SURVEY_JSON = (
    b'{"survey": "geology-1", "profiles": ['
    b'{"name": "P1", "samples": [1.5, 2.5, 3]}, '
    b'{"name": "P2", "samples": [10, 20]}, '
    b'{"name": "P3", "samples": [7, 8, 9]}'
    b']}'
)

P1_STATS = {'count': 3, 'sum': 7, 'min': 1.5, 'max': 3}
P2_STATS = {'count': 2, 'sum': 30, 'min': 10, 'max': 20}
P3_STATS = {'count': 3, 'sum': 24, 'min': 7, 'max': 9}

# Truncations at different depths of the document
CUT_INSIDE_P3 = SURVEY_JSON.index(b'9]}')      # deep: inside P3's samples
CUT_INSIDE_P2 = SURVEY_JSON.index(b'20]}')     # middle: inside P2's samples
CUT_ROOT_OPEN = len(SURVEY_JSON) - 1           # shallow: root map never closes


def _feed_all(aggregator, events):
    return [record for record in
            (aggregator.feed(*event) for event in events)
            if record is not None]


def _feed_truncated(aggregator, events):
    with pytest.raises(common.IncompleteJSONError):
        for event in events:
            aggregator.feed(*event)
    return aggregator.revoke()


def test_commits_each_profile_scope(backend):
    aggregator = ScopedAggregator(scope_prefix='profiles.item')
    commits = _feed_all(aggregator, backend.parse(io.BytesIO(SURVEY_JSON), buf_size=2))
    assert [record.value for record in commits] == [P1_STATS, P2_STATS, P3_STATS]
    assert commits == aggregator.committed
    assert all(record.status is ScopeStatus.COMMITTED for record in commits)
    assert all(record.prefix == 'profiles.item' for record in commits)
    assert aggregator.tentative == ()
    assert aggregator.revoked == []


def test_tentative_values_while_profile_is_open(backend):
    aggregator = ScopedAggregator(scope_prefix='profiles.item')
    for prefix, event, value in backend.parse(io.BytesIO(SURVEY_JSON), buf_size=3):
        aggregator.feed(prefix, event, value)
        if (prefix, event, value) == ('profiles.item.samples.item', 'number', 10):
            # P1 is already confirmed while P2 is still being read
            assert [record.value for record in aggregator.committed] == [P1_STATS]
            tentative = aggregator.tentative
            assert len(tentative) == 1
            assert tentative[0].status is ScopeStatus.OPEN
            assert tentative[0].value == {'count': 1, 'sum': 10, 'min': 10, 'max': 10}
            break
    else:
        pytest.fail('never reached the first sample of P2')


def test_truncation_inside_last_profile(backend):
    aggregator = ScopedAggregator(scope_prefix='profiles.item')
    events = backend.parse(io.BytesIO(SURVEY_JSON[:CUT_INSIDE_P3]), buf_size=2)
    revoked = _feed_truncated(aggregator, events)
    # The two fully read profiles stay confirmed
    assert [record.value for record in aggregator.committed] == [P1_STATS, P2_STATS]
    # Only the interrupted profile is revoked, with its partial stats
    assert len(revoked) == 1
    assert revoked[0].status is ScopeStatus.REVOKED
    assert revoked[0].value == {'count': 2, 'sum': 15, 'min': 7, 'max': 8}
    assert aggregator.revoked == revoked
    assert aggregator.tentative == ()


def test_truncation_inside_middle_profile(backend):
    aggregator = ScopedAggregator(scope_prefix='profiles.item')
    events = backend.parse(io.BytesIO(SURVEY_JSON[:CUT_INSIDE_P2]), buf_size=5)
    revoked = _feed_truncated(aggregator, events)
    assert [record.value for record in aggregator.committed] == [P1_STATS]
    assert len(revoked) == 1
    assert revoked[0].value == {'count': 1, 'sum': 10, 'min': 10, 'max': 10}


def test_truncation_of_root_keeps_finished_profiles(backend):
    aggregator = ScopedAggregator(scope_prefix='profiles.item')
    events = backend.parse(io.BytesIO(SURVEY_JSON[:CUT_ROOT_OPEN]), buf_size=2)
    revoked = _feed_truncated(aggregator, events)
    # The upper level failed to close, but every independent profile
    # that ended before the truncation is still confirmed
    assert [record.value for record in aggregator.committed] == [
        P1_STATS, P2_STATS, P3_STATS,
    ]
    assert revoked == []


def test_truncation_revokes_all_open_scopes_when_unfiltered(backend):
    aggregator = ScopedAggregator()
    events = backend.parse(io.BytesIO(SURVEY_JSON[:CUT_INSIDE_P3]), buf_size=4)
    revoked = _feed_truncated(aggregator, events)
    # Samples of P1, P1, samples of P2 and P2 committed before the failure
    assert [record.prefix for record in aggregator.committed] == [
        'profiles.item.samples', 'profiles.item',
        'profiles.item.samples', 'profiles.item',
    ]
    # Innermost first: P3's samples, P3, the profiles array, the root map
    assert [record.prefix for record in revoked] == [
        'profiles.item.samples', 'profiles.item', 'profiles', '',
    ]
    assert all(record.status is ScopeStatus.REVOKED for record in revoked)
    # The revoked profiles array had already aggregated P1 and P2
    profiles = revoked[2]
    assert profiles.value == {'count': 5, 'sum': 37, 'min': 1.5, 'max': 20}


def test_complete_parse_aggregates_hierarchy_when_unfiltered(backend):
    aggregator = ScopedAggregator()
    _feed_all(aggregator, backend.parse(io.BytesIO(SURVEY_JSON), buf_size=7))
    root = aggregator.committed[-1]
    assert root.prefix == ''
    assert root.value == {'count': 8, 'sum': 61, 'min': 1.5, 'max': 20}


def test_iterable_source_with_irregular_chunks(backend):
    data = SURVEY_JSON[:CUT_INSIDE_P3]
    chunks = [data[i:i + 5] for i in range(0, len(data), 5)]
    aggregator = ScopedAggregator(scope_prefix='profiles.item')
    revoked = _feed_truncated(aggregator, backend.parse(from_iter(chunks)))
    assert [record.value for record in aggregator.committed] == [P1_STATS, P2_STATS]
    assert len(revoked) == 1
    assert revoked[0].value == {'count': 2, 'sum': 15, 'min': 7, 'max': 8}


def test_async_source_with_small_chunks(backend):
    aggregator = ScopedAggregator(scope_prefix='profiles.item')

    async def drain():
        events = backend.parse_async(
            AsyncReader(SURVEY_JSON[:CUT_INSIDE_P3]), buf_size=3
        )
        async for prefix, event, value in events:
            aggregator.feed(prefix, event, value)

    with pytest.raises(common.IncompleteJSONError):
        asyncio.run(drain())
    revoked = aggregator.revoke()
    assert [record.value for record in aggregator.committed] == [P1_STATS, P2_STATS]
    assert len(revoked) == 1
    assert revoked[0].value == {'count': 2, 'sum': 15, 'min': 7, 'max': 8}


def test_async_source_complete(backend):
    aggregator = ScopedAggregator(scope_prefix='profiles.item')

    async def drain():
        commits = []
        events = backend.parse_async(AsyncReader(SURVEY_JSON), buf_size=11)
        async for prefix, event, value in events:
            committed = aggregator.feed(prefix, event, value)
            if committed is not None:
                commits.append(committed.value)
        return commits

    assert asyncio.run(drain()) == [P1_STATS, P2_STATS, P3_STATS]


def test_custom_reducer(backend):
    class ListReducer:
        def initial(self):
            return []

        def add_event(self, acc, prefix, event, value):
            acc.append(value)

        def add_child(self, acc, child_value):
            acc.append(child_value)

    aggregator = ScopedAggregator(
        reducer=ListReducer(), scope_prefix='profiles.item'
    )
    _feed_all(aggregator, backend.parse(io.BytesIO(SURVEY_JSON)))
    assert [record.value for record in aggregator.committed] == [
        ['P1', 1.5, 2.5, 3],
        ['P2', 10, 20],
        ['P3', 7, 8, 9],
    ]


def test_callable_scope_prefix(backend):
    aggregator = ScopedAggregator(
        scope_prefix=lambda prefix: prefix.endswith('samples')
    )
    _feed_all(aggregator, backend.parse(io.BytesIO(SURVEY_JSON)))
    assert [record.prefix for record in aggregator.committed] == [
        'profiles.item.samples',
        'profiles.item.samples',
        'profiles.item.samples',
    ]
    assert [record.value for record in aggregator.committed] == [
        P1_STATS, P2_STATS, P3_STATS,
    ]
