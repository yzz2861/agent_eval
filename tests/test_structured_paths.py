import asyncio
import io

import pytest

import ijson
from ijson import Index, Key, MEMBER, Path, PathError


JSON = (
    b'{"a.b": {"secret": 1}, '
    b'"a": {"b": {"secret": 2}}, '
    b'"item": [{"": 3}], '
    b'"": {"*": 4}, '
    b'"arr": [[{"k": 5}]]}'
)


def test_display_prefix_is_ambiguous_but_structured_path_is_not():
    # Both locations display as a.b.secret.
    assert [1, 2] == list(ijson.items(JSON, 'a.b.secret'))
    assert [1] == list(ijson.items_safe(
        JSON, Path.key('a.b').key('secret')
    ))
    assert [2] == list(ijson.items_safe(
        JSON, Path.key('a').key('b').key('secret')
    ))


def test_item_key_is_not_an_array_index():
    item_path = Path.key('item')
    assert [[{'': 3}]] == list(ijson.items_safe(JSON, item_path))
    assert [] == list(ijson.items_safe(JSON, Path.index(0)))
    assert [3] == list(ijson.items_safe(
        JSON, item_path.index(0).key('')
    ))


def test_empty_keys_and_multilevel_arrays():
    assert [4] == list(ijson.items_safe(
        JSON, Path.key('').key('*')
    ))
    assert [5] == list(ijson.items_safe(
        JSON, Path.key('arr').index(0).index(0).key('k')
    ))


def test_member_wildcard_matches_keys_not_indices():
    assert [2] == list(ijson.items_safe(
        JSON, Path.key('a').member().key('secret')
    ))
    assert [] == list(ijson.items_safe(
        JSON, Path.key('item').member()
    ))


def test_kvitems_safe_uses_same_location_rule():
    assert [('', 3)] == list(ijson.kvitems_safe(
        JSON, Path.key('item').index(0)
    ))
    assert [('secret', 1)] == list(ijson.kvitems_safe(
        JSON, Path.key('a.b')
    ))
    assert [('secret', 2)] == list(ijson.kvitems_safe(
        JSON, Path.key('a').key('b')
    ))


def test_display_prefix_cannot_authorize():
    with pytest.raises(PathError):
        list(ijson.items_safe(JSON, 'a.b.secret'))
    with pytest.raises(PathError):
        list(ijson.kvitems_safe(JSON, Path.from_display('a.b')))


def test_structured_parse_retains_display_and_structured_location():
    events = list(ijson.structured_parse(JSON))
    assert (Path.key('a.b').key('secret'), 'number', 1) in events
    assert events[0][0] == Path()
    assert events[0][0].display_prefix == ''
    located = list(ijson.located_parse(JSON))
    assert ('a.b.secret', Path.key('a.b').key('secret'), 'number', 1) in located


def test_evidence_contains_every_event_and_only_authorized_hit():
    evidence = []
    assert [3] == list(ijson.items_safe(
        JSON, Path.key('item').index(0).key(''), evidence=evidence
    ))
    assert evidence
    assert all(isinstance(event.path, Path) for event in evidence)
    assert [event for event in evidence if event.matched] == [
        event for event in evidence
        if event.path == Path.key('item').index(0).key('')
    ]
    assert evidence[-1].event == 'end_map'


def test_chunking_and_async_use_the_same_locations():
    path = Path.key('item').index(0).key('')
    chunks = [JSON[i:i + 2] for i in range(0, len(JSON), 2)]
    assert [3] == list(ijson.items_safe(ijson.from_iter(chunks), path))
    assert [3] == list(ijson.items_safe(io.BytesIO(JSON), path, buf_size=1))

    class AsyncFile:
        def __init__(self, data):
            self.data = data

        async def read(self, n):
            data, self.data = self.data[:n], self.data[n:]
            return data

    async def main():
        return [value async for value in ijson.items_safe_async(
            AsyncFile(JSON), path, buf_size=1
        )]

    assert [3] == asyncio.run(main())


def test_safe_path_through_regular_entry_points():
    path = Path.key('a').key('b').key('secret')
    assert [2] == list(ijson.items(JSON, path=path))
    assert [2] == list(ijson.items(JSON, path))
    assert [{'secret': 1}] == list(ijson.items(JSON, Key('a.b')))
    assert [('secret', 2)] == list(ijson.kvitems(JSON, path=Path.key('a').key('b')))


def test_safe_adaptors_are_consistent(adaptor):
    path = Path.key('item').index(0).key('')
    assert [3] == adaptor.items_safe(JSON, path)
    assert [('', 3)] == adaptor.kvitems_safe(
        JSON, Path.key('item').index(0)
    )
