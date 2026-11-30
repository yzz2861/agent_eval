import asyncio
import io
import json

import pytest

import ijson
from ijson import utils
from ijson.staging import (
    MissingLevelError, MissingLevelPolicy, StagingBuffer, StagingOverflow,
    stage_records,
)


class ChunkedReader:
    def __init__(self, data, chunk_size):
        self.data = data
        self.chunk_size = chunk_size
        self.position = 0

    def read(self, size=-1):
        if size == 0:
            return b''
        if self.position >= len(self.data):
            return b''
        end = self.position + self.chunk_size
        chunk = self.data[self.position:end]
        self.position = end
        return chunk


RECORDS = [
    {'id': 'public', 'payload': 'visible payload', 'sensitivity': 'public'},
    {'id': 'private', 'payload': 'hidden payload', 'sensitivity': 'private'},
    {'id': 'missing', 'payload': 'unclassified payload'},
]
DOCUMENT = json.dumps({'records': RECORDS}).encode('utf-8')


def _projection(backend, source, **kwargs):
    kwargs.setdefault('missing_level', 'reject')
    return list(backend.staged_items(
        source, 'records.item', level_field='sensitivity',
        allowed_levels=('public',), **kwargs
    ))


@pytest.mark.parametrize('chunk_size', list(range(1, 24)) + [64, 4096])
def test_only_explicitly_public_record_is_projected(backend, chunk_size):
    reader = ChunkedReader(DOCUMENT, chunk_size)
    assert _projection(backend, reader) == [RECORDS[0]]


def test_missing_level_policy_is_declared_by_caller(backend):
    assert _projection(backend, io.BytesIO(DOCUMENT), missing_level='accept') == [
        RECORDS[0], RECORDS[2]
    ]
    with pytest.raises(MissingLevelError):
        _projection(backend, io.BytesIO(DOCUMENT), missing_level='error')


def test_level_at_array_tail(backend):
    document = json.dumps([
        ['public', 'visible', 'public'],
        ['private', 'hidden', 'private'],
        ['missing', 'unclassified'],
    ]).encode('utf-8')
    assert list(backend.staged_items(
        io.BytesIO(document), 'item', level_field=2,
        allowed_levels=('public',), missing_level='reject'
    )) == [['public', 'visible', 'public']]


def test_push_interface_holds_fields_until_record_confirmed(backend):
    out = utils.sendable_list()
    coro = backend.staged_items_coro(
        out, 'records.item', level_field='sensitivity',
        allowed_levels=('public',), missing_level='reject'
    )
    split = DOCUMENT.index(b'visible payload') + len(b'visible payload')
    for chunk in (DOCUMENT[:split], DOCUMENT[split:]):
        coro.send(chunk)
        if not out:
            continue
        assert out == [RECORDS[0]]
    coro.close()
    assert out == [RECORDS[0]]


def test_regular_items_entry_delegates_to_staging(backend):
    assert list(backend.items(
        io.BytesIO(DOCUMENT), 'records.item',
        level_field='sensitivity', allowed_levels=('public',),
        missing_level='reject'
    )) == [RECORDS[0]]


def test_staged_kvitems_does_not_publish_rejected_members(backend):
    pairs = list(backend.staged_kvitems(
        io.BytesIO(DOCUMENT), 'records.item',
        level_field='sensitivity', allowed_levels=('public',),
        missing_level='reject'
    ))
    assert pairs == list(RECORDS[0].items())


def test_bounded_staging_rejects_or_raises_on_overflow(backend):
    with pytest.raises(StagingOverflow):
        list(backend.staged_items(
            io.BytesIO(DOCUMENT), 'records.item',
            level_field='sensitivity', allowed_levels=('public',),
            max_bytes=8
        ))
    assert list(backend.staged_items(
        io.BytesIO(DOCUMENT), 'records.item',
        level_field='sensitivity', allowed_levels=('public',),
        max_bytes=8, on_overflow='reject'
    )) == []


def test_staging_buffer_confirmation_flow():
    buffer = StagingBuffer(max_pending=2)
    first = buffer.stage({'id': 1}, level='private')
    second = buffer.stage({'id': 2}, level='public')
    assert len(buffer) == 2
    assert buffer.confirm(second) == {'id': 2}
    assert buffer.reject(first) == {'id': 1}
    assert len(buffer) == 0
    with pytest.raises(StagingOverflow):
        overflow = StagingBuffer(max_pending=1)
        overflow.stage({'id': 1})
        overflow.stage({'id': 2})


def test_stage_records_is_offline_and_requires_explicit_confirmation():
    buffer = stage_records(
        RECORDS, level_field='sensitivity',
        allowed_levels=('public',), missing_level='reject'
    )
    assert [record.value for record in buffer.pending] == [RECORDS[0]]
    assert buffer.confirm() == RECORDS[0]


def test_async_interface(backend):
    class AsyncReader:
        def __init__(self, data):
            self.reader = io.BytesIO(data)

        async def read(self, size=-1):
            await asyncio.sleep(0)
            return self.reader.read(size)

    async def run():
        return [item async for item in backend.staged_items(
            AsyncReader(DOCUMENT), 'records.item',
            level_field='sensitivity', allowed_levels=('public',),
            missing_level='reject'
        )]

    assert asyncio.run(run()) == [RECORDS[0]]


def test_projection_callback_can_redact_public_record():
    result = list(ijson.staged_items(
        io.BytesIO(DOCUMENT), 'records.item',
        level_field='sensitivity', allowed_levels=('public',),
        missing_level=MissingLevelPolicy.REJECT,
        projection=lambda record: {'id': record['id']}
    ))
    assert result == [{'id': 'public'}]
