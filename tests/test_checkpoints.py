import io
import json

import pytest

import ijson


JSON = json.dumps([
    {"id": index, "values": [index, index + 1], "text": "item %d" % index}
    for index in range(25)
]).encode("utf-8")


class OneByteReader(io.BytesIO):
    def read(self, size=-1):
        if size is None or size < 0:
            return super().read(size)
        return super().read(min(size, 1))


class TrackingReader(io.BytesIO):
    def __init__(self, data):
        super().__init__(data)
        self.bytes_read = 0

    def read(self, size=-1):
        data = super().read(size)
        self.bytes_read += len(data)
        return data


def test_checkpoint_sequence_and_resume():
    expected = list(ijson.items(JSON, "item"))
    pairs = list(ijson.items(JSON, "item", checkpoints=True, source_id="input"))
    assert [item for item, _ in pairs] == expected

    for item, checkpoint in pairs:
        assert checkpoint.source_id == "input"
        assert item == expected[checkpoint.index - 1]
        assert list(ijson.items(
            JSON, "item", checkpoint=checkpoint, source_id="input"
        )) == expected[checkpoint.index:]


def test_checkpoint_resume_from_every_byte_boundary():
    expected = list(ijson.items(OneByteReader(JSON), "item", buf_size=1))
    pairs = list(ijson.items(
        OneByteReader(JSON), "item", buf_size=1,
        checkpoints=True, source_id="input"
    ))
    assert [item for item, _ in pairs] == expected

    for _item, checkpoint in pairs:
        resumed = list(ijson.items(
            OneByteReader(JSON), "item", buf_size=1,
            checkpoint=checkpoint, source_id="input"
        ))
        assert resumed == expected[checkpoint.index:]


def test_checkpoint_source_identity_is_checked():
    checkpoint = list(ijson.items(
        JSON, "item", checkpoints=True, source_id="input"
    ))[5][1]
    with pytest.raises(ijson.SourceMismatchError):
        list(ijson.items(
            JSON, "item", checkpoint=checkpoint, source_id="other"
        ))


def test_seekable_source_skips_committed_elements():
    checkpoint = list(ijson.items(
        JSON, "item", checkpoints=True, source_id="input"
    ))[10][1]
    source = TrackingReader(JSON)
    resumed = list(ijson.items(
        source, "item", checkpoint=checkpoint, source_id="input"
    ))
    assert resumed == list(ijson.items(JSON, "item"))[checkpoint.index:]
    assert source.bytes_read == len(JSON) - checkpoint.offset


def test_incomplete_nested_element_has_no_checkpoint():
    data = b'[{"ok": 1}, {"nested": [1, 2}'
    iterator = ijson.items(
        io.BytesIO(data), "item", checkpoints=True, source_id="input"
    )
    item, checkpoint = next(iterator)
    assert item == {"ok": 1}
    assert checkpoint.offset <= len(data)
    with pytest.raises(ijson.JSONError):
        next(iterator)


def test_truncated_array_does_not_advance_past_available_bytes():
    data = b'[1, 2'
    iterator = ijson.items(
        io.BytesIO(data), "item", checkpoints=True, source_id="input"
    )
    assert next(iterator)[0] == 1
    item, checkpoint = next(iterator)
    assert item == 2
    assert checkpoint.offset == len(data)
    with pytest.raises(ijson.IncompleteJSONError):
        next(iterator)


def test_resume_still_validates_array_end():
    checkpoint = list(ijson.items(
        b'[1, 2, 3]', "item", checkpoints=True, source_id="input"
    ))[1][1]
    with pytest.raises(ijson.IncompleteJSONError):
        list(ijson.items(
            io.BytesIO(b'[1, 2'), "item", checkpoint=checkpoint,
            source_id="input"
        ))


def test_checkpoint_callback_and_sink():
    sink = []
    assert list(ijson.items(
        JSON, "item", checkpoints=sink, source_id="input"
    )) == list(ijson.items(JSON, "item"))
    assert [checkpoint.index for checkpoint in sink] == list(range(1, 26))


def test_checkpoint_works_for_top_level_scalars_and_empty_array():
    assert list(ijson.items(b"[]", "item", checkpoints=True)) == []
    pairs = list(ijson.items(
        b'[null, true, false, -1, 1.5, "x"]', "item", checkpoints=True
    ))
    assert [item for item, _ in pairs] == [None, True, False, -1, 1.5, "x"]
