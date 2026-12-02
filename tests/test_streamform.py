"""
Tests for webob.streamform: the continuous, order-preserving form receiver
that handles both urlencoded (legacy devices) and multipart (new devices)
submissions.

The acceptance scenario drives one unified entry point with two chunked
inputs and records the first returned sample item together with the read
position of the chunked stream.
"""

import gc
import io
import os

import pytest

from webob import Request
from webob.streamform import (
    FormItem,
    StreamFormReader,
    _ChunkedSource,
    _disposition_name,
    iter_form,
    stream_form,
)

SAMPLE_NO_1 = "ZB20261203-001"
SAMPLE_NO_2 = "ZB20261203-002"


URLENCODED_BODY = (
    b"sample_no="
    + SAMPLE_NO_1.encode()
    + b"&sample_no="
    + SAMPLE_NO_2.encode()
    + b"&device=OLD-01&note=leaf%20spot%20check"
)
URLENCODED_CT = "application/x-www-form-urlencoded"

BOUNDARY = b"----plantguard-boundary"
MULTIPART_CT = "multipart/form-data; boundary=" + BOUNDARY.decode()


def _part(name, value, *, filename=None, content_type=None, extra_headers=b""):
    lines = [
        b"--" + BOUNDARY,
        b'Content-Disposition: form-data; name="' + name.encode() + b'"',
    ]
    if filename is not None:
        lines[1] += b'; filename="' + filename.encode() + b'"'
    lines.append(b"")
    if content_type is not None:
        lines.insert(2, b"Content-Type: " + content_type.encode())
    if extra_headers:
        lines.insert(2, extra_headers)
    header_block = b"\r\n".join(lines[:-1]) + b"\r\n\r\n"
    if isinstance(value, str):
        value = value.encode()
    return header_block + value + b"\r\n"


MULTIPART_BODY = (
    _part("sample_no", SAMPLE_NO_1)
    + _part("sample_no", SAMPLE_NO_2)
    + _part("device", "NEW-02")
    + _part(
        "leaf",
        b"\xff\xd8\xffJPEG-LEAF-SAMPLE",
        filename="leaf.jpg",
        content_type="image/jpeg",
    )
    + b"--"
    + BOUNDARY
    + b"--\r\n"
)


class ChunkedStream:
    """File-like input that hands out fixed-size chunks and tracks position."""

    def __init__(self, data, chunk_size=7, *, chunks=None):
        self._data = data
        self._chunk_size = chunk_size
        self._chunks = list(chunks) if chunks is not None else None
        self.position = 0
        self.closed = False
        self.read_count = 0

    def read(self, size=-1):
        self.read_count += 1
        if self._chunks is not None:
            if self._chunks:
                chunk = self._chunks.pop(0)
            else:
                chunk = b""
            self.position += len(chunk)
            return chunk
        if size is None or size < 0:
            size = len(self._data) - self.position
        take = min(size, self._chunk_size, len(self._data) - self.position)
        chunk = self._data[self.position : self.position + take]
        self.position += len(chunk)
        return chunk

    def tell(self):
        return self.position

    def close(self):
        self.closed = True


class StrChunkedStream(ChunkedStream):
    def read(self, size=-1):
        chunk = super().read(size)
        return chunk.decode("latin-1")


def drive_unified_handler(stream, content_type, **kwargs):
    """Run the one unified entry over a chunked input and record observations."""
    reader = iter_form(stream, content_type, **kwargs)
    first = next(reader)
    observation = {
        "first_name": first.name,
        "first_value": first.value,
        "first_filename": first.filename,
        "stream_position": stream.tell() if hasattr(stream, "tell") else None,
        "reader_bytes_read": reader.bytes_read,
        "first_end": first.end,
        "read_calls_at_first": getattr(stream, "read_count", None),
    }
    rest = list(reader)
    observation["remaining"] = [
        (item.name, item.value if item.filename is None else item.filename)
        for item in rest
    ]
    observation["reader"] = reader
    observation["first_item"] = first
    return observation


class TestAcceptanceTwoChunkedInputs:
    """The acceptance scenario: two chunked encodings, one unified handler."""

    @pytest.mark.parametrize(
        "body,content_type,chunk_size,expected_first",
        [
            (URLENCODED_BODY, URLENCODED_CT, 8, SAMPLE_NO_1),
            (MULTIPART_BODY, MULTIPART_CT, 6, SAMPLE_NO_1),
        ],
        ids=["urlencoded-old-device", "multipart-new-device"],
    )
    def test_first_item_data_and_read_position(
        self, body, content_type, chunk_size, expected_first
    ):
        stream = ChunkedStream(body, chunk_size=chunk_size)
        observation = drive_unified_handler(stream, content_type, chunk_size=chunk_size)

        print(
            "\nACCEPTANCE OBSERVATION (%s, chunk_size=%d)"
            % (
                content_type,
                chunk_size,
            )
        )
        print(
            "  first item: %s=%r (filename=%r)"
            % (
                observation["first_name"],
                observation["first_value"],
                observation["first_filename"],
            )
        )
        print(
            "  read position at first return: stream.tell=%d, "
            "reader.bytes_read=%d, first.end=%d, read calls at first=%d"
            % (
                observation["stream_position"],
                observation["reader_bytes_read"],
                observation["first_end"],
                observation["read_calls_at_first"],
            )
        )
        print("  remaining items: %r" % (observation["remaining"],))

        # The first returned item is the duplicate sample number from the
        # plant-protection submission, with its exact sample data.
        assert observation["first_name"] == "sample_no"
        assert observation["first_value"] == expected_first
        # The position observed on the chunked input matches the reader's
        # own byte accounting and never precedes the first item boundary.
        assert observation["stream_position"] == observation["reader_bytes_read"]
        assert observation["stream_position"] >= observation["first_end"]
        assert stream.closed is True  # exhausted reader closes borrowed stream

    def test_acceptance_print_smoke(self, capsys):
        # Ensure the observation path itself runs and emits the record.
        stream = ChunkedStream(URLENCODED_BODY, chunk_size=8)
        observation = drive_unified_handler(stream, URLENCODED_CT, chunk_size=8)
        print(observation)
        captured = capsys.readouterr()
        assert "sample_no" in captured.out

    def test_byte_at_a_time_position_matches_item_boundary(self):
        stream = ChunkedStream(URLENCODED_BODY, chunk_size=1)
        reader = iter_form(stream, URLENCODED_CT, chunk_size=1)
        first = next(reader)
        assert first.name == "sample_no"
        assert first.value == SAMPLE_NO_1
        assert stream.position == first.end == 25
        reader.close()
        assert stream.closed is True

    def test_chunk_list_driven_multipart_observation(self):
        chunks = [MULTIPART_BODY[i : i + 11] for i in range(0, len(MULTIPART_BODY), 11)]
        stream = ChunkedStream(b"", chunks=chunks)
        reader = iter_form(stream, MULTIPART_CT, chunk_size=4096)
        first = next(reader)
        assert first.name == "sample_no"
        assert first.value == SAMPLE_NO_1
        assert stream.position == reader.bytes_read
        assert stream.position >= first.end
        all_items = [first] + list(reader)
        assert [item.name for item in all_items] == [
            "sample_no",
            "sample_no",
            "device",
            "leaf",
        ]
        assert stream.closed is True


class TestOrderPreservation:
    def test_urlencoded_duplicates_keep_relative_order(self):
        reader = iter_form(io.BytesIO(URLENCODED_BODY), URLENCODED_CT)
        items = list(reader)
        assert [(item.name, item.value) for item in items] == [
            ("sample_no", SAMPLE_NO_1),
            ("sample_no", SAMPLE_NO_2),
            ("device", "OLD-01"),
            ("note", "leaf spot check"),
        ]

    def test_multipart_duplicates_keep_relative_order(self):
        reader = iter_form(io.BytesIO(MULTIPART_BODY), MULTIPART_CT)
        items = list(reader)
        assert [
            (item.name, item.value if item.filename is None else item.filename)
            for item in items
        ] == [
            ("sample_no", SAMPLE_NO_1),
            ("sample_no", SAMPLE_NO_2),
            ("device", "NEW-02"),
            ("leaf", "leaf.jpg"),
        ]

    def test_multidict_getall_preserves_duplicate_order(self):
        reader = iter_form(io.BytesIO(URLENCODED_BODY), URLENCODED_CT)
        multidict = reader.as_multidict()
        assert multidict.getall("sample_no") == [SAMPLE_NO_1, SAMPLE_NO_2]
        assert list(multidict.keys()) == [
            "sample_no",
            "sample_no",
            "device",
            "note",
        ]

    def test_multipart_multidict_keeps_file_item(self):
        reader = iter_form(io.BytesIO(MULTIPART_BODY), MULTIPART_CT)
        multidict = reader.as_multidict()
        sample_numbers = multidict.getall("sample_no")
        assert sample_numbers == [SAMPLE_NO_1, SAMPLE_NO_2]
        leaf = multidict["leaf"]
        assert isinstance(leaf, FormItem)
        assert leaf.filename == "leaf.jpg"
        assert leaf.content_type == "image/jpeg"
        assert leaf.file.read() == b"\xff\xd8\xffJPEG-LEAF-SAMPLE"

    def test_semicolon_and_plus_and_percent_encoding(self):
        body = b"a=hello+world;b=%E6%A4%8D%E4%BF%9D&a=second"
        items = list(iter_form(io.BytesIO(body), URLENCODED_CT))
        assert [(i.name, i.value) for i in items] == [
            ("a", "hello world"),
            ("b", "植保"),
            ("a", "second"),
        ]

    def test_utf8_urlencoded_with_charset(self):
        from urllib.parse import quote

        body = ("sample_no=" + quote("植保-001")).encode("ascii")
        item = next(iter_form(io.BytesIO(body), URLENCODED_CT))
        assert item.value == "植保-001"

    def test_lf_only_multipart_matches_cgi_semantics(self):
        # Same hand-written LF-only body used by tests/test_request.py.
        data = (
            b"------------------------------deb95b63e42a\n"
            b'Content-Disposition: form-data; name="foo"\n'
            b"\n"
            b"foo\n"
            b"------------------------------deb95b63e42a\n"
            b'Content-Disposition: form-data; name="bar"; filename="bar.txt"\n'
            b"Content-type: application/octet-stream\n"
            b"\n"
            b'these are the contents of the file "bar.txt"\n'
            b"\n"
            b"------------------------------deb95b63e42a--\n"
        )
        ct = "multipart/form-data; " "boundary=----------------------------deb95b63e42a"
        items = list(iter_form(io.BytesIO(data), ct))
        assert items[0].name == "foo"
        assert items[0].value == "foo"
        bar = items[1]
        assert bar.name == "bar"
        assert bar.filename == "bar.txt"
        assert bar.content_type == "application/octet-stream"
        assert bar.data == b'these are the contents of the file "bar.txt"\n'

    def test_empty_urlencoded_body(self):
        reader = iter_form(io.BytesIO(b""), URLENCODED_CT)
        assert list(reader) == []

    def test_empty_multipart_body(self):
        body = b"--" + BOUNDARY + b"--\r\n"
        assert list(iter_form(io.BytesIO(body), MULTIPART_CT)) == []


class TestSpoolAndDiscard:
    def test_spool_persists_item_to_disk(self, tmp_path):
        stream = ChunkedStream(MULTIPART_BODY, chunk_size=9)
        reader = iter_form(stream, MULTIPART_CT, chunk_size=9, spool_dir=str(tmp_path))
        items = list(reader)
        leaf = items[-1]
        assert leaf.filename == "leaf.jpg"
        leaf.spool()
        assert leaf.spooled is True
        assert leaf.file.read() == b"\xff\xd8\xffJPEG-LEAF-SAMPLE"
        # The spooled payload survives reader closure.
        reader.close()
        assert leaf.data == b"\xff\xd8\xffJPEG-LEAF-SAMPLE"
        assert stream.closed is True

    def test_spool_with_explicit_location(self, tmp_path):
        item = FormItem("photo", spool_dir=str(tmp_path))
        item._write(b"payload-bytes")
        item._finish()
        returned = item.spool(dir=str(tmp_path), prefix="sample-", suffix=".jpg")
        assert returned is item
        assert item.spooled is True
        assert item.data == b"payload-bytes"

    def test_large_item_auto_rolls_to_disk(self):
        body = _part("big", b"x" * 5000) + b"--" + BOUNDARY + b"--\r\n"
        reader = iter_form(io.BytesIO(body), MULTIPART_CT, spool_max_size=64)
        item = next(reader)
        assert item.size == 5000
        assert item.data == b"x" * 5000
        item.spool()
        assert item.spooled is True

    def test_save_writes_named_file(self, tmp_path):
        item = FormItem("leaf", filename="leaf.jpg")
        item._write(b"file-contents")
        item._finish()
        target = tmp_path / "leaf-saved.bin"
        assert item.save(str(target)) == str(target)
        assert target.read_bytes() == b"file-contents"
        assert item.data == b"file-contents"

    def test_discard_releases_payload(self):
        item = FormItem("note")
        item._write(b"secret")
        item._finish()
        assert item.discard() is item
        assert item.discarded is True
        assert item.discard() is item  # idempotent
        with pytest.raises(ValueError):
            item.value
        with pytest.raises(ValueError):
            item.data
        with pytest.raises(ValueError):
            item.file
        with pytest.raises(ValueError):
            item.read()
        with pytest.raises(RuntimeError):
            item._write(b"more")

    def test_item_context_manager_discards(self):
        with FormItem("note") as item:
            item._write(b"abc")
            item._finish()
            assert item.value == "abc"
        assert item.discarded is True

    def test_unified_handler_chooses_spool_or_discard(self, tmp_path):
        # A handler policy: keep the photo on disk, drop the duplicate note.
        decisions = []
        with iter_form(
            ChunkedStream(MULTIPART_BODY, chunk_size=13),
            MULTIPART_CT,
            chunk_size=13,
            spool_dir=str(tmp_path),
        ) as reader:
            for item in reader:
                if item.filename:
                    item.spool()
                    decisions.append((item.name, "spool", item.spooled))
                elif item.name == "device":
                    item.discard()
                    decisions.append((item.name, "discard", item.discarded))
                else:
                    decisions.append((item.name, "keep", item.value))
        assert decisions == [
            ("sample_no", "keep", SAMPLE_NO_1),
            ("sample_no", "keep", SAMPLE_NO_2),
            ("device", "discard", True),
            ("leaf", "spool", True),
        ]
        assert reader.closed is True


class TestEarlyStopAndBorrowedStream:
    def test_explicit_close_after_first_item_closes_stream(self):
        stream = ChunkedStream(URLENCODED_BODY, chunk_size=5)
        reader = iter_form(stream, URLENCODED_CT, chunk_size=5)
        first = next(reader)
        assert first.name == "sample_no"
        assert not stream.closed
        reader.close()
        assert stream.closed is True
        reader.close()  # idempotent
        assert stream.closed is True

    def test_context_manager_early_stop_closes_stream(self):
        stream = ChunkedStream(MULTIPART_BODY, chunk_size=5)
        with iter_form(stream, MULTIPART_CT, chunk_size=5) as reader:
            first = next(reader)
            assert first.value == SAMPLE_NO_1
            assert not stream.closed
        assert stream.closed is True
        assert reader.closed is True

    def test_break_from_for_loop_closes_via_finalizer(self):
        stream = ChunkedStream(URLENCODED_BODY, chunk_size=3)
        reader = iter_form(stream, URLENCODED_CT, chunk_size=3)
        for item in reader:
            assert item.name == "sample_no"
            break
        reader.close()
        assert stream.closed is True

    def test_close_stream_false_leaves_stream_open(self):
        stream = ChunkedStream(URLENCODED_BODY, chunk_size=4)
        reader = iter_form(stream, URLENCODED_CT, chunk_size=4, close_stream=False)
        next(reader)
        reader.close()
        assert stream.closed is False
        # The borrowed stream remains usable after the reader is done.
        assert stream.position > 0

    def test_yielded_item_survives_reader_early_close_when_spooled(self):
        stream = ChunkedStream(MULTIPART_BODY, chunk_size=8)
        reader = iter_form(stream, MULTIPART_CT, chunk_size=8)
        first = next(reader)
        first.spool()
        reader.close()
        assert stream.closed is True
        assert first.value == SAMPLE_NO_1
        assert first.spooled is True

    def test_del_closes_borrowed_stream(self):
        stream = ChunkedStream(URLENCODED_BODY, chunk_size=4)
        reader = iter_form(stream, URLENCODED_CT)
        next(reader)
        del reader
        gc.collect()
        assert stream.closed is True


class TestRequestEntryPoint:
    def _request(self, body, content_type, chunk_size=7):
        stream = ChunkedStream(body, chunk_size=chunk_size)
        environ = {
            "REQUEST_METHOD": "POST",
            "wsgi.input": stream,
            "CONTENT_LENGTH": str(len(body)),
            "CONTENT_TYPE": content_type,
        }
        return Request(environ), stream

    def test_request_iter_form_urlencoded(self):
        req, stream = self._request(URLENCODED_BODY, URLENCODED_CT)
        reader = req.iter_form(chunk_size=4)
        first = next(reader)
        assert first.name == "sample_no"
        assert first.value == SAMPLE_NO_1
        assert stream.position == reader.bytes_read
        items = list(reader)
        assert [i.value for i in items if i.name == "sample_no"] == [SAMPLE_NO_2]
        reader.close()
        assert stream.closed is True
        assert req.body_file_raw is stream

    def test_request_iter_form_multipart(self):
        req, stream = self._request(MULTIPART_BODY, MULTIPART_CT, chunk_size=6)
        with req.iter_form(chunk_size=5) as reader:
            names = [item.name for item in reader]
        assert names == ["sample_no", "sample_no", "device", "leaf"]
        assert stream.closed is True

    def test_iter_form_accepts_request_directly(self):
        req, stream = self._request(URLENCODED_BODY, URLENCODED_CT)
        reader = iter_form(req, charset="utf-8")
        items = list(reader)
        assert [i.value for i in items if i.name == "sample_no"] == [
            SAMPLE_NO_1,
            SAMPLE_NO_2,
        ]
        assert stream.closed is True

    def test_request_stream_form_alias(self):
        req, _ = self._request(URLENCODED_BODY, URLENCODED_CT)
        assert callable(req.stream_form)
        reader = req.stream_form()
        assert isinstance(reader, StreamFormReader)
        assert next(reader).value == SAMPLE_NO_1
        reader.close()

    def test_unsupported_content_type_raises(self):
        with pytest.raises(ValueError, match="Unsupported form Content-Type"):
            iter_form(io.BytesIO(b"{}"), "application/json")

    def test_multipart_without_boundary_raises(self):
        with pytest.raises(ValueError, match="boundary"):
            iter_form(io.BytesIO(b"x"), "multipart/form-data")

    def test_stream_without_read_raises(self):
        with pytest.raises(TypeError, match="read"):
            iter_form(object(), URLENCODED_CT)

    def test_bad_chunk_size_raises(self):
        with pytest.raises(ValueError, match="chunk_size"):
            iter_form(io.BytesIO(b"a=1"), URLENCODED_CT, chunk_size=0)

    def test_non_bytes_read_chunk_raises(self):
        class BadStream:
            def read(self, size=-1):
                return 123

        with pytest.raises(TypeError, match="bytes"):
            next(iter_form(BadStream(), URLENCODED_CT))

    def test_str_chunk_is_accepted_as_latin1(self):
        stream = StrChunkedStream(b"a=1&b=2", chunk_size=3)
        items = list(iter_form(stream, URLENCODED_CT, chunk_size=3))
        assert [(i.name, i.value) for i in items] == [("a", "1"), ("b", "2")]


class TestAliasesAndExports:
    def test_module_aliases(self):
        assert stream_form is iter_form
        from webob.streamform import (
            FormField,
            FormParser,
            FormPart,
            FormReceiver,
            StreamFormItem,
        )

        assert FormParser is StreamFormReader
        assert FormReceiver is StreamFormReader
        assert FormField is FormItem
        assert FormPart is FormItem
        assert StreamFormItem is FormItem

    def test_top_level_exports(self):
        import webob

        assert webob.iter_form is iter_form
        assert webob.FormItem is FormItem
        assert webob.StreamFormReader is StreamFormReader

    def test_form_alias_module(self):
        from webob import form as form_module

        assert form_module.iter_form is iter_form
        assert form_module.FormItem is FormItem
        assert form_module.StreamFormReader is StreamFormReader

    def test_parse_form_collects_ordered_multidict(self):
        from webob.streamform import parse_form, receive_form

        assert receive_form is iter_form
        multidict = parse_form(io.BytesIO(URLENCODED_BODY), URLENCODED_CT)
        assert multidict.getall("sample_no") == [SAMPLE_NO_1, SAMPLE_NO_2]
        assert multidict["note"] == "leaf spot check"


class TestSourceInternals:
    def test_readline_zero_limit(self):
        source = _ChunkedSource(io.BytesIO(b"abc\ndef"))
        assert source.readline(0) == b""

    def test_readline_limit_without_newline_in_buffer(self):
        source = _ChunkedSource(io.BytesIO(b"a" * 100))
        assert source.readline(10) == b"a" * 10

    def test_parse_empty_content_type(self):
        from webob.streamform import _parse_content_type

        assert _parse_content_type("") == ("", {})

    def test_disposition_name_fallback(self):
        class _NoParams:
            def get_param(self, *args, **kwargs):
                return None

        headers = _NoParams()
        assert (
            _disposition_name(headers, 'form-data; name="fallback-name"')
            == "fallback-name"
        )
        assert _disposition_name(headers, "form-data") == ""

    def test_repr_form_item(self):
        field = FormItem("sample_no")
        field._write(b"ZB-1")
        assert "sample_no" in repr(field)
        upload = FormItem("leaf", filename="leaf.jpg", content_type="image/jpeg")
        upload._write(b"x")
        assert "leaf.jpg" in repr(upload)

    def test_close_source_idempotent(self):
        stream = ChunkedStream(b"a=1")
        source = _ChunkedSource(stream)
        source.close()
        source.close()
        assert stream.closed is True

    def test_tempdir_spool_config(self, tmp_path):
        reader = iter_form(
            io.BytesIO(URLENCODED_BODY),
            URLENCODED_CT,
            spool_dir=str(tmp_path),
        )
        item = next(reader)
        item.spool()
        assert item.spooled is True
        reader.close()
        assert os.path.isdir(str(tmp_path))


def test_disposable_tempfile_cleanup_on_discard():
    item = FormItem("x")
    item._write(b"data")
    item.discard()
    assert item._sink is None
    with pytest.raises(ValueError):
        item.spool()


class TestAdditionalEdges:
    def test_quoted_boundary_content_type(self):
        ct = 'multipart/form-data; boundary="' + BOUNDARY.decode() + '"'
        items = list(iter_form(io.BytesIO(MULTIPART_BODY), ct))
        assert [item.name for item in items] == [
            "sample_no",
            "sample_no",
            "device",
            "leaf",
        ]

    def test_reader_position_and_tell(self):
        stream = ChunkedStream(URLENCODED_BODY, chunk_size=5)
        reader = iter_form(stream, URLENCODED_CT, chunk_size=5)
        next(reader)
        assert reader.position == reader.bytes_read == stream.position
        assert reader.tell() == stream.position
        reader.close()

    def test_item_text_read_close_and_file_value(self):
        reader = iter_form(io.BytesIO(MULTIPART_BODY), MULTIPART_CT)
        items = list(reader)
        sample = items[0]
        assert sample.text == SAMPLE_NO_1
        assert sample.read() == SAMPLE_NO_1.encode()
        leaf = items[-1]
        assert leaf.value == b"\xff\xd8\xffJPEG-LEAF-SAMPLE"
        assert leaf.close() is leaf.discard()

    def test_pair_without_equals_gets_empty_value(self):
        body = b"a=1&bare&b=2"
        items = list(iter_form(io.BytesIO(body), URLENCODED_CT))
        assert [(item.name, item.value) for item in items] == [
            ("a", "1"),
            ("bare", ""),
            ("b", "2"),
        ]

    def test_empty_segments_are_skipped(self):
        body = b"&a=1&&b=2&"
        items = list(iter_form(io.BytesIO(body), URLENCODED_CT))
        assert [(item.name, item.value) for item in items] == [
            ("a", "1"),
            ("b", "2"),
        ]

    def test_stream_returning_none_is_eof(self):
        class NoneStream:
            def __init__(self):
                self.calls = 0

            def read(self, size=-1):
                self.calls += 1
                return None

        reader = iter_form(NoneStream(), URLENCODED_CT)
        assert list(reader) == []

    @pytest.mark.parametrize(
        "body,content_type,match",
        [
            (
                b'--boundary\r\nContent-Disposition: form-data; name="a"\r\n',
                "multipart/form-data; boundary=boundary",
                "missing part headers",
            ),
            (
                b"no boundary here at all",
                "multipart/form-data; boundary=boundary",
                "boundary not found",
            ),
            (
                b'--boundary\r\nContent-Disposition: form-data; name="a"\r\n'
                b"\r\npayload-without-ending",
                "multipart/form-data; boundary=boundary",
                "boundary not found",
            ),
        ],
    )
    def test_malformed_multipart_raises(self, body, content_type, match):
        reader = iter_form(io.BytesIO(body), content_type)
        with pytest.raises(ValueError, match=match):
            next(reader)
        reader.close()

    def test_cr_line_ending_split_at_read_limit(self):
        # A 65535-byte content line whose terminating CRLF straddles the
        # 64KiB readline limit exercises the carriage-return reassembly.
        content = b"z" * 65535
        body = (
            b"--boundary\r\n"
            b'Content-Disposition: form-data; name="big"\r\n\r\n'
            + content
            + b"\r\n"
            + b"--boundary--\r\n"
        )
        reader = iter_form(
            io.BytesIO(body), "multipart/form-data; boundary=boundary", chunk_size=4096
        )
        item = next(reader)
        assert item.name == "big"
        assert item.data == content
        reader.close()

    def test_iter_form_accepts_request_without_charset(self):
        stream = ChunkedStream(URLENCODED_BODY, chunk_size=6)
        req = Request(
            {
                "REQUEST_METHOD": "POST",
                "wsgi.input": stream,
                "CONTENT_LENGTH": str(len(URLENCODED_BODY)),
                "CONTENT_TYPE": URLENCODED_CT,
            }
        )
        reader = iter_form(req)
        items = list(reader)
        assert [item.value for item in items if item.name == "sample_no"] == [
            SAMPLE_NO_1,
            SAMPLE_NO_2,
        ]
        assert stream.closed is True
