# -*- coding: utf-8 -*-
from __future__ import with_statement

import functools
import unittest

import bottle
from bottle import HTTPResponse

from .tools import ServerTestBase


class CountingIterator:
    def __init__(self, chunks):
        self.chunks = list(chunks)
        self.read_count = 0
        self.close_count = 0

    def __iter__(self):
        return self

    def __next__(self):
        if not self.chunks:
            raise StopIteration
        self.read_count += 1
        return self.chunks.pop(0)

    def close(self):
        self.close_count += 1


class CountingFile:
    def __init__(self, data):
        self.data = data
        self.position = 0
        self.read_count = 0
        self.close_count = 0

    def read(self, size=-1):
        self.read_count += 1
        if size is None or size < 0:
            chunk = self.data[self.position:]
            self.position = len(self.data)
            return chunk
        chunk = self.data[self.position:self.position + size]
        self.position += len(chunk)
        return chunk

    def close(self):
        self.close_count += 1


class RecordingPlugin:
    name = "head-recording"

    def __init__(self):
        self.calls = []

    def apply(self, callback, route):
        plugin = self

        @functools.wraps(callback)
        def wrapper(*args, **kwargs):
            plugin.calls.append((route.rule, bottle.request.method))
            return callback(*args, **kwargs)

        return wrapper


class TestHeadMetadata(ServerTestBase):
    def test_unknown_iterator_head_has_no_read_and_one_close(self):
        streams = []

        @self.app.get("/price-tags/<tag>")
        def price_tag(tag):
            stream = CountingIterator((b"label:", tag.encode("utf-8"), b"-price"))
            streams.append(stream)
            return stream

        head = self.urlopen("/price-tags/shelf-1", method="HEAD")
        self.assertEqual(200, head["code"])
        self.assertEqual(b"", head["body"])
        self.assertNotIn("Content-Length", head["header"])
        self.assertEqual(0, streams[0].read_count)
        self.assertEqual(1, streams[0].close_count)

        get = self.urlopen("/price-tags/shelf-1")
        self.assertEqual(200, get["code"])
        self.assertEqual(b"label:shelf-1-price", get["body"])
        self.assertEqual(2, len(streams))
        self.assertEqual(1, streams[0].close_count)
        self.assertEqual(1, streams[1].close_count)

    def test_file_like_head_does_not_read(self):
        streams = []

        @self.app.get("/file-tag")
        def file_tag():
            stream = CountingFile(b"price-tag-file")
            streams.append(stream)
            return stream

        head = self.urlopen("/file-tag", method="HEAD")
        self.assertEqual(200, head["code"])
        self.assertEqual(b"", head["body"])
        self.assertNotIn("Content-Length", head["header"])
        self.assertEqual(0, streams[0].read_count)
        self.assertEqual(1, streams[0].close_count)

        get = self.urlopen("/file-tag")
        self.assertEqual(200, get["code"])
        self.assertEqual(b"price-tag-file", get["body"])
        self.assertEqual(1, streams[1].close_count)

    def test_route_declared_length_is_used(self):
        streams = []

        @self.app.route("/declared", content_length="42")
        def declared():
            stream = CountingIterator((b"actual", b"body"))
            streams.append(stream)
            return stream

        head = self.urlopen("/declared", method="HEAD")
        self.assertEqual(200, head["code"])
        self.assertEqual("42", head["header"].get("Content-Length"))
        self.assertEqual(0, streams[0].read_count)
        self.assertEqual(1, streams[0].close_count)

    def test_response_and_http_response_length_win(self):
        header_streams = []
        response_streams = []

        @self.app.get("/response-header")
        def response_header():
            bottle.response.set_header("Content-Length", "7")
            stream = CountingIterator((b"abcdefg",))
            header_streams.append(stream)
            return stream

        @self.app.get("/http-response")
        def http_response():
            stream = CountingIterator((b"abc",))
            response_streams.append(stream)
            return HTTPResponse(stream, headers={"Content-Length": "3"})

        head = self.urlopen("/response-header", method="HEAD")
        self.assertEqual("7", head["header"].get("Content-Length"))
        self.assertEqual(0, header_streams[0].read_count)
        self.assertEqual(1, header_streams[0].close_count)

        head = self.urlopen("/http-response", method="HEAD")
        self.assertEqual("3", head["header"].get("Content-Length"))
        self.assertEqual(0, response_streams[0].read_count)
        self.assertEqual(1, response_streams[0].close_count)

    def test_known_complete_bodies_provide_automatic_length(self):
        @self.app.get("/bytes")
        def bytes_body():
            return b"abcdef"

        @self.app.get("/text")
        def text_body():
            return "äö"

        @self.app.get("/chunks")
        def chunks_body():
            return [b"abc", b"def"]

        head = self.urlopen("/bytes", method="HEAD")
        self.assertEqual("6", head["header"].get("Content-Length"))
        self.assertEqual(b"", head["body"])

        head = self.urlopen("/text", method="HEAD")
        self.assertEqual("4", head["header"].get("Content-Length"))
        self.assertEqual(b"", head["body"])

        head = self.urlopen("/chunks", method="HEAD")
        self.assertEqual("6", head["header"].get("Content-Length"))
        self.assertEqual(b"", head["body"])

    def test_head_uses_get_plugins(self):
        plugin = RecordingPlugin()
        self.app.install(plugin)
        streams = []

        @self.app.get("/plugin/<item>")
        def plugin_item(item):
            stream = CountingIterator((item.encode("utf-8"),))
            streams.append(stream)
            return stream

        head = self.urlopen("/plugin/shelf", method="HEAD")
        self.assertEqual(200, head["code"])
        self.assertEqual([("/plugin/<item>", "HEAD")], plugin.calls)
        self.assertEqual(0, streams[0].read_count)
        self.assertEqual(1, streams[0].close_count)

        get = self.urlopen("/plugin/shelf")
        self.assertEqual(200, get["code"])
        self.assertEqual(b"shelf", get["body"])
        self.assertEqual(
            [("/plugin/<item>", "HEAD"), ("/plugin/<item>", "GET")],
            plugin.calls
        )
        self.assertEqual(1, streams[1].close_count)

    def test_head_uses_error_handler_mapping(self):
        error_statuses = []

        @self.app.error(409)
        def conflict_handler(error):
            error_statuses.append(error.status_code)
            return "conflict metadata"

        @self.app.get("/conflict")
        def conflict():
            bottle.abort(409, "nope")

        head = self.urlopen("/conflict", method="HEAD")
        self.assertEqual(409, head["code"])
        self.assertEqual(b"", head["body"])
        self.assertEqual([409], error_statuses)
        self.assertEqual(
            str(len(b"conflict metadata")),
            head["header"].get("Content-Length")
        )

        get = self.urlopen("/conflict")
        self.assertEqual(409, get["code"])
        self.assertEqual(b"conflict metadata", get["body"])
        self.assertEqual([409, 409], error_statuses)

    def test_explicit_head_route_takes_precedence(self):
        head_calls = []
        get_streams = []

        @self.app.get("/same")
        def same_get():
            stream = CountingIterator((b"full-get-body",))
            get_streams.append(stream)
            return stream

        @self.app.head("/same")
        def same_head():
            head_calls.append(1)
            return HTTPResponse(b"head-only", headers={"X-Head-Route": "yes"})

        head = self.urlopen("/same", method="HEAD")
        self.assertEqual(200, head["code"])
        self.assertEqual([1], head_calls)
        self.assertEqual("yes", head["header"].get("X-Head-Route"))
        self.assertEqual("9", head["header"].get("Content-Length"))
        self.assertEqual(b"", head["body"])
        self.assertEqual([], get_streams)

        get = self.urlopen("/same")
        self.assertEqual(200, get["code"])
        self.assertEqual(b"full-get-body", get["body"])
        self.assertEqual(1, len(get_streams))
        self.assertEqual(1, get_streams[0].close_count)

    def test_multiple_paths_share_declared_head_metadata(self):
        streams = []

        @self.app.route(["/tags/a", "/tags/b"], content_length=4)
        def tags():
            stream = CountingIterator((b"abcd",))
            streams.append(stream)
            return stream

        for path in ("/tags/a", "/tags/b"):
            head = self.urlopen(path, method="HEAD")
            self.assertEqual(200, head["code"])
            self.assertEqual("4", head["header"].get("Content-Length"))
            stream = streams[-1]
            self.assertEqual(0, stream.read_count)
            self.assertEqual(1, stream.close_count)

        get = self.urlopen("/tags/a")
        self.assertEqual(200, get["code"])
        self.assertEqual(b"abcd", get["body"])
        self.assertEqual(3, len(streams))

    def test_module_level_head_shortcut(self):
        @bottle.head("/module-head")
        def module_head():
            return "ok"

        head = self.urlopen("/module-head", method="HEAD")
        self.assertEqual(200, head["code"])
        self.assertEqual("2", head["header"].get("Content-Length"))
        self.assertEqual(b"", head["body"])


if __name__ == "__main__":
    unittest.main()
