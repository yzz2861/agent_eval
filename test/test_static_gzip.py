# -*- coding: utf-8 -*-
"""Tests for explicit precompressed (gzip) variant negotiation in
bottle.static_file.

The release story behind these tests: static rate files are published
together with a pre-generated rates.txt.gz. The plain file can be replaced
before the gzip variant is regenerated, leaving an old gzip next to a new
text. The opt-in gzip=True mode must only serve a variant that belongs to
the same release; encoding negotiation, conditional requests and Range
handling must all describe the representation that is actually sent.
"""

import gzip
import hashlib
import os
import shutil
import tempfile
import time
import unittest
import wsgiref.util

import bottle
from bottle import Bottle, request, static_file, tob


NEW_RATES = (
    b"# Static rate table - release 2026-12-05 (NEW)\n"
    + b"USD/CNY 7.123400\n" * 64
    + b"EUR/CNY 7.856700\n" * 64
    + b"JPY/CNY 0.047821\n" * 64
)
OLD_RATES = (
    b"# Static rate table - release 2026-11-20 (OLD)\n"
    + b"USD/CNY 7.012300\n" * 64
    + b"EUR/CNY 7.700000\n" * 64
    + b"JPY/CNY 0.046100\n" * 64
)


class StaticGzipVariantTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="bottle-gzip-variant-")
        self.env = {}
        wsgiref.util.setup_testing_defaults(self.env)
        request.bind(self.env)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def path(self, name):
        return os.path.join(self.tmp, name)

    def auto_etag(self, path):
        stat = os.stat(path)
        return (
            '"%s"'
            % hashlib.sha1(
                tob(
                    "%d:%d:%d:%d:%s"
                    % (
                        stat.st_dev,
                        stat.st_ino,
                        stat.st_mtime,
                        stat.st_size,
                        os.path.abspath(path),
                    )
                )
            ).hexdigest()
        )

    def write_release(self, text, gz_bytes=None, text_mtime=None, gz_mtime=None):
        txt = self.path("rates.txt")
        gz = txt + ".gz"
        with open(txt, "wb") as fp:
            fp.write(text)
        if gz_bytes is None:
            gz_bytes = gzip.compress(text)
        with open(gz, "wb") as fp:
            fp.write(gz_bytes)
        os.utime(txt, (text_mtime, text_mtime))
        os.utime(gz, (gz_mtime, gz_mtime))
        return txt, gz, gz_bytes

    def make_stale_release(self):
        """New plain text plus the gzip variant of the previous release."""
        old_gz = gzip.compress(OLD_RATES)
        now = int(time.time())
        txt, gz, _ = self.write_release(
            NEW_RATES, gz_bytes=old_gz, text_mtime=now, gz_mtime=now - 86400
        )
        return txt, gz, old_gz

    def make_fresh_release(self):
        """Plain text and a gzip variant generated from that exact content."""
        gz_bytes = gzip.compress(NEW_RATES)
        base = int(time.time()) - 30
        txt, gz, _ = self.write_release(
            NEW_RATES, gz_bytes=gz_bytes, text_mtime=base, gz_mtime=base + 10
        )
        return txt, gz, gz_bytes

    def test_stale_gzip_and_new_text_two_requests(self):
        """The task scenario: the stale variant is rejected, then a Range
        request reads the new text and answers with its identity."""
        txt, gz, old_gz = self.make_stale_release()
        self.env["HTTP_ACCEPT_ENCODING"] = "gzip"

        # Request 1: encoding negotiation. The old gzip belongs to another
        # release, so the new plain text is sent without an encoding header.
        first = static_file("rates.txt", root=self.tmp, gzip=True)
        try:
            self.assertEqual(200, first.status_code)
            self.assertNotIn("Content-Encoding", first.headers)
            self.assertTrue(first.headers["Content-Type"].startswith("text/plain"))
            self.assertEqual(NEW_RATES, first.body.read())
            self.assertEqual(str(len(NEW_RATES)), first.headers["Content-Length"])
            self.assertEqual(self.auto_etag(txt), first.headers["ETag"])
            self.assertIn("Accept-Encoding", first.headers["Vary"])
        finally:
            first.close()

        # The default (non-negotiating) response identifies the same text.
        plain = static_file("rates.txt", root=self.tmp)
        try:
            self.assertEqual(first.headers["ETag"], plain.headers["ETag"])
            self.assertEqual(NEW_RATES, plain.body.read())
        finally:
            plain.close()

        # Request 2: Range on the same directory. Offsets and the total must
        # refer to the selected representation (the new plain text), never
        # to the stale gzip file.
        self.env["HTTP_RANGE"] = "bytes=16-47"
        ranged = static_file("rates.txt", root=self.tmp, gzip=True)
        try:
            self.assertEqual(206, ranged.status_code)
            self.assertNotIn("Content-Encoding", ranged.headers)
            self.assertEqual(
                "bytes 16-47/%d" % len(NEW_RATES), ranged.headers["Content-Range"]
            )
            self.assertEqual("32", ranged.headers["Content-Length"])
            self.assertEqual(NEW_RATES[16:48], b"".join(ranged.body))
            self.assertEqual(first.headers["ETag"], ranged.headers["ETag"])
            self.assertEqual("bytes", ranged.headers["Accept-Ranges"])
        finally:
            ranged.close()

    def test_matching_release_variant_gets_encoding_header(self):
        txt, gz, gz_bytes = self.make_fresh_release()
        self.env["HTTP_ACCEPT_ENCODING"] = "gzip"

        res = static_file("rates.txt", root=self.tmp, gzip=True)
        try:
            self.assertEqual(200, res.status_code)
            self.assertEqual("gzip", res.headers["Content-Encoding"])
            content_type = res.headers["Content-Type"]
            self.assertTrue(content_type.startswith("text/plain"))
            self.assertIn("charset=UTF-8", content_type.replace(" ", ""))
            self.assertEqual(str(len(gz_bytes)), res.headers["Content-Length"])
            body = res.body.read()
            self.assertEqual(gz_bytes, body)
            self.assertEqual(NEW_RATES, gzip.decompress(body))
            self.assertEqual(self.auto_etag(gz), res.headers["ETag"])
            self.assertIn("Accept-Encoding", res.headers["Vary"])
        finally:
            res.close()

        # Requesting the .gz path directly keeps historical semantics: it
        # is a gzip file (application/gzip) with no Content-Encoding header.
        direct = static_file("rates.txt.gz", root=self.tmp)
        try:
            self.assertEqual(
                "application/gzip", direct.headers["Content-Type"].split(";")[0]
            )
            self.assertNotIn("Content-Encoding", direct.headers)
            self.assertEqual(res.headers["ETag"], direct.headers["ETag"])
        finally:
            direct.close()

    def test_range_on_matching_variant_matches_variant_identity(self):
        txt, gz, gz_bytes = self.make_fresh_release()
        self.env["HTTP_ACCEPT_ENCODING"] = "gzip"

        full = static_file("rates.txt", root=self.tmp, gzip=True)
        variant_etag = full.headers["ETag"]
        full.close()

        self.env["HTTP_RANGE"] = "bytes=40-79"
        ranged = static_file("rates.txt", root=self.tmp, gzip=True)
        try:
            self.assertEqual(206, ranged.status_code)
            self.assertEqual("gzip", ranged.headers["Content-Encoding"])
            self.assertEqual(
                "bytes 40-79/%d" % len(gz_bytes), ranged.headers["Content-Range"]
            )
            self.assertEqual("40", ranged.headers["Content-Length"])
            self.assertEqual(gz_bytes[40:80], b"".join(ranged.body))
            self.assertEqual(variant_etag, ranged.headers["ETag"])
        finally:
            ranged.close()

    def test_conditional_requests_follow_selected_representation(self):
        txt, gz, gz_bytes = self.make_fresh_release()
        self.env["HTTP_ACCEPT_ENCODING"] = "gzip"

        full = static_file("rates.txt", root=self.tmp, gzip=True)
        variant_etag = full.headers["ETag"]
        variant_last_modified = full.headers["Last-Modified"]
        full.close()

        self.env["HTTP_IF_NONE_MATCH"] = variant_etag
        not_modified = static_file("rates.txt", root=self.tmp, gzip=True)
        try:
            self.assertEqual(304, not_modified.status_code)
            self.assertEqual(variant_etag, not_modified.headers["ETag"])
        finally:
            not_modified.close()

        del self.env["HTTP_IF_NONE_MATCH"]
        self.env["HTTP_IF_MODIFIED_SINCE"] = variant_last_modified
        ims = static_file("rates.txt", root=self.tmp, gzip=True)
        try:
            self.assertEqual(304, ims.status_code)
            self.assertEqual(variant_etag, ims.headers["ETag"])
        finally:
            ims.close()

        # The plain representation has its own identity; its ETag must not
        # validate a conditional request against the negotiated gzip variant.
        del self.env["HTTP_IF_MODIFIED_SINCE"]
        plain = static_file("rates.txt", root=self.tmp)
        plain_etag = plain.headers["ETag"]
        plain.close()
        self.assertNotEqual(variant_etag, plain_etag)

        self.env["HTTP_IF_NONE_MATCH"] = plain_etag
        mismatched = static_file("rates.txt", root=self.tmp, gzip=True)
        try:
            self.assertEqual(200, mismatched.status_code)
            self.assertEqual("gzip", mismatched.headers["Content-Encoding"])
        finally:
            mismatched.close()

    def test_opt_in_default_off_and_negotiation_quality_rules(self):
        txt, gz, gz_bytes = self.make_fresh_release()

        # Without the explicit opt-in the historical behavior is unchanged.
        plain = static_file("rates.txt", root=self.tmp)
        try:
            self.assertEqual(200, plain.status_code)
            self.assertNotIn("Content-Encoding", plain.headers)
            self.assertEqual(NEW_RATES, plain.body.read())
        finally:
            plain.close()

        # No Accept-Encoding header means no negotiated coding.
        res = static_file("rates.txt", root=self.tmp, gzip=True)
        try:
            self.assertNotIn("Content-Encoding", res.headers)
            self.assertEqual(NEW_RATES, res.body.read())
        finally:
            res.close()

        for accept in ("identity", "gzip;q=0", "gzip;q=0.0, identity", "*;q=0"):
            self.env["HTTP_ACCEPT_ENCODING"] = accept
            res = static_file("rates.txt", root=self.tmp, gzip=True)
            try:
                self.assertNotIn("Content-Encoding", res.headers, accept)
                self.assertEqual(NEW_RATES, res.body.read(), accept)
            finally:
                res.close()

        self.env["HTTP_ACCEPT_ENCODING"] = "deflate, gzip;q=0.8"
        res = static_file("rates.txt", root=self.tmp, gzip=True)
        try:
            self.assertEqual("gzip", res.headers["Content-Encoding"])
            self.assertEqual(gz_bytes, res.body.read())
        finally:
            res.close()

    def test_missing_or_corrupt_variant_falls_back_to_source(self):
        txt = self.path("rates.txt")
        with open(txt, "wb") as fp:
            fp.write(NEW_RATES)
        now = int(time.time())
        os.utime(txt, (now - 10, now - 10))
        self.env["HTTP_ACCEPT_ENCODING"] = "gzip"

        res = static_file("rates.txt", root=self.tmp, gzip=True)
        try:
            self.assertNotIn("Content-Encoding", res.headers)
            self.assertEqual(NEW_RATES, res.body.read())
        finally:
            res.close()

        variant = txt + ".gz"
        with open(variant, "wb") as fp:
            fp.write(b"this is not a gzip stream")
        os.utime(variant, (now, now))
        res = static_file("rates.txt", root=self.tmp, gzip=True)
        try:
            self.assertNotIn("Content-Encoding", res.headers)
            self.assertEqual(NEW_RATES, res.body.read())
        finally:
            res.close()


class StaticGzipWsgiTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="bottle-gzip-wsgi-")
        self.app = Bottle()

        @self.app.route("/rates.txt")
        def rates():
            return static_file("rates.txt", root=self.tmp, gzip=True)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def request(self, environ_updates):
        env = {}
        wsgiref.util.setup_testing_defaults(env)
        env["PATH_INFO"] = "/rates.txt"
        env.update(environ_updates)
        captured = {}

        def start_response(status, headers, exc_info=None):
            captured["status"] = status
            captured["headers"] = dict(headers)

        iterator = self.app(env, start_response)
        chunks = []
        try:
            for chunk in iterator:
                chunks.append(chunk)
        finally:
            bottle._try_close(iterator)
        return captured, b"".join(chunks)

    def write_stale(self):
        old_gz = gzip.compress(OLD_RATES)
        txt = os.path.join(self.tmp, "rates.txt")
        with open(txt, "wb") as fp:
            fp.write(NEW_RATES)
        with open(txt + ".gz", "wb") as fp:
            fp.write(old_gz)
        now = int(time.time())
        os.utime(txt, (now, now))
        os.utime(txt + ".gz", (now - 86400, now - 86400))

    def write_fresh(self):
        gz_bytes = gzip.compress(NEW_RATES)
        txt = os.path.join(self.tmp, "rates.txt")
        with open(txt, "wb") as fp:
            fp.write(NEW_RATES)
        with open(txt + ".gz", "wb") as fp:
            fp.write(gz_bytes)
        now = int(time.time())
        os.utime(txt, (now - 30, now - 30))
        os.utime(txt + ".gz", (now - 20, now - 20))
        return gz_bytes

    def test_wsgi_stale_variant_has_no_encoding_header(self):
        self.write_stale()
        captured, body = self.request({"HTTP_ACCEPT_ENCODING": "gzip"})
        self.assertEqual("200 OK", captured["status"])
        self.assertNotIn("Content-Encoding", captured["headers"])
        self.assertEqual(NEW_RATES, body)

    def test_wsgi_fresh_variant_and_range(self):
        gz_bytes = self.write_fresh()
        captured, body = self.request({"HTTP_ACCEPT_ENCODING": "gzip"})
        self.assertEqual("200 OK", captured["status"])
        self.assertEqual("gzip", captured["headers"]["Content-Encoding"])
        self.assertEqual(gz_bytes, body)

        captured, body = self.request(
            {
                "HTTP_ACCEPT_ENCODING": "gzip",
                "HTTP_RANGE": "bytes=0-15",
            }
        )
        self.assertEqual("206 Partial Content", captured["status"])
        self.assertEqual("gzip", captured["headers"]["Content-Encoding"])
        self.assertEqual(
            "bytes 0-15/%d" % len(gz_bytes), captured["headers"]["Content-Range"]
        )
        self.assertEqual(gz_bytes[0:16], body)


if __name__ == "__main__":
    unittest.main()
