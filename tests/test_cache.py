"""Tests for the pluggable local revalidation layer (requests.cache)."""

import gzip
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

import requests
from requests.cache import CacheAdapter, DictCache

QUOTES = {
    "zh": "中文报价清单,钢材,铝材,铜材".encode("utf-8"),
    "en": b"quote-list,steel,aluminium,copper",
}


def make_handler(state):
    class QuotesHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def _send(self, status, body=b"", headers=None):
            self.send_response(status)
            for name, value in (headers or {}).items():
                self.send_header(name, value)
            if status != 304:
                self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if body:
                self.wfile.write(body)

        def do_GET(self):
            state["requests"].append(self.path)
            if self.path == "/quotes":
                self._quotes()
            elif self.path == "/fresh":
                self._fresh()
            elif self.path == "/flaky":
                self._flaky()
            else:
                self._send(404, b"not found")

        def _language(self):
            accept_language = self.headers.get("Accept-Language", "")
            return "zh" if accept_language.startswith("zh") else "en"

        def _quotes(self):
            headers = {
                "Content-Type": "text/plain; charset=utf-8",
                "Cache-Control": "max-age=0",
                "Vary": "Accept-Encoding, Accept-Language",
                "ETag": state["etag"],
                "X-Quote-Rev": str(state["rev"]),
            }
            if self.headers.get("If-None-Match") == state["etag"]:
                # Revalidation succeeds: same body, newer metadata.
                headers["Cache-Control"] = "max-age=60"
                self._send(304, b"", headers)
                return
            body = QUOTES[self._language()]
            if "gzip" in self.headers.get("Accept-Encoding", ""):
                body = gzip.compress(body)
                headers["Content-Encoding"] = "gzip"
            self._send(200, body, headers)

        def _fresh(self):
            if not state["healthy"]:
                self._send(500, b"boom")
                return
            self._send(
                200,
                QUOTES[self._language()],
                {
                    "Content-Type": "text/plain; charset=utf-8",
                    "Cache-Control": "max-age=60",
                    "Vary": "Accept-Language",
                },
            )

        def _flaky(self):
            if state["flaky"]:
                # Truncated body: announce 128 bytes, send 7, then drop.
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Cache-Control", "max-age=60")
                self.send_header("Content-Length", "128")
                self.end_headers()
                self.wfile.write(b"partial")
                self.close_connection = True
                return
            self._send(
                200,
                b"complete quote list",
                {"Content-Type": "text/plain", "Cache-Control": "max-age=60"},
            )

    return QuotesHandler


@pytest.fixture
def server():
    state = {
        "requests": [],
        "etag": '"quotes-v1"',
        "rev": 1,
        "healthy": True,
        "flaky": False,
    }
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(state))
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    state["url"] = f"http://127.0.0.1:{httpd.server_address[1]}"
    yield state
    httpd.shutdown()
    httpd.server_close()
    thread.join()


@pytest.fixture
def cached_session():
    session = requests.Session()
    adapter = CacheAdapter()
    session.mount("http://", adapter)
    yield session, adapter
    session.close()


def test_gzip_and_identity_variants_cached_separately(server, cached_session):
    session, adapter = cached_session
    url = server["url"] + "/quotes"

    gzipped = session.get(url, headers={"Accept-Language": "en"}, timeout=5)
    assert gzipped.status_code == 200
    assert gzipped.content == QUOTES["en"]

    identity = session.get(
        url,
        headers={"Accept-Language": "en", "Accept-Encoding": "identity"},
        timeout=5,
    )
    assert identity.content == QUOTES["en"]

    # URL is the same, but Vary: Accept-Encoding keeps two variants.
    assert len(adapter.cache.get(url)) == 2

    again = session.get(url, headers={"Accept-Language": "en"}, timeout=5)
    assert again.content == QUOTES["en"]
    assert again.from_cache is True


def test_vary_selects_language_variant(server, cached_session):
    session, adapter = cached_session
    url = server["url"] + "/quotes"

    zh = session.get(url, headers={"Accept-Language": "zh-CN"}, timeout=5)
    en = session.get(url, headers={"Accept-Language": "en-US"}, timeout=5)
    assert zh.content == QUOTES["zh"]
    assert en.content == QUOTES["en"]

    zh_again = session.get(url, headers={"Accept-Language": "zh-CN"}, timeout=5)
    assert zh_again.content == QUOTES["zh"]
    assert zh_again.from_cache is True
    assert len(adapter.cache.get(url)) == 2


def test_304_unfolds_old_body_with_new_headers(server, cached_session):
    session, _ = cached_session
    url = server["url"] + "/quotes"

    first = session.get(url, headers={"Accept-Language": "en"}, timeout=5)
    assert first.status_code == 200
    assert first.headers["X-Quote-Rev"] == "1"

    server["rev"] = 2
    second = session.get(url, headers={"Accept-Language": "en"}, timeout=5)
    assert second.status_code == 200
    assert second.content == QUOTES["en"]
    assert second.headers["X-Quote-Rev"] == "2"
    assert second.headers["Cache-Control"] == "max-age=60"
    assert second.from_cache is True

    # The 304 refreshed freshness, so no further network traffic occurs.
    request_count = len(server["requests"])
    third = session.get(url, headers={"Accept-Language": "en"}, timeout=5)
    assert third.content == QUOTES["en"]
    assert len(server["requests"]) == request_count


def test_stream_read_error_is_never_cached(server, cached_session):
    session, adapter = cached_session
    url = server["url"] + "/flaky"

    server["flaky"] = True
    with pytest.raises(requests.exceptions.RequestException):
        session.get(url, timeout=5)
    assert adapter.cache.get(url) == []

    server["flaky"] = False
    ok = session.get(url, timeout=5)
    assert ok.content == b"complete quote list"

    cached = session.get(url, timeout=5)
    assert cached.from_cache is True
    assert cached.content == b"complete quote list"
    assert server["requests"].count("/flaky") == 2


def test_rotating_language_and_status_codes(server, cached_session):
    session, _ = cached_session
    url = server["url"] + "/fresh"

    zh = session.get(url, headers={"Accept-Language": "zh"}, timeout=5)
    en = session.get(url, headers={"Accept-Language": "en"}, timeout=5)
    assert zh.content == QUOTES["zh"]
    assert en.content == QUOTES["en"]

    # The origin starts failing, but fresh variants keep serving bodies.
    server["healthy"] = False
    zh_cached = session.get(url, headers={"Accept-Language": "zh"}, timeout=5)
    en_cached = session.get(url, headers={"Accept-Language": "en"}, timeout=5)
    assert zh_cached.status_code == 200
    assert zh_cached.content == QUOTES["zh"]
    assert en_cached.status_code == 200
    assert en_cached.content == QUOTES["en"]


def test_pluggable_cache_store(server):
    class RecordingCache(DictCache):
        def __init__(self):
            super().__init__()
            self.set_calls = 0
            self.get_calls = 0

        def set(self, url, entry):
            self.set_calls += 1
            super().set(url, entry)

        def get(self, url):
            self.get_calls += 1
            return super().get(url)

    cache = RecordingCache()
    session = requests.Session()
    session.mount("http://", CacheAdapter(cache=cache))
    url = server["url"] + "/fresh"

    first = session.get(url, headers={"Accept-Language": "en"}, timeout=5)
    second = session.get(url, headers={"Accept-Language": "en"}, timeout=5)
    session.close()

    assert first.content == QUOTES["en"]
    assert second.from_cache is True
    assert cache.set_calls == 1
    assert cache.get_calls >= 2
