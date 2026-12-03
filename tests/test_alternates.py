import socket
import threading

import pytest

import requests
from requests.adapters import BaseAdapter
from requests.models import Response

from .testserver.server import Server, consume_socket_content


class _Raw:
    def __init__(self, body, closed):
        self.body = body
        self.closed = closed
        self.consumed = False

    def stream(self, chunk_size, decode_content=True):
        if not self.consumed:
            self.consumed = True
            yield self.body

    def read(self, *args, **kwargs):
        if self.consumed:
            return b""
        self.consumed = True
        return self.body

    def close(self):
        self.closed.append("closed")

    def release_conn(self):
        self.closed.append("released")


class _ReplicaAdapter(BaseAdapter):
    def __init__(self, replicas):
        self.replicas = replicas
        self.closed = []

    def send(
        self,
        request,
        stream=False,
        timeout=None,
        verify=True,
        cert=None,
        proxies=None,
    ):
        snapshot, body = self.replicas[request.url]
        response = Response()
        response.status_code = 200
        response.url = request.url
        response.request = request
        response.headers = {"X-Snapshot": snapshot}
        response.raw = _Raw(body, self.closed)
        return response

    def close(self):
        pass


def _response(snapshot, body, connection="keep-alive"):
    return (
        f"HTTP/1.1 200 OK\r\n"
        f"X-Snapshot: {snapshot}\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"Connection: {connection}\r\n"
        f"\r\n"
    ).encode("ascii") + body


def _replica_server(snapshot, body, closed_event=None):
    def handler(sock):
        request_content = consume_socket_content(sock, timeout=0.5)
        sock.sendall(_response(snapshot, body))
        if closed_event is not None:
            sock.settimeout(2.0)
            try:
                while sock.recv(65536):
                    pass
            except TimeoutError:
                pass
            except OSError:
                closed_event.set()
            else:
                closed_event.set()
        return request_content

    return Server(handler)


def _url(host, port):
    return f"http://{host}:{port}/data"


def _current(response):
    return response.headers.get("X-Snapshot") == "current"


def _require_loopback():
    sock = socket.socket()
    try:
        sock.bind(("127.0.0.1", 0))
    except PermissionError:
        pytest.skip("loopback sockets are not available in this sandbox")
    finally:
        sock.close()


def _closed_port():
    _require_loopback()
    sock = socket.socket()
    try:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]
    finally:
        sock.close()


def test_selects_replica_from_response_header_without_reading_body():
    _require_loopback()
    rejected_closed = threading.Event()
    first = _replica_server("previous", b"old-data", rejected_closed)
    second = _replica_server("current", b"new-data")

    try:
        with first as (host1, port1), second as (host2, port2):
            session = requests.Session()
            session.trust_env = False
            response = session.get(
                _url(host1, port1),
                alternates=[_url(host2, port2)],
                selector=_current,
                stream=True,
                timeout=5,
            )

            assert response.url == _url(host2, port2)
            assert response.headers["X-Snapshot"] == "current"
            assert response._content_consumed is False
            assert response.content == b"new-data"
            assert rejected_closed.wait(2.0)
    except PermissionError:
        pytest.skip("loopback sockets are not available in this sandbox")


def test_initial_connection_error_uses_alternate_replica():
    _require_loopback()
    dead_port = _closed_port()
    second = _replica_server("current", b"new-data")

    try:
        with second as (host, port):
            session = requests.Session()
            session.trust_env = False
            response = session.get(
                f"http://127.0.0.1:{dead_port}/data",
                fallback_url=_url(host, port),
                selector=_current,
                stream=True,
                timeout=(0.2, 2),
            )

            assert response.url == _url(host, port)
            assert response.headers["X-Snapshot"] == "current"
            assert response._content_consumed is False
            assert response.content == b"new-data"
    except PermissionError:
        pytest.skip("loopback sockets are not available in this sandbox")


def test_all_stale_replicas_raise_and_report_responses():
    _require_loopback()
    first = _replica_server("previous", b"old-data")
    second = _replica_server("previous", b"also-old")

    try:
        with first as (host1, port1), second as (host2, port2):
            session = requests.Session()
            session.trust_env = False
            with pytest.raises(requests.AlternateResponseError) as caught:
                session.get(
                    _url(host1, port1),
                    alternates=[_url(host2, port2)],
                    selector=_current,
                    stream=True,
                    timeout=5,
                )

            error = caught.value
            assert len(error.responses) == 2
            assert [r.headers["X-Snapshot"] for r in error.responses] == [
                "previous",
                "previous",
            ]
    except PermissionError:
        pytest.skip("loopback sockets are not available in this sandbox")


def test_selected_response_feeds_normal_session_pipeline_unread():
    adapter = _ReplicaAdapter(
        {
            "http://a/data": ("previous", b"old-data"),
            "http://b/data": ("current", b"new-data"),
        }
    )
    session = requests.Session()
    session.mount("http://", adapter)

    response = session.get(
        "http://a/data",
        alternates=["http://b/data"],
        selector=_current,
        stream=True,
    )

    assert response.url == "http://b/data"
    assert response._content_consumed is False
    assert adapter.closed == ["closed", "released"]
    assert b"".join(response.iter_content()) == b"new-data"
