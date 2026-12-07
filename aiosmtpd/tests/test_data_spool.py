# Copyright 2026 The aiosmtpd Developers
# SPDX-License-Identifier: Apache-2.0

"""Tests for the optional DATA temporary-stream processing mode."""

import contextlib
import socket
import time
import types
from pathlib import Path
from typing import Any, Dict, List, Tuple

import pytest

from aiosmtpd.controller import Controller
from aiosmtpd.handlers import Sink
from aiosmtpd.smtp import (
    SMTP,
    DataReceiveMode,
    DataSpool,
    _coerce_data_mode,
)


CRLF = bytes((13, 10))
SPOOL_PREFIX = "aiosmtpd-data-"


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class RawSMTPClient:
    def __init__(self, host: str, port: int, timeout: float = 5.0) -> None:
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.settimeout(timeout)
        self.buffer = b""

    def close(self) -> None:
        with contextlib.suppress(OSError):
            self.sock.close()

    def send(self, data: bytes) -> None:
        self.sock.sendall(data)

    def read_reply(self) -> bytes:
        lines: List[bytes] = []
        while True:
            if CRLF in self.buffer:
                line, self.buffer = self.buffer.split(CRLF, 1)
                lines.append(line)
                if len(line) >= 4 and line[3:4] == b" ":
                    return CRLF.join(lines)
            else:
                chunk = self.sock.recv(65536)
                if not chunk:
                    raise ConnectionError("SMTP connection closed")
                self.buffer += chunk


def expect_reply(client: RawSMTPClient, prefix: bytes) -> bytes:
    reply = client.read_reply()
    assert reply.startswith(prefix), reply
    return reply


def weather_message() -> Tuple[bytes, bytes, bytes, int]:
    normalized_lines = [
        b"From: weather@example.com",
        b"To: archive@example.com",
        b"Subject: Station WX-007 alert",
        b"Content-Type: text/plain; charset=utf-8",
        b"",
        b"Station: WX-007",
        b"Alert: frozen rain",
        b".station-note",
        b"End of alert",
    ]
    wire_lines = [
        b".." + line[1:] if line.startswith(b".") else line for line in normalized_lines
    ]
    normalized_content = CRLF.join(normalized_lines) + CRLF
    wire_body = CRLF.join(wire_lines) + CRLF
    wire_message = wire_body + b"." + CRLF
    return normalized_content, wire_body, wire_message, len(wire_body)


class WeatherArchiveHandler:
    def __init__(self, archive_dir: Path) -> None:
        self.archive_dir = archive_dir
        self.records: List[Dict[str, Any]] = []
        self.rset_envelopes: List[Dict[str, Any]] = []

    async def handle_DATA(self, server: Any, session: Any, envelope: Any) -> str:
        archive_path = self.archive_dir / (f"weather-{len(self.records) + 1:03d}.eml")
        archive_path.write_bytes(envelope.content)
        material = envelope.data_file
        raw_stream = material.read() if material is not None else None
        self.records.append(
            {
                "archive_path": archive_path,
                "archive_bytes": archive_path.read_bytes(),
                "content": envelope.content,
                "original": envelope.original_content,
                "raw_stream": raw_stream,
                "received_bytes": envelope.received_bytes,
                "data_path": envelope.data_path,
                "path_exists": Path(envelope.data_path).exists()
                if envelope.data_path
                else False,
                "has_spool": envelope.data_spool is not None,
                "mode": envelope.data_mode,
            }
        )
        return "250 OK"

    async def handle_RSET(self, server: Any, session: Any, envelope: Any) -> str:
        self.rset_envelopes.append(
            {
                "data_spool": envelope.data_spool,
                "data_path": envelope.data_path,
                "received_bytes": envelope.received_bytes,
            }
        )
        return "250 OK"


@pytest.fixture
def weather_controller(tmp_path: Path) -> Any:
    archive_dir = tmp_path / "archive"
    spool_dir = tmp_path / "spool"
    archive_dir.mkdir()
    spool_dir.mkdir()
    handler = WeatherArchiveHandler(archive_dir)
    controller = Controller(
        handler,
        hostname="127.0.0.1",
        port=free_port(),
        data_mode="tempfile",
        data_temp_dir=str(spool_dir),
    )
    controller.start()
    try:
        yield controller, handler, archive_dir, spool_dir
    finally:
        controller.stop()


def send_transaction_preamble(client: RawSMTPClient, *, greeting: bool) -> None:
    if greeting:
        expect_reply(client, b"220")
    client.send(b"EHLO weather.example" + CRLF)
    expect_reply(client, b"250")
    client.send(b"MAIL FROM:<weather@example.com>" + CRLF)
    expect_reply(client, b"250")
    client.send(b"RCPT TO:<archive@example.com>" + CRLF)
    expect_reply(client, b"250")
    client.send(b"DATA" + CRLF)
    expect_reply(client, b"354")


def test_data_spool_lifecycle_and_mode_coercion(tmp_path: Path) -> None:
    spool = DataSpool(directory=str(tmp_path))
    try:
        spool.write(b"received before unescaping")
        spool.flush()
        spool.rewind()
        assert spool.read() == b"received before unescaping"
        assert Path(spool.path).is_file()
    finally:
        spool.discard()
    assert not Path(spool.path).exists()

    assert _coerce_data_mode("temp-file") is DataReceiveMode.TEMPFILE
    assert _coerce_data_mode("spool") is DataReceiveMode.TEMPFILE
    assert _coerce_data_mode(True) is DataReceiveMode.TEMPFILE
    assert _coerce_data_mode(None) is DataReceiveMode.MEMORY
    with pytest.raises(ValueError):
        _coerce_data_mode("unknown-mode")


def test_mode_aliases_runtime_and_handler_declaration(tmp_path: Path) -> None:
    server = SMTP(
        Sink(),
        data_processing_mode="tempfile",
        data_spool_dir=str(tmp_path),
    )
    assert server.data_mode is DataReceiveMode.TEMPFILE
    assert server.data_temp_dir == str(tmp_path)

    server.data_mode = "spool"
    assert server._effective_data_mode() is DataReceiveMode.TEMPFILE

    server.event_handler = types.SimpleNamespace(data_mode="memory")
    assert server._effective_data_mode() is DataReceiveMode.MEMORY

    server.event_handler = types.SimpleNamespace(data_spool=True)
    assert server._effective_data_mode() is DataReceiveMode.TEMPFILE


def test_three_segmentations_have_identical_archive_and_noop(
    weather_controller: Any,
) -> None:
    controller, handler, archive_dir, spool_dir = weather_controller
    normalized, wire_body, wire_message, received_count = weather_message()
    noop_replies: List[bytes] = []
    archive_bytes: List[bytes] = []

    for strategy in ("whole", "terminator_split", "coalesced_noop"):
        client = RawSMTPClient(controller.hostname, controller.port)
        try:
            send_transaction_preamble(client, greeting=True)
            if strategy == "whole":
                client.send(wire_message)
                expect_reply(client, b"250")
                client.send(b"NOOP" + CRLF)
                noop_reply = client.read_reply()
            elif strategy == "terminator_split":
                client.send(wire_body + b"." + CRLF[:1])
                time.sleep(0.05)
                client.send(CRLF[1:])
                expect_reply(client, b"250")
                client.send(b"NOOP" + CRLF)
                noop_reply = client.read_reply()
            else:
                client.send(wire_message + b"NOOP" + CRLF)
                expect_reply(client, b"250")
                noop_reply = client.read_reply()

            assert noop_reply == b"250 OK"
            noop_replies.append(noop_reply)
            record = handler.records[-1]
            archive_bytes.append(record["archive_bytes"])

            assert record["content"] == normalized
            assert record["original"] == normalized
            assert record["raw_stream"] == wire_body
            assert record["received_bytes"] == received_count
            assert record["has_spool"] is True
            assert record["mode"] == "tempfile"
            assert record["path_exists"] is True
            assert not Path(record["data_path"]).exists()
        finally:
            client.close()

    assert noop_replies == [b"250 OK", b"250 OK", b"250 OK"]
    assert archive_bytes == [normalized, normalized, normalized]
    archived_files = sorted(archive_dir.glob("weather-*.eml"))
    assert [path.read_bytes() for path in archived_files] == [
        normalized,
        normalized,
        normalized,
    ]
    assert list(spool_dir.glob(f"{SPOOL_PREFIX}*")) == []


def test_small_tcp_chunks_produce_same_result(weather_controller: Any) -> None:
    controller, handler, archive_dir, spool_dir = weather_controller
    normalized, wire_body, wire_message, received_count = weather_message()
    client = RawSMTPClient(controller.hostname, controller.port)
    try:
        send_transaction_preamble(client, greeting=True)
        for offset in range(0, len(wire_message), 7):
            client.send(wire_message[offset : offset + 7])
            time.sleep(0.001)
        assert expect_reply(client, b"250") == b"250 OK"
        client.send(b"NOOP" + CRLF)
        assert client.read_reply() == b"250 OK"
    finally:
        client.close()

    record = handler.records[-1]
    assert record["archive_bytes"] == normalized
    assert record["raw_stream"] == wire_body
    assert record["received_bytes"] == received_count
    assert next(archive_dir.glob("weather-001.eml")).read_bytes() == normalized
    assert list(spool_dir.glob(f"{SPOOL_PREFIX}*")) == []


def test_long_line_failure_removes_spool_and_isolates_next_transaction(
    weather_controller: Any,
) -> None:
    controller, handler, archive_dir, spool_dir = weather_controller
    normalized, _wire_body, wire_message, _count = weather_message()
    client = RawSMTPClient(controller.hostname, controller.port)
    try:
        send_transaction_preamble(client, greeting=True)
        client.send(b"Subject: long-line test" + CRLF)
        client.send(b"y" * 1100 + CRLF)

        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline and list(spool_dir.glob(f"{SPOOL_PREFIX}*")):
            time.sleep(0.01)
        assert list(spool_dir.glob(f"{SPOOL_PREFIX}*")) == []

        client.send(b"." + CRLF)
        failure_reply = expect_reply(client, b"500")
        assert b"Line too long" in failure_reply

        client.send(b"RSET" + CRLF)
        assert expect_reply(client, b"250") == b"250 OK"
        assert handler.rset_envelopes[-1]["data_spool"] is None
        assert handler.rset_envelopes[-1]["data_path"] is None

        send_transaction_preamble(client, greeting=False)
        client.send(wire_message)
        assert expect_reply(client, b"250") == b"250 OK"
        client.send(b"NOOP" + CRLF)
        assert client.read_reply() == b"250 OK"

        client.send(b"RSET" + CRLF)
        assert expect_reply(client, b"250") == b"250 OK"
    finally:
        client.close()

    assert len(handler.records) == 1
    record = handler.records[0]
    assert record["archive_bytes"] == normalized
    assert not Path(record["data_path"]).exists()
    assert handler.rset_envelopes[-1]["data_spool"] is None
    assert list(spool_dir.glob(f"{SPOOL_PREFIX}*")) == []


def test_default_memory_mode_has_no_spool(tmp_path: Path) -> None:
    archive_dir = tmp_path / "archive"
    archive_dir.mkdir()
    handler = WeatherArchiveHandler(archive_dir)
    controller = Controller(
        handler,
        hostname="127.0.0.1",
        port=free_port(),
    )
    controller.start()
    try:
        normalized, wire_body, wire_message, received_count = weather_message()
        client = RawSMTPClient(controller.hostname, controller.port)
        try:
            send_transaction_preamble(client, greeting=True)
            client.send(wire_message)
            assert expect_reply(client, b"250") == b"250 OK"
        finally:
            client.close()
    finally:
        controller.stop()

    record = handler.records[0]
    assert record["has_spool"] is False
    assert record["data_path"] is None
    assert record["mode"] == "memory"
    assert record["received_bytes"] == received_count
    assert record["archive_bytes"] == normalized
    assert record["raw_stream"] is None
