# Copyright 2014-2021 The aiosmtpd Developers
# SPDX-License-Identifier: Apache-2.0

import socket
import threading

import pytest

from aiosmtpd.controller import Controller
from aiosmtpd.smtp import Envelope, Session, SMTP


class ArchivingHandler:
    def __init__(self):
        self.calls = 0
        self.archived = []
        self.release_archive = threading.Event()
        self.release_reply = threading.Event()
        self.archive_started = threading.Event()
        self.archive_saved = threading.Event()
        self.response = "250 OK"

    async def handle_DATA(
        self, server: SMTP, session: Session, envelope: Envelope
    ) -> str:
        self.calls += 1
        self.archive_started.set()
        self.release_archive.wait(5)
        self.archived.append(
            (
                envelope.mail_from,
                tuple(envelope.rcpt_tos),
                envelope.original_content,
            )
        )
        self.archive_saved.set()
        self.release_reply.wait(5)
        return self.response


class SubmissionClient:
    def __init__(self, controller: Controller):
        self.sock = socket.create_connection(
            (controller.hostname, controller.port), timeout=5
        )
        self.file = self.sock.makefile("rb")

    def command(self, command: str) -> bytes:
        self.sock.sendall(command.encode("ascii") + b"\r\n")
        return self.read_response()

    def data(self, content: bytes = b"") -> bytes:
        response = self.command("DATA")
        assert response.startswith(b"354 ")
        self.sock.sendall(content + b"\r\n.\r\n")
        return self.read_response()

    def partial_data(self, content: bytes) -> None:
        response = self.command("DATA")
        assert response.startswith(b"354 ")
        self.sock.sendall(content)

    def read_response(self) -> bytes:
        lines = []
        while True:
            line = self.file.readline()
            if not line:
                raise ConnectionError("connection closed before response")
            lines.append(line)
            if len(line) < 4 or line[3:4] != b"-":
                return b"".join(lines)

    def close(self) -> None:
        self.sock.close()


@pytest.fixture
def submission_controller():
    handler = ArchivingHandler()
    handler.release_archive.set()
    handler.release_reply.set()
    controller = Controller(handler, enable_SUBID=True, enable_SMTPUTF8=False)
    controller.start()
    try:
        yield controller, handler
    finally:
        handler.release_archive.set()
        handler.release_reply.set()
        controller.stop()


def send_submission(
    controller: Controller,
    submission_id: str,
    content: bytes,
    recipients=("bart@example.com",),
):
    client = SubmissionClient(controller)
    try:
        client.command("EHLO example.com")
        client.command(f"MAIL FROM: <anne@example.com> SUBID={submission_id}")
        for recipient in recipients:
            client.command(f"RCPT TO: <{recipient}>")
        return client.data(content)
    finally:
        client.close()


def test_ehlo_advertises_submission_id(submission_controller):
    controller, _ = submission_controller
    client = SubmissionClient(controller)
    try:
        response = client.command("EHLO example.com")
    finally:
        client.close()

    assert b"250-SUBID\r\n" in response


def test_submission_id_requires_explicit_enable():
    handler = ArchivingHandler()
    controller = Controller(handler, enable_SUBID=False)
    controller.start()
    client = SubmissionClient(controller)
    try:
        ehlo = client.command("EHLO example.com")
        mail = client.command("MAIL FROM: <anne@example.com> SUBID=one")
    finally:
        client.close()
        controller.stop()

    assert b"250-SUBID\r\n" not in ehlo
    assert mail.startswith(b"555 ")
    assert handler.calls == 0


def test_submission_id_requires_value(submission_controller):
    controller, _ = submission_controller
    client = SubmissionClient(controller)
    try:
        client.command("EHLO example.com")
        response = client.command("MAIL FROM: <anne@example.com> SUBID")
    finally:
        client.close()

    assert response.startswith(b"501 ")


def test_identical_resend_reuses_accepted_receipt(submission_controller):
    controller, handler = submission_controller
    content = b"Subject: test\r\n\r\nbody\r\n"

    first = send_submission(controller, "same", content)
    second = send_submission(controller, "same", content)

    assert first == second == b"250 OK\r\n"
    assert handler.calls == 1


def test_identical_resend_on_same_connection(submission_controller):
    controller, handler = submission_controller
    client = SubmissionClient(controller)
    content = b"Subject: test\r\n\r\nbody\r\n"
    try:
        for _ in range(2):
            client.command("EHLO example.com")
            client.command("MAIL FROM: <anne@example.com> SUBID=same-connection")
            client.command("RCPT TO: <bart@example.com>")
            response = client.data(content)
            assert response == b"250 OK\r\n"
    finally:
        client.close()

    assert handler.calls == 1


def test_duplicate_recipients_form_one_accepted_set(submission_controller):
    controller, handler = submission_controller
    content = b"Subject: test\r\n\r\nbody\r\n"
    first_client = SubmissionClient(controller)
    second_client = SubmissionClient(controller)
    try:
        for client in (first_client, second_client):
            client.command("EHLO example.com")
            client.command("MAIL FROM: <anne@example.com> SUBID=duplicate-rcpt")
            client.command("RCPT TO: <bart@example.com>")
        first_client.command("RCPT TO: <bart@example.com>")
        first_response = first_client.data(content)
        second_response = second_client.data(content)
    finally:
        first_client.close()
        second_client.close()

    assert first_response == second_response == b"250 OK\r\n"
    assert handler.calls == 1


def test_recipient_change_does_not_archive_again(submission_controller):
    controller, handler = submission_controller
    content = b"Subject: test\r\n\r\nbody\r\n"

    assert send_submission(controller, "same", content) == b"250 OK\r\n"
    response = send_submission(
        controller, "same", content, recipients=("claire@example.com",)
    )

    assert response.startswith(b"550 ")
    assert handler.calls == 1


def test_sender_change_does_not_archive_again(submission_controller):
    controller, handler = submission_controller
    content = b"Subject: test\r\n\r\nbody\r\n"

    assert send_submission(controller, "same", content) == b"250 OK\r\n"
    client = SubmissionClient(controller)
    try:
        client.command("EHLO example.com")
        client.command("MAIL FROM: <alice@example.com> SUBID=same")
        client.command("RCPT TO: <bart@example.com>")
        response = client.data(content)
    finally:
        client.close()

    assert response.startswith(b"550 ")
    assert handler.calls == 1


def test_data_change_does_not_archive_again(submission_controller):
    controller, handler = submission_controller

    assert send_submission(
        controller, "same", b"Subject: test\r\n\r\nbody\r\n"
    ) == b"250 OK\r\n"
    response = send_submission(
        controller, "same", b"Subject: test\r\n\r\nchanged body\r\n"
    )

    assert response.startswith(b"550 ")
    assert handler.calls == 1


def test_rejected_submission_can_be_retried(submission_controller):
    controller, handler = submission_controller
    handler.response = "451 Try again"
    content = b"Subject: test\r\n\r\nbody\r\n"

    first = send_submission(controller, "retryable", content)
    assert first.startswith(b"451 ")
    handler.response = "250 OK"
    second = send_submission(controller, "retryable", content)

    assert second == b"250 OK\r\n"
    assert handler.calls == 2


def test_incomplete_data_can_be_retried(submission_controller):
    controller, handler = submission_controller
    client = SubmissionClient(controller)
    try:
        client.command("EHLO example.com")
        client.command("MAIL FROM: <anne@example.com> SUBID=interrupted")
        client.command("RCPT TO: <bart@example.com>")
        client.partial_data(b"Subject: test\r\n\r\npartial")
    finally:
        client.close()

    response = send_submission(
        controller,
        "interrupted",
        b"Subject: test\r\n\r\ncomplete body\r\n",
    )

    assert response == b"250 OK\r\n"
    assert handler.calls == 1


def test_disconnected_delayed_reply_keeps_accepted_submission(
    submission_controller,
):
    controller, handler = submission_controller
    handler.release_reply.clear()
    client = SubmissionClient(controller)
    try:
        client.command("EHLO example.com")
        client.command("MAIL FROM: <anne@example.com> SUBID=delayed")
        client.command("RCPT TO: <bart@example.com>")
        thread = threading.Thread(
            target=client.data, args=(b"Subject: test\r\n\r\nbody\r\n",)
        )
        thread.start()
        assert handler.archive_started.wait(5)
        handler.release_archive.set()
        assert handler.archive_saved.wait(5)
        client.close()
        thread.join(5)
        assert not thread.is_alive()
    finally:
        client.close()

    handler.release_reply.set()
    response = send_submission(
        controller, "delayed", b"Subject: test\r\n\r\nbody\r\n"
    )

    assert response == b"250 OK\r\n"
    assert handler.calls == 1


def test_in_progress_submission_cannot_be_replaced(submission_controller):
    controller, handler = submission_controller
    handler.release_archive.set()
    handler.release_reply.clear()
    first = SubmissionClient(controller)
    first.command("EHLO example.com")
    first.command("MAIL FROM: <anne@example.com> SUBID=processing")
    first.command("RCPT TO: <bart@example.com>")
    first_thread = threading.Thread(
        target=first.data, args=(b"Subject: test\r\n\r\nbody\r\n",)
    )
    first_thread.start()
    assert handler.archive_started.wait(5)

    second = SubmissionClient(controller)
    try:
        second.command("EHLO example.com")
        second.command("MAIL FROM: <anne@example.com> SUBID=processing")
        second.command("RCPT TO: <bart@example.com>")
        thread = threading.Thread(
            target=second.data, args=(b"Subject: test\r\n\r\nbody\r\n",)
        )
        thread.start()
        thread.join(0.2)
        assert thread.is_alive()
        assert handler.calls == 1

        handler.release_reply.set()
        thread.join(5)
        assert not thread.is_alive()
    finally:
        second.close()
        first.close()

    first_thread.join(5)
    assert not first_thread.is_alive()
    assert handler.calls == 1
