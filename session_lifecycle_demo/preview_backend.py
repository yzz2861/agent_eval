"""Server-side session plugin for the preview-document demo.

Implements Flask's explicit two-phase session protocol:

- prepare_session stages the read/write as a pending backend record and sets
  the session cookie (the session directive the browser receives);
- confirm_session commits the record once the preview stream starts
  successfully (first chunk produced, or an empty stream finished);
- abort_session reclaims the prepared record when the response fails before
  confirmation, reporting the phase (finalize / stream / close) and whether
  confirmation had already run.

PreviewStore is a thread-safe in-memory stand-in for Redis or a database.
"""

from __future__ import annotations

import threading
import time
import uuid
from typing import Any

from flask.sessions import SessionInterface
from flask.sessions import SessionMixin

COOKIE_NAME = "preview_session"


class PreviewSession(dict, SessionMixin):
    """Dictionary session object carrying the preview operation."""


class PreviewStore:
    """In-memory server-side session store with a prepare/confirm lifecycle."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.records: dict[str, dict[str, Any]] = {}
        self.events: list[dict[str, Any]] = []
        self._seq = 0

    def _event(self, kind: str, sid: str, **detail: Any) -> dict[str, Any]:
        self._seq += 1
        event = {
            "seq": self._seq,
            "kind": kind,
            "sid": sid,
            "at": time.time(),
            **detail,
        }
        self.events.append(event)
        return event

    def prepare(self, sid: str, *, doc_id: str, scenario: str) -> dict[str, Any]:
        with self._lock:
            record = self.records.get(sid)
            if record is None:
                record = {
                    "sid": sid,
                    "state": "prepared",
                    "doc_id": doc_id,
                    "scenario": scenario,
                    "version": 0,
                    "read_count": 0,
                }
                self.records[sid] = record

            record["state"] = "prepared"
            record["doc_id"] = doc_id
            record["scenario"] = scenario
            record["version"] += 1
            record["prepared_at"] = time.time()
            self._event(
                "prepare",
                sid,
                doc_id=doc_id,
                scenario=scenario,
                version=record["version"],
            )
            return dict(record)

    def confirm(self, sid: str) -> dict[str, Any] | None:
        with self._lock:
            record = self.records.get(sid)
            if record is None:
                self._event("confirm_without_prepare", sid)
                return None

            record["state"] = "committed"
            record["committed_at"] = time.time()
            self._event("confirm", sid, doc_id=record.get("doc_id"))
            return dict(record)

    def abort(
        self,
        sid: str,
        *,
        phase: str,
        confirmed: bool,
        error: str | None,
    ) -> dict[str, Any] | None:
        with self._lock:
            record = self.records.get(sid)
            if record is not None:
                if record["state"] == "prepared":
                    # The prepared write was never acknowledged: reclaim it.
                    record["state"] = "rolled_back"
                elif record["state"] == "committed":
                    # Confirmation already happened: the backend must compensate.
                    record["state"] = "compensated"

                record["last_phase"] = phase
                record["confirmed"] = confirmed
                record["error"] = error

            self._event(
                "abort",
                sid,
                phase=phase,
                confirmed=confirmed,
                error=error,
            )
            return dict(record) if record is not None else None

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "records": {sid: dict(record) for sid, record in self.records.items()},
                "events": [dict(event) for event in self.events],
            }


class PreviewSessionInterface(SessionInterface):
    """Session interface that defers the server-side write until stream start."""

    def __init__(self, store: PreviewStore) -> None:
        self.store = store

    def open_session(self, app, request) -> PreviewSession:
        sid = request.cookies.get(COOKIE_NAME)
        session = PreviewSession()

        if sid is not None and sid in self.store.records:
            record = self.store.records[sid]
            session["sid"] = sid
            session["doc_id"] = record.get("doc_id")
            session["scenario"] = record.get("scenario")
            session["read_count"] = int(record.get("read_count", 0)) + 1
        else:
            session["sid"] = uuid.uuid4().hex
            session["read_count"] = 1

        return session

    def prepare_session(self, app, session: PreviewSession, response) -> None:
        sid = session["sid"]
        doc_id = session.get("doc_id", "preview-document")
        scenario = session.get("scenario", "unknown")

        self.store.prepare(sid, doc_id=doc_id, scenario=scenario)

        # The browser session directive is finalized here, before the body
        # iterator is advanced.
        response.set_cookie(
            COOKIE_NAME,
            sid,
            max_age=3600,
            httponly=True,
            samesite="Lax",
            path="/",
        )
        response.headers["X-Preview-Session-State"] = "prepared"

    def confirm_session(self, app, session: PreviewSession, response) -> None:
        self.store.confirm(session["sid"])

    def abort_session(
        self,
        app,
        session: PreviewSession,
        response,
        exc: BaseException | None,
        *,
        phase,
        confirmed: bool,
    ) -> None:
        phase_value = phase.value if hasattr(phase, "value") else str(phase)
        self.store.abort(
            session["sid"],
            phase=phase_value,
            confirmed=confirmed,
            error=repr(exc) if exc is not None else None,
        )
