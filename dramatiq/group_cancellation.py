# This file is a part of Dramatiq.
#
# Copyright (C) 2017,2018 CLEARTYPE SRL <bogdan@cleartype.io>
#
# Dramatiq is free software; you can redistribute it and/or modify it
# under the terms of the GNU Lesser General Public License as published by
# the Free Software Foundation, either version 3 of the License, or (at
# your option) any later version.
#
# Dramatiq is distributed in the hope that it will be useful, but WITHOUT
# ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
# FITNESS FOR A PARTICULAR PURPOSE. See the GNU Lesser General Public
# License for more details.
#
# You should have received a copy of the GNU Lesser General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.

from __future__ import annotations

import copy
import threading
from typing import TYPE_CHECKING, Any, Optional

if TYPE_CHECKING:
    from .message import Message


class GroupCancellationStore:
    """Thread-safe bookkeeping for group cancellation.

    The store is intentionally broker-local.  A group run is identified by
    its own generated id, so cancelling one run never leaks into a later
    run built from the same ``group`` object or the same messages.
    """

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._groups: dict[str, dict[str, Any]] = {}

    def register_run(self, group_id: str, messages: list[Message]) -> None:
        """Record the messages that make up a group run."""
        with self._lock:
            state = self._state_for(group_id)
            for message in messages:
                record = state["messages"].get(message.message_id)
                if record is None:
                    record = {
                        "message_id": message.message_id,
                        "actor_name": message.actor_name,
                        "queue_name": message.queue_name,
                        "status": "pending",
                        "emitted": False,
                        "started": False,
                        "finished": False,
                        "completed": False,
                        "cancelled": False,
                        "reason": None,
                        "start_count": 0,
                        "finish_count": 0,
                        "retries_emitted": 0,
                        "retries_not_emitted": 0,
                    }
                    state["messages"][message.message_id] = record

    def cancel(self, group_id: str, reason: Optional[str] = None) -> dict[str, Any]:
        """Cancel a group run.  Repeated calls are idempotent."""
        with self._lock:
            state = self._state_for(group_id)
            state["cancel_count"] += 1

            if not state["cancelled"]:
                state["cancelled"] = True
                state["reason"] = reason
                state["cancelled_at"] = _now_ms()
            elif state["reason"] is None and reason is not None:
                # Preserve idempotency but allow a later call to fill in a
                # missing reason.
                state["reason"] = reason

            cancellation_reason = state["reason"]
            self._add_event(
                group_id,
                {
                    "type": "cancelled",
                    "reason": cancellation_reason,
                },
            )
            for record in state["messages"].values():
                if record["started"] or record["finished"]:
                    # An actor that has already started may finish and
                    # record its result normally.
                    continue

                if record["emitted"]:
                    record["status"] = "cancelled"
                else:
                    record["status"] = "not_emitted"
                record["cancelled"] = True
                record["reason"] = cancellation_reason

            return self._snapshot(state)

    def get(self, group_id: str) -> Optional[dict[str, Any]]:
        with self._lock:
            state = self._groups.get(group_id)
            if state is None:
                return None
            return self._snapshot(state)

    def is_cancelled(self, group_id: str) -> bool:
        with self._lock:
            state = self._groups.get(group_id)
            return bool(state and state["cancelled"])

    def reason(self, group_id: str) -> Optional[str]:
        with self._lock:
            state = self._groups.get(group_id)
            return state["reason"] if state is not None else None

    def mark_emitted(self, message: Message, *, retry: bool = False) -> None:
        with self._lock:
            group_id, record = self._record_for(message)
            if record is None:
                return

            record["emitted"] = True
            if retry:
                record["retries_emitted"] += 1
            if record["status"] in {"not_emitted", "cancelled"}:
                record["status"] = "pending"

            self._add_event(
                group_id,
                {
                    "type": "retry_emitted" if retry else "emitted",
                    "message_id": message.message_id,
                    "actor_name": message.actor_name,
                },
            )

    def mark_started(self, message: Message) -> None:
        with self._lock:
            group_id, record = self._record_for(message)
            if record is None:
                return

            record["started"] = True
            record["start_count"] += 1
            record["status"] = "started"
            self._add_event(
                group_id,
                {
                    "type": "started",
                    "message_id": message.message_id,
                    "actor_name": message.actor_name,
                },
            )

    def mark_finished(self, message: Message, *, exception: Optional[BaseException] = None) -> None:
        with self._lock:
            group_id, record = self._record_for(message)
            if record is None:
                return

            record["finished"] = True
            record["completed"] = exception is None
            record["finish_count"] += 1
            record["status"] = "failed" if exception is not None else "succeeded"
            event_type = "failed" if exception is not None else "succeeded"
            self._add_event(
                group_id,
                {
                    "type": event_type,
                    "message_id": message.message_id,
                    "actor_name": message.actor_name,
                },
            )

    def mark_skipped(self, message: Message, reason: Optional[str] = None) -> None:
        with self._lock:
            group_id, record = self._record_for(message)
            if record is None:
                return

            if record["status"] == "skipped" and record["reason"] == reason:
                return

            if not record["started"] and not record["finished"]:
                record["status"] = "skipped"
            record["cancelled"] = True
            record["reason"] = reason
            self._add_event(
                group_id,
                {
                    "type": "skipped",
                    "message_id": message.message_id,
                    "actor_name": message.actor_name,
                    "reason": reason,
                },
            )

    def mark_not_emitted(self, message: Message, *, kind: str, reason: Optional[str] = None) -> None:
        with self._lock:
            group_id, record = self._record_for(message)
            if record is None:
                return

            if kind == "retry":
                record["retries_not_emitted"] += 1
            elif not record["started"] and not record["finished"]:
                record["status"] = "not_emitted"

            record["cancelled"] = True
            record["reason"] = reason
            self._add_event(
                group_id,
                {
                    "type": "not_emitted",
                    "kind": kind,
                    "message_id": message.message_id,
                    "actor_name": message.actor_name,
                    "reason": reason,
                },
            )

    def _record_for(self, message: Message) -> tuple[Optional[str], Optional[dict[str, Any]]]:
        group_id = message.options.get("group_id")
        if not group_id:
            return None, None

        state = self._groups.get(group_id)
        if state is None:
            return group_id, None
        return group_id, state["messages"].get(message.message_id)

    def _state_for(self, group_id: str) -> dict[str, Any]:
        state = self._groups.get(group_id)
        if state is None:
            state = {
                "group_id": group_id,
                "cancelled": False,
                "reason": None,
                "cancelled_at": None,
                "cancel_count": 0,
                "messages": {},
                "events": [],
            }
            self._groups[group_id] = state
        return state

    def _snapshot(self, state: dict[str, Any]) -> dict[str, Any]:
        return copy.deepcopy(
            {
                "group_id": state["group_id"],
                "cancelled": state["cancelled"],
                "reason": state["reason"],
                "cancelled_at": state["cancelled_at"],
                "cancel_count": state["cancel_count"],
                "messages": state["messages"],
                "events": state["events"],
            }
        )

    def _add_event(self, group_id: str, event: dict[str, Any]) -> None:
        state = self._groups.get(group_id)
        if state is not None:
            state["events"].append({"at": _now_ms(), **event})


def _now_ms() -> int:
    import time

    return int(time.time() * 1000)
