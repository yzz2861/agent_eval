"""Test-only stage controls for the fake Redis request/response pipeline.

The classes in this module let a test stop a fake connection at a deterministic boundary between parsing a normal
command, executing it, and handing its reply to the client queue. The controller is deliberately independent of
the concrete sync/async connection classes: the socket reports boundaries and asks the active pause whether the
parser generator should suspend.
"""

from __future__ import annotations

import asyncio
import threading
import time
import weakref
from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple, TYPE_CHECKING

if TYPE_CHECKING:
    from fakeredis._core import FakeServer


class StageBoundary(str, Enum):
    """Deterministic points at which a test can hold a fake connection."""

    COMMAND = "command"
    RESPONSE = "response"
    DELIVERED = "delivered"


@dataclass
class StageCommandRecord:
    """A command that reached the parser's complete-command boundary."""

    sequence: int
    command: str
    arguments: Tuple[bytes, ...]
    db: int
    client_id: Optional[int]
    socket_fileno: int
    occurrence: int
    in_transaction: bool
    queueing: bool
    timestamp: float
    executed: bool = False


@dataclass
class StageResponseRecord:
    """A reply produced for a command and, when applicable, delivered to the socket queue."""

    sequence: int
    command: str
    reply: Any
    db: int
    client_id: Optional[int]
    socket_fileno: int
    occurrence: int
    timestamp: float
    delivered: bool
    delivered_at: Optional[float] = None


@dataclass(frozen=True)
class StagePolicy:
    boundary: str
    command: Optional[str] = None
    index: Optional[int] = None
    occurrence: Optional[int] = None

    def matches(self, boundary: str, command: str, index: int, occurrence: int) -> bool:
        if boundary != self.boundary:
            return False
        if self.command is not None and command != self.command:
            return False
        if self.index is not None and index != self.index:
            return False
        if self.occurrence is not None and occurrence != self.occurrence:
            return False
        return True


@dataclass
class StageSnapshot:
    """An immutable-ish copy of the facts observed by one stage fixture."""

    server_connected: Optional[bool]
    socket_count: int
    commands: Tuple[StageCommandRecord, ...]
    responses: Tuple[StageResponseRecord, ...]
    delivered_responses: Tuple[StageResponseRecord, ...]
    server_values: Dict[int, Dict[bytes, Any]]


class StagePause:
    """A single armed boundary and the record observed when the socket reached it."""

    def __init__(self, fixture: ResponseStageFixture, policy: StagePolicy) -> None:
        self._fixture = fixture
        self.policy = policy
        self.record: Any = None
        self.socket: Any = None
        self._reached = threading.Event()
        self._suspended = threading.Event()
        self._async_event: Optional[asyncio.Event] = None
        self._async_loop: Optional[asyncio.AbstractEventLoop] = None
        self.released = False
        self.dropped = False

    @property
    def reached(self) -> bool:
        return self._reached.is_set()

    def wait(self, timeout: Optional[float] = None) -> bool:
        """Wait from a worker/test thread until the boundary was reached."""
        return self._reached.wait(timeout)

    def wait_suspended(self, timeout: Optional[float] = None) -> bool:
        """Wait until the parser generator has actually yielded at the boundary."""
        return self._suspended.wait(timeout)

    async def wait_async(self, timeout: Optional[float] = None) -> bool:
        """Wait without blocking the asyncio event loop."""
        if self._reached.is_set():
            return True
        loop = asyncio.get_running_loop()
        event = asyncio.Event()
        self._async_loop = loop
        self._async_event = event
        if self._reached.is_set():
            event.set()
        try:
            await asyncio.wait_for(event.wait(), timeout)
        except asyncio.TimeoutError:
            return self._reached.is_set()
        return True

    def _reach(self, socket: Any, record: Any) -> None:
        self.socket = socket
        self.record = record
        self._reached.set()
        event = self._async_event
        loop = self._async_loop
        if event is not None and loop is not None:
            try:
                loop.call_soon_threadsafe(event.set)
            except RuntimeError:
                event.set()

    def mark_suspended(self) -> None:
        self._suspended.set()

    def release(self) -> None:
        """Resume the suspended parser and let the pipeline continue normally."""
        with self._fixture._lock:
            if self.released or self.dropped:
                return
            self.released = True
            socket = self.socket
            if self._fixture._active is self:
                self._fixture._active = None
        if socket is not None:
            self._suspended.wait(timeout=5.0)
            try:
                socket.resume_stage()
            except (RuntimeError, StopIteration, ValueError):
                # The connection may already have been closed by the test or client cleanup.
                pass

    def drop(self) -> None:
        """Simulate the server dropping the paused connection."""
        with self._fixture._lock:
            if self.dropped:
                return
            self.dropped = True
            self.released = True
            socket = self.socket
            if self._fixture._active is self:
                self._fixture._active = None
        if socket is not None:
            self._suspended.wait(timeout=5.0)
            try:
                socket.close()
            finally:
                parser = getattr(socket, "_parser", None)
                if parser is not None:
                    try:
                        parser.close()
                    except Exception:
                        pass
        self._reached.set()

    def __enter__(self) -> StagePause:
        return self

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> None:
        if not self.released and not self.dropped:
            self.release()


class ResponseStageFixture:
    """Test-only interception point for deterministic pipeline response stages.

    Attach the fixture to a ``FakeServer`` and/or pass it as ``stage_fixture=`` to a fake client. The socket records
    normal commands and replies and can suspend its parser at a command boundary, before a reply is queued, or after
    a reply has been delivered to the fake client queue.
    """

    def __init__(self, server: Optional[FakeServer] = None, *, register_server: bool = True) -> None:
        self._server = server
        self._lock = threading.RLock()
        self._commands: List[StageCommandRecord] = []
        self._responses: List[StageResponseRecord] = []
        self._active: Optional[StagePause] = None
        self._clients: List[weakref.ReferenceType[Any]] = []
        self._command_occurrences: Dict[Tuple[int, str], int] = {}
        if server is not None and register_server:
            server.stage_fixture = self

    def bind(self, client: Any) -> ResponseStageFixture:
        """Scope future connections created by ``client``'s pool to this fixture."""
        pool = getattr(client, "connection_pool", None)
        connection_kwargs = getattr(pool, "connection_kwargs", None)
        if isinstance(connection_kwargs, dict):
            connection_kwargs["stage_fixture"] = self
        try:
            self._clients.append(weakref.ref(client))
        except TypeError:
            # Some test doubles do not support weak references; pool wiring above is enough.
            pass
        return self

    attach = bind

    def hold_at(
        self,
        boundary: StageBoundary | str,
        *,
        command: Optional[bytes | str] = None,
        index: Optional[int] = None,
        occurrence: Optional[int] = None,
    ) -> StagePause:
        """Arm a one-shot pause at ``boundary``."""
        boundary_value = boundary.value if isinstance(boundary, StageBoundary) else str(boundary)
        valid = {item.value for item in StageBoundary}
        if boundary_value not in valid:
            raise ValueError(f"Unknown stage boundary {boundary_value!r}; expected one of {sorted(valid)}")
        if command is not None:
            command_value = command.decode("utf-8", "replace") if isinstance(command, bytes) else str(command)
            command_value = command_value.lower()
        else:
            command_value = None
        policy = StagePolicy(boundary=boundary_value, command=command_value, index=index, occurrence=occurrence)
        pause = StagePause(self, policy)
        with self._lock:
            if self._active is not None and not self._active.released and not self._active.dropped:
                raise RuntimeError("Another response-stage pause is still active; release or drop it first")
            self._active = pause
        return pause

    @property
    def commands(self) -> Tuple[StageCommandRecord, ...]:
        with self._lock:
            return tuple(self._commands)

    @property
    def responses(self) -> Tuple[StageResponseRecord, ...]:
        with self._lock:
            return tuple(self._responses)

    @property
    def delivered_responses(self) -> Tuple[StageResponseRecord, ...]:
        with self._lock:
            return tuple(response for response in self._responses if response.delivered)

    @property
    def executed_commands(self) -> Tuple[StageCommandRecord, ...]:
        with self._lock:
            return tuple(command for command in self._commands if command.executed)

    @property
    def active_pause(self) -> Optional[StagePause]:
        with self._lock:
            return self._active

    def server_value(self, key: bytes, db: int = 0) -> Any:
        """Read the current raw stored value from the shared fake server."""
        server = self._server
        if server is None:
            return None
        with server.lock:
            database = server.dbs.get(db)
            if database is None or key not in database:
                return None
            return database[key].value

    def server_facts(self, db: int = 0) -> Dict[bytes, Any]:
        """Return a snapshot of raw key/value facts in one logical database."""
        server = self._server
        if server is None:
            return {}
        with server.lock:
            database = server.dbs.get(db)
            if database is None:
                return {}
            return {key: item.value for key, item in list(database.items())}

    def snapshot(self, dbs: Tuple[int, ...] = (0,)) -> StageSnapshot:
        with self._lock:
            commands = tuple(self._commands)
            responses = tuple(self._responses)
            delivered = tuple(response for response in responses if response.delivered)
        server_values: Dict[int, Dict[bytes, Any]] = {}
        server_connected: Optional[bool] = None
        socket_count = 0
        if self._server is not None:
            server_connected = self._server.connected
            socket_count = len(self._server.sockets)
            for db in dbs:
                server_values[db] = self.server_facts(db)
        return StageSnapshot(
            server_connected=server_connected,
            socket_count=socket_count,
            commands=commands,
            responses=responses,
            delivered_responses=delivered,
            server_values=server_values,
        )

    def clear(self) -> None:
        with self._lock:
            self._commands.clear()
            self._responses.clear()
            self._command_occurrences.clear()

    def before_command(self, socket: Any, command: str, arguments: List[bytes]) -> bool:
        with self._lock:
            sequence = int(getattr(socket, "_stage_command_seq", 0)) + 1
            socket._stage_command_seq = sequence
            fileno = self._socket_fileno(socket)
            occurrence_key = (fileno, command)
            occurrence = self._command_occurrences.get(occurrence_key, 0) + 1
            self._command_occurrences[occurrence_key] = occurrence
            client_info = getattr(socket, "_client_info", None)
            record = StageCommandRecord(
                sequence=sequence,
                command=command,
                arguments=tuple(arguments),
                db=int(getattr(socket, "_db_num", 0)),
                client_id=client_info.get("id") if isinstance(client_info, dict) else getattr(client_info, "id", None),
                socket_fileno=fileno,
                occurrence=occurrence,
                in_transaction=bool(getattr(socket, "_transaction", None) is not None),
                queueing=bool(getattr(socket, "_queueing", False)),
                timestamp=time.time(),
            )
            self._commands.append(record)
            pause = self._active
            if not self._pause_is_waiting(pause):
                return False
            policy = pause.policy
            if not policy.matches(StageBoundary.COMMAND.value, command, sequence, occurrence):
                return False
            pause._reach(socket, record)
            return True

    def before_response(self, socket: Any, command: str, reply: Any) -> Tuple[bool, StageResponseRecord]:
        with self._lock:
            sequence = int(getattr(socket, "_stage_command_seq", 0))
            fileno = self._socket_fileno(socket)
            occurrence = self._response_occurrence(socket, fileno, command, sequence)
            client_info = getattr(socket, "_client_info", None)
            record = StageResponseRecord(
                sequence=sequence,
                command=command,
                reply=reply,
                db=int(getattr(socket, "_db_num", 0)),
                client_id=client_info.get("id") if isinstance(client_info, dict) else getattr(client_info, "id", None),
                socket_fileno=fileno,
                occurrence=occurrence,
                timestamp=time.time(),
                delivered=False,
            )
            self._responses.append(record)
            for command_record in reversed(self._commands):
                if command_record.socket_fileno == fileno and command_record.sequence == sequence:
                    command_record.executed = True
                    break
            pause = self._active
            if not self._pause_is_waiting(pause):
                return False, record
            if pause.policy.boundary != StageBoundary.RESPONSE.value:
                return False, record
            if not pause.policy.matches(StageBoundary.RESPONSE.value, command, sequence, occurrence):
                return False, record
            pause._reach(socket, record)
            return True, record

    def after_response_delivered(self, socket: Any, record: StageResponseRecord) -> bool:
        with self._lock:
            record.delivered = True
            record.delivered_at = time.time()
            pause = self._active
            if not self._pause_is_waiting(pause):
                return False
            if pause.policy.boundary != StageBoundary.DELIVERED.value:
                return False
            if not pause.policy.matches(
                StageBoundary.DELIVERED.value, record.command, record.sequence, record.occurrence
            ):
                return False
            pause._reach(socket, record)
            return True

    def notify_stage_suspended(self, socket: Any) -> None:
        """Mark that the parser's send call has returned after a stage yield."""
        with self._lock:
            pause = self._active
            if pause is not None and pause.socket is socket and pause.reached:
                pause.mark_suspended()

    def _response_occurrence(self, socket: Any, fileno: int, command: str, sequence: int) -> int:
        for command_record in reversed(self._commands):
            if command_record.socket_fileno == fileno and command_record.sequence == sequence:
                return command_record.occurrence
        key = (fileno, command)
        occurrence = self._command_occurrences.get(key, 0) + 1
        self._command_occurrences[key] = occurrence
        return occurrence

    @staticmethod
    def _socket_fileno(socket: Any) -> int:
        return int(getattr(socket, "_fileno", id(socket)))

    @staticmethod
    def _pause_is_waiting(pause: Optional[StagePause]) -> bool:
        return pause is not None and not pause.reached and not pause.released and not pause.dropped


# Descriptive aliases for callers that prefer controller/gate terminology.
PipelineStageFixture = ResponseStageFixture
StageFixture = ResponseStageFixture
StageGate = ResponseStageFixture
ResponseStageController = ResponseStageFixture

__all__ = [
    "StageBoundary",
    "StageCommandRecord",
    "StageResponseRecord",
    "StageSnapshot",
    "StagePause",
    "ResponseStageFixture",
    "PipelineStageFixture",
    "StageFixture",
    "StageGate",
    "ResponseStageController",
]
