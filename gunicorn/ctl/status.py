#
# This file is part of gunicorn released under the MIT license.
# See the NOTICE for more information.

"""Worker readiness classification for the control interface.

The arbiter keeps the parent-side :class:`~gunicorn.workers.base.Worker`
object created before ``fork()``.  Attributes changed in the worker child are
not visible there, so readiness is carried by the worker's heartbeat inode
marker.  This module turns that local evidence into the three panel states:

* ``starting``: the process exists but has not published a serving marker;
* ``ready``: the marker is present and the heartbeat is within the timeout;
* ``unknown``: the panel cannot read trustworthy liveness evidence.
"""

import time

from gunicorn.workers.workertmp import WorkerTmp


STATE_STARTING = "starting"
STATE_READY = "ready"
STATE_UNKNOWN = "unknown"

VALID_STATES = (STATE_STARTING, STATE_READY, STATE_UNKNOWN)

REASON_BOOTING = "booting"
REASON_SERVING = "serving"
REASON_HEARTBEAT_UNAVAILABLE = "heartbeat_unavailable"
REASON_HEARTBEAT_STALE = "heartbeat_stale"
REASON_READINESS_UNAVAILABLE = "readiness_unavailable"


def _heartbeat_age(tmp, now):
    """Return a non-negative rounded heartbeat age in seconds."""
    last_update = tmp.last_update()
    age = now - float(last_update)
    if age < 0:
        # A heartbeat can be timestamped between the handler's clock read and
        # its fstat; never display a negative age to an operator.
        age = 0.0
    return round(age, 2)


def _marker_is_ready(tmp, worker):
    """Read the cross-process marker, with a safe fallback for test doubles."""
    if isinstance(tmp, WorkerTmp):
        try:
            return tmp.is_ready()
        except OSError:
            return None

    reader = getattr(tmp, "is_ready", None)
    if callable(reader):
        try:
            result = reader()
        except Exception:  # noqa: BLE001 - panel must remain available
            result = None
        if isinstance(result, bool):
            return result

    marker = getattr(tmp, "ready", None)
    if isinstance(marker, bool):
        return marker

    worker_ready = getattr(worker, "ready", None)
    if isinstance(worker_ready, bool):
        return worker_ready

    return bool(getattr(worker, "booted", False))


def build_worker_status(worker, timeout=30, now=None):
    """Build one serializable worker status snapshot.

    The function performs only local, bounded metadata reads and never waits
    on a worker or application lock.  ``timeout`` is the arbiter's heartbeat
    timeout; zero means liveness timeout is disabled.
    """
    if now is None:
        now = time.monotonic()

    pid = getattr(worker, "pid", None)
    age = getattr(worker, "age", None)
    booted = bool(getattr(worker, "booted", False))
    aborted = bool(getattr(worker, "aborted", False))
    tmp = getattr(worker, "tmp", None)

    heartbeat_age = None
    heartbeat_error = None
    ready_marker = False
    try:
        if tmp is not None:
            if isinstance(tmp, WorkerTmp):
                last_update, ready_marker = tmp.snapshot()
                age = now - float(last_update)
                if age < 0:
                    age = 0.0
                heartbeat_age = round(age, 2)
            else:
                heartbeat_age = _heartbeat_age(tmp, now)
                ready_marker = _marker_is_ready(tmp, worker)
    except (OSError, ValueError, TypeError) as exc:
        heartbeat_error = type(exc).__name__

    if heartbeat_age is None:
        state = STATE_UNKNOWN
        reason = REASON_HEARTBEAT_UNAVAILABLE
    elif timeout and heartbeat_age > timeout:
        state = STATE_UNKNOWN
        reason = REASON_HEARTBEAT_STALE
    elif ready_marker:
        state = STATE_READY
        reason = REASON_SERVING
    else:
        state = STATE_STARTING
        reason = REASON_BOOTING

    return {
        "pid": pid,
        "age": age,
        "state": state,
        "status": state,
        "readiness": state,
        "ready": state == STATE_READY,
        "booted": booted or state == STATE_READY,
        "aborted": aborted,
        "last_heartbeat": heartbeat_age,
        "heartbeat_age": heartbeat_age,
        "state_reason": reason,
        "heartbeat_error": heartbeat_error,
    }


def summarize_states(workers):
    """Count worker states for a panel-wide summary."""
    summary = {state: 0 for state in VALID_STATES}
    for worker in workers:
        state = worker.get("state", STATE_UNKNOWN)
        if state in summary:
            summary[state] += 1
        else:
            summary[STATE_UNKNOWN] += 1
    summary["total"] = len(workers)
    if summary[STATE_UNKNOWN]:
        overall = STATE_UNKNOWN
    elif summary[STATE_STARTING]:
        overall = STATE_STARTING
    else:
        overall = STATE_READY
    summary["overall"] = overall
    return summary
