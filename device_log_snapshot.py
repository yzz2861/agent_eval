# SPDX-License-Identifier: MIT

"""Device-log collection sample for the attrs snapshot projection tool.

This module is the runnable scenario requested by the task and is also used
as the fixture by tests/test_snapshot_projection.py.

It models a small device-log pipeline:

* DeviceLogRecord is the frozen attrs base snapshot.  Only fields carrying
  EXPORT_METADATA_KEY are sent to remote storage.
* _ingest_token is a private, keyword-only, required field that is never
  exported; the caller supplies it through fills when rebuilding.
* RouterLogRecord and SensorLogRecord are two registered subclasses that both
  declare a same-named payload field, but each binds it to a different
  registered nested type with its own independent defaults.

Run the self-check/demo with the project virtualenv:

    .venv/bin/python device_log_snapshot.py

"""

from __future__ import annotations

import json
import sys
import time

from pathlib import Path
from typing import Any, Literal, TypeAlias


# Source-checkout bootstrap so the sample runs against src/ without an editable
# install.  When attrs is installed normally this is a no-op.
_SRC = Path(__file__).resolve().parent / "src"
if _SRC.is_dir() and str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from attr import (
    Factory,
    field,
    frozen,
)
from attr.snapshot import (
    EXPORT_METADATA_KEY,
    SnapshotProjection,
    SnapshotRestoreError,
    TypeRegistry,
)
from attr.validators import (
    ge,
    in_,
    instance_of,
)


# --- Type aliases -----------------------------------------------------------

DeviceId: TypeAlias = str
LogLevel: TypeAlias = Literal["DEBUG", "INFO", "WARNING", "ERROR"]

_LOG_LEVELS: tuple[str, ...] = ("DEBUG", "INFO", "WARNING", "ERROR")

#: Metadata marker shared by every remotely exportable field in the sample.
EXPORT_METADATA: dict[str, bool] = {EXPORT_METADATA_KEY: True}


def normalize_device_id(value: object) -> str:
    """Converter: canonicalize a device identifier."""
    return str(value).strip().upper()


def _non_empty(instance: Any, attribute: Any, value: str) -> None:
    """Business rule: device ids must survive normalization as non-empty."""
    if not value:
        raise ValueError(f"{attribute.name} must be a non-empty device id")


# --- Nested registered payload types ----------------------------------------


@frozen
class RouterPayload:
    """Router-specific nested payload (registered as router_payload)."""

    route_count: int = field(
        metadata=EXPORT_METADATA, default=0, validator=ge(0)
    )
    uptime_seconds: float = field(metadata=EXPORT_METADATA, default=0.0)
    peers: list[str] = field(metadata=EXPORT_METADATA, factory=list)


@frozen
class SensorPayload:
    """Sensor-specific nested payload (registered as sensor_payload)."""

    temperature_c: float = field(
        metadata=EXPORT_METADATA, default=21.5, validator=ge(-100.0)
    )
    humidity_pct: float = field(metadata=EXPORT_METADATA, default=50.0)
    coordinates: tuple[float, float] = field(
        metadata=EXPORT_METADATA,
        default=(0.0, 0.0),
        converter=tuple,
    )
    samples: list[float] = field(metadata=EXPORT_METADATA, factory=list)


# --- Base device-log snapshot -----------------------------------------------


@frozen
class DeviceLogRecord:
    """Common device-log snapshot fields.

    _ingest_token is private and keyword-only: it is intentionally absent
    from exported mappings and must be provided by the caller on rebuild.
    """

    device_id: DeviceId = field(
        metadata=EXPORT_METADATA,
        converter=normalize_device_id,
        validator=[instance_of(str), _non_empty],
    )
    observed_at: float = field(metadata=EXPORT_METADATA, factory=time.time)
    sequence: int = field(metadata=EXPORT_METADATA, default=0, validator=ge(0))
    display_name: str = field(
        metadata=EXPORT_METADATA,
        default=Factory(
            lambda self: f"device-log:{self.device_id}", takes_self=True
        ),
    )
    _ingest_token: str = field(kw_only=True)


# --- Two sibling subclasses with a same-named field --------------------------


@frozen
class RouterLogRecord(DeviceLogRecord):
    """Router log; its payload uses the router registered type."""

    level: LogLevel = field(
        metadata=EXPORT_METADATA,
        default="INFO",
        converter=str.upper,
        validator=in_(_LOG_LEVELS),
    )
    routes: tuple[str, ...] = field(
        metadata=EXPORT_METADATA, factory=tuple, converter=tuple
    )
    tags: list[str] = field(
        metadata=EXPORT_METADATA, factory=lambda: ["router"]
    )
    payload: RouterPayload = field(
        metadata=EXPORT_METADATA, factory=RouterPayload
    )


@frozen
class SensorLogRecord(DeviceLogRecord):
    """Sensor log; its same-named payload uses the sensor type."""

    level: LogLevel = field(
        metadata=EXPORT_METADATA,
        default="WARNING",
        converter=str.upper,
        validator=in_(_LOG_LEVELS),
    )
    tags: list[str] = field(
        metadata=EXPORT_METADATA, factory=lambda: ["sensor"]
    )
    payload: SensorPayload = field(
        metadata=EXPORT_METADATA, factory=SensorPayload
    )


# --- Registry and projector used by the sample ------------------------------


def build_registry() -> TypeRegistry:
    """Register every snapshot/payload type under a stable readable alias."""
    registry = TypeRegistry()
    registry.register(RouterPayload, "router_payload")
    registry.register(SensorPayload, "sensor_payload")
    registry.register(DeviceLogRecord, "device_log")
    registry.register(RouterLogRecord, "router_log")
    registry.register(SensorLogRecord, "sensor_log")
    return registry


REGISTRY = build_registry()
PROJECTION = SnapshotProjection(REGISTRY)

#: One readable mapping shared by both sibling types.  It only carries common
#: exported fields; every subclass-specific / derived field is omitted so the
#: normal attrs defaults and factories compute each registered type's own
#: independent values.
SHARED_READABLE_MAPPING: dict[str, Any] = {
    "device_id": "gw-001",
    "observed_at": 1_733_123_456.789,
    "sequence": 7,
}

SHARED_INGEST_TOKENS: dict[str, str] = {
    "router_log": "tok-router-001",
    "sensor_log": "tok-sensor-001",
}


def restore_shared(alias: str, token: str) -> DeviceLogRecord:
    """Restore the shared mapping as *alias* with a private fill."""
    return PROJECTION.restore(
        alias,
        SHARED_READABLE_MAPPING,
        fills={"_ingest_token": token},
    )


def _demonstrate_diagnostics() -> None:
    print("== Diagnostics: missing required + private fill ==")
    plan = PROJECTION.plan(RouterLogRecord, {})
    print(plan.render())

    print()
    print("== Diagnostics: unresolved type reference ==")

    @frozen
    class MysteryLog:
        device_id: str = field(metadata=EXPORT_METADATA)
        gadget: MysteryGadget = field(metadata=EXPORT_METADATA)  # noqa: F821

    mystery_plan = PROJECTION.plan(
        MysteryLog, {"device_id": "m-1", "gadget": {"id": "x"}}
    )
    print(mystery_plan.render())

    print()
    print("== Business validation still runs through normal construction ==")
    try:
        PROJECTION.restore(
            RouterLogRecord,
            {"device_id": "   "},
            fills={"_ingest_token": "tok-bad"},
        )
    except ValueError as exc:
        print(f"ValueError propagated: {exc}")
    except SnapshotRestoreError as exc:  # pragma: no cover - defensive
        print(f"SnapshotRestoreError: {exc}")


def main() -> int:
    router = restore_shared("router_log", SHARED_INGEST_TOKENS["router_log"])
    sensor = restore_shared("sensor_log", SHARED_INGEST_TOKENS["sensor_log"])

    print("== Restored from the SAME readable mapping ==")
    print("router:", router)
    print("sensor:", sensor)

    assert isinstance(router, RouterLogRecord)
    assert isinstance(sensor, SensorLogRecord)
    assert type(router.payload) is RouterPayload
    assert type(sensor.payload) is SensorPayload
    assert router.payload.route_count == 0
    assert sensor.payload.temperature_c == 21.5
    assert router.level == "INFO"
    assert sensor.level == "WARNING"
    assert router.tags == ["router"]
    assert sensor.tags == ["sensor"]
    assert router.display_name == "device-log:GW-001"
    assert sensor.display_name == "device-log:GW-001"

    router_again = restore_shared("router_log", "tok-router-002")
    assert router.tags is not router_again.tags
    assert router.payload.peers is not router_again.payload.peers
    assert router.payload is not router_again.payload

    print()
    print("== Full round trip with converters and nested types ==")
    full = RouterLogRecord(
        device_id="gw-full",
        sequence=11,
        level="info",
        routes=["route-1", "route-2"],
        tags=["edge", "uplink"],
        payload=RouterPayload(
            route_count=3, uptime_seconds=42.0, peers=["p1"]
        ),
        ingest_token="tok-full-001",
    )
    snapshot = PROJECTION.project(full)
    encoded = json.dumps(snapshot, sort_keys=True)
    print("projected mapping:")
    print(json.dumps(snapshot, indent=2, sort_keys=True))

    restored = PROJECTION.restore(
        "router_log",
        json.loads(encoded),
        fills={"_ingest_token": "tok-full-001"},
    )
    assert restored == full, (restored, full)
    assert isinstance(restored.routes, tuple)
    assert restored.level == "INFO"
    assert type(restored.payload) is RouterPayload
    assert restored.payload.peers == ["p1"]

    print("round-trip equality: OK")
    print()
    _demonstrate_diagnostics()
    print()
    print("All sample self-checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
