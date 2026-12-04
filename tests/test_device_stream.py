import asyncio
import json

import pytest

from examples.device_stream.correlator import (
    DeviceCorrelator,
    DeviceDeclaration,
    DuplicateDeclaration,
    Evicted,
    Merged,
    MissingDeclaration,
    Measurement,
)
from examples.device_stream.streaming import iter_chunks, process_stream


def measurement(mid, device, seq):
    return Measurement(mid, device, value=1.0, ts="10:00:00", seq=seq)


def declaration(device, seq):
    return DeviceDeclaration(device, model="TH", location="厂房", seq=seq)


def test_pending_window_has_explicit_capacity():
    correlator = DeviceCorrelator(max_pending=2)
    correlator.handle_measurement(measurement("m-1", "D1", 0))
    evicted_events = correlator.handle_measurement(measurement("m-2", "D2", 1))
    assert evicted_events == []
    assert correlator.pending_count == 2

    evicted_events = correlator.handle_measurement(measurement("m-3", "D3", 2))
    assert len(evicted_events) == 1
    assert isinstance(evicted_events[0], Evicted)
    assert evicted_events[0].measurement.measurement_id == "m-1"
    assert evicted_events[0].capacity == 2
    assert correlator.pending_count == 2


def test_evicted_measurement_is_not_revived_by_late_declaration():
    correlator = DeviceCorrelator(max_pending=1)
    correlator.handle_measurement(measurement("m-1", "D1", 0))
    correlator.handle_measurement(measurement("m-2", "D2", 1))

    events = correlator.handle_declaration(declaration("D1", 2))
    assert events == []

    summary = correlator.finish()
    assert [event.measurement_id for event in summary.evicted] == ["m-1"]
    assert [event.measurement.measurement_id for event in summary.missing] == ["m-2"]
    assert summary.merged_count == 0


def test_late_declaration_merges_waiting_measurement():
    correlator = DeviceCorrelator(max_pending=4)
    correlator.handle_measurement(measurement("m-1", "D1", 0))
    correlator.handle_measurement(measurement("m-2", "D2", 1))

    events = correlator.handle_declaration(declaration("D1", 2))
    assert len(events) == 1
    assert isinstance(events[0], Merged)
    assert events[0].measurement.measurement_id == "m-1"
    assert events[0].declaration.device_id == "D1"
    assert correlator.pending_count == 1

    summary = correlator.finish()
    assert [event.measurement.measurement_id for event in summary.missing] == ["m-2"]
    assert summary.merged_count == 1
    assert summary.merged_by_device == {"D1": ("m-1",)}


def test_duplicate_declaration_keeps_first():
    correlator = DeviceCorrelator(max_pending=2)
    first = declaration("D1", 0)
    second = declaration("D1", 1)
    assert correlator.handle_declaration(first) == []

    events = correlator.handle_declaration(second)
    assert len(events) == 1
    assert isinstance(events[0], DuplicateDeclaration)
    assert events[0].kept is first

    events = correlator.handle_measurement(measurement("m-1", "D1", 2))
    assert len(events) == 1
    assert isinstance(events[0], Merged)
    assert events[0].declaration is first


def test_finish_reports_all_outcomes():
    correlator = DeviceCorrelator(max_pending=2)
    correlator.handle_measurement(measurement("m-1", "D1", 0))
    correlator.handle_measurement(measurement("m-2", "D2", 1))
    correlator.handle_measurement(measurement("m-3", "D3", 2))
    correlator.handle_declaration(declaration("D2", 3))
    correlator.handle_declaration(declaration("D2", 4))

    summary = correlator.finish()
    assert summary.merged_count == 1
    assert summary.declared_device_count == 1
    assert len(summary.duplicates) == 1
    assert [event.measurement_id for event in summary.evicted] == ["m-1"]
    assert [event.measurement.measurement_id for event in summary.missing] == ["m-3"]


def test_invalid_capacity_rejected():
    with pytest.raises(ValueError):
        DeviceCorrelator(max_pending=0)


LATE_PAYLOAD = {
    "records": [
        {"type": "measurement", "measurement_id": "m-1", "device_id": "D1",
         "value": 21.5, "ts": "10:00:01"},
        {"type": "measurement", "measurement_id": "m-2", "device_id": "D2",
         "value": 18.0, "ts": "10:00:02"},
        {"type": "device_declaration", "device_id": "D1",
         "model": "TH-100", "location": "1 号厂房"},
        {"type": "device_declaration", "device_id": "D1",
         "model": "TH-100", "location": "1 号厂房"},
    ]
}

FULL_PAYLOAD = {
    "records": [
        {"type": "measurement", "measurement_id": "m-1", "device_id": "D1",
         "value": 1.0, "ts": "10:00:01"},
        {"type": "measurement", "measurement_id": "m-2", "device_id": "D2",
         "value": 2.0, "ts": "10:00:02"},
        {"type": "measurement", "measurement_id": "m-3", "device_id": "D1",
         "value": 3.0, "ts": "10:00:03"},
        {"type": "measurement", "measurement_id": "m-4", "device_id": "D2",
         "value": 4.0, "ts": "10:00:04"},
        {"type": "device_declaration", "device_id": "D1",
         "model": "TH-100", "location": "1 号厂房"},
        {"type": "device_declaration", "device_id": "D2",
         "model": "TH-200", "location": "2 号厂房"},
    ]
}


def _run(payload, max_pending, chunk_size=7):
    raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    return asyncio.run(
        process_stream(iter_chunks(raw, chunk_size=chunk_size), max_pending)
    )


def test_async_late_declaration_scenario():
    events, summary = _run(LATE_PAYLOAD, max_pending=4)

    assert [type(event) for event in events] == [Merged, DuplicateDeclaration]
    merged, duplicate = events
    assert merged.measurement.measurement_id == "m-1"
    assert duplicate.declaration.seq == 3

    assert summary.merged_count == 1
    assert len(summary.evicted) == 0
    assert len(summary.duplicates) == 1
    assert [event.measurement.measurement_id for event in summary.missing] == ["m-2"]


def test_async_window_full_scenario():
    events, summary = _run(FULL_PAYLOAD, max_pending=2)

    assert [type(event) for event in events] == [Evicted, Evicted, Merged, Merged]
    first_evicted, second_evicted, merged_d1, merged_d2 = events
    assert first_evicted.measurement.measurement_id == "m-1"
    assert second_evicted.measurement.measurement_id == "m-2"
    assert first_evicted.capacity == 2
    assert merged_d1.measurement.measurement_id == "m-3"
    assert merged_d2.measurement.measurement_id == "m-4"

    assert [event.measurement_id for event in summary.evicted] == ["m-1", "m-2"]
    assert len(summary.missing) == 0
    assert summary.merged_by_device == {"D1": ("m-3",), "D2": ("m-4",)}


def test_unknown_record_type_raises():
    payload = {"records": [{"type": "heartbeat", "device_id": "D1"}]}
    with pytest.raises(ValueError, match="未知记录类型"):
        _run(payload, max_pending=2)
