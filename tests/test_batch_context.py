import pytest

from marshmallow import (
    BatchContext,
    BatchContextClosedError,
    Schema,
    SnapshotDiagnostic,
    SnapshotUnavailableError,
    ValidationError,
    fields,
    pre_load,
    validates,
)

V1_DEVICES = {
    "D-001": {"label": "一号设备", "revision": "v1"},
    "D-002": {"label": "二号设备", "revision": "v1"},
}
V2_DEVICES = {
    "D-001": {"label": "一号设备-新字典", "revision": "v2"},
    "D-002": {"label": "二号设备-新字典", "revision": "v2"},
}


class DeviceDictionarySource:
    def __init__(self, devices, *, version):
        self._devices = dict(devices)
        self.version = version
        self.fetch_count = 0

    def snapshot(self):
        self.fetch_count += 1
        return {"version": self.version, "devices": dict(self._devices)}

    def replace(self, devices, *, version):
        self._devices = dict(devices)
        self.version = version


class FlakyDeviceSource:
    def __init__(self):
        self.fetch_count = 0

    def snapshot(self):
        self.fetch_count += 1
        if self.fetch_count == 1:
            raise RuntimeError("device dictionary endpoint unavailable (HTTP 503)")
        return {"version": "v1", "devices": dict(V1_DEVICES)}


class DeviceCodeField(fields.String):
    def _deserialize(self, value, attr, data, **kwargs):
        code = super()._deserialize(value, attr, data, **kwargs)
        batch = BatchContext.require_current()
        try:
            snapshot = batch.snapshot("device_codes")
            device = batch.resolve("device_codes", f"devices.{code}")
        except SnapshotUnavailableError as error:
            raise ValidationError(
                f"设备码 {code!r} 无法使用批次快照: {error.diagnostic.message}"
            ) from error
        if device["revision"] != snapshot["version"]:
            raise ValidationError(
                f"设备 {code!r} 的字典版本 {device['revision']!r} 与快照版本 "
                f"{snapshot['version']!r} 不一致"
            )
        return device["label"]


class DeviceFormSchema(Schema):
    device_name = DeviceCodeField(data_key="device_code")

    @pre_load
    def warm_device_snapshot(self, data, **kwargs):
        BatchContext.require_current().snapshot("device_codes")
        return data


class DeviceBatchRecordSchema(Schema):
    snapshot_version = fields.String()
    device_name = DeviceCodeField(data_key="device_code")
    child_form = fields.Nested(DeviceFormSchema)

    @pre_load
    def stamp_snapshot_version(self, data, **kwargs):
        snapshot = BatchContext.require_current().snapshot("device_codes")
        data["snapshot_version"] = snapshot["version"]
        return data


class PlainDeviceSchema(Schema):
    device_name = DeviceCodeField(data_key="device_code")


DEVICE_PAYLOAD = {
    "device_code": "D-001",
    "child_form": {"device_code": "D-001"},
}


class TestBatchContextDeviceDictionary:
    def test_parent_and_child_share_one_batch_snapshot_across_refresh(self):
        source = DeviceDictionarySource(V1_DEVICES, version="v1")
        schema = DeviceBatchRecordSchema()

        with BatchContext(
            name="batch-v1",
            sources={"device_codes": source.snapshot},
        ) as batch:
            assert schema.validate(DEVICE_PAYLOAD, batch_context=batch) == {}
            first = schema.load(DEVICE_PAYLOAD, batch_context=batch)

            assert first == {
                "snapshot_version": "v1",
                "device_name": "一号设备",
                "child_form": {"device_name": "一号设备"},
            }
            assert source.fetch_count == 1

            source.replace(V2_DEVICES, version="v2")
            second = schema.load(DEVICE_PAYLOAD, batch_context=batch)

            assert second == first
            assert second["snapshot_version"] == "v1"
            assert second["device_name"] == "一号设备"
            assert second["child_form"]["device_name"] == "一号设备"
            assert source.fetch_count == 1

        assert batch.closed
        assert BatchContext.current() is None

        with pytest.raises(BatchContextClosedError, match="closed"):
            batch.snapshot("device_codes")
        with pytest.raises(BatchContextClosedError, match="closed"):
            schema.load(DEVICE_PAYLOAD, batch_context=batch)

        with BatchContext(
            name="batch-v2",
            sources={"device_codes": source.snapshot},
        ) as next_batch:
            third = schema.load(DEVICE_PAYLOAD, batch_context=next_batch)

            assert third == {
                "snapshot_version": "v2",
                "device_name": "一号设备-新字典",
                "child_form": {"device_name": "一号设备-新字典"},
            }
            assert source.fetch_count == 2

        assert next_batch.closed

    def test_many_records_in_one_batch_use_one_snapshot(self):
        source = DeviceDictionarySource(V1_DEVICES, version="v1")
        schema = DeviceBatchRecordSchema()

        with BatchContext(sources={"device_codes": source.snapshot}) as batch:
            records = schema.load(
                [DEVICE_PAYLOAD, DEVICE_PAYLOAD],
                many=True,
                batch_context=batch,
            )

        assert [record["snapshot_version"] for record in records] == ["v1", "v1"]
        assert all(
            record["device_name"] == "一号设备"
            and record["child_form"]["device_name"] == "一号设备"
            for record in records
        )
        assert source.fetch_count == 1

    def test_failed_snapshot_has_diagnostic_and_next_batch_retries(self):
        source = FlakyDeviceSource()
        schema = PlainDeviceSchema()

        with BatchContext(
            name="failed-batch", sources={"device_codes": source.snapshot}
        ) as batch:
            with pytest.raises(ValidationError) as exc_info:
                schema.load({"device_code": "D-001"}, batch_context=batch)

            assert exc_info.value.messages["device_code"][0].startswith(
                "设备码 'D-001' 无法使用批次快照:"
            )
            assert source.fetch_count == 1

            with pytest.raises(SnapshotUnavailableError) as snapshot_error:
                batch.snapshot("device_codes")
            assert source.fetch_count == 1
            assert snapshot_error.value.diagnostic.stage == "fetch"
            assert snapshot_error.value.diagnostic.error_type == "RuntimeError"
            assert "HTTP 503" in snapshot_error.value.diagnostic.message

            diagnostics = batch.diagnostics
            assert len(diagnostics) == 1
            assert diagnostics[0].batch_id == "failed-batch"
            assert diagnostics[0].snapshot == "device_codes"

        with BatchContext(
            name="retry-batch", sources={"device_codes": source.snapshot}
        ) as retry_batch:
            result = schema.load({"device_code": "D-001"}, batch_context=retry_batch)

        assert result == {"device_name": "一号设备"}
        assert source.fetch_count == 2
        assert retry_batch.diagnostics == ()

    def test_missing_device_keeps_lookup_diagnostic(self):
        source = DeviceDictionarySource({}, version="v1")
        schema = PlainDeviceSchema()

        with BatchContext(
            name="missing-batch", sources={"device_codes": source.snapshot}
        ) as batch:
            with pytest.raises(ValidationError) as exc_info:
                schema.load({"device_code": "D-404"}, batch_context=batch)

            message = exc_info.value.messages["device_code"][0]
            assert "D-404" in message
            assert "device_codes" in message
            assert source.fetch_count == 1

            diagnostic = batch.diagnostics[-1]
            assert diagnostic.stage == "lookup"
            assert diagnostic.key == "devices.D-404"
            assert diagnostic.available_keys == ()

    def test_context_manager_works_without_explicit_load_parameter(self):
        class HookSchema(Schema):
            code = fields.String()

            @pre_load
            def resolve_code(self, data, **kwargs):
                batch = BatchContext.require_current()
                data["code"] = batch.resolve(
                    "catalog",
                    "code",
                    lambda: {"code": "SNAPSHOT-CODE"},
                )
                return data

        assert BatchContext.current() is None
        with BatchContext(name="context-manager-batch") as batch:
            assert BatchContext.current() is batch
            assert HookSchema().load({"code": "RAW"}) == {"code": "SNAPSHOT-CODE"}
        assert BatchContext.current() is None

    def test_dump_can_use_explicit_batch_context(self):
        class DumpSchema(Schema):
            value = fields.Function(
                lambda _obj: BatchContext.require_current().resolve(
                    "catalog",
                    "value",
                    lambda: {"value": "dump-value"},
                )
            )

        with BatchContext() as batch:
            assert DumpSchema().dump({}, batch_context=batch) == {"value": "dump-value"}

    def test_invalid_context_type_is_rejected(self):
        with pytest.raises(TypeError, match="BatchContext"):
            Schema().load({}, batch_context=object())

    def test_unresolved_snapshot_is_collected_as_field_validation_error(self):
        class UncaughtSnapshotSchema(Schema):
            device_code = fields.String()

            @validates("device_code")
            def check_device_code(self, value, **kwargs):
                BatchContext.require_current().resolve(
                    "device_codes", f"devices.{value}"
                )

        source = DeviceDictionarySource(V1_DEVICES, version="v1")
        schema = UncaughtSnapshotSchema()

        with BatchContext(
            name="uncaught-missing",
            sources={"device_codes": source.snapshot},
        ) as batch:
            errors = schema.validate({"device_code": "D-404"}, batch_context=batch)

        assert errors == {
            "device_code": [
                "Batch 'uncaught-missing' could not resolve key 'devices.D-404' from "
                "snapshot 'device_codes'; available keys (2): D-001, D-002."
            ]
        }
        assert isinstance(batch.diagnostics[-1], SnapshotDiagnostic)
