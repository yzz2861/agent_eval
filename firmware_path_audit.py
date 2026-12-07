#!/usr/bin/env python3
# ruff: noqa: RUF001, S101, T201, PT018, PERF401, FLY002
"""Generate an actual load/dump path mapping report for station firmware aliases."""

from __future__ import annotations

import argparse
import copy
import json
import sys
import time
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

import tomllib

SCRIPT_DIR = Path(__file__).resolve().parent
SRC_DIR = SCRIPT_DIR / "src"
if SRC_DIR.is_dir() and str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import marshmallow  # noqa: E402
from marshmallow import Schema, fields, post_load  # noqa: E402
from marshmallow.exceptions import ValidationError  # noqa: E402

BT = chr(96)
FENCE = BT * 3
MISSING = object()


def inline_code(value: Any) -> str:
    return BT + str(value) + BT


def code_block(info: str, value: Any) -> str:
    if not isinstance(value, str):
        value = json.dumps(value, ensure_ascii=False, indent=2)
    return FENCE + info + "\n" + value + "\n" + FENCE


def jsonable(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(key): jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [jsonable(item) for item in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return repr(value)


@dataclass(frozen=True)
class StationProfile:
    station_id: str
    station_name: str
    speed_key: str
    revision_key: str
    checksum_key: str
    legacy_speed_label: str = "pad.speed"


STATION_PROFILES: tuple[StationProfile, ...] = (
    StationProfile(
        "ST-01",
        "北门站",
        "station_01_firmware_speed",
        "station_01_firmware_revision",
        "station_01_firmware_checksum",
    ),
    StationProfile(
        "ST-02",
        "南门站",
        "station_02_firmware_speed",
        "station_02_firmware_revision",
        "station_02_firmware_checksum",
    ),
)


def make_success_batch(profile: StationProfile) -> list[dict[str, Any]]:
    speeds = (128.5, 132.25) if profile.station_id == "ST-01" else (241.75,)
    return [
        {
            "stationCode": profile.station_id,
            "stationName": profile.station_name,
            profile.speed_key: speed,
            profile.revision_key: f"{profile.station_id.lower()}-firmware-1.2.{index}",
            profile.checksum_key: f"sha256:{profile.station_id.lower()}:{index}",
        }
        for index, speed in enumerate(speeds, start=1)
    ]


def make_failure_batch(profile: StationProfile) -> list[dict[str, Any]]:
    valid_item = make_success_batch(profile)[0]
    failed_item = {
        "stationCode": profile.station_id,
        "stationName": f"{profile.station_name}-别名与缺字段故障项",
        profile.legacy_speed_label: 999.0,
        profile.revision_key: "legacy-firmware-revision",
    }
    return [valid_item, failed_item]


def build_ingest_schema(profile: StationProfile) -> type[Schema]:
    class StationFirmwareIngestSchema(Schema):
        station_code = fields.Str(data_key="stationCode", required=True)
        station_name = fields.Str(data_key="stationName", required=True)
        firmware_speed = fields.Float(
            data_key=profile.speed_key, required=True, attribute="firmware_speed"
        )
        firmware_revision = fields.Str(
            data_key=profile.revision_key,
            attribute="firmware_revision",
            load_default=None,
        )
        firmware_checksum = fields.Str(
            data_key=profile.checksum_key,
            attribute="firmware_checksum",
            load_default=None,
        )

        @post_load(pass_original=True)
        def reshape_firmware_boundary(
            self, data: dict[str, Any], original_data: dict[str, Any], **_kwargs: Any
        ) -> dict[str, Any]:
            after_field_writes = copy.deepcopy(data)
            raw_input = copy.deepcopy(original_data)

            speed = data.pop("firmware_speed")
            revision = data.pop("firmware_revision", None)
            checksum = data.pop("firmware_checksum", None)
            station_code = data.pop("station_code")
            station_name = data.pop("station_name")

            rewritten: dict[str, Any] = {
                "station_code": station_code,
                "station_name": station_name,
                "pad": {"speed": speed},
            }
            if revision is not None:
                rewritten["pad"]["revision"] = revision
            if checksum is not None:
                rewritten["pad"]["checksum"] = checksum

            self.boundary_records.append(
                {
                    "boundary": "post_load",
                    "raw_original_input": raw_input,
                    "after_field_deserialization": after_field_writes,
                    "rewritten_output": copy.deepcopy(rewritten),
                    "rewrite_edges": [
                        {
                            "from_path": "firmware_speed",
                            "to_path": "pad.speed",
                            "initial_input_path": profile.speed_key,
                            "not_initial_input": True,
                        },
                        {
                            "from_path": "firmware_revision",
                            "to_path": "pad.revision",
                            "initial_input_path": profile.revision_key,
                            "not_initial_input": True,
                        },
                        {
                            "from_path": "firmware_checksum",
                            "to_path": "pad.checksum",
                            "initial_input_path": profile.checksum_key,
                            "not_initial_input": True,
                        },
                    ],
                }
            )
            return rewritten

        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, **kwargs)
            self.station_profile = profile
            self.boundary_records: list[dict[str, Any]] = []

    name = f"StationIngestSchema_{station_slug(profile)}"
    StationFirmwareIngestSchema.__name__ = name
    StationFirmwareIngestSchema.__qualname__ = name
    return StationFirmwareIngestSchema


def build_export_schema(profile: StationProfile) -> type[Schema]:
    class FirmwarePadExportSchema(Schema):
        speed = fields.Float(data_key=profile.speed_key)
        revision = fields.Str(data_key=profile.revision_key)
        checksum = fields.Str(data_key=profile.checksum_key)

    class StationFirmwareExportSchema(Schema):
        station_code = fields.Str(data_key="stationCode")
        station_name = fields.Str(data_key="stationName")
        pad = fields.Nested(FirmwarePadExportSchema, only=("speed",), data_key="pad")
        ingest_receipt = fields.Str(data_key="ingestReceipt", load_only=True)

    name = f"StationExportSchema_{station_slug(profile)}"
    StationFirmwareExportSchema.__name__ = name
    StationFirmwareExportSchema.__qualname__ = name
    return StationFirmwareExportSchema


def execute_operation(
    *,
    operation_id: str,
    title: str,
    call_text: str,
    runner: Any,
    payload: Any = None,
    schema: Schema | None = None,
) -> dict[str, Any]:
    started = time.perf_counter()
    record: dict[str, Any] = {
        "operation_id": operation_id,
        "title": title,
        "call": call_text,
        "input": jsonable(payload),
        "status": "success",
    }
    try:
        result = runner()
    except ValidationError as error:
        record.update(
            {
                "status": "validation_error",
                "error_type": type(error).__name__,
                "error_message": str(error),
                "messages": jsonable(error.messages),
                "exception_data": jsonable(error.data),
                "valid_data_before_post_load": jsonable(error.valid_data),
            }
        )
    except Exception as error:  # noqa: BLE001 - report the real dump boundary failure
        record.update(
            {
                "status": "error",
                "error_type": type(error).__name__,
                "error_message": str(error),
            }
        )
    else:
        record["result"] = jsonable(result)
    finally:
        record["duration_ms"] = round((time.perf_counter() - started) * 1000, 3)

    if schema is not None and hasattr(schema, "boundary_records"):
        records = schema.boundary_records
        record["boundary_records"] = jsonable(records)
        record["post_load_invoked"] = bool(records)
    return record


def effective_data_key(field: fields.Field, declared_name: str) -> str:
    return field.data_key if field.data_key is not None else declared_name


def effective_attribute(field: fields.Field, declared_name: str) -> str:
    return field.attribute or declared_name


def station_slug(profile: StationProfile) -> str:
    return profile.station_id.replace("-", "").lower()


def lookup_dotted_in_collection(results: Any, dotted_path: str) -> tuple[bool, Any]:
    if not isinstance(results, list):
        return False, None
    for item in results:
        current: Any = item
        for part in dotted_path.split("."):
            if isinstance(current, dict) and part in current:
                current = current[part]
            else:
                current = MISSING
                break
        if current is not MISSING:
            return True, jsonable(current)
    return False, None


def build_canonical_map(profile: StationProfile) -> dict[str, Any]:
    return {
        "station_id": profile.station_id,
        "station_name": profile.station_name,
        "legacy_internal_path": "pad.speed",
        "legacy_inbound_label": profile.legacy_speed_label,
        "inbound_data_key": profile.speed_key,
        "ingest_declared_field": "firmware_speed",
        "ingest_immediate_attribute": "firmware_speed",
        "post_load_target_path": "pad.speed",
        "export_parent_data_key": "pad",
        "export_nested_only": ["speed"],
        "export_read_path": "pad.speed",
        "export_data_key": profile.speed_key,
        "export_external_path": f"pad.{profile.speed_key}",
        "failure_wrong_alias": profile.legacy_speed_label,
        "failure_missing_data_key": profile.speed_key,
    }


def build_ingest_path_rows(
    profile: StationProfile, schema: Schema, scenario: str
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for declared_name, field in schema.fields.items():
        data_key = effective_data_key(field, declared_name)
        attribute_path = effective_attribute(field, declared_name)
        row: dict[str, Any] = {
            "station_id": profile.station_id,
            "scenario": scenario,
            "stage": "inbound_load",
            "schema": type(schema).__name__,
            "declared_field": declared_name,
            "field_type": type(field).__name__,
            "data_key": data_key,
            "data_key_origin": "显式 data_key"
            if field.data_key is not None
            else "未设置 data_key，回退声明字段名",
            "configured_attribute": field.attribute,
            "immediate_write_path": attribute_path,
            "inbound_external_path": data_key,
            "load_enabled": declared_name in schema.load_fields,
            "dump_enabled": declared_name in schema.dump_fields,
            "required": bool(field.required),
        }
        if declared_name == "firmware_speed":
            row["post_load_rewrite"] = {
                "from_path": attribute_path,
                "to_path": "pad.speed",
                "boundary_original_label": profile.speed_key,
                "rewritten_path_is_not_initial_input": True,
            }
            row["canonical_internal_path"] = "pad.speed"
            row["export_external_path"] = f"pad.{profile.speed_key}"
        elif declared_name == "firmware_revision":
            row["post_load_rewrite"] = {
                "from_path": attribute_path,
                "to_path": "pad.revision",
                "boundary_original_label": profile.revision_key,
                "rewritten_path_is_not_initial_input": True,
            }
        elif declared_name == "firmware_checksum":
            row["post_load_rewrite"] = {
                "from_path": attribute_path,
                "to_path": "pad.checksum",
                "boundary_original_label": profile.checksum_key,
                "rewritten_path_is_not_initial_input": True,
            }
        rows.append(row)
    return rows


def build_export_path_rows(
    profile: StationProfile, schema: Schema, operation: dict[str, Any], scenario: str
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    results = operation.get("result")
    for parent_name, parent_field in schema.fields.items():
        parent_data_key = effective_data_key(parent_field, parent_name)
        parent_attribute = effective_attribute(parent_field, parent_name)
        if isinstance(parent_field, fields.Nested):
            child_schema = parent_field.schema
            parent_present, parent_value = lookup_dotted_in_collection(
                results, parent_data_key
            )
            rows.append(
                {
                    "station_id": profile.station_id,
                    "scenario": scenario,
                    "stage": "export_nested_parent",
                    "schema": type(schema).__name__,
                    "declared_field": parent_name,
                    "field_type": type(parent_field).__name__,
                    "data_key": parent_data_key,
                    "read_path": parent_attribute,
                    "export_external_path": parent_data_key,
                    "export_status": "included_container",
                    "exclusion_reason": f"Nested 容器保留；子字段过滤条件 only={list(parent_field.only)!r}",
                    "observed_in_actual_dump": parent_present,
                    "observed_value": parent_value,
                }
            )
            for child_name, child_field in child_schema.declared_fields.items():
                selected = child_name in child_schema.fields
                dump_enabled = child_name in child_schema.dump_fields
                child_data_key = effective_data_key(child_field, child_name)
                child_attribute = effective_attribute(child_field, child_name)
                external_path = f"{parent_data_key}.{child_data_key}"
                read_path = f"{parent_attribute}.{child_attribute}"
                observed_present, observed_value = lookup_dotted_in_collection(
                    results, external_path
                )
                if (
                    not selected
                    and parent_field.only is not None
                    and child_name not in parent_field.only
                ):
                    export_status = "excluded_by_nested_only"
                    reason = (
                        f"Nested(only={list(parent_field.only)!r}) 仅选择 {list(parent_field.only)!r}；"
                        f"声明子字段 {child_name!r} 被过滤。"
                    )
                elif not selected:
                    export_status = "excluded_by_schema_selection"
                    reason = "子字段未被嵌套 schema 的 only/exclude 选项选中。"
                elif not dump_enabled or child_field.load_only:
                    export_status = "excluded_load_only"
                    reason = "字段标记为 load_only，不在嵌套 dump_fields 中。"
                else:
                    export_status = "included"
                    reason = (
                        f"由 Nested(only={list(parent_field.only)!r}) 选中。"
                        if parent_field.only
                        else "嵌套 schema 选中该字段。"
                    )
                rows.append(
                    {
                        "station_id": profile.station_id,
                        "scenario": scenario,
                        "stage": "export_nested_child",
                        "schema": type(child_schema).__name__,
                        "declared_field": child_name,
                        "field_type": type(child_field).__name__,
                        "data_key": child_data_key,
                        "configured_attribute": child_field.attribute,
                        "read_path": read_path,
                        "export_external_path": external_path,
                        "export_status": export_status,
                        "exclusion_reason": reason,
                        "observed_in_actual_dump": observed_present,
                        "observed_value": observed_value,
                    }
                )
            continue

        data_key = effective_data_key(parent_field, parent_name)
        attribute_path = effective_attribute(parent_field, parent_name)
        observed_present, observed_value = lookup_dotted_in_collection(
            results, data_key
        )
        dump_enabled = parent_name in schema.dump_fields
        if not dump_enabled or parent_field.load_only:
            export_status = "excluded_load_only"
            reason = "load_only=True，Schema._serialize 不会遍历该字段。"
        else:
            export_status = "included"
            reason = "顶层导出字段位于 dump_fields。"
        rows.append(
            {
                "station_id": profile.station_id,
                "scenario": scenario,
                "stage": "export_field",
                "schema": type(schema).__name__,
                "declared_field": parent_name,
                "field_type": type(parent_field).__name__,
                "data_key": data_key,
                "configured_attribute": parent_field.attribute,
                "read_path": attribute_path,
                "export_external_path": data_key,
                "export_status": export_status,
                "exclusion_reason": reason,
                "observed_in_actual_dump": observed_present,
                "observed_value": observed_value,
            }
        )
    return rows


def extract_failure_locator(
    operation: dict[str, Any], profile: StationProfile
) -> dict[str, Any]:
    messages = operation.get("messages") or {}
    item_messages = messages.get("1") or {}
    valid_data = operation.get("valid_data_before_post_load") or []
    failed_partial = (
        valid_data[1] if isinstance(valid_data, list) and len(valid_data) > 1 else None
    )
    return {
        "list_index": 1,
        "index_basis": "many=True 的 ErrorStore 使用从零开始的列表下标。",
        "raw_item_path": "failure_batch[1]",
        "wrong_alias_key": profile.legacy_speed_label,
        "wrong_alias_error_path": "messages['1']['pad.speed']",
        "expected_data_key": profile.speed_key,
        "missing_field_error_path": f"messages['1']['{profile.speed_key}']",
        "inbound_labels_on_failed_item": sorted(item_messages),
        "configured_internal_path": "pad.speed",
        "ingest_declared_field": "firmware_speed",
        "ingest_field_attribute": "firmware_speed",
        "immediate_write_path": "firmware_speed",
        "post_load_target_path": "pad.speed",
        "export_read_path": "pad.speed",
        "path_write_status": "故障项不会进入 post_load；该项没有写入 pad.speed。",
        "partial_deserialized_failed_item": failed_partial,
        "export_name_contract": profile.speed_key,
        "export_path_contract": f"pad.{profile.speed_key}",
        "post_load_boundary_record_count": len(operation.get("boundary_records") or []),
        "post_load_note": "存在校验错误时 POST_LOAD 钩子不会执行；valid_data 是 post_load 前的部分结果。",
        "messages": item_messages,
    }


def runtime_info() -> dict[str, str]:
    version = "unknown"
    pyproject = SCRIPT_DIR / "pyproject.toml"
    if pyproject.exists():
        version = str(
            tomllib.loads(pyproject.read_text(encoding="utf-8"))["project"]["version"]
        )
    return {
        "python": sys.version.split()[0],
        "marshmallow_version": version,
        "marshmallow_file": str(Path(marshmallow.__file__).resolve()),
        "generated_at": datetime.now().astimezone().isoformat(timespec="seconds"),
    }


def build_report() -> dict[str, Any]:
    operations: list[dict[str, Any]] = []
    path_rows: list[dict[str, Any]] = []
    canonical_maps: list[dict[str, Any]] = []

    for profile in STATION_PROFILES:
        slug = station_slug(profile)
        batch = make_success_batch(profile)
        ingest_schema = build_ingest_schema(profile)()
        load_operation = execute_operation(
            operation_id=f"load-{slug}-success",
            title=f"{profile.station_id} 入站成功：load(many=True)",
            call_text=f"{type(ingest_schema).__name__}().load(success_batch, many=True)",
            runner=lambda schema=ingest_schema, data=batch: schema.load(
                data, many=True
            ),
            payload=batch,
            schema=ingest_schema,
        )
        operations.append(load_operation)
        path_rows.extend(
            build_ingest_path_rows(profile, ingest_schema, "success_batch")
        )
        canonical_maps.append(build_canonical_map(profile))
        if load_operation["status"] != "success":
            continue

        export_schema = build_export_schema(profile)()
        dump_operation = execute_operation(
            operation_id=f"dump-{slug}-success",
            title=f"{profile.station_id} 导出成功：dump(many=True，Nested only=speed)",
            call_text=f"{type(export_schema).__name__}().dump(loaded_batch, many=True)",
            runner=lambda schema=export_schema, data=load_operation["result"]: (
                schema.dump(data, many=True)
            ),
            payload=load_operation["result"],
            schema=export_schema,
        )
        operations.append(dump_operation)
        path_rows.extend(
            build_export_path_rows(
                profile, export_schema, dump_operation, "success_batch"
            )
        )

    failure_profile = STATION_PROFILES[0]
    failure_batch = make_failure_batch(failure_profile)
    failure_schema = build_ingest_schema(failure_profile)()
    failure_operation = execute_operation(
        operation_id="load-st01-wrong-alias-and-missing-field",
        title="ST-01 列表故障项：旧别名误用且站级 data_key 缺失",
        call_text="StationIngestSchema_st01().load(failure_batch, many=True)",
        runner=lambda schema=failure_schema, data=failure_batch: schema.load(
            data, many=True
        ),
        payload=failure_batch,
        schema=failure_schema,
    )
    operations.append(failure_operation)
    failure_locator = extract_failure_locator(failure_operation, failure_profile)

    probe_schema = build_export_schema(failure_profile)()
    dump_probe_objects = [
        {
            "station_code": "ST-01",
            "station_name": "导出坏值边界探针",
            "pad": {"speed": "not-a-number", "revision": "legacy", "checksum": "x"},
        }
    ]
    dump_probe_operation = execute_operation(
        operation_id="dump-st01-invalid-internal-value-probe",
        title="ST-01 导出失败探针：内部 speed 为不可转换字符串",
        call_text="StationExportSchema_st01().dump(probe_objects, many=True)",
        runner=lambda schema=probe_schema, data=dump_probe_objects: schema.dump(
            data, many=True
        ),
        payload=dump_probe_objects,
        schema=probe_schema,
    )
    operations.append(dump_probe_operation)

    return {
        "report_title": "设备固件站级外部名字 load/dump 路径对照",
        "runtime": runtime_info(),
        "scenario": {
            "migration": "设备固件速度字段从旧点路径 pad.speed 迁移为每个站一套外部 data_key。",
            "inbound_entry": "StationIngestSchema_<station>().load(batch, many=True)",
            "export_entry": "StationExportSchema_<station>().dump(loaded_batch, many=True)",
            "nested_filter": "fields.Nested(FirmwarePadExportSchema, only=('speed',), data_key='pad')",
            "boundary_rule": "post_load 记录 raw original_data 与字段写入后的结构；改写后的 pad.speed 是 hook 结果，不能冒充初始输入。",
        },
        "station_profiles": [asdict(profile) for profile in STATION_PROFILES],
        "canonical_path_map": canonical_maps,
        "path_rows": path_rows,
        "operations": operations,
        "failure_locator": failure_locator,
        "summary_findings": [
            "成功入站按站级 data_key 查找；字段先写入扁平属性 firmware_speed，post_load 边界原像证明原始输入使用站级外部名字，而不是 pad.speed。",
            f"故障批次下标 {failure_locator['list_index']} 的同一项同时出现旧别名 {failure_profile.legacy_speed_label!r} 和缺失字段 {failure_profile.speed_key!r}，可分别按入站标签定位。",
            "成功导出使用 many=True；外层保留 pad 对象，Nested(only=('speed',)) 只输出站级 speed data_key，revision/checksum 被 only 裁剪，ingest_receipt 因 load_only 不导出。",
            "校验失败时 post_load 不执行；ValidationError.valid_data 是错误前的部分结果，不能当作 load 成功返回。",
            "dump 不做字段校验；坏字符串探针在 Float 序列化转换时抛出真实 ValueError，报告按实际异常记录。",
        ],
    }


def verify_report(report: dict[str, Any]) -> None:
    operations = {
        operation["operation_id"]: operation for operation in report["operations"]
    }
    for operation_id in (
        "load-st01-success",
        "dump-st01-success",
        "load-st02-success",
        "dump-st02-success",
    ):
        assert operations[operation_id]["status"] == "success", operation_id

    failure = operations["load-st01-wrong-alias-and-missing-field"]
    assert failure["status"] == "validation_error"
    messages = failure["messages"]["1"]
    assert "pad.speed" in messages
    assert "station_01_firmware_speed" in messages
    assert failure["post_load_invoked"] is False

    st01_dump = operations["dump-st01-success"]["result"]
    assert st01_dump[0]["pad"] == {"station_01_firmware_speed": 128.5}
    assert st01_dump[1]["pad"] == {"station_01_firmware_speed": 132.25}
    assert operations["dump-st02-success"]["result"][0]["pad"] == {
        "station_02_firmware_speed": 241.75
    }

    records = operations["load-st01-success"]["boundary_records"]
    assert len(records) == 2
    assert "pad.speed" not in records[0]["raw_original_input"]
    assert records[0]["after_field_deserialization"]["firmware_speed"] == 128.5
    assert records[0]["rewritten_output"]["pad"]["speed"] == 128.5

    probe = operations["dump-st01-invalid-internal-value-probe"]
    assert probe["status"] == "error" and probe["error_type"] == "ValueError"

    excluded = {
        (row["station_id"], row["declared_field"]): row
        for row in report["path_rows"]
        if row.get("export_status", "").startswith("excluded")
    }
    assert excluded[("ST-01", "revision")]["export_status"] == "excluded_by_nested_only"
    assert excluded[("ST-01", "checksum")]["export_status"] == "excluded_by_nested_only"
    assert (
        excluded[("ST-01", "ingest_receipt")]["export_status"] == "excluded_load_only"
    )


def markdown_cell(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (dict, list)):
        value = json.dumps(value, ensure_ascii=False)
    return str(value).replace("\\", "\\\\").replace("|", "\\|").replace("\n", "<br>")


def markdown_table(headers: list[str], rows: list[list[Any]]) -> str:
    lines = [
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join(["---"] * len(headers)) + " |",
    ]
    for row in rows:
        lines.append("| " + " | ".join(markdown_cell(cell) for cell in row) + " |")
    return "\n".join(lines)


def render_markdown(report: dict[str, Any]) -> str:
    runtime = report["runtime"]
    locator = report["failure_locator"]
    export_status_labels = {
        "included_container": "保留 Nested 容器",
        "included": "参与导出",
        "excluded_by_nested_only": "被 Nested(only) 排除",
        "excluded_by_schema_selection": "被 schema 选择排除",
        "excluded_load_only": "因 load_only 排除",
    }
    lines: list[str] = [
        "# 设备固件站级外部名字：load/dump 路径对照报告",
        "",
        f"生成时间：{runtime['generated_at']}",
        f"运行环境：Python {runtime['python']}，Marshmallow {runtime['marshmallow_version']}",
        f"源码位置：{inline_code(runtime['marshmallow_file'])}",
        "复现命令："
        + inline_code("PYTHONPATH=src ./.venv/bin/python firmware_path_audit.py"),
        "",
        "## 1. 实际结论",
        "",
    ]
    lines.extend(f"- {finding}" for finding in report["summary_findings"])
    lines.extend(
        [
            "",
            "## 2. 核心路径对照",
            "",
            markdown_table(
                [
                    "站点",
                    "入站 data_key",
                    "字段即时写入",
                    "post_load 后路径",
                    "导出读取",
                    "导出名称路径",
                    "故障标签",
                ],
                [
                    [
                        item["station_id"],
                        inline_code(item["inbound_data_key"]),
                        inline_code(item["ingest_immediate_attribute"]),
                        inline_code(item["post_load_target_path"]),
                        inline_code(item["export_read_path"]),
                        inline_code(item["export_external_path"]),
                        f"旧别名 {inline_code(item['failure_wrong_alias'])}；缺 {inline_code(item['failure_missing_data_key'])}",
                    ]
                    for item in report["canonical_path_map"]
                ],
            ),
            "",
            "边界方向：",
            "",
            code_block(
                "text",
                "\n".join(
                    [
                        "原始 list item",
                        "  -> schema.load(many=True)",
                        "       按 data_key 查站级外部标签",
                        "       按 attribute 写即时路径",
                        "       成功后 post_load 记录原像并改写为 pad.speed",
                        "内部 pad.speed",
                        "  -> StationExportSchema.dump(many=True)",
                        "       Nested(only=('speed',))",
                        "       输出 pad.<站级 data_key>",
                    ]
                ),
            ),
            "",
            "## 3. 实际调用状态",
            "",
            markdown_table(
                ["操作", "调用", "状态", "耗时ms", "结果/错误要点"],
                [
                    [
                        operation["title"],
                        inline_code(operation["call"]),
                        {
                            "success": "成功",
                            "validation_error": "ValidationError",
                            "error": "运行异常",
                        }.get(operation["status"], operation["status"]),
                        operation["duration_ms"],
                        (
                            f"返回 {len(operation.get('result', []))} 项"
                            if operation["status"] == "success"
                            and isinstance(operation.get("result"), list)
                            else operation.get("error_message", "")
                        ),
                    ]
                    for operation in report["operations"]
                ],
            ),
            "",
            "## 4. 列表内故障项定位",
            "",
            markdown_table(
                ["定位维度", "报告值"],
                [
                    ["列表下标", locator["list_index"]],
                    ["原始项路径", inline_code(locator["raw_item_path"])],
                    ["实际误用旧入站标签", inline_code(locator["wrong_alias_key"])],
                    [
                        "期望但缺失的 data_key",
                        inline_code(locator["expected_data_key"]),
                    ],
                    ["旧别名错误路径", inline_code(locator["wrong_alias_error_path"])],
                    [
                        "缺字段错误路径",
                        inline_code(locator["missing_field_error_path"]),
                    ],
                    [
                        "内部属性路径",
                        inline_code(locator["configured_internal_path"])
                        + "（故障项未写入）",
                    ],
                    [
                        "入站字段即时写入属性",
                        inline_code(locator["immediate_write_path"])
                        + "（故障项缺字段，未写入）",
                    ],
                    [
                        "post_load 后/导出读取路径",
                        inline_code(locator["post_load_target_path"])
                        + "（故障项不进入 post_load）",
                    ],
                    ["导出名称契约", inline_code(locator["export_name_contract"])],
                    ["导出路径契约", inline_code(locator["export_path_contract"])],
                    [
                        "post_load 边界记录数",
                        locator["post_load_boundary_record_count"],
                    ],
                ],
            ),
            "",
            "真实 ValidationError.messages：",
            "",
            code_block("json", locator["messages"]),
            "ValidationError.valid_data 中故障下标 1 的部分写入：",
            "",
            code_block("json", locator["partial_deserialized_failed_item"]),
            "",
            locator["post_load_note"],
            "",
            "## 5. 入站字段写入对照",
            "",
            markdown_table(
                [
                    "站点",
                    "Schema",
                    "声明字段",
                    "类型",
                    "data_key",
                    "attribute",
                    "即时写入路径",
                    "post_load 目标",
                ],
                [
                    [
                        row["station_id"],
                        row["schema"],
                        row["declared_field"],
                        row["field_type"],
                        inline_code(row["data_key"]),
                        inline_code(
                            row["configured_attribute"] or row["declared_field"]
                        ),
                        inline_code(row["immediate_write_path"]),
                        inline_code(row["post_load_rewrite"]["to_path"])
                        if row.get("post_load_rewrite")
                        else "",
                    ]
                    for row in report["path_rows"]
                    if row["stage"] == "inbound_load"
                ],
            ),
            "",
            "## 6. 导出路径与排除原因",
            "",
            markdown_table(
                [
                    "站点",
                    "层级/字段",
                    "类型",
                    "data_key",
                    "读取路径",
                    "导出路径",
                    "状态",
                    "实际观察",
                    "原因",
                ],
                [
                    [
                        row["station_id"],
                        row["stage"] + "<br>" + row["declared_field"],
                        row["field_type"],
                        inline_code(row["data_key"]),
                        inline_code(row.get("read_path", "")),
                        inline_code(row["export_external_path"]),
                        export_status_labels.get(
                            row["export_status"], row["export_status"]
                        ),
                        "出现"
                        if row.get("observed_in_actual_dump")
                        else "未出现"
                        if row.get("observed_in_actual_dump") is False
                        else "无结果",
                        row["exclusion_reason"],
                    ]
                    for row in report["path_rows"]
                    if row["stage"].startswith("export")
                ],
            ),
            "",
            "## 7. 成功导出快照",
            "",
        ]
    )
    status_labels = {
        "success": "成功",
        "validation_error": "ValidationError",
        "error": "运行异常",
    }
    for operation in report["operations"]:
        if (
            operation["operation_id"].startswith("dump-")
            and operation["status"] == "success"
        ):
            lines.extend(
                [
                    f"### {operation['title']}",
                    "",
                    code_block("json", operation.get("result")),
                    "",
                ]
            )

    lines.extend(
        [
            "## 8. post_load 边界原像",
            "",
            "以下快照区分原始输入、字段写入后和 hook 改写后。",
            "",
        ]
    )
    for operation in report["operations"]:
        records = operation.get("boundary_records") or []
        if not records:
            continue
        lines.append(f"### {operation['title']}")
        lines.append("")
        for index, record in enumerate(records, start=1):
            lines.extend(
                [
                    f"边界项 #{index}：原始 original_data",
                    "",
                    code_block("json", record["raw_original_input"]),
                    "字段反序列化后、post_load 改写前：",
                    "",
                    code_block("json", record["after_field_deserialization"]),
                    "post_load 改写后：",
                    "",
                    code_block("json", record["rewritten_output"]),
                ]
            )

    probe = next(
        operation
        for operation in report["operations"]
        if operation["operation_id"] == "dump-st01-invalid-internal-value-probe"
    )
    lines.extend(
        [
            "## 9. Dump 失败边界",
            "",
            markdown_table(
                ["字段", "值"],
                [
                    ["操作", inline_code(probe["call"])],
                    ["状态", status_labels.get(probe["status"], probe["status"])],
                    ["异常类型", probe["error_type"]],
                    ["异常消息", probe["error_message"]],
                ],
            ),
            "",
            "完整机器可读结果见 reports/firmware-path-report.json。",
            "",
        ]
    )
    return "\n".join(lines)


def write_reports(report: dict[str, Any], output_dir: Path) -> tuple[Path, Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    json_path = output_dir / "firmware-path-report.json"
    markdown_path = output_dir / "firmware-path-report.md"
    json_path.write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    markdown_path.write_text(render_markdown(report) + "\n", encoding="utf-8")
    return json_path, markdown_path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=SCRIPT_DIR / "reports")
    args = parser.parse_args(argv)
    report = build_report()
    verify_report(report)
    json_path, markdown_path = write_reports(report, args.output_dir)
    print(f"Markdown report: {markdown_path}")
    print(f"JSON report:     {json_path}")
    print(
        "Failure locator: "
        f"index={report['failure_locator']['list_index']}, "
        f"wrong_alias={report['failure_locator']['wrong_alias_key']}, "
        f"missing={report['failure_locator']['expected_data_key']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
