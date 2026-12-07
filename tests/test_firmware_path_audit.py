from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
MODULE_PATH = ROOT / "firmware_path_audit.py"

spec = importlib.util.spec_from_file_location("firmware_path_audit", MODULE_PATH)
assert spec is not None
assert spec.loader is not None
audit = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = audit
spec.loader.exec_module(audit)


@pytest.fixture(scope="module")
def report() -> dict:
    report = audit.build_report()
    audit.verify_report(report)
    return report


def operation(report: dict, operation_id: str) -> dict:
    return next(
        operation
        for operation in report["operations"]
        if operation["operation_id"] == operation_id
    )


def test_canonical_path_map_keeps_inbound_internal_and_export_names(
    report: dict,
) -> None:
    by_station = {item["station_id"]: item for item in report["canonical_path_map"]}
    st01 = by_station["ST-01"]

    assert st01["legacy_inbound_label"] == "pad.speed"
    assert st01["inbound_data_key"] == "station_01_firmware_speed"
    assert st01["ingest_declared_field"] == "firmware_speed"
    assert st01["ingest_immediate_attribute"] == "firmware_speed"
    assert st01["post_load_target_path"] == "pad.speed"
    assert st01["export_read_path"] == "pad.speed"
    assert st01["export_data_key"] == "station_01_firmware_speed"
    assert st01["export_external_path"] == "pad.station_01_firmware_speed"

    st02 = by_station["ST-02"]
    assert st02["inbound_data_key"] == "station_02_firmware_speed"
    assert st02["export_external_path"] == "pad.station_02_firmware_speed"


def test_failed_list_item_locates_wrong_alias_and_missing_data_key(
    report: dict,
) -> None:
    locator = report["failure_locator"]
    assert locator["list_index"] == 1
    assert locator["raw_item_path"] == "failure_batch[1]"

    messages = locator["messages"]
    assert messages["pad.speed"] == ["Unknown field."]
    assert messages["station_01_firmware_speed"] == ["Missing data for required field."]
    assert locator["inbound_labels_on_failed_item"] == [
        "pad.speed",
        "station_01_firmware_speed",
    ]
    assert locator["ingest_field_attribute"] == "firmware_speed"
    assert locator["post_load_target_path"] == "pad.speed"
    assert locator["export_read_path"] == "pad.speed"

    partial_failed_item = locator["partial_deserialized_failed_item"]
    assert partial_failed_item["station_code"] == "ST-01"
    assert partial_failed_item["firmware_revision"] == "legacy-firmware-revision"
    assert "firmware_speed" not in partial_failed_item
    assert locator["post_load_boundary_record_count"] == 0

    failed_operation = operation(report, "load-st01-wrong-alias-and-missing-field")
    assert failed_operation["status"] == "validation_error"
    assert failed_operation["post_load_invoked"] is False


def test_successful_many_dump_uses_nested_only_data_key(report: dict) -> None:
    st01_dump = operation(report, "dump-st01-success")
    assert st01_dump["status"] == "success"
    assert st01_dump["result"] == [
        {
            "stationCode": "ST-01",
            "stationName": "北门站",
            "pad": {"station_01_firmware_speed": 128.5},
        },
        {
            "stationCode": "ST-01",
            "stationName": "北门站",
            "pad": {"station_01_firmware_speed": 132.25},
        },
    ]

    st02_dump = operation(report, "dump-st02-success")
    assert st02_dump["result"] == [
        {
            "stationCode": "ST-02",
            "stationName": "南门站",
            "pad": {"station_02_firmware_speed": 241.75},
        }
    ]


def test_post_load_boundary_records_original_image_not_rewritten_path(
    report: dict,
) -> None:
    load_operation = operation(report, "load-st01-success")
    records = load_operation["boundary_records"]
    assert len(records) == 2

    first = records[0]
    raw_input = first["raw_original_input"]
    assert raw_input["station_01_firmware_speed"] == 128.5
    assert "pad.speed" not in raw_input

    before_rewrite = first["after_field_deserialization"]
    assert before_rewrite["firmware_speed"] == 128.5
    assert "pad" not in before_rewrite

    rewritten = first["rewritten_output"]
    assert rewritten["pad"]["speed"] == 128.5
    assert first["rewrite_edges"][0]["from_path"] == "firmware_speed"
    assert first["rewrite_edges"][0]["to_path"] == "pad.speed"
    assert first["rewrite_edges"][0]["not_initial_input"] is True


def test_export_rows_record_selected_and_excluded_paths(report: dict) -> None:
    rows = report["path_rows"]

    speed = next(
        row
        for row in rows
        if row["station_id"] == "ST-01" and row["declared_field"] == "speed"
    )
    assert speed["export_status"] == "included"
    assert speed["read_path"] == "pad.speed"
    assert speed["export_external_path"] == "pad.station_01_firmware_speed"
    assert speed["observed_in_actual_dump"] is True

    revision = next(
        row
        for row in rows
        if row["station_id"] == "ST-01" and row["declared_field"] == "revision"
    )
    assert revision["export_status"] == "excluded_by_nested_only"
    assert revision["observed_in_actual_dump"] is False

    checksum = next(
        row
        for row in rows
        if row["station_id"] == "ST-01" and row["declared_field"] == "checksum"
    )
    assert checksum["export_status"] == "excluded_by_nested_only"
    assert checksum["observed_in_actual_dump"] is False

    receipt = next(row for row in rows if row["declared_field"] == "ingest_receipt")
    assert receipt["export_status"] == "excluded_load_only"
    assert receipt["observed_in_actual_dump"] is False


def test_dump_failure_is_captured_as_real_exception(report: dict) -> None:
    probe = operation(report, "dump-st01-invalid-internal-value-probe")
    assert probe["status"] == "error"
    assert probe["error_type"] == "ValueError"
    assert "not-a-number" in probe["error_message"]


def test_write_reports_round_trips(tmp_path: Path, report: dict) -> None:
    json_path, markdown_path = audit.write_reports(report, tmp_path)
    written_report = json.loads(json_path.read_text(encoding="utf-8"))
    markdown = markdown_path.read_text(encoding="utf-8")

    assert written_report["failure_locator"]["list_index"] == 1
    assert "列表内故障项定位" in markdown
    assert "pad.station_01_firmware_speed" in markdown
    assert "excluded_by_nested_only" not in markdown


def test_main_cli_writes_report_files(tmp_path: Path) -> None:
    exit_code = audit.main(["--output-dir", str(tmp_path)])
    assert exit_code == 0
    assert (tmp_path / "firmware-path-report.json").is_file()
    assert (tmp_path / "firmware-path-report.md").is_file()
