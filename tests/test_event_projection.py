"""Tests for the event-layer customs-reconciliation projection.

These tests are plain functions without pytest fixtures, so they can also be
executed directly with python tests/test_event_projection.py in the
source-checkout layout.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import tracemalloc
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
EXAMPLE_DIR = REPO_ROOT / "examples" / "customs_reconcile"

SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import ijson.event_projection as ep  # noqa: E402

CONFIG_PATH = EXAMPLE_DIR / "reconcile_config.json"
DATA_PATH = EXAMPLE_DIR / "customs_reconcile.json"
EXPECTED_PATH = EXAMPLE_DIR / "expected_output.json"
ROOT_CLI = REPO_ROOT / "customs_reconcile.py"


def _example_config() -> ep.ProjectionConfig:
    return ep.load_config(CONFIG_PATH)


def _clean_env() -> dict[str, str]:
    return {key: value for key, value in os.environ.items() if key != "PYTHONPATH"}


def test_config_layout_projection_before_conditions() -> None:
    text = CONFIG_PATH.read_text(encoding="utf-8")
    assert text.index('"projection"') < text.index('"conditions"')
    config = _example_config()
    assert [item.output_name for item in config.projections] == [
        "ticket_no",
        "customs_code",
        "trade_name",
        "currency",
        "total_amount",
        "reconcile_status",
        "declared_at",
    ]
    assert [
        (condition.raw_path, condition.op, condition.value)
        for condition in config.conditions
    ] == [
        ("voided", "eq", False),
        ("status", "eq", "reconciled"),
        ("amount", "gte", 10000),
    ]
    assert config.source == "customs_reconcile.json"
    assert (
        ep.resolve_config_path(config, config.source)
        == EXAMPLE_DIR / "customs_reconcile.json"
    )


def test_example_sample_only_contains_applicable_records() -> None:
    config = _example_config()
    records = ep.collect_records(DATA_PATH, config)
    expected = json.loads(EXPECTED_PATH.read_text(encoding="utf-8"))
    assert records == expected
    assert [record["ticket_no"] for record in records] == [
        "CUS202612040001",
        "CUS202612040005",
        "CUS202612040007",
    ]
    assert all(record["reconcile_status"] == "reconciled" for record in records)


def test_same_named_nested_fields_are_path_scoped() -> None:
    payload = [
        {
            "id": "A",
            "status": "reconciled",
            "amount": 50000,
            "voided": False,
            "details": [{"status": "pending", "amount": 999999}],
        },
        {
            "id": "B",
            "status": "pending",
            "amount": 50000,
            "voided": False,
            "details": [{"status": "reconciled", "amount": 999999}],
        },
        {
            "id": "C",
            "status": "reconciled",
            "amount": 50000,
            "voided": True,
            "review": {"status": "reconciled", "voided": False},
        },
    ]
    config = ep.config_from_dict(
        {
            "projection": [
                {"path": "id", "as": "id"},
                {"path": "status", "as": "ticket_status"},
                {"path": "amount", "as": "ticket_amount"},
            ],
            "conditions": [
                {"path": "voided", "op": "eq", "value": False},
                {"path": "status", "op": "eq", "value": "reconciled"},
                {"path": "amount", "op": "gte", "value": 10000},
            ],
        }
    )
    records = ep.collect_records(json.dumps(payload).encode("utf-8"), config)
    assert [record["id"] for record in records] == ["A"]
    assert records[0]["ticket_status"] == "reconciled"
    assert records[0]["ticket_amount"] == 50000


def test_trailing_void_flag_decided_at_record_end_and_order_kept() -> None:
    big_note = b"y" * 2000
    payload = (
        b'[{"no":"X1","details":[{"note":"' + big_note + b'"}],'
        b'"status":"reconciled","amount":1,"voided":true},'
        b'{"no":"X2","details":[],"status":"reconciled","amount":2,'
        b'"voided":false},{"no":"X3","details":[],"voided":false}]'
    )
    config = ep.config_from_dict(
        {
            "projection": [{"path": "no", "as": "no"}],
            "conditions": [{"path": "voided", "op": "eq", "value": False}],
        }
    )
    records = ep.collect_records(payload, config)
    assert [record["no"] for record in records] == ["X2", "X3"]


def test_path_compilation_distinguishes_nested_same_names() -> None:
    top_status = ep.compile_path("status")
    nested_status = ep.compile_path("details[].status")
    star_status = ep.compile_path("details.*.status")
    nested_actual = ("details", ep.ARRAY_ITEM, "status")
    assert ep.paths_match(nested_actual, nested_status)
    assert ep.paths_match(nested_actual, star_status)
    assert ep.paths_match(("status",), top_status)
    assert not ep.paths_match(nested_actual, top_status)
    assert not ep.paths_match(("status",), nested_status)
    assert ep.default_output_name("details[].line_no") == "line_no"


def test_condition_operators() -> None:
    in_condition = ep.Condition("tag", ep.compile_path("tags[]"), "in", ["a", "b"])
    assert ep.condition_passes(in_condition, ["c", "a"])
    assert not ep.condition_passes(in_condition, ["c"])

    contains = ep.Condition("note", ep.compile_path("note"), "contains", "核销")
    assert ep.condition_passes(contains, ["票据已核销归档"])
    assert not ep.condition_passes(contains, ["待处理"])

    regex = ep.Condition("no", ep.compile_path("no"), "regex", r"^CUS[0-9]+")
    assert ep.condition_passes(regex, ["CUS2026"])
    assert not ep.condition_passes(regex, ["OTHER"])

    gte = ep.Condition("amount", ep.compile_path("amount"), ">=", 10000)
    assert ep.condition_passes(gte, [10000])
    assert not ep.condition_passes(gte, [9999.99])


def test_cli_main_writes_jsonl_and_json_array() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        jsonl_out = tmp_path / "out.jsonl"
        exit_code = ep.main(
            [
                "--config",
                str(CONFIG_PATH),
                "--input",
                str(DATA_PATH),
                "--output",
                str(jsonl_out),
                "--format",
                "jsonl",
            ]
        )
        assert exit_code == 0
        lines = [
            line
            for line in jsonl_out.read_text(encoding="utf-8").splitlines()
            if line
        ]
        assert len(lines) == 3
        assert [json.loads(line)["ticket_no"] for line in lines] == [
            "CUS202612040001",
            "CUS202612040005",
            "CUS202612040007",
        ]

        json_out = tmp_path / "out.json"
        stats = ep.run_file(
            DATA_PATH,
            _example_config(),
            output=json_out,
            output_format="json",
        )
        assert stats.records_seen == 8
        assert stats.records_matched == 3
        array_records = json.loads(json_out.read_text(encoding="utf-8"))
        assert len(array_records) == 3


def test_root_cli_works_without_pythonpath() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        output = Path(tmp) / "root_cli.jsonl"
        result = subprocess.run(
            [
                sys.executable,
                str(ROOT_CLI),
                "--config",
                str(CONFIG_PATH),
                "--input",
                str(DATA_PATH),
                "--output",
                str(output),
            ],
            cwd=str(REPO_ROOT),
            env=_clean_env(),
            capture_output=True,
            text=True,
            timeout=120,
        )
        assert result.returncode == 0, result.stderr
        records = [
            json.loads(line)
            for line in output.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        assert [record["ticket_no"] for record in records] == [
            "CUS202612040001",
            "CUS202612040005",
            "CUS202612040007",
        ]


def _write_large_fixture(
    path: Path, tickets: int = 3, lines_per_ticket: int = 25000
) -> None:
    with path.open("w", encoding="utf-8") as handle:
        handle.write("[")
        for ticket in range(tickets):
            if ticket:
                handle.write(",")
            handle.write(
                '{"declaration_no":"BIG%03d","amount":%d,'
                '"status":"reconciled","details":[' % (ticket, 100000 + ticket)
            )
            for line in range(lines_per_ticket):
                if line:
                    handle.write(",")
                handle.write(
                    '{"line_no":%d,"amount":%.2f,"status":"normal","note":"%s"}'
                    % (line, line * 1.5, "x" * 240)
                )
            handle.write('],"voided":false}')
        handle.write("]")


def test_large_skipped_details_stay_bounded_in_memory() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        big_input = tmp_path / "large_customs.json"
        big_output = tmp_path / "large_out.jsonl"
        _write_large_fixture(big_input, tickets=3, lines_per_ticket=12000)
        assert big_input.stat().st_size > 8 * 1024 * 1024

        config = ep.config_from_dict(
            {
                "projection": [
                    {"path": "declaration_no", "as": "no"},
                    {"path": "amount", "as": "amt"},
                ],
                "conditions": [
                    {"path": "voided", "op": "eq", "value": False},
                ],
            }
        )
        tracemalloc.start(1)
        try:
            stats = ep.run_file(
                big_input, config, output=big_output, output_format="jsonl"
            )
            _current, traced_peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        assert stats.records_seen == 3
        assert stats.records_matched == 3
        # The skipped detail arrays must flow through without being materialised:
        # the traced Python heap peak stays a small fraction of the 22 MB input.
        assert traced_peak < 96 * 1024 * 1024, {"traced_peak": traced_peak}

        output_records = [
            json.loads(line)
            for line in big_output.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        assert [record["no"] for record in output_records] == [
            "BIG000",
            "BIG001",
            "BIG002",
        ]


def _run_all_standalone() -> int:
    failures = 0
    total = 0
    for name, function in sorted(globals().items()):
        if name.startswith("test_") and callable(function):
            total += 1
            try:
                function()
            except Exception:  # noqa: BLE001 - standalone runner reports every failure
                failures += 1
                import traceback

                traceback.print_exc()
                print(f"FAIL {name}")
            else:
                print(f"PASS {name}")
    print(f"{total - failures}/{total} tests passed")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(_run_all_standalone())
