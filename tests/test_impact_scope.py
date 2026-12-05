"""Tests for the optional impact-scope operation extension.

These tests exercise alembic.ext.impact_scope entirely offline: migration
scripts are replayed through the recording Operations stack, so no database
or pytest fixtures are required.  The file is both pytest-collectable and
runnable directly with the workspace virtualenv::

    .venv/bin/python tests/test_impact_scope.py
"""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import alembic.op as op_module  # noqa: E402
from alembic.ext import impact_scope as isc  # noqa: E402

RUN1_DECLARED = ["weather_readings", "weather_stations"]
RUN2_DECLARED = ["weather_readings", "weather_stations", "weather_telemetry"]


WEATHER_TEMPLATE = """
from alembic import op
import alembic.ext.impact_scope  # noqa: F401
import sqlalchemy as sa

revision = "test_weather"
down_revision = None

RAW_SQL = "UPDATE weather_readings SET quality_flag = 'x' WHERE id IS NULL"


def upgrade():
    op.declare_impact_scope(
        tables=__DECLARED__,
        reason="unit test scope",
        release="unit",
        __NOTES__
    )
    with op.batch_alter_table(
        "weather_readings", recreate="always"
    ) as batch_op:
        batch_op.add_column(sa.Column("ingested_at", sa.DateTime()))
    op.create_index("ix_wr", "weather_readings", ["station_id"])
    op.rename_table("weather_station", "weather_stations")
    op.create_index("ix_telem", "weather_telemetry", ["device_id"])
    __SQL_BLOCK__


def downgrade():
    pass
"""


BAD_REASON_SOURCE = """
from alembic import op
import alembic.ext.impact_scope  # noqa: F401

revision = "bad_reason"


def upgrade():
    op.declare_impact_scope(tables=["weather_readings"], reason="ok")
    op.execute_declared("SELECT 1", tables=["weather_readings"], reason="   ")
"""


NO_DECLARATION_SOURCE = """
from alembic import op
import alembic.ext.impact_scope  # noqa: F401

revision = "no_declaration"


def upgrade():
    op.create_index("ix_telem", "weather_telemetry", ["device_id"])
"""


def _write(tmp: str, name: str, source: str) -> Path:
    path = Path(tmp) / name
    path.write_text(source, encoding="utf-8")
    return path


def _weather_source(
    declared: list[str], *, sql_mode: str = "declared", notes: bool = False
) -> str:
    if sql_mode == "declared":
        sql_block = (
            'op.execute_declared(RAW_SQL, tables=["weather_readings"], '
            'reason="explicit update explanation")'
        )
    elif sql_mode == "plain":
        sql_block = "op.execute(RAW_SQL)"
    else:
        sql_block = ""
    notes_block = (
        'sql_notes=[{"sql": RAW_SQL, "tables": ["weather_readings"], '
        '"reason": "explicit note"}],'
        if notes
        else ""
    )
    return (
        WEATHER_TEMPLATE.replace("__DECLARED__", repr(declared))
        .replace("__NOTES__", notes_block)
        .replace("__SQL_BLOCK__", sql_block)
    )


def test_operation_extension_is_registered() -> None:
    assert hasattr(op_module, "declare_impact_scope")
    assert hasattr(op_module, "execute_declared")
    assert hasattr(isc.Operations, "declare_impact_scope")
    assert hasattr(isc.Operations, "execute_declared")
    registry = isc.Operations._to_impl._registry
    assert registry.get((isc.DeclareImpactScopeOp, "default")) is not None


def test_temp_name_mirrors_batch_rule_and_truncation() -> None:
    assert isc.internal_temp_name("weather_readings") == (
        "_alembic_tmp_weather_readings"
    )
    long_name = "a" * 80
    assert len(isc.internal_temp_name(long_name)) == 50
    assert isc.internal_temp_name(long_name).startswith("_alembic_tmp_")


def test_normalize_sql_collapses_whitespace_and_semicolon() -> None:
    assert isc.normalize_sql("  UPDATE  t SET  a=1;\n") == "UPDATE t SET a=1"
    assert isc.normalize_sql("SELECT 1") == "SELECT 1"


def test_collect_traces_index_batch_rename_and_sql() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        mig = _write(tmp, "weather_full.py", _weather_source(RUN2_DECLARED))
        report = isc.collect_impact(mig)
    kinds = [event.kind for event in report.events]
    assert "declare_scope" in kinds
    assert kinds.count("create_index") == 2
    assert "batch_rebuild" in kinds
    assert "rename_table" in kinds
    assert "declared_sql" in kinds
    assert report.affected_tables() == [
        "weather_readings",
        "weather_stations",
        "weather_telemetry",
    ]
    assert report.rename_aliases == {"weather_station": "weather_stations"}
    assert any(
        mapping["internal"] == "_alembic_tmp_weather_readings"
        and mapping["real"] == "weather_readings"
        and mapping["via"] == "batch_alter_table"
        for mapping in report.internal_mappings
    )
    batch_event = next(e for e in report.events if e.kind == "batch_rebuild")
    assert batch_event.detail["temp_table"] == "_alembic_tmp_weather_readings"
    assert batch_event.location is not None
    assert "weather_full.py:" in batch_event.location


def test_first_run_points_out_omitted_table() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        mig = _write(tmp, "weather_run1.py", _weather_source(RUN1_DECLARED))
        result = isc.verify_migration(mig)
        text = isc.render_human_report(result)
    assert result.ok is False
    assert result.verdict == "rejected"
    assert result.missing_tables == ["weather_telemetry"]
    codes = [v["code"] for v in result.violations]
    assert "undeclared_tables" in codes
    assert "weather_telemetry" in text
    assert "遗漏表 weather_telemetry" in text
    manifest = result.to_manifest()
    assert manifest["missing_tables"] == ["weather_telemetry"]


def test_completed_declaration_passes_with_internal_mapping() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        mig = _write(tmp, "weather_run2.py", _weather_source(RUN2_DECLARED))
        result = isc.verify_migration(mig)
        text = isc.render_human_report(result)
    assert result.ok is True
    assert result.missing_tables == []
    assert result.violations == []
    assert any(
        m["internal"] == "_alembic_tmp_weather_readings"
        and m["real"] == "weather_readings"
        for m in result.internal_mappings
    )
    assert "_alembic_tmp_weather_readings" in text
    assert "通过（APPROVED）" in text


def test_declaring_rename_old_name_covers_new_table() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        mig = _write(
            tmp, "rename_only_old.py", _weather_source(["weather_station"])
        )
        result = isc.verify_migration(mig)
    assert result.ok is False
    assert result.missing_tables == ["weather_readings", "weather_telemetry"]
    assert "weather_stations" not in result.missing_tables
    assert "weather_station" not in result.missing_tables


def test_plain_raw_sql_blocked_until_explicit_notes() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        plain = _write(
            tmp,
            "raw_plain.py",
            _weather_source(RUN2_DECLARED, sql_mode="plain"),
        )
        rejected = isc.verify_migration(plain)
        noted = _write(
            tmp,
            "raw_noted.py",
            _weather_source(RUN2_DECLARED, sql_mode="plain", notes=True),
        )
        approved = isc.verify_migration(noted)
    assert rejected.ok is False
    assert any(v["code"] == "unexplained_raw_sql" for v in rejected.violations)
    assert len(rejected.unexplained_sql) == 1
    assert "显式说明" in isc.render_human_report(rejected)
    assert approved.ok is True
    assert approved.unexplained_sql == []
    assert len(approved.explained_sql) == 1


def test_execute_declared_requires_non_blank_reason() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        bad = _write(tmp, "bad_reason.py", BAD_REASON_SOURCE)
        try:
            isc.verify_migration(bad)
        except ValueError as exc:
            assert "reason" in str(exc)
        else:  # pragma: no cover - defensive
            raise AssertionError("blank reason must raise ValueError")


def test_migration_without_declaration_is_rejected() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        mig = _write(tmp, "no_decl.py", NO_DECLARATION_SOURCE)
        result = isc.verify_migration(mig)
    codes = [v["code"] for v in result.violations]
    assert "missing_declaration" in codes
    assert result.missing_tables == ["weather_telemetry"]


def test_external_declaration_file_merges_scope() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        mig = _write(tmp, "no_decl.py", NO_DECLARATION_SOURCE)
        declaration = Path(tmp) / "scope.json"
        declaration.write_text(
            json.dumps(
                {"tables": ["weather_telemetry"], "reason": "external"}
            ),
            encoding="utf-8",
        )
        result = isc.verify_migration(mig, declaration_file=declaration)
    assert result.ok is True
    assert result.declared_tables == ["weather_telemetry"]


def test_cli_json_exit_codes_and_output_manifest() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        missing_mig = _write(
            tmp, "cli_run1.py", _weather_source(RUN1_DECLARED)
        )
        complete_mig = _write(
            tmp, "cli_run2.py", _weather_source(RUN2_DECLARED)
        )
        manifest = Path(tmp) / "manifest.json"

        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            rc_missing = isc.main([str(missing_mig), "--json"])
        payload = json.loads(buffer.getvalue())
        assert rc_missing == 2
        assert payload["verdict"] == "rejected"
        assert payload["missing_tables"] == ["weather_telemetry"]

        buffer2 = io.StringIO()
        with contextlib.redirect_stdout(buffer2):
            rc_ok = isc.main([str(complete_mig), "--output", str(manifest)])
        assert rc_ok == 0
        assert "通过（APPROVED）" in buffer2.getvalue()
        saved = json.loads(manifest.read_text(encoding="utf-8"))
        assert saved["verdict"] == "approved"
        assert saved["missing_tables"] == []


def _run_standalone() -> int:
    failures = 0
    tests = sorted(
        (name, fn)
        for name, fn in globals().items()
        if name.startswith("test_") and callable(fn)
    )
    for name, fn in tests:
        try:
            fn()
            print(f"PASS {name}")
        except Exception as exc:  # noqa: BLE001
            failures += 1
            print(f"FAIL {name}: {type(exc).__name__}: {exc}")
            import traceback

            traceback.print_exc()
    print()
    print(f"{len(tests) - failures}/{len(tests)} tests passed")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(_run_standalone())
