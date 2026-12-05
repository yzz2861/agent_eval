#!/usr/bin/env python3
"""气象读数发布：影响范围申报的可验收脚本（自足、离线）。

本脚本把任务描述的验收叙事固化为可重复执行的材料：

1. 第一次核验的迁移在 op.declare_impact_scope 中故意漏掉业务表
   weather_telemetry；核验必须失败，库内 API 与 CLI 输出都必须点名
   遗漏表 weather_telemetry。
2. 把 weather_telemetry 补齐进声明后重跑：核验通过；批量重建在真实
   Alembic/SQLite 运行中产生的内部表 _alembic_tmp_weather_readings 被
   追溯并归并到真实业务表 weather_readings，不要求再审批。
3. 不可判断的文本 SQL：未显式说明时必须被拦截；通过 sql_notes 显式说明
   后放行；execute_declared 缺少 reason/tables 时在编写期即报错。
4. 用真实 Alembic（SQLite）执行基线+发布迁移，并用 --sql 离线输出证明
   _alembic_tmp_weather_readings 由批量重建真实产生；在线升级后核对
   重命名表、新增列与两个新索引。

仅依赖标准库、仓库内 Alembic 与已安装的 SQLAlchemy，不需要 pytest 或
网络。运行：

    .venv/bin/python acceptance/weather_impact_scope_acceptance.py

退出码 0 表示全部验收断言通过。
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from alembic.ext.impact_scope import (  # noqa: E402
    render_human_report,
    verify_migration,
)

VENV_PYTHON = REPO_ROOT / ".venv" / "bin" / "python"
PYTHON = str(VENV_PYTHON) if VENV_PYTHON.exists() else sys.executable

MISSING_TABLE = "weather_telemetry"
READINGS_TABLE = "weather_readings"
STATIONS_OLD = "weather_station"
STATIONS_NEW = "weather_stations"
INTERNAL_TABLE = "_alembic_tmp_weather_readings"

RUN1_DECLARED = [READINGS_TABLE, STATIONS_NEW]
RUN2_DECLARED = [READINGS_TABLE, STATIONS_NEW, MISSING_TABLE]

RELEASE_REASON = "设备后台气象读数发布：仅批准申报的气象读数业务表"

WEATHER_MIGRATION = '''"""Generated weather-readings release migration (acceptance fixture)."""

from alembic import op
import alembic.ext.impact_scope  # noqa: F401  registers custom operations
import sqlalchemy as sa

revision = "weather_scope_0002"
down_revision = "weather_baseline_0001"

DECLARED_TABLES = {declared_literal}
RELEASE_REASON = "{release_reason}"


# 离线 --sql 批量重建无法反射既有表，按 Alembic 官方做法提供完整 Table
# （copy_from）以生成 move-and-copy SQL；录制式审计会忽略该参数。
weather_readings_table = sa.Table(
    "weather_readings",
    sa.MetaData(),
    sa.Column("id", sa.Integer, primary_key=True),
    sa.Column("station_id", sa.Integer),
    sa.Column("observed_at", sa.DateTime),
    sa.Column("quality_flag", sa.String(length=16)),
)


def upgrade():
    # 影响范围申报：本次发布只承诺修改 DECLARED_TABLES 中的真实业务表。
    op.declare_impact_scope(
        tables=DECLARED_TABLES,
        reason=RELEASE_REASON,
        release="weather-readings-2026-12",
    )

    # 批量重建 -> 真实表 weather_readings；SQLite 重建时会产生
    # _alembic_tmp_weather_readings 内部表，验收必须把它归并回真实表。
    with op.batch_alter_table(
        "weather_readings",
        recreate="always",
        copy_from=weather_readings_table,
    ) as batch_op:
        batch_op.add_column(sa.Column("ingested_at", sa.DateTime()))

    # 重建完成后再新建索引 -> 真实表 weather_readings；放在批量重建之后，
    # 避免 copy_from 未携带该索引时在表交换中被丢弃。
    op.create_index(
        "ix_weather_readings_station_time",
        "weather_readings",
        ["station_id", "observed_at"],
    )

    # rename -> 同一条业务表 lineage：weather_station 更名为 weather_stations
    op.rename_table("weather_station", "weather_stations")

    # 被第一次申报漏掉的业务表 weather_telemetry 上的新索引
    op.create_index(
        "ix_weather_telemetry_device_ts",
        "weather_telemetry",
        ["device_id", "recorded_at"],
    )

    # 不可自动追溯的文本 SQL：在调用点显式申报影响表与原因
    op.execute_declared(
        "UPDATE weather_readings SET quality_flag = 'unknown' "
        "WHERE quality_flag IS NULL",
        tables=["weather_readings"],
        reason="回填历史气象读数质量标记，仅数据修正，不改变表结构",
    )


def downgrade():
    op.drop_index("ix_weather_telemetry_device_ts", table_name="weather_telemetry")
    op.rename_table("weather_stations", "weather_station")
    with op.batch_alter_table("weather_readings", recreate="always") as batch_op:
        batch_op.drop_column("ingested_at")
    op.drop_index(
        "ix_weather_readings_station_time", table_name="weather_readings"
    )
'''

RAW_TRIGGER_SQL = (
    "CREATE TRIGGER trg_weather_readings_ai AFTER INSERT ON weather_readings "
    "BEGIN UPDATE weather_readings SET quality_flag = 'unknown' "
    "WHERE id = NEW.id; END"
)

RAW_PLAIN_MIGRATION = '''"""Raw SQL gate fixture: plain op.execute without explicit explanation."""

from alembic import op
import alembic.ext.impact_scope  # noqa: F401

revision = "raw_plain_gate"
down_revision = None

RAW_SQL = {raw_sql_literal}


def upgrade():
    op.declare_impact_scope(
        tables=["weather_readings"],
        reason="raw sql gate without notes",
        release="raw-sql-gate",
    )
    op.execute(RAW_SQL)


def downgrade():
    op.execute("DROP TRIGGER IF EXISTS trg_weather_readings_ai")
'''

RAW_NOTE_MIGRATION = '''"""Raw SQL gate fixture: plain op.execute covered by explicit sql_notes."""

from alembic import op
import alembic.ext.impact_scope  # noqa: F401

revision = "raw_note_gate"
down_revision = None

RAW_SQL = {raw_sql_literal}


def upgrade():
    op.declare_impact_scope(
        tables=["weather_readings"],
        reason="raw sql gate with explicit note",
        release="raw-sql-gate",
        sql_notes=[
            {{
                "sql": RAW_SQL,
                "tables": ["weather_readings"],
                "reason": "创建读数插入触发器，仅影响 weather_readings 表",
            }}
        ],
    )
    op.execute(RAW_SQL)


def downgrade():
    op.execute("DROP TRIGGER IF EXISTS trg_weather_readings_ai")
'''


BASELINE_MIGRATION = '''"""Baseline weather domain tables."""

from alembic import op
import sqlalchemy as sa

revision = "weather_baseline_0001"
down_revision = None


def upgrade():
    op.create_table(
        "weather_station",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("name", sa.String(length=64)),
    )
    op.create_table(
        "weather_readings",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("station_id", sa.Integer()),
        sa.Column("observed_at", sa.DateTime()),
        sa.Column("quality_flag", sa.String(length=16)),
    )
    op.create_table(
        "weather_telemetry",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("device_id", sa.String(length=64)),
        sa.Column("recorded_at", sa.DateTime()),
    )


def downgrade():
    op.drop_table("weather_telemetry")
    op.drop_table("weather_readings")
    op.drop_table("weather_station")
'''


ENV_PY = '''"""Minimal Alembic env.py for the acceptance project."""

from alembic import context
from sqlalchemy import engine_from_config
from sqlalchemy import pool

config = context.config


def run_offline_migrations():
    context.configure(
        url=config.get_main_option("sqlalchemy.url"),
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
    )
    with context.begin_transaction():
        context.run_migrations()


def run_online_migrations():
    section = config.get_section(config.config_ini_section) or {}
    connectable = engine_from_config(
        section, prefix="sqlalchemy.", poolclass=pool.NullPool
    )
    with connectable.connect() as connection:
        context.configure(connection=connection)
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_offline_migrations()
else:
    run_online_migrations()
'''


INI_TEMPLATE = """[alembic]
script_location = __SCRIPT_LOCATION__
sqlalchemy.url = __DB_URL__

[loggers]
keys = root

[handlers]
keys = console

[formatters]
keys = generic

[logger_root]
level = WARN
handlers = console
qualname = alembic

[handler_console]
class = StreamHandler
args = (sys.stderr,)
level = NOTSET
formatter = generic

[formatter_generic]
format = %(levelname)-5.5s %(message)s
"""


class AcceptanceRun:
    def __init__(self, workdir: Path) -> None:
        self.workdir = workdir
        self.checks: list[tuple[str, bool, str]] = []

    def step(self, title: str) -> None:
        print()
        print("=" * 78)
        print(title)
        print("=" * 78)

    def check(self, name: str, ok: bool, detail: str = "") -> None:
        self.checks.append((name, bool(ok), detail))
        status = "PASS" if ok else "FAIL"
        print(f"[{status}] {name}")
        if not ok and detail:
            for line in detail.strip().splitlines()[:40]:
                print(f"        {line}")

    def run_cli(
        self, argv: list[str], cwd: Path | None = None
    ) -> subprocess.CompletedProcess:
        env = dict(os.environ)
        extra = str(REPO_ROOT)
        if env.get("PYTHONPATH"):
            extra = extra + os.pathsep + env["PYTHONPATH"]
        env["PYTHONPATH"] = extra
        return subprocess.run(
            [PYTHON, *argv],
            cwd=str(cwd) if cwd else None,
            env=env,
            text=True,
            capture_output=True,
            timeout=180,
        )


def render_migration(
    template: str,
    *,
    declared: list[str] | None = None,
    raw_sql: str | None = None,
) -> str:
    kwargs: dict[str, str] = {}
    if declared is not None:
        kwargs["declared_literal"] = repr(declared)
        kwargs["release_reason"] = RELEASE_REASON
    if raw_sql is not None:
        kwargs["raw_sql_literal"] = repr(raw_sql)
    return template.format(**kwargs)


def step_two_runs(run: AcceptanceRun) -> None:
    """The core narrative: omit one table, then complete the declaration."""
    work = run.workdir

    run.step("步骤 1/4：第一次验收 —— 申报故意漏掉业务表 " + MISSING_TABLE)
    mig1 = work / "0002_weather_scope_run1.py"
    mig1.write_text(
        render_migration(WEATHER_MIGRATION, declared=RUN1_DECLARED),
        encoding="utf-8",
    )
    result1 = verify_migration(mig1)
    report1 = render_human_report(result1)
    (work / "run1_human_report.txt").write_text(report1, encoding="utf-8")
    print(report1)

    run.check("第一次核验结论为不通过", not result1.ok, result1.verdict)
    run.check(
        "第一次遗漏表恰好是 " + MISSING_TABLE,
        result1.missing_tables == [MISSING_TABLE],
        f"missing={result1.missing_tables}",
    )
    run.check(
        "库内中文报告点名遗漏表",
        MISSING_TABLE in report1 and "遗漏表" in report1,
    )
    cli1 = run.run_cli(["-m", "alembic.ext.impact_scope", str(mig1)])
    run.check(
        "CLI 第一次退出码为 2",
        cli1.returncode == 2,
        "rc={} | STDOUT: {} | STDERR: {}".format(
            cli1.returncode, cli1.stdout[-1500:], cli1.stderr[-800:]
        ),
    )
    run.check(
        "CLI 第一次输出明确指出遗漏表",
        MISSING_TABLE in cli1.stdout
        and "未在影响范围申报中列出" in cli1.stdout,
        cli1.stdout[-4000:] + cli1.stderr[-1000:],
    )

    run.step("步骤 2/4：补齐声明后重跑 —— 内部表归并，不要求再审批")
    mig2 = work / "0002_weather_scope_run2.py"
    mig2.write_text(
        render_migration(WEATHER_MIGRATION, declared=RUN2_DECLARED),
        encoding="utf-8",
    )
    manifest2_path = work / "run2_manifest.json"
    cli2 = run.run_cli(
        [
            "-m",
            "alembic.ext.impact_scope",
            str(mig2),
            "--json",
            "--output",
            str(manifest2_path),
        ]
    )
    run.check(
        "CLI 第二次退出码为 0",
        cli2.returncode == 0,
        "rc={} | STDOUT: {} | STDERR: {}".format(
            cli2.returncode, cli2.stdout[-1500:], cli2.stderr[-1500:]
        ),
    )
    manifest2 = json.loads(manifest2_path.read_text(encoding="utf-8"))
    run.check(
        "JSON 清单 verdict=approved",
        manifest2["verdict"] == "approved",
        json.dumps(manifest2, ensure_ascii=False)[:1500],
    )
    run.check("第二次 missing_tables 为空", manifest2["missing_tables"] == [])
    traced = {item["table"] for item in manifest2["traced_tables"]}
    run.check(
        "追溯到三张真实业务表（rename 旧名归并）",
        traced == {READINGS_TABLE, STATIONS_NEW, MISSING_TABLE},
        f"traced={sorted(traced)}",
    )
    mappings = manifest2["internal_table_mappings"]
    run.check(
        "批量重建内部表映射回真实业务表",
        any(
            m.get("internal") == INTERNAL_TABLE
            and m.get("real") == READINGS_TABLE
            for m in mappings
        ),
        json.dumps(mappings, ensure_ascii=False, indent=2),
    )
    run.check(
        "内部表本身不进入受影响业务表/遗漏集合",
        INTERNAL_TABLE not in traced
        and INTERNAL_TABLE not in manifest2["missing_tables"],
    )
    run.check(
        "rename lineage 记录 weather_station -> weather_stations",
        manifest2["rename_lineage"].get(STATIONS_OLD) == STATIONS_NEW,
        json.dumps(manifest2["rename_lineage"], ensure_ascii=False),
    )
    run.check(
        "execute_declared 的文本 SQL 记为已说明且无未说明 SQL",
        len(manifest2["raw_sql"]["explained"]) == 1
        and manifest2["raw_sql"]["unexplained"] == [],
        json.dumps(manifest2["raw_sql"], ensure_ascii=False)[:2000],
    )
    cli2_human = run.run_cli(["-m", "alembic.ext.impact_scope", str(mig2)])
    (work / "run2_human_report.txt").write_text(
        cli2_human.stdout, encoding="utf-8"
    )
    run.check(
        "第二次中文报告判定通过并展示内部表归并",
        cli2_human.returncode == 0
        and "通过（APPROVED）" in cli2_human.stdout
        and INTERNAL_TABLE in cli2_human.stdout,
        cli2_human.stdout[-4000:] + cli2_human.stderr[-1000:],
    )


def step_raw_sql_gate(run: AcceptanceRun) -> None:
    """Requirement: unjudgeable text SQL needs an explicit explanation."""
    work = run.workdir
    run.step("步骤 3/4：不可判断的文本 SQL 必须由提交者显式说明")

    plain = work / "raw_plain.py"
    plain.write_text(
        render_migration(RAW_PLAIN_MIGRATION, raw_sql=RAW_TRIGGER_SQL),
        encoding="utf-8",
    )
    cli_plain = run.run_cli(["-m", "alembic.ext.impact_scope", str(plain)])
    run.check(
        "未说明的 op.execute 被拦截（CLI 退出码 2）",
        cli_plain.returncode == 2,
        "rc={} | STDOUT: {} | STDERR: {}".format(
            cli_plain.returncode,
            cli_plain.stdout[-2000:],
            cli_plain.stderr[-1000:],
        ),
    )
    run.check(
        "拦截信息要求提交者显式说明（sql_notes/execute_declared）",
        "显式说明" in cli_plain.stdout
        and (
            "sql_notes" in cli_plain.stdout
            or "execute_declared" in cli_plain.stdout
        ),
        cli_plain.stdout[-3000:],
    )

    noted = work / "raw_note.py"
    noted.write_text(
        render_migration(RAW_NOTE_MIGRATION, raw_sql=RAW_TRIGGER_SQL),
        encoding="utf-8",
    )
    cli_noted = run.run_cli(
        ["-m", "alembic.ext.impact_scope", str(noted), "--json"]
    )
    run.check(
        "通过 sql_notes 显式说明后放行（CLI 退出码 0）",
        cli_noted.returncode == 0,
        "rc={} | STDOUT: {} | STDERR: {}".format(
            cli_noted.returncode,
            cli_noted.stdout[-2000:],
            cli_noted.stderr[-1000:],
        ),
    )
    if cli_noted.returncode == 0:
        note_manifest = json.loads(cli_noted.stdout)
        run.check(
            "说明与原 SQL 精确匹配，记为已说明且无未说明语句",
            len(note_manifest["raw_sql"]["explained"]) == 1
            and note_manifest["raw_sql"]["unexplained"] == [],
            json.dumps(note_manifest["raw_sql"], ensure_ascii=False)[:1500],
        )

    bad_migration = """\
from alembic import op
import alembic.ext.impact_scope  # noqa: F401

revision = "bad_declared"


def upgrade():
    op.declare_impact_scope(tables=["weather_readings"], reason="bad")
    op.execute_declared(
        "SELECT 1", tables=["weather_readings"], reason="   "
    )
"""
    bad = work / "bad_execute_declared.py"
    bad.write_text(bad_migration, encoding="utf-8")
    authoring_error = None
    try:
        verify_migration(bad)
    except ValueError as exc:
        authoring_error = str(exc)
    except Exception as exc:  # noqa: BLE001 - any failure is informative
        authoring_error = f"{type(exc).__name__}: {exc}"
    run.check(
        "execute_declared 缺少有效 reason 在编写/回放期即报错",
        authoring_error is not None and "reason" in authoring_error,
        str(authoring_error),
    )


def step_real_alembic(run: AcceptanceRun) -> None:
    """Prove the batch internal table is real Alembic behavior and the
    extension operations are compatible with a genuine upgrade."""
    work = run.workdir
    run.step("步骤 4/4：真实 Alembic/SQLite 升级与离线 SQL 证据")

    proj = work / "alembic_proj"
    versions = proj / "migrations" / "versions"
    versions.mkdir(parents=True, exist_ok=True)
    (proj / "migrations" / "env.py").write_text(ENV_PY, encoding="utf-8")
    db_path = proj / "weather.db"
    db_url = "sqlite:///" + str(db_path)
    ini_text = INI_TEMPLATE.replace(
        "__SCRIPT_LOCATION__", str(proj / "migrations")
    ).replace("__DB_URL__", db_url)
    (proj / "alembic.ini").write_text(ini_text, encoding="utf-8")
    (versions / "0001_baseline.py").write_text(
        BASELINE_MIGRATION, encoding="utf-8"
    )
    (versions / "0002_weather_scope.py").write_text(
        render_migration(WEATHER_MIGRATION, declared=RUN2_DECLARED),
        encoding="utf-8",
    )

    offline = run.run_cli(
        [
            "-m",
            "alembic",
            "-c",
            str(proj / "alembic.ini"),
            "upgrade",
            "head",
            "--sql",
        ],
        cwd=proj,
    )
    (work / "offline_upgrade.sql").write_text(offline.stdout, encoding="utf-8")
    run.check(
        "离线 --sql 脚本生成成功",
        offline.returncode == 0,
        "rc={} | STDERR: {}".format(
            offline.returncode, offline.stderr[-2000:]
        ),
    )
    run.check(
        "离线 SQL 中确实出现批量重建内部表 " + INTERNAL_TABLE,
        INTERNAL_TABLE in offline.stdout,
        offline.stdout[-3000:] + offline.stderr[-1000:],
    )

    if db_path.exists():
        db_path.unlink()
    upgrade = run.run_cli(
        [
            "-m",
            "alembic",
            "-c",
            str(proj / "alembic.ini"),
            "upgrade",
            "head",
        ],
        cwd=proj,
    )
    run.check(
        "真实 alembic upgrade head 成功（扩展操作不影响正常升级）",
        upgrade.returncode == 0,
        "rc={} | STDOUT: {} | STDERR: {}".format(
            upgrade.returncode,
            upgrade.stdout[-1500:],
            upgrade.stderr[-2500:],
        ),
    )
    if upgrade.returncode != 0 or not db_path.exists():
        return

    connection = sqlite3.connect(str(db_path))
    try:
        tables = {
            row[0]
            for row in connection.execute(
                "select name from sqlite_master where type='table'"
            )
        }
        indexes = {
            row[0]
            for row in connection.execute(
                "select name from sqlite_master where type='index' and name is not null"
            )
        }
        columns = {
            row[1]
            for row in connection.execute(
                f"PRAGMA table_info({READINGS_TABLE})"
            )
        }
        version_row = connection.execute(
            "select version_num from alembic_version"
        ).fetchone()
    finally:
        connection.close()

    run.check(
        "rename 落库：" + STATIONS_NEW + " 存在且 " + STATIONS_OLD + " 消失",
        STATIONS_NEW in tables and STATIONS_OLD not in tables,
        f"tables={sorted(tables)}",
    )
    run.check(
        "批量重建后 " + READINGS_TABLE + " 新增 ingested_at 列",
        "ingested_at" in columns,
        f"columns={sorted(columns)}",
    )
    run.check(
        "两个新建索引在数据库中真实存在",
        {
            "ix_weather_readings_station_time",
            "ix_weather_telemetry_device_ts",
        }.issubset(indexes),
        f"indexes={sorted(indexes)}",
    )
    run.check(
        "升级完成后无 _alembic_tmp 内部表残留",
        not any(name.startswith("_alembic_tmp") for name in tables),
        f"tables={sorted(tables)}",
    )
    run.check(
        "alembic_version 记录发布修订 weather_scope_0002",
        version_row is not None and version_row[0] == "weather_scope_0002",
        f"version={version_row}",
    )


def main() -> int:
    workdir = Path(
        tempfile.mkdtemp(
            prefix="weather-impact-acceptance-",
            dir=os.environ.get("TMPDIR") or None,
        )
    )
    run = AcceptanceRun(workdir)
    print("验收工作目录（全部材料/日志/清单）：", workdir)
    print("使用 Python：", PYTHON)
    try:
        step_two_runs(run)
        step_raw_sql_gate(run)
        step_real_alembic(run)
    except Exception:
        import traceback

        run.check(
            "验收脚本自身未抛出未处理异常", False, traceback.format_exc()
        )

    run.step("验收汇总")
    passed = sum(1 for _, ok, _ in run.checks if ok)
    total = len(run.checks)
    print(f"断言通过 {passed}/{total}")
    failed = [name for name, ok, _ in run.checks if not ok]
    if failed:
        print("未通过断言：")
        for name in failed:
            print("  - " + name)
        print("材料目录：", workdir)
        return 1
    print("全部断言通过：第一次点名遗漏表；补齐声明重跑通过；")
    print("批量重建内部表归并真实业务表、不再要求审批；文本 SQL 显式说明")
    print("门禁有效；真实 Alembic 升级与离线 SQL 证据齐全。")
    print("材料目录：", workdir)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
