#!/usr/bin/env python3
"""Run the three-state natural-key/surrogate-key ledger verification."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import traceback
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
PACKAGE_ROOT = SCRIPT_DIR.parent
REPOSITORY_ROOT = PACKAGE_ROOT.parent
sys.path.insert(0, str(PACKAGE_ROOT))

from ledger_demo.entries import (  # noqa: E402
    BUSINESS_COLUMNS,
    REVISION_BASELINE,
    REVISION_COMPAT,
    REVISION_FINAL,
)

DEFAULT_JSON_REPORT = PACKAGE_ROOT / "reports" / "verification-report.json"
DEFAULT_MARKDOWN_REPORT = PACKAGE_ROOT / "reports" / "verification-report.md"

PRIMARY_KEY = "LEDGER-2026-001"
OLD_INSERT_KEY = "LEDGER-2026-002"
NEW_INSERT_KEY = "LEDGER-2026-003"

INITIAL_VALUES = {
    "ledger_no": PRIMARY_KEY,
    "title": "年度台账首笔",
    "amount_cents": 12500,
    "status": "OPEN",
    "updated_at": "2026-12-07T00:00:00Z",
}
LAST_COMPAT_VALUES = {
    "ledger_no": PRIMARY_KEY,
    "title": "新入口最终兼容值",
    "amount_cents": 14000,
    "status": "CLOSED",
    "updated_at": "2026-12-07T00:04:00Z",
}
FINAL_VALUES = {
    "ledger_no": PRIMARY_KEY,
    "title": "代理键收尾后的 canonical 记录",
    "amount_cents": 15000,
    "status": "CLOSED",
    "updated_at": "2026-12-07T00:07:00Z",
}


class VerificationError(RuntimeError):
    pass


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


class ScenarioRunner:
    def __init__(
        self,
        db_path: Path,
        json_report: Path,
        markdown_report: Path,
    ) -> None:
        self.db_path = db_path
        self.json_report = json_report
        self.markdown_report = markdown_report
        self.environment = os.environ.copy()
        self.environment["PYTHONPATH"] = (
            str(REPOSITORY_ROOT)
            + os.pathsep
            + self.environment.get("PYTHONPATH", "")
        )
        self.failures: list[dict[str, Any]] = []
        self.report: dict[str, Any] = {
            "title": "Ledger natural-key to surrogate-key migration verification",
            "started_at": utc_now(),
            "database": str(db_path),
            "package_root": str(PACKAGE_ROOT),
            "repository_root": str(REPOSITORY_ROOT),
            "status": "running",
            "assertions": [],
            "checkpoints": [],
            "steps": [],
            "comparisons": [],
        }

    def log(self, message: str) -> None:
        print(f"[verify] {message}", flush=True)

    def check(
        self,
        name: str,
        passed: bool,
        details: Any = None,
    ) -> bool:
        item = {"name": name, "passed": bool(passed), "details": details}
        self.report["assertions"].append(item)
        if not passed:
            self.failures.append(item)
            self.log(f"FAIL: {name}")
        else:
            self.log(f"PASS: {name}")
        return bool(passed)

    def run_alembic(self, db_path: Path, action: str, revision: str) -> None:
        command = [
            sys.executable,
            "-m",
            "alembic",
            "-c",
            "alembic.ini",
            "-x",
            f"db_path={db_path}",
            action,
            revision,
        ]
        self.log(f"alembic {action} {revision} ({db_path.name})")
        process = subprocess.run(
            command,
            cwd=PACKAGE_ROOT,
            env=self.environment,
            text=True,
            capture_output=True,
            timeout=60,
        )
        if process.returncode != 0:
            raise VerificationError(
                f"Alembic {action} {revision} failed for {db_path}\n"
                f"stdout:\n{process.stdout}\nstderr:\n{process.stderr}"
            )

    def probe(
        self,
        db_path: Path,
        script_name: str,
        arguments: list[str],
        *,
        expected_returncode: int = 0,
    ) -> dict[str, Any]:
        command = [
            sys.executable,
            str(SCRIPT_DIR / script_name),
            "--db",
            str(db_path),
            *arguments,
        ]
        process = subprocess.run(
            command,
            env=self.environment,
            text=True,
            capture_output=True,
            timeout=30,
        )
        try:
            payload = json.loads(process.stdout)
        except json.JSONDecodeError as exc:
            raise VerificationError(
                f"{script_name} did not return JSON: {arguments}\n"
                f"returncode={process.returncode}\nstdout={process.stdout}\n"
                f"stderr={process.stderr}"
            ) from exc
        if process.returncode != expected_returncode:
            raise VerificationError(
                f"{script_name} {arguments} returned {process.returncode}, "
                f"expected {expected_returncode}\n"
                f"payload={json.dumps(payload, ensure_ascii=False, indent=2)}\n"
                f"stderr={process.stderr}"
            )
        return payload

    def records(self, db_path: Path | None = None) -> dict[str, Any]:
        return self.probe(
            db_path or self.db_path,
            "migration_records.py",
            [],
        )["schema"]

    def natural_read(self, key: str) -> dict[str, Any]:
        return self.probe(
            self.db_path,
            "query_natural_entry.py",
            ["read", "--key", key],
        )

    def surrogate_read_key(self, key: str) -> dict[str, Any]:
        return self.probe(
            self.db_path,
            "query_surrogate_entry.py",
            ["read", "--key", key],
        )

    def surrogate_read_id(self, surrogate_id: int) -> dict[str, Any]:
        return self.probe(
            self.db_path,
            "query_surrogate_entry.py",
            ["read", "--id", str(surrogate_id)],
        )

    def compare_business(
        self,
        step: str,
        natural: dict[str, Any],
        surrogate: dict[str, Any],
        expected: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        natural_view = natural["native_view"]
        surrogate_view = surrogate["native_view"]
        natural_business = {key: natural_view[key] for key in BUSINESS_COLUMNS}
        surrogate_business = {
            key: surrogate_view[key] for key in BUSINESS_COLUMNS
        }
        values_match = natural_business == surrogate_business
        expected_match = True
        if expected is not None:
            expected_match = all(
                natural_business[key] == value
                and surrogate_business[key] == value
                for key, value in expected.items()
            )
        comparison = {
            "step": step,
            "natural_entry": natural_business,
            "surrogate_entry": surrogate_business,
            "surrogate_id": surrogate_view["id"],
            "values_match": values_match,
            "expected_match": expected_match,
            "matched": values_match and expected_match,
        }
        self.report["comparisons"].append(comparison)
        self.check(
            f"{step}: natural and surrogate entries agree",
            comparison["matched"],
            comparison,
        )
        return comparison

    def execute(self) -> None:
        self.log("State 0: upgrade natural-key baseline")
        self.run_alembic(self.db_path, "upgrade", REVISION_BASELINE)
        records_zero = self.records()
        records_zero_by_revision = {
            record["revision"]: record
            for record in records_zero["migration_records"]
        }
        self.check(
            "state 0 Alembic revision is natural baseline",
            records_zero["alembic_revision"] == REVISION_BASELINE,
            records_zero,
        )
        self.check(
            "state 0 records baseline policy with rollback allowed",
            records_zero_by_revision.get(REVISION_BASELINE, {}).get(
                "rollback_allowed"
            )
            is True
            and records_zero_by_revision.get(REVISION_BASELINE, {}).get(
                "compatible_writes"
            )
            is False,
            records_zero["migration_records"],
        )

        self.probe(
            self.db_path,
            "query_natural_entry.py",
            [
                "write",
                "--key",
                PRIMARY_KEY,
                "--title",
                INITIAL_VALUES["title"],
                "--amount-cents",
                str(INITIAL_VALUES["amount_cents"]),
                "--status",
                INITIAL_VALUES["status"],
                "--updated-at",
                INITIAL_VALUES["updated_at"],
            ],
        )
        natural_zero = self.natural_read(PRIMARY_KEY)
        surrogate_zero_error = self.probe(
            self.db_path,
            "query_surrogate_entry.py",
            ["read", "--key", PRIMARY_KEY],
            expected_returncode=3,
        )
        self.check(
            "state 0 old natural write is visible to old query script",
            natural_zero["native_view"]["amount_cents"]
            == INITIAL_VALUES["amount_cents"],
            natural_zero,
        )
        self.check(
            "state 0 surrogate entry is explicitly unavailable",
            surrogate_zero_error.get("error", {}).get("code")
            == "surrogate_schema_absent",
            surrogate_zero_error,
        )
        self.report["checkpoints"].append(
            {
                "state": "state_0_natural_baseline",
                "revision": records_zero["alembic_revision"],
                "records": records_zero["migration_records"],
                "natural_read": natural_zero,
                "surrogate_probe_error": surrogate_zero_error,
            }
        )

        self.log("State 1: upgrade compatible dual-write revision")
        self.run_alembic(self.db_path, "upgrade", REVISION_COMPAT)
        records_one = self.records()
        records_one_by_revision = {
            record["revision"]: record
            for record in records_one["migration_records"]
        }
        compat_record = records_one_by_revision[REVISION_COMPAT]
        self.check(
            "state 1 compatible revision records compatible writes",
            compat_record["compatible_writes"] is True,
            compat_record,
        )
        self.check(
            "state 1 compatible revision records rollback allowed",
            compat_record["rollback_allowed"] is True,
            compat_record,
        )
        self.check(
            "state 1 six bidirectional synchronization triggers exist",
            len(records_one["synchronization_triggers"]) == 6,
            records_one["synchronization_triggers"],
        )

        natural_backfill = self.natural_read(PRIMARY_KEY)
        surrogate_backfill = self.surrogate_read_key(PRIMARY_KEY)
        self.compare_business(
            "01-backfill-same-record",
            natural_backfill,
            surrogate_backfill,
            INITIAL_VALUES,
        )
        self.check(
            "backfilled surrogate id is stable at 1",
            surrogate_backfill["native_view"]["id"] == 1
            and natural_backfill["linked_surrogate_id"] == 1,
            {"natural": natural_backfill, "surrogate": surrogate_backfill},
        )

        alternations = [
            {
                "step": "02-old-write",
                "script": "query_natural_entry.py",
                "arguments": [
                    "write",
                    "--key",
                    PRIMARY_KEY,
                    "--title",
                    "旧入口更新金额",
                    "--amount-cents",
                    "12800",
                    "--status",
                    "POSTED",
                    "--updated-at",
                    "2026-12-07T00:01:00Z",
                ],
                "expected": {
                    **INITIAL_VALUES,
                    "title": "旧入口更新金额",
                    "amount_cents": 12800,
                    "status": "POSTED",
                    "updated_at": "2026-12-07T00:01:00Z",
                },
            },
            {
                "step": "03-new-write",
                "script": "query_surrogate_entry.py",
                "arguments": [
                    "write",
                    "--id",
                    "1",
                    "--title",
                    "新入口更新金额",
                    "--amount-cents",
                    "13250",
                    "--status",
                    "POSTED",
                    "--updated-at",
                    "2026-12-07T00:02:00Z",
                ],
                "expected": {
                    **INITIAL_VALUES,
                    "title": "新入口更新金额",
                    "amount_cents": 13250,
                    "status": "POSTED",
                    "updated_at": "2026-12-07T00:02:00Z",
                },
            },
            {
                "step": "04-old-write-again",
                "script": "query_natural_entry.py",
                "arguments": [
                    "write",
                    "--key",
                    PRIMARY_KEY,
                    "--title",
                    "旧入口再次改状态",
                    "--amount-cents",
                    "13999",
                    "--status",
                    "CLOSED",
                    "--updated-at",
                    "2026-12-07T00:03:00Z",
                ],
                "expected": {
                    **INITIAL_VALUES,
                    "title": "旧入口再次改状态",
                    "amount_cents": 13999,
                    "status": "CLOSED",
                    "updated_at": "2026-12-07T00:03:00Z",
                },
            },
            {
                "step": "05-new-write-again",
                "script": "query_surrogate_entry.py",
                "arguments": [
                    "write",
                    "--id",
                    "1",
                    "--title",
                    LAST_COMPAT_VALUES["title"],
                    "--amount-cents",
                    str(LAST_COMPAT_VALUES["amount_cents"]),
                    "--status",
                    LAST_COMPAT_VALUES["status"],
                    "--updated-at",
                    LAST_COMPAT_VALUES["updated_at"],
                ],
                "expected": LAST_COMPAT_VALUES,
            },
        ]

        for alternation in alternations:
            self.log(f"Alternating mutation {alternation['step']}")
            write_response = self.probe(
                self.db_path,
                alternation["script"],
                alternation["arguments"],
            )
            natural_read = self.natural_read(PRIMARY_KEY)
            surrogate_read = self.surrogate_read_id(1)
            self.compare_business(
                alternation["step"],
                natural_read,
                surrogate_read,
                alternation["expected"],
            )
            self.report["steps"].append(
                {
                    "step": alternation["step"],
                    "actor_script": alternation["script"],
                    "arguments": alternation["arguments"],
                    "write_response_ok": write_response.get("ok") is True,
                    "surrogate_id": surrogate_read["native_view"]["id"],
                }
            )

        old_insert = self.probe(
            self.db_path,
            "query_natural_entry.py",
            [
                "write",
                "--key",
                OLD_INSERT_KEY,
                "--title",
                "旧进程新增台账",
                "--amount-cents",
                "500",
                "--status",
                "OPEN",
                "--updated-at",
                "2026-12-07T00:05:00Z",
            ],
        )
        old_insert_natural = self.natural_read(OLD_INSERT_KEY)
        old_insert_surrogate = self.surrogate_read_key(OLD_INSERT_KEY)
        self.compare_business(
            "06-old-insert-propagates",
            old_insert_natural,
            old_insert_surrogate,
            {
                "ledger_no": OLD_INSERT_KEY,
                "title": "旧进程新增台账",
                "amount_cents": 500,
                "status": "OPEN",
                "updated_at": "2026-12-07T00:05:00Z",
            },
        )
        self.check(
            "old-insert receives surrogate id 2",
            old_insert_surrogate["native_view"]["id"] == 2
            and old_insert_natural["linked_surrogate_id"] == 2,
            {"write": old_insert, "natural": old_insert_natural},
        )

        new_insert = self.probe(
            self.db_path,
            "query_surrogate_entry.py",
            [
                "create",
                "--key",
                NEW_INSERT_KEY,
                "--title",
                "新进程新增台账",
                "--amount-cents",
                "750",
                "--status",
                "OPEN",
                "--updated-at",
                "2026-12-07T00:06:00Z",
            ],
        )
        new_insert_surrogate = self.surrogate_read_key(NEW_INSERT_KEY)
        new_insert_natural = self.natural_read(NEW_INSERT_KEY)
        self.compare_business(
            "07-new-insert-propagates",
            new_insert_natural,
            new_insert_surrogate,
            {
                "ledger_no": NEW_INSERT_KEY,
                "title": "新进程新增台账",
                "amount_cents": 750,
                "status": "OPEN",
                "updated_at": "2026-12-07T00:06:00Z",
            },
        )
        self.check(
            "new-insert receives surrogate id 3 and appears in old table",
            new_insert_surrogate["native_view"]["id"] == 3
            and new_insert_natural["linked_surrogate_id"] == 3
            and new_insert.get("ok") is True,
            {"write": new_insert, "natural": new_insert_natural},
        )

        self.report["checkpoints"].append(
            {
                "state": "state_1_compatible_dual_write",
                "revision": records_one["alembic_revision"],
                "records": records_one["migration_records"],
                "trigger_count": len(records_one["synchronization_triggers"]),
                "primary_record_surrogate_id": 1,
            }
        )

        self.log("State 2 gate: finalization requires explicit confirmation")
        finalize_gate = self.probe(
            self.db_path,
            "finalize.py",
            [],
            expected_returncode=2,
        )
        records_before_final = self.records()
        self.check(
            "finalization script refuses without --confirm",
            finalize_gate.get("error", {}).get("code")
            == "confirmation_required"
            and records_before_final["alembic_revision"] == REVISION_COMPAT,
            finalize_gate,
        )

        self.log("State 2: apply explicit finalization revision")
        finalize_response = self.probe(
            self.db_path,
            "finalize.py",
            ["--confirm"],
        )
        records_two = self.records()
        records_two_by_revision = {
            record["revision"]: record
            for record in records_two["migration_records"]
        }
        final_record = records_two_by_revision[REVISION_FINAL]
        self.check(
            "state 2 Alembic revision is surrogate final",
            records_two["alembic_revision"] == REVISION_FINAL,
            records_two,
        )
        self.check(
            "state 2 record marks finalization as non-compatible-write",
            final_record["compatible_writes"] is False
            and final_record["rollback_allowed"] is True,
            final_record,
        )
        self.check(
            "state 2 removes shadow surrogate table and sync triggers",
            set(records_two["tables"])
            == {"alembic_version", "ledger_entries", "ledger_migration_records"}
            and records_two["synchronization_triggers"] == [],
            records_two,
        )

        final_preserved_natural = self.natural_read(PRIMARY_KEY)
        final_preserved_surrogate = self.surrogate_read_id(1)
        self.compare_business(
            "08-final-preserves-converged-record",
            final_preserved_natural,
            final_preserved_surrogate,
            LAST_COMPAT_VALUES,
        )
        self.check(
            "finalization preserves surrogate id 1",
            final_preserved_surrogate["native_view"]["id"] == 1
            and final_preserved_natural["canonical_surrogate_id"] == 1,
            {"natural": final_preserved_natural, "surrogate": final_preserved_surrogate},
        )

        self.probe(
            self.db_path,
            "query_surrogate_entry.py",
            [
                "write",
                "--id",
                "1",
                "--title",
                FINAL_VALUES["title"],
                "--amount-cents",
                str(FINAL_VALUES["amount_cents"]),
                "--status",
                FINAL_VALUES["status"],
                "--updated-at",
                FINAL_VALUES["updated_at"],
            ],
        )
        final_write_natural = self.natural_read(PRIMARY_KEY)
        final_write_surrogate = self.surrogate_read_id(1)
        self.compare_business(
            "09-final-new-write-visible-to-natural-query",
            final_write_natural,
            final_write_surrogate,
            FINAL_VALUES,
        )

        blocked_legacy_write = self.probe(
            self.db_path,
            "query_natural_entry.py",
            [
                "write",
                "--key",
                PRIMARY_KEY,
                "--amount-cents",
                "15100",
                "--status",
                "CLOSED",
                "--updated-at",
                "2026-12-07T00:08:00Z",
            ],
            expected_returncode=4,
        )
        legacy_after_blocked_natural = self.natural_read(PRIMARY_KEY)
        legacy_after_blocked_surrogate = self.surrogate_read_id(1)
        self.check(
            "old primary-key contract is rejected after explicit finalization",
            blocked_legacy_write.get("error", {}).get("code")
            == "legacy_primary_key_contract_retired",
            blocked_legacy_write,
        )
        self.check(
            "rejected legacy write does not change canonical record",
            legacy_after_blocked_natural["native_view"]["amount_cents"]
            == FINAL_VALUES["amount_cents"]
            and legacy_after_blocked_surrogate["native_view"]["amount_cents"]
            == FINAL_VALUES["amount_cents"],
            {
                "natural": legacy_after_blocked_natural,
                "surrogate": legacy_after_blocked_surrogate,
            },
        )
        self.report["legacy_cutover"] = {
            "blocked_write_response": blocked_legacy_write,
            "natural_query_after_cutover": legacy_after_blocked_natural,
            "surrogate_query_after_cutover": legacy_after_blocked_surrogate,
        }
        self.report["checkpoints"].append(
            {
                "state": "state_2_surrogate_final",
                "revision": records_two["alembic_revision"],
                "records": records_two["migration_records"],
                "finalize_response": finalize_response,
                "legacy_write_blocked": blocked_legacy_write,
            }
        )

        self.log("Rollback check: return to compatible dual-write")
        rollback_gate = self.probe(
            self.db_path,
            "rollback_migration.py",
            [],
            expected_returncode=2,
        )
        rollback_response = self.probe(
            self.db_path,
            "rollback_migration.py",
            ["--confirm"],
        )
        records_rolled_back = self.records()
        rolled_back_by_revision = {
            record["revision"]: record
            for record in records_rolled_back["migration_records"]
        }
        self.check(
            "rollback gate requires confirmation",
            rollback_gate.get("error", {}).get("code")
            == "confirmation_required",
            rollback_gate,
        )
        self.check(
            "downgrade restores compatible revision and triggers",
            records_rolled_back["alembic_revision"] == REVISION_COMPAT
            and len(records_rolled_back["synchronization_triggers"]) == 6
            and REVISION_FINAL not in rolled_back_by_revision
            and rolled_back_by_revision[REVISION_COMPAT]["compatible_writes"]
            is True,
            records_rolled_back,
        )

        self.probe(
            self.db_path,
            "query_natural_entry.py",
            [
                "write",
                "--key",
                PRIMARY_KEY,
                "--title",
                "回滚后旧入口恢复",
                "--amount-cents",
                "16000",
                "--status",
                "CLOSED",
                "--updated-at",
                "2026-12-07T00:09:00Z",
            ],
        )
        rollback_old_natural = self.natural_read(PRIMARY_KEY)
        rollback_old_surrogate = self.surrogate_read_id(1)
        self.compare_business(
            "10-rollback-old-write-restored",
            rollback_old_natural,
            rollback_old_surrogate,
            {
                "ledger_no": PRIMARY_KEY,
                "title": "回滚后旧入口恢复",
                "amount_cents": 16000,
                "status": "CLOSED",
                "updated_at": "2026-12-07T00:09:00Z",
            },
        )

        self.probe(
            self.db_path,
            "query_surrogate_entry.py",
            [
                "write",
                "--id",
                "1",
                "--title",
                "回滚后新入口恢复",
                "--amount-cents",
                "16100",
                "--status",
                "CLOSED",
                "--updated-at",
                "2026-12-07T00:10:00Z",
            ],
        )
        rollback_new_natural = self.natural_read(PRIMARY_KEY)
        rollback_new_surrogate = self.surrogate_read_id(1)
        self.compare_business(
            "11-rollback-new-write-restored",
            rollback_new_natural,
            rollback_new_surrogate,
            {
                "ledger_no": PRIMARY_KEY,
                "title": "回滚后新入口恢复",
                "amount_cents": 16100,
                "status": "CLOSED",
                "updated_at": "2026-12-07T00:10:00Z",
            },
        )

        self.probe(self.db_path, "finalize.py", ["--confirm"])
        records_refinalized = self.records()
        refinal_natural = self.natural_read(PRIMARY_KEY)
        refinal_surrogate = self.surrogate_read_id(1)
        self.check(
            "finalization can be reapplied after rollback without data loss",
            records_refinalized["alembic_revision"] == REVISION_FINAL
            and refinal_surrogate["native_view"]["amount_cents"] == 16100
            and refinal_natural["native_view"]["amount_cents"] == 16100,
            {
                "records": records_refinalized,
                "natural": refinal_natural,
                "surrogate": refinal_surrogate,
            },
        )
        self.report["rollback_evidence"] = {
            "rollback_response": rollback_response,
            "post_rollback_comparisons": [
                comparison
                for comparison in self.report["comparisons"]
                if comparison["step"].startswith(("10-", "11-"))
            ],
            "refinalized_revision": records_refinalized["alembic_revision"],
        }

        self.log("Full downgrade check on an isolated database")
        full_rollback_dir = self.db_path.parent / "full-rollback-check"
        full_rollback_dir.mkdir(parents=True, exist_ok=True)
        full_db = full_rollback_dir / "full-rollback.sqlite"
        for suffix in ("", "-wal", "-shm"):
            path = Path(str(full_db) + suffix)
            if path.exists():
                path.unlink()
        self.run_alembic(full_db, "upgrade", REVISION_FINAL)
        self.run_alembic(full_db, "downgrade", "base")
        full_snapshot = self.records(full_db)
        self.check(
            "all revisions can downgrade to empty migration baseline",
            full_snapshot["alembic_revision"] is None
            and not any(
                name.startswith("ledger_") for name in full_snapshot["tables"]
            )
            and full_snapshot["migration_records"] == []
            and full_snapshot["synchronization_triggers"] == [],
            full_snapshot,
        )
        self.report["full_downgrade_check"] = {
            "database": str(full_db),
            "snapshot": full_snapshot,
        }

        self.check(
            "every side-by-side comparison matched",
            all(comparison["matched"] for comparison in self.report["comparisons"]),
            self.report["comparisons"],
        )

    def write_reports(self) -> None:
        self.report["finished_at"] = utc_now()
        self.json_report.parent.mkdir(parents=True, exist_ok=True)
        self.markdown_report.parent.mkdir(parents=True, exist_ok=True)
        self.json_report.write_text(
            json.dumps(self.report, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        self.markdown_report.write_text(self.render_markdown(), encoding="utf-8")

    def render_markdown(self) -> str:
        lines = [
            "# Ledger Surrogate-Key Migration Verification",
            "",
            f"- Status: **{self.report['status']}**",
            f"- Started: {self.report['started_at']}",
            f"- Finished: {self.report.get('finished_at', '')}",
            f"- Database: {self.report['database']}",
            "",
            "## Migration Records",
            "",
            "| State | Revision | Compatible writes | Rollback allowed |",
            "| --- | --- | --- | --- |",
        ]
        for checkpoint in self.report["checkpoints"]:
            for record in checkpoint.get("records", []):
                lines.append(
                    f"| {checkpoint['state']} | {record['revision']} | "
                    f"{record['compatible_writes']} | "
                    f"{record['rollback_allowed']} |"
                )
        lines.extend(
            [
                "",
                "## Side-by-Side Value Comparisons",
                "",
                "| Step | Natural key | Amount cents | Title | Status | Updated at | Surrogate id | Match |",
                "| --- | --- | ---: | --- | --- | --- | ---: | --- |",
            ]
        )
        for comparison in self.report["comparisons"]:
            natural = comparison["natural_entry"]
            lines.append(
                f"| {comparison['step']} | {natural['ledger_no']} | "
                f"{natural['amount_cents']} | {natural['title']} | "
                f"{natural['status']} | {natural['updated_at']} | "
                f"{comparison['surrogate_id']} | {comparison['matched']} |"
            )
        lines.extend(["", "## Assertions", ""])
        for assertion in self.report["assertions"]:
            marker = "PASS" if assertion["passed"] else "FAIL"
            lines.append(f"- {marker}: {assertion['name']}")
        legacy_code = (
            self.report.get("legacy_cutover", {})
            .get("blocked_write_response", {})
            .get("error", {})
            .get("code", "n/a")
        )
        rollback_revision = (
            self.report.get("rollback_evidence", {}).get(
                "refinalized_revision", "n/a"
            )
        )
        full_db = self.report.get("full_downgrade_check", {}).get(
            "database", "n/a"
        )
        lines.extend(
            [
                "",
                "## Explicit Cutover and Rollback",
                "",
                f"- Legacy strict write code: {legacy_code}",
                f"- Refinalized revision after rollback: {rollback_revision}",
                f"- Full downgrade check database: {full_db}",
                "",
            ]
        )
        return "\n".join(lines)


def prepare_database_path(db_argument: str | None) -> Path:
    if db_argument:
        db_path = Path(db_argument).expanduser().resolve()
        db_path.parent.mkdir(parents=True, exist_ok=True)
        for suffix in ("", "-wal", "-shm"):
            candidate = Path(str(db_path) + suffix)
            if candidate.exists():
                candidate.unlink()
        return db_path
    temporary_root = Path(os.environ.get("TMPDIR", tempfile.gettempdir()))
    run_directory = Path(
        tempfile.mkdtemp(prefix="ledger-surrogate-verification-", dir=temporary_root)
    )
    return run_directory / "ledger-verification.sqlite"


def run_verification(
    db_path: str | Path | None = None,
    json_report: str | Path = DEFAULT_JSON_REPORT,
    markdown_report: str | Path = DEFAULT_MARKDOWN_REPORT,
) -> dict[str, Any]:
    resolved_db = prepare_database_path(str(db_path) if db_path else None)
    runner = ScenarioRunner(
        resolved_db,
        Path(json_report),
        Path(markdown_report),
    )
    try:
        runner.execute()
        runner.report["status"] = "passed" if not runner.failures else "failed"
    except Exception as exc:  # noqa: BLE001 - report the complete scenario result
        runner.report["status"] = "error"
        runner.report["fatal_error"] = {
            "type": type(exc).__name__,
            "message": str(exc),
            "traceback": traceback.format_exc(),
        }
    runner.write_reports()
    return runner.report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", help="Reuse/reset this SQLite path instead of temp DB")
    parser.add_argument("--json-output", default=DEFAULT_JSON_REPORT)
    parser.add_argument("--markdown-output", default=DEFAULT_MARKDOWN_REPORT)
    args = parser.parse_args(argv)

    report = run_verification(args.db, args.json_output, args.markdown_output)
    print(f"[verify] status={report['status']}")
    print(f"[verify] JSON report: {args.json_output}")
    print(f"[verify] Markdown report: {args.markdown_output}")
    if report.get("fatal_error"):
        print(report["fatal_error"]["traceback"], file=sys.stderr)
    return 0 if report["status"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
