#!/usr/bin/env python3
"""End-to-end verification of stage-record reuse for the specimen pipeline.

This script reproduces the incident from the task description:

  1. Delivery run-001 executes stage 1 (original-image transcode + the
     original index) and stage 2 (sampling recognition), then the machine is
     restarted *after stage 2* (the delivery child exits with the crash code
     after durable records are written).  Stage 3 never runs.
  2. After the restart, delivery run-002 is redelivered with the same
     sampling configuration.  The stage-file records select the qualified
     stages: stage 1 and stage 2 are reused (the original index is never
     rebuilt/overwritten), only stage 3 is recomputed.
  3. The sampling configuration is changed exactly once
     (sample_rate 0.5 -> 0.25) and delivery run-003 is submitted.  Stage 1
     is still reused (the sampling config is not part of its input summary),
     stage 2 is genuinely recomputed because its bound input summary
     changed, and stage 3 is recomputed because its upstream output digest
     changed.

Each delivery runs in a fresh Python process (a fresh Huey app and a fresh
StageRecordStore handle over the same file-backed state root), which is the
closest deterministic simulation of the restarted machine.  The script then
queries the persisted run/record lineage and asserts the exact reuse vs
recompute locations from the append-only compute audit.

Usage:
    python scripts/verify_stage_reuse.py [--workdir DIR] [--count N]

Exits 0 when every assertion holds, 1 otherwise.  A structured
verification_report.json is written under the work directory.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from specimen_pipeline.demo import create_specimen_batch  # noqa: E402
from specimen_pipeline.records import (  # noqa: E402
    STAGE_LABELS_ZH,
    STAGE_ORDER,
    StageRecordStore,
)

BATCH_ID = "BATCH-019"
RUN_1 = "run-001"
RUN_2 = "run-002"
RUN_3 = "run-003"
RATE_BEFORE = 0.5
RATE_AFTER = 0.25
SAMPLE_SEED = 20261203
CRASH_EXIT_CODE = 137
UUID_PREFIX_LEN = 8


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def run_delivery_child(
    workdir: Path,
    run_id: str,
    *,
    sample_rate: float,
    parent_run_id: str | None = None,
    parent_delivery_task_id: str | None = None,
    crash_after: str | None = None,
) -> subprocess.CompletedProcess[str]:
    state_root = workdir / "state"
    batch_dir = workdir / "batch"
    command = [
        sys.executable,
        "-m",
        "specimen_pipeline.cli",
        "delivery",
        "--state-root",
        str(state_root),
        "--batch-id",
        BATCH_ID,
        "--batch-dir",
        str(batch_dir),
        "--run-id",
        run_id,
        "--sample-rate",
        str(sample_rate),
        "--sample-seed",
        str(SAMPLE_SEED),
    ]
    if parent_run_id:
        command += ["--parent-run-id", parent_run_id]
    if parent_delivery_task_id:
        command += ["--parent-delivery-task-id", parent_delivery_task_id]
    if crash_after:
        command += ["--crash-after", crash_after]

    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO_ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    env.setdefault("PYTHONWARNINGS", "ignore")
    return subprocess.run(
        command,
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=180,
    )


def run_query_cli(workdir: Path, as_json: bool = False) -> subprocess.CompletedProcess[str]:
    command = [
        sys.executable,
        "-m",
        "specimen_pipeline.cli",
        "query",
        "--state-root",
        str(workdir / "state"),
        "--batch-id",
        BATCH_ID,
    ]
    if as_json:
        command.append("--json")
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO_ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    return subprocess.run(
        command, cwd=str(REPO_ROOT), env=env,
        capture_output=True, text=True, timeout=60,
    )


class Report:
    def __init__(self) -> None:
        self.checks: list[dict[str, Any]] = []
        self.lines: list[str] = []

    def out(self, text: str = "") -> None:
        print(text)
        self.lines.append(text)

    def check(self, name: str, ok: bool, detail: str = "") -> bool:
        self.checks.append({"name": name, "ok": bool(ok), "detail": detail})
        marker = "PASS" if ok else "FAIL"
        self.out(f"  [{marker}] {name}" + (f" -- {detail}" if detail and not ok else ""))
        return ok

    @property
    def passed(self) -> bool:
        return all(check["ok"] for check in self.checks)


def short(value: str | None, length: int = UUID_PREFIX_LEN) -> str:
    if not value:
        return "-"
    return value if len(value) <= length else value[:length]


def print_run_table(report: Report, run: Any, decisions_by_stage: dict[str, dict]) -> None:
    report.out(f"    run_id={run.run_id}  status={run.status}  "
               f"delivery_huey_task={run.delivery_task_id}")
    if run.parent_run_id:
        report.out(f"    parent: run_id={run.parent_run_id}  "
                   f"parent_delivery_huey_task={run.parent_delivery_task_id}")
    for stage in STAGE_ORDER:
        entry = run.stages.get(stage, {})
        label = STAGE_LABELS_ZH[stage]
        action = entry.get("decision", "-")
        task_id = entry.get("task_id")
        record_run = entry.get("record_run_id")
        reason = entry.get("reason", "")
        report.out(
            f"      - {stage} ({label}): {action.upper():7s} "
            f"huey_task={task_id or '-'}  record_run={record_run or '-'}"
        )
        report.out(f"          reason: {reason}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workdir", default=None,
                        help="directory for batch + state (default: fresh temp under TMPDIR)")
    parser.add_argument("--count", type=int, default=12,
                        help="number of synthetic raw specimen images")
    args = parser.parse_args(argv)

    if args.workdir:
        workdir = Path(args.workdir).expanduser().resolve()
        workdir.mkdir(parents=True, exist_ok=True)
    else:
        tmp_base = os.environ.get("TMPDIR") or None
        workdir = Path(tempfile.mkdtemp(prefix="specimen-stage-verify-", dir=tmp_base))
    batch_dir = workdir / "batch"
    state_root = workdir / "state"
    index_path = batch_dir / "artifacts" / "transcode" / "original_index.json"

    report = Report()
    report.out("=" * 92)
    report.out("标本批次三阶段管道：阶段文件记录复用 / 重算 端到端验证")
    report.out("=" * 92)
    report.out(f"工作目录: {workdir}")
    report.out(f"批次号: {BATCH_ID}  原始标本数: {args.count}")
    report.out(f"抽样配置: run-001/run-002 sample_rate={RATE_BEFORE}, seed={SAMPLE_SEED}; "
               f"run-003 仅修改 sample_rate={RATE_AFTER}")
    report.out("")

    create_specimen_batch(batch_dir, count=args.count)
    store = StageRecordStore(state_root)

    # -- Delivery 1: first execution, crash after stage 2 -----------------
    report.out("[1/3] 第一次投递 run-001：执行转码 + 抽样识别后模拟机器重启")
    proc1 = run_delivery_child(
        workdir, RUN_1, sample_rate=RATE_BEFORE, crash_after=STAGE_ORDER[1]
    )
    if proc1.returncode != CRASH_EXIT_CODE:
        report.out(f"  子进程未按预期以 {CRASH_EXIT_CODE} 退出: rc={proc1.returncode}")
        report.out("  stdout:\n" + proc1.stdout[-2000:])
        report.out("  stderr:\n" + proc1.stderr[-2000:])
        return _finish(report, workdir, passed=False)
    index_hash_after_run1 = sha256_file(index_path) if index_path.exists() else None
    run1 = store.get_run(RUN_1)
    report.out(f"  崩溃子进程退出码={proc1.returncode}（模拟重启/强杀）")
    if run1 is not None:
        print_run_table(report, run1, {})
    report.out("")

    # -- Delivery 2: redelivery after restart, same config -----------------
    report.out("[2/3] 重启后重新投递 run-002：相同抽样配置（新进程、新 Huey、同一状态目录）")
    proc2 = run_delivery_child(
        workdir, RUN_2, sample_rate=RATE_BEFORE,
        parent_run_id=RUN_1,
        parent_delivery_task_id=run1.delivery_task_id if run1 else None,
    )
    if proc2.returncode != 0:
        report.out(f"  run-002 投递失败 rc={proc2.returncode}")
        report.out("  stdout:\n" + proc2.stdout[-3000:])
        report.out("  stderr:\n" + proc2.stderr[-3000:])
        return _finish(report, workdir, passed=False)
    index_hash_after_run2 = sha256_file(index_path) if index_path.exists() else None
    run2 = store.get_run(RUN_2)
    if run2 is not None:
        print_run_table(report, run2, {})
    report.out("")

    # -- Delivery 3: one sampling config change ---------------------------
    report.out(f"[3/3] 修改一次抽样配置 sample_rate {RATE_BEFORE} -> {RATE_AFTER}，投递 run-003")
    proc3 = run_delivery_child(
        workdir, RUN_3, sample_rate=RATE_AFTER,
        parent_run_id=RUN_2,
        parent_delivery_task_id=run2.delivery_task_id if run2 else None,
    )
    if proc3.returncode != 0:
        report.out(f"  run-003 投递失败 rc={proc3.returncode}")
        report.out("  stdout:\n" + proc3.stdout[-3000:])
        report.out("  stderr:\n" + proc3.stderr[-3000:])
        return _finish(report, workdir, passed=False)
    index_hash_after_run3 = sha256_file(index_path) if index_path.exists() else None
    run3 = store.get_run(RUN_3)
    if run3 is not None:
        print_run_table(report, run3, {})
    report.out("")

    # -- Evidence collection ----------------------------------------------
    events = store.read_compute_events(BATCH_ID)
    decisions = store.read_decisions(BATCH_ID)
    runs = {run.run_id: run for run in store.list_runs(BATCH_ID)}
    latest = {stage: store.get_stage_record(BATCH_ID, stage) for stage in STAGE_ORDER}
    history = {stage: store.stage_history(BATCH_ID, stage) for stage in STAGE_ORDER}

    events_by_run: dict[str, list[str]] = {}
    task_by_run_stage: dict[tuple[str, str], str] = {}
    for event in events:
        events_by_run.setdefault(event["run_id"], []).append(event["stage"])
        task_by_run_stage[(event["run_id"], event["stage"])] = event["task_id"]

    def decision_map(run_id: str) -> dict[str, dict[str, Any]]:
        return {
            entry["stage"]: entry
            for entry in decisions
            if entry.get("run_id") == run_id
        }

    dec1, dec2, dec3 = decision_map(RUN_1), decision_map(RUN_2), decision_map(RUN_3)

    report.out("=" * 92)
    report.out("断言与证据")
    report.out("=" * 92)

    # Run 1 crash semantics
    report.check("run-001 状态为 interrupted 且崩溃点在抽样识别之后",
                 run1 is not None and run1.status == "interrupted"
                 and run1.crash_after == "sample_recognize",
                 f"status={run1.status if run1 else None}")
    report.check("run-001 真实计算了 transcode 与 sample_recognize",
                 sorted(events_by_run.get(RUN_1, [])) == ["sample_recognize", "transcode"],
                 str(events_by_run.get(RUN_1)))
    report.check("run-001 未执行 color_index（重启打断第三步）",
                 "color_index" not in events_by_run.get(RUN_1, []))
    report.check("run-001 已持久化前两阶段记录",
                 latest[STAGE_ORDER[0]] is not None
                 and latest[STAGE_ORDER[1]] is not None
                 and latest[STAGE_ORDER[2]] is not None
                 and latest[STAGE_ORDER[2]].run_id == RUN_3)

    # Run 2 reuse semantics
    report.check("run-002 状态 completed", run2 is not None and run2.status == "completed")
    report.check("run-002 谱系指向上一执行 run-001 及其 Huey 任务 ID",
                 run2 is not None and run2.parent_run_id == RUN_1
                 and run2.parent_delivery_task_id == run1.delivery_task_id
                 and bool(run2.delivery_task_id)
                 and run2.delivery_task_id != run1.delivery_task_id,
                 f"parent={run2.parent_run_id if run2 else None}")
    report.check("run-002 transcode 判定 reuse 且复用 run-001 记录/任务",
                 dec2.get("transcode", {}).get("action") == "reuse"
                 and run2.stages["transcode"]["record_run_id"] == RUN_1
                 and run2.stages["transcode"]["task_id"]
                 == task_by_run_stage.get((RUN_1, "transcode")),
                 json.dumps(dec2.get("transcode", {}), ensure_ascii=False))
    report.check("run-002 sample_recognize 判定 reuse 且复用 run-001 记录/任务",
                 dec2.get("sample_recognize", {}).get("action") == "reuse"
                 and run2.stages["sample_recognize"]["record_run_id"] == RUN_1
                 and run2.stages["sample_recognize"]["task_id"]
                 == task_by_run_stage.get((RUN_1, "sample_recognize")))
    report.check("run-002 color_index 判定 compute（无合格记录）",
                 dec2.get("color_index", {}).get("action") == "compute"
                 and dec2.get("color_index", {}).get("reason_code") == "no_record"
                 and events_by_run.get(RUN_2) == ["color_index"],
                 str(events_by_run.get(RUN_2)))
    report.check("run-002 只真实重算 color_index",
                 sorted(events_by_run.get(RUN_2, [])) == ["color_index"])
    report.check("原图索引在 run1/run2/run3 后哈希一致（从未被覆盖重建）",
                 index_hash_after_run1 == index_hash_after_run2 == index_hash_after_run3
                 and index_hash_after_run1 is not None,
                 f"{short(index_hash_after_run1, 16)} / "
                 f"{short(index_hash_after_run2, 16)} / {short(index_hash_after_run3, 16)}")
    report.check("最新 transcode 记录仍属于 run-001（未被重算替换）",
                 latest["transcode"].run_id == RUN_1
                 and latest["transcode"].task_id == task_by_run_stage[(RUN_1, "transcode")])

    # Run 3 config-change semantics
    report.check("run-003 状态 completed 且谱系指向 run-002",
                 run3 is not None and run3.status == "completed"
                 and run3.parent_run_id == RUN_2
                 and run3.parent_delivery_task_id == run2.delivery_task_id)
    report.check("改抽样配置后 run-003 transcode 仍 reuse（抽样配置不在其输入摘要）",
                 dec3.get("transcode", {}).get("action") == "reuse"
                 and run3.stages["transcode"]["record_run_id"] == RUN_1
                 and latest["transcode"].run_id == RUN_1)
    sample_reason = dec3.get("sample_recognize", {}).get("reason", "")
    report.check("run-003 sample_recognize 因抽样配置变化真实重算",
                 dec3.get("sample_recognize", {}).get("action") == "compute"
                 and dec3.get("sample_recognize", {}).get("reason_code") == "input_changed"
                 and "sample_rate" in sample_reason
                 and sorted(events_by_run.get(RUN_3, []))
                 == ["color_index", "sample_recognize"],
                 sample_reason)
    report.check("run-003 sample 新记录绑定 run-003 并链回上一记录 run-001/旧任务",
                 latest["sample_recognize"].run_id == RUN_3
                 and latest["sample_recognize"].previous_run_id == RUN_1
                 and latest["sample_recognize"].previous_task_id
                 == task_by_run_stage[(RUN_1, "sample_recognize")]
                 and latest["sample_recognize"].task_id
                 == task_by_run_stage[(RUN_3, "sample_recognize")])
    color_reason = dec3.get("color_index", {}).get("reason", "")
    report.check("run-003 color_index 因上游 sample 输出摘要变化而重算",
                 dec3.get("color_index", {}).get("action") == "compute"
                 and dec3.get("color_index", {}).get("reason_code") == "input_changed"
                 and "upstream.sample_recognize" in color_reason
                 and latest["color_index"].run_id == RUN_3
                 and latest["color_index"].previous_run_id == RUN_2
                 and latest["color_index"].previous_task_id
                 == task_by_run_stage[(RUN_2, "color_index")],
                 color_reason)
    report.check("run-003 仅真实重算 sample_recognize 与 color_index",
                 sorted(events_by_run.get(RUN_3, [])) == ["color_index", "sample_recognize"])

    # Config actually took effect and changed outputs
    sample_record_r1 = next(
        record for record in history["sample_recognize"]
        if record.run_id == RUN_1
    )
    sample_record_r3 = latest["sample_recognize"]
    report.check("配置快照确实从 0.5 改为 0.25 且抽样数量 6 -> 3",
                 sample_record_r1.config["sample_rate"] == RATE_BEFORE
                 and sample_record_r3.config["sample_rate"] == RATE_AFTER
                 and sample_record_r1.validation["metrics"]["selected_count"] == 6
                 and sample_record_r3.validation["metrics"]["selected_count"] == 3,
                 f"r1={sample_record_r1.config['sample_rate']}/"
                 f"{sample_record_r1.validation['metrics']}; "
                 f"r3={sample_record_r3.config['sample_rate']}/"
                 f"{sample_record_r3.validation['metrics']}")
    report.check("两版识别结果输出摘要不同（重算产生了新输出）",
                 sample_record_r1.output_digest != sample_record_r3.output_digest)

    # IDs are queryable through the CLI as well
    query_proc = run_query_cli(workdir)
    report.check("query CLI 退出码 0 且列出三个执行 ID 与谱系",
                 query_proc.returncode == 0
                 and all(run_id in query_proc.stdout
                         for run_id in (RUN_1, RUN_2, RUN_3))
                 and "delivery_task=" in query_proc.stdout,
                 query_proc.stderr[-500:])
    query_json = run_query_cli(workdir, as_json=True)
    try:
        lineage_json = json.loads(query_json.stdout)
        json_ok = (
            query_json.returncode == 0
            and {run["run_id"] for run in lineage_json["runs"]} == {RUN_1, RUN_2, RUN_3}
            and len(lineage_json["stages"]["sample_recognize"]["history"]) == 2
            and len(lineage_json["stages"]["color_index"]["history"]) == 2
            and len(lineage_json["stages"]["transcode"]["history"]) == 1
        )
    except json.JSONDecodeError:
        json_ok = False
    report.check("query --json 返回完整谱系（transcode 历史 1 份，sample/color 各 2 份）",
                 json_ok, query_json.stdout[-300:] if not json_ok else "")

    report.out("")
    report.out("-" * 92)
    report.out("真实复用 vs 真实重算（以 compute_events.jsonl 为准）:")
    for run_id in (RUN_1, RUN_2, RUN_3):
        stages = events_by_run.get(run_id, [])
        reused = [
            stage for stage in STAGE_ORDER
            if decision_map(run_id).get(stage, {}).get("action") == "reuse"
        ]
        report.out(f"  {run_id}: 真实重算={stages or '无'}")
        report.out(f"  {run_id}: 判定复用={reused or '无'}")
    report.out("")
    report.out("结论:")
    report.out("  - 重启后重投 run-002：原图转码(含原图索引)与抽样识别凭合格阶段记录直接复用，")
    report.out("    原图索引文件未被覆盖；仅缺失的按颜色索引被重算。")
    report.out("  - 修改抽样配置后 run-003：原图转码仍真实复用；抽样识别因输入摘要中的")
    report.out("    sample_rate 变化而真实重算；按颜色索引因上游识别输出摘要变化而连带重算。")
    report.out("  - 上一执行(run-001/run-002)与新执行(run-002/run-003)的 run_id 与 Huey")
    report.out("    任务 UUID 均持久化在 runs/*.json 与阶段记录中，可经 query 命令查询。")
    report.out("-" * 92)
    report.out("")
    report.out("谱系查询命令:")
    report.out(f"  python -m specimen_pipeline.cli query --state-root "
               f"{state_root} --batch-id {BATCH_ID}")
    report.out("")

    evidence = {
        "workdir": str(workdir),
        "batch_id": BATCH_ID,
        "index_sha256": {
            RUN_1: index_hash_after_run1,
            RUN_2: index_hash_after_run2,
            RUN_3: index_hash_after_run3,
        },
        "events": events,
        "decisions": decisions,
        "runs": {run_id: run.to_dict() for run_id, run in runs.items()},
        "latest_records": {
            stage: record.to_dict() if record else None
            for stage, record in latest.items()
        },
        "checks": report.checks,
        "passed": report.passed,
        "report_text": "\n".join(report.lines),
    }
    report_path = workdir / "verification_report.json"
    report_path.write_text(json.dumps(evidence, ensure_ascii=False, indent=2),
                           encoding="utf-8")
    report.out(f"结构化报告已写入: {report_path}")
    return _finish(report, workdir, passed=report.passed)


def _finish(report: Report, workdir: Path, *, passed: bool) -> int:
    report.out("")
    if passed:
        report.out("全部断言通过：复用与重算的发生位置与预期完全一致。")
        return 0
    failed = [check["name"] for check in report.checks if not check["ok"]]
    report.out(f"存在 {len(failed)} 项失败断言: {failed}")
    report.out(f"工作目录保留在: {workdir}")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
