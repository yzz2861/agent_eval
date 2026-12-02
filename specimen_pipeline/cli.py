"""Command line entry point: redeliver a batch and query stage lineage.

Examples
--------

    python -m specimen_pipeline.cli delivery \
        --state-root work/state --batch-id BATCH-019 \
        --batch-dir work/batch --run-id run-002 \
        --parent-run-id run-001 --sample-rate 0.5

    python -m specimen_pipeline.cli query \
        --state-root work/state --batch-id BATCH-019 [--json]
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any, Sequence

from .pipeline import (
    CRASH_EXIT_CODE,
    DeliveryRequest,
    MachineRestartedError,
    SpecimenPipeline,
    StageExecutionError,
)
from .records import STAGE_LABELS_ZH, STAGE_ORDER, StageRecordStore


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="specimen_pipeline",
        description="Stage-record checkpointing for the Huey specimen pipeline.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    delivery = sub.add_parser("delivery", help="deliver (redeliver) one batch run")
    delivery.add_argument("--state-root", required=True)
    delivery.add_argument("--batch-id", required=True)
    delivery.add_argument("--batch-dir", required=True)
    delivery.add_argument("--run-id", required=True)
    delivery.add_argument("--parent-run-id", default=None)
    delivery.add_argument("--parent-delivery-task-id", default=None)
    delivery.add_argument("--delivery-task-id", default=None)
    delivery.add_argument("--sample-rate", type=float, default=0.5)
    delivery.add_argument("--sample-seed", type=int, default=20261203)
    delivery.add_argument("--transcode-codec", default="tx1-zlib-v1")
    delivery.add_argument("--color-bucket-step", type=int, default=64)
    delivery.add_argument("--crash-after", choices=list(STAGE_ORDER), default=None)
    delivery.add_argument("--no-records", action="store_true",
                           help="disable stage file records (full recompute)")

    query = sub.add_parser("query", help="query runs, stage records and lineage")
    query.add_argument("--state-root", required=True)
    query.add_argument("--batch-id", required=True)
    query.add_argument("--run", default=None, help="print one RunRecord by run id")
    query.add_argument("--stage", choices=list(STAGE_ORDER), default=None)
    query.add_argument("--json", action="store_true", help="emit raw JSON")
    return parser


def _cmd_delivery(args: argparse.Namespace) -> int:
    request = DeliveryRequest(
        batch_dir=args.batch_dir,
        batch_id=args.batch_id,
        run_id=args.run_id,
        state_root=args.state_root,
        sample_rate=args.sample_rate,
        sample_seed=args.sample_seed,
        transcode_codec=args.transcode_codec,
        color_bucket_step=args.color_bucket_step,
        parent_run_id=args.parent_run_id,
        parent_delivery_task_id=args.parent_delivery_task_id,
        delivery_task_id=args.delivery_task_id,
        crash_after=args.crash_after,
        enable_records=not args.no_records,
    )
    pipeline = SpecimenPipeline(state_root=args.state_root)
    try:
        report = pipeline.deliver(request)
    except MachineRestartedError as exc:
        print(json.dumps({
            "crash_simulated": True,
            "run_id": request.run_id,
            "batch_id": request.batch_id,
            "crash_after": request.crash_after,
            "message": str(exc),
        }, ensure_ascii=False, indent=2))
        return CRASH_EXIT_CODE
    except StageExecutionError as exc:
        print(f"stage execution failed: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(report.to_summary(), ensure_ascii=False, indent=2))
    return 0


def _short(value: str | None, length: int = 12) -> str:
    if not value:
        return "-"
    return value if len(value) <= length else value[:length] + "..."


def _format_lineage_text(lineage: dict[str, Any]) -> str:
    lines: list[str] = []
    lines.append(f"批次 {lineage['batch_id']}  状态根目录 {lineage['state_root']}")
    lines.append("")
    lines.append("投递执行（Run / Huey 任务 ID 谱系）:")
    if not lineage["runs"]:
        lines.append("  (无运行记录)")
    for run in lineage["runs"]:
        lines.append(
            f"  - run_id={run['run_id']} status={run['status']} "
            f"delivery_task={_short(run.get('delivery_task_id'), 36)}"
        )
        if run.get("parent_run_id"):
            lines.append(
                f"      parent_run={run['parent_run_id']} "
                f"parent_delivery_task={_short(run.get('parent_delivery_task_id'), 36)}"
            )
        if run.get("crash_after"):
            crash_label = STAGE_LABELS_ZH.get(run["crash_after"], run["crash_after"])
            lines.append(
                f"      模拟重启点: {run['crash_after']}（{crash_label}完成后机器重启）"
            )
        for stage, entry in run.get("stages", {}).items():
            label = STAGE_LABELS_ZH.get(stage, stage)
            lines.append(
                f"      [{label}] {entry.get('decision')} "
                f"task={_short(entry.get('task_id'), 36)} "
                f"record_run={entry.get('record_run_id')}"
            )

    lines.append("")
    lines.append("阶段文件记录（最新合格记录 / 历史份数）:")
    for stage, info in lineage["stages"].items():
        label = STAGE_LABELS_ZH.get(stage, stage)
        latest = info["latest"]
        history = info["history"]
        if latest is None:
            lines.append(f"  - {stage} ({label}): 无记录")
            continue
        lines.append(
            f"  - {stage} ({label}): latest_run={latest['run_id']} "
            f"task={_short(latest.get('task_id'), 36)} "
            f"input_summary={_short(latest.get('input_summary'), 16)} "
            f"output_digest={_short(latest.get('output_digest'), 16)} "
            f"valid={latest.get('output_valid')} history={len(history)}"
        )
        if latest.get("previous_run_id"):
            lines.append(
                f"      上一记录: run={latest['previous_run_id']} "
                f"task={_short(latest.get('previous_task_id'), 36)}"
            )
    return "\n".join(lines)


def _cmd_query(args: argparse.Namespace) -> int:
    store = StageRecordStore(args.state_root)
    if args.run:
        run = store.get_run(args.run)
        if run is None:
            print(f"run not found: {args.run}", file=sys.stderr)
            return 1
        payload = run.to_dict()
        if args.json:
            print(json.dumps(payload, ensure_ascii=False, indent=2))
        else:
            print(_format_lineage_text(
                {"batch_id": run.batch_id, "state_root": str(store.root),
                 "runs": [payload], "stages": {}, "compute_events": [],
                 "decisions": []}
            ))
        return 0

    lineage = store.lineage(args.batch_id)
    if args.stage:
        info = lineage["stages"][args.stage]
        print(json.dumps(info, ensure_ascii=False, indent=2))
        return 0
    if args.json:
        print(json.dumps(lineage, ensure_ascii=False, indent=2))
    else:
        print(_format_lineage_text(lineage))
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command == "delivery":
        return _cmd_delivery(args)
    if args.command == "query":
        return _cmd_query(args)
    parser.error(f"unknown command: {args.command}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
