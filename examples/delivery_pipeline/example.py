"""End-to-end demo of the pluggable delivery stage.

The scenario batches real files into a temporary directory and hands a
single business receipt back to an in-memory business service.  The fault
double trips, in order, at:

1. ``synthesis_complete`` -- after the last real file is committed;
2. ``receipt_send`` -- when the written receipt is callbacked;
3. ``confirmation_complete`` -- while finishing the completion confirm.

Redelivery reconstructs the pipeline from disk on every attempt (like a new
worker process).  The recovery only reconciles via receipt queries, so the
artifact count never doubles and only one business ticket is accepted.

Run from the repository root with::

    PYTHONPATH=. python examples/delivery_pipeline/example.py
"""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
if (REPO_ROOT / "dramatiq").is_dir() and str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from dramatiq import delivery as d  # noqa: E402

JOB_ID = "demo-batch-050"
SPECS = [
    ("product-catalog", "catalog.csv"),
    ("price-list", "prices.csv"),
    ("inventory", "inventory.json"),
    ("report", "report.txt"),
]


def synthesize(key: str, filename: str) -> bytes:
    return f"artifact={key}\nfile={filename}\ncontent-for-{key}\n".encode("utf-8")


def main() -> int:
    root = Path(tempfile.mkdtemp(prefix="dramatiq-delivery-demo-", dir=os.environ.get("TMPDIR")))
    artifact_root = root / "artifacts"
    state_root = root / "state"
    plan = (
        d.FaultPlan()
        .fail_once(d.SYNTHESIS_COMPLETE_POINT)
        .fail_once(d.RECEIPT_SEND_POINT)
        .fail_once(d.CONFIRMATION_COMPLETE_POINT)
    )
    courier = d.StubReceiptCourier(plan)
    producer_calls: list[str] = []

    def counting_producer(key: str, filename: str) -> bytes:
        producer_calls.append(key)
        return synthesize(key, filename)

    print(f"workspace: {root}")
    print(f"artifacts: {len(SPECS)} files expected for job {JOB_ID!r}")

    receipt = None
    for attempt in range(1, 7):
        # A fresh pipeline per attempt models Dramatiq redelivery in a new
        # worker process; local state is read back from disk.
        pipeline = d.DeliveryPipeline(
            d.FileSystemArtifactStore(artifact_root),
            d.JsonReceiptStore(state_root),
            courier,
            plan,
        )
        try:
            receipt = pipeline.redeliver(JOB_ID, SPECS, counting_producer)
            print(f"attempt {attempt}: delivered -> {receipt.status}")
            break
        except d.DeliveryTransientError as error:
            print(f"attempt {attempt}: choked at {error}")

    if receipt is None or receipt.status != d.RECEIPT_CONFIRMED:
        print("ERROR: delivery never settled")
        shutil.rmtree(root, ignore_errors=True)
        return 1

    store = d.FileSystemArtifactStore(artifact_root)
    files = sorted(path.name for path in store.artifact_files(JOB_ID))
    print("\n--- accounting ---")
    print(f"fault points fired in order: {plan.fired_points}")
    print(f"synthesis producer calls:   {len(producer_calls)} {producer_calls}")
    print(f"real artifact files left:   {len(files)} {files}")
    print(f"receipt id / status:        {receipt.receipt_id} / {receipt.status}")
    print(f"business tickets accepted:  {courier.accepted_receipt_ids}")
    print(
        f"courier operations:         send={courier.send_calls} "
        f"query={courier.query_calls} confirm={courier.confirm_calls}"
    )
    print("\ndestination trace:")
    for row in pipeline.trace_destinations(JOB_ID):
        print(f"  - {row['key']:16s} {row['status']:7s} {row['destination']}")

    assert plan.fired_points == list(d.FAULT_POINTS)
    assert len(files) == len(SPECS), "real file count must not double"
    assert producer_calls == [key for key, _ in SPECS]
    assert courier.accepted_receipt_ids == [receipt.receipt_id]
    print("\nOK: safe redelivery with a single receipt and no duplicated files.")
    shutil.rmtree(root, ignore_errors=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
