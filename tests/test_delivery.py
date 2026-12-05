from __future__ import annotations

import hashlib
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import dramatiq  # noqa: E402
from dramatiq import Worker  # noqa: E402
from dramatiq import delivery as d  # noqa: E402
from dramatiq.brokers.stub import StubBroker  # noqa: E402

JOB_ID = "job-receipt-050"
SPECS = [
    ("art-0", "batch-0.txt"),
    ("art-1", "batch-1.txt"),
    ("art-2", "batch-2.txt"),
]
RECEIPT_ID = d.Receipt.receipt_id_for(JOB_ID)


def counting_producer(*, failing_keys=(), contents=None):
    calls: list[str] = []

    def producer(key: str, filename: str) -> bytes:
        calls.append(key)
        if key in failing_keys:
            raise OSError(f"simulated synthesis failure for {key}")
        if contents is not None and key in contents:
            return contents[key]
        return f"synthesized {key} -> {filename}\n".encode("utf-8")

    producer.calls = calls  # type: ignore[attr-defined]
    return producer


def three_point_plan() -> d.FaultPlan:
    return (
        d.FaultPlan()
        .fail_once(d.SYNTHESIS_COMPLETE_POINT)
        .fail_once(d.RECEIPT_SEND_POINT)
        .fail_once(d.CONFIRMATION_COMPLETE_POINT)
    )


def redrive(build_pipeline, job_id, specs, producer, max_attempts=8):
    """Re-invoke the delivery entrypoint like Dramatiq redelivers a message.

    Each attempt may build a fresh pipeline (simulating a new worker process)
    while the external courier and fault script stay shared.
    """
    failures: list[BaseException] = []
    last_attempt_ops: list[str] = []
    receipt = None
    for _ in range(max_attempts):
        pipeline = build_pipeline()
        courier = pipeline.service.courier
        calls_before = len(courier.calls)
        try:
            receipt = pipeline.redeliver(job_id, specs, producer)
            last_attempt_ops = [op for op, _ in courier.calls[calls_before:]]
            return receipt, failures, last_attempt_ops
        except d.DeliveryTransientError as exc:
            failures.append(exc)
            last_attempt_ops = [op for op, _ in courier.calls[calls_before:]]
            continue
    raise AssertionError(f"delivery never settled: {failures!r}")


class ThreeChokePointsInMemoryDoubleTest(unittest.TestCase):
    """Trip synthesis-end, receipt-send and confirmation-complete in order."""

    def setUp(self):
        self.plan = three_point_plan()
        self.artifacts = d.MemoryArtifactStore()
        self.receipts = d.MemoryReceiptStore()
        self.courier = d.StubReceiptCourier(self.plan)
        self.producer = counting_producer()

    def build_pipeline(self) -> d.DeliveryPipeline:
        return d.DeliveryPipeline(self.artifacts, self.receipts, self.courier, self.plan)

    def test_sequential_faults_recover_with_query_only_retry(self):
        receipt, failures, last_ops = redrive(self.build_pipeline, JOB_ID, SPECS, self.producer)

        # The three choke points fired exactly once, in the required order.
        self.assertEqual(
            self.plan.fired_points,
            [
                d.SYNTHESIS_COMPLETE_POINT,
                d.RECEIPT_SEND_POINT,
                d.CONFIRMATION_COMPLETE_POINT,
            ],
        )
        self.assertEqual(len(failures), 3)

        # The final redelivery only asked the business side for the receipt;
        # it neither re-sent the ticket nor re-ran confirmation.
        self.assertEqual(last_ops, ["query"])

        # The batch ends confirmed with exactly one deterministic receipt.
        self.assertIsNotNone(receipt)
        self.assertEqual(receipt.receipt_id, RECEIPT_ID)
        self.assertEqual(receipt.status, d.RECEIPT_CONFIRMED)
        self.assertEqual(len(self.receipts.receipts), 1)
        self.assertIs(self.receipts.get_by_job(JOB_ID), receipt)

        # Actual synthesis happened once per artifact; retries skipped ready
        # artifacts and the in-memory destination set never grew.
        self.assertEqual(self.producer.calls, ["art-0", "art-1", "art-2"])
        self.assertEqual(self.artifacts.artifact_count(JOB_ID), len(SPECS))

        # Business-side accounting is separately observable:
        # one accepted ticket id despite one failed send and one retry.
        self.assertEqual(self.courier.accepted_receipt_ids, [RECEIPT_ID])
        self.assertEqual(self.courier.send_calls, 2)
        self.assertEqual(self.courier.confirm_calls, 1)
        self.assertGreaterEqual(self.courier.query_calls, 3)

        # Repeated customer/operator inquiries keep querying only.
        queries_before = self.courier.query_calls
        sends_before = self.courier.send_calls
        for _ in range(5):
            polled = self.build_pipeline().poll_receipt(JOB_ID)
            self.assertEqual(polled.status, d.RECEIPT_CONFIRMED)
        self.assertEqual(self.courier.query_calls, queries_before + 5)
        self.assertEqual(self.courier.send_calls, sends_before)
        self.assertEqual(self.producer.calls, ["art-0", "art-1", "art-2"])
        self.assertEqual(self.artifacts.artifact_count(JOB_ID), len(SPECS))


class RealFilesAndRestartTest(unittest.TestCase):
    """Real artifact files must not double when workers restart between faults."""

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="delivery-050-", dir=os.environ.get("TMPDIR")))
        self.artifact_root = self.root / "artifacts"
        self.state_root = self.root / "state"
        self.plan = three_point_plan()
        self.courier = d.StubReceiptCourier(self.plan)
        self.producer = counting_producer()

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def build_pipeline(self) -> d.DeliveryPipeline:
        # Fresh stores on every attempt simulate a new worker process while
        # the on-disk artifact/manifest/receipt state and the external double
        # (courier + fault script) are shared.
        artifacts = d.FileSystemArtifactStore(self.artifact_root)
        receipts = d.JsonReceiptStore(self.state_root)
        return d.DeliveryPipeline(artifacts, receipts, self.courier, self.plan)

    def test_real_file_count_stays_at_three_across_restarts(self):
        receipt, failures, last_ops = redrive(self.build_pipeline, JOB_ID, SPECS, self.producer)

        self.assertEqual(self.plan.fired_points, list(d.FAULT_POINTS))
        self.assertEqual(len(failures), 3)
        self.assertEqual(last_ops, ["query"])
        self.assertEqual(receipt.status, d.RECEIPT_CONFIRMED)

        job_dir = self.artifact_root / d._safe_segment(JOB_ID)
        artifact_files = sorted(p.name for p in job_dir.iterdir() if p.is_file())
        self.assertEqual(
            artifact_files,
            ["batch-0.txt", "batch-1.txt", "batch-2.txt", d.MANIFEST_NAME],
        )
        real_artifacts = [p for p in job_dir.iterdir() if p.is_file() and p.name != d.MANIFEST_NAME]
        self.assertEqual(len(real_artifacts), len(SPECS))
        self.assertFalse(list(job_dir.glob(".tmp-*")))

        # The destination manifest is durable and matches the bytes on disk.
        store = d.FileSystemArtifactStore(self.artifact_root)
        manifest = store.load_manifest(JOB_ID)
        self.assertIsNotNone(manifest)
        self.assertEqual(manifest.status, d.BATCH_COMPLETE)
        self.assertEqual(len(manifest.artifacts), len(SPECS))
        for record in manifest.ready:
            path = Path(record.destination)
            self.assertTrue(path.is_file(), record.destination)
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), record.checksum)

        # Exactly one durable receipt file, and it is confirmed.
        receipt_files = list((self.state_root / "receipts").glob("*.json"))
        self.assertEqual(len(receipt_files), 1)
        reloaded = d.JsonReceiptStore(self.state_root).get_receipt(RECEIPT_ID)
        self.assertIsNotNone(reloaded)
        self.assertEqual(reloaded.status, d.RECEIPT_CONFIRMED)
        self.assertEqual(len(reloaded.artifacts), len(SPECS))

        # No regeneration after the first synthesis pass; one business ticket.
        self.assertEqual(self.producer.calls, ["art-0", "art-1", "art-2"])
        self.assertEqual(self.courier.accepted_receipt_ids, [RECEIPT_ID])
        self.assertEqual(self.courier.send_calls, 2)


class PartialFailureTraceabilityTest(unittest.TestCase):
    """Failed artifacts keep destinations/errors traceable and retry cleanly."""

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="delivery-partial-", dir=os.environ.get("TMPDIR")))
        self.artifacts = d.FileSystemArtifactStore(self.root / "files")
        self.receipts = d.MemoryReceiptStore()
        self.courier = d.StubReceiptCourier()

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def test_partial_batch_is_traceable_then_completes_without_duplicates(self):
        pipeline = d.DeliveryPipeline(self.artifacts, self.receipts, self.courier)
        failing_producer = counting_producer(failing_keys={"art-1"})

        with self.assertRaises(d.BatchIncomplete) as ctx:
            pipeline.run(JOB_ID, SPECS, failing_producer)
        self.assertEqual(ctx.exception.failed_keys, ["art-1"])

        manifest = self.artifacts.load_manifest(JOB_ID)
        self.assertEqual(manifest.status, d.BATCH_PARTIAL)
        self.assertEqual([r.key for r in manifest.ready], ["art-0", "art-2"])
        failed = manifest.artifacts["art-1"]
        self.assertEqual(failed.status, d.ARTIFACT_FAILED)
        self.assertIn("simulated synthesis failure", failed.error)
        self.assertTrue(failed.destination.endswith("batch-1.txt"))
        self.assertFalse(Path(failed.destination).exists())
        self.assertTrue(Path(failed.destination).parent.is_dir())

        # Destination audit rows are available through the service API and
        # survive re-opening the store (an operator/another process tracing).
        rows = pipeline.trace_destinations(JOB_ID)
        self.assertEqual(
            {row["key"]: row["status"] for row in rows},
            {
                "art-0": d.ARTIFACT_READY,
                "art-1": d.ARTIFACT_FAILED,
                "art-2": d.ARTIFACT_READY,
            },
        )
        reopened = d.FileSystemArtifactStore(self.root / "files")
        self.assertEqual(reopened.load_manifest(JOB_ID).artifacts["art-1"].error, failed.error)

        # Recovery retries only the failed artifact and then delivers once.
        good_producer = counting_producer()
        receipt = pipeline.redeliver(JOB_ID, SPECS, good_producer)
        self.assertEqual(receipt.status, d.RECEIPT_CONFIRMED)

        files = self.artifacts.artifact_files(JOB_ID)
        self.assertEqual(sorted(p.name for p in files), ["batch-0.txt", "batch-1.txt", "batch-2.txt"])
        recovered = self.artifacts.load_manifest(JOB_ID).artifacts["art-1"]
        self.assertEqual(recovered.status, d.ARTIFACT_READY)
        self.assertTrue(Path(recovered.destination).is_file())
        self.assertEqual(good_producer.calls, ["art-1"])
        self.assertEqual(self.courier.accepted_receipt_ids, [RECEIPT_ID])
        self.assertEqual(len(self.receipts.receipts), 1)


class PluggableStageAndDramatiqPipelineTest(unittest.TestCase):
    """The delivery stage plugs into a real Dramatiq StubBroker pipeline."""

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="delivery-dramatiq-", dir=os.environ.get("TMPDIR")))
        self.artifacts = d.FileSystemArtifactStore(self.root / "files")
        self.receipts = d.MemoryReceiptStore()
        self.courier = d.StubReceiptCourier()
        self.service = d.DeliveryService(self.artifacts, self.receipts, self.courier)
        self.producer = counting_producer()

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def test_custom_delivery_stage_is_used(self):
        class MarkedDeliveryStage(d.DeliveryStage):
            def __init__(self, service):
                super().__init__(service)
                self.used = False

            def __call__(self, *args, **kwargs):
                self.used = True
                return super().__call__(*args, **kwargs)

        stage = MarkedDeliveryStage(self.service)
        pipeline = d.DeliveryPipeline(self.artifacts, self.receipts, self.courier, delivery_stage=stage)
        receipt = pipeline.run(JOB_ID, SPECS, self.producer)
        self.assertTrue(stage.used)
        self.assertEqual(receipt.status, d.RECEIPT_CONFIRMED)
        self.assertEqual(len(self.artifacts.artifact_files(JOB_ID)), len(SPECS))

    def test_runs_through_stub_broker_pipeline_and_worker(self):
        broker = StubBroker()
        broker.emit_after("process_boot")
        previous_broker = dramatiq.broker.global_broker
        dramatiq.set_broker(broker)
        worker = Worker(broker, worker_timeout=100, worker_threads=1)
        worker.start()
        try:

            @dramatiq.actor(actor_name="test_delivery_synthesize_050")
            def synthesize_actor(job_id):
                manifest = self.service.synthesize(job_id, SPECS, self.producer)
                return {
                    "job_id": job_id,
                    "status": manifest.status,
                    "artifact_count": len(manifest.artifacts),
                }

            @dramatiq.actor(actor_name="test_delivery_receipt_050")
            def receipt_actor(payload):
                receipt = self.service.deliver_job(payload["job_id"], specs=SPECS, producer=self.producer)
                return {"receipt_id": receipt.receipt_id, "status": receipt.status}

            pipe = dramatiq.pipeline([synthesize_actor.message(JOB_ID), receipt_actor.message()])
            pipe.run()
            broker.join("default", timeout=15000)

            self.assertEqual(broker.dead_letters, [])
            receipt = self.receipts.get_by_job(JOB_ID)
            self.assertIsNotNone(receipt)
            self.assertEqual(receipt.status, d.RECEIPT_CONFIRMED)
            self.assertEqual(len(self.artifacts.artifact_files(JOB_ID)), len(SPECS))
            self.assertEqual(self.courier.accepted_receipt_ids, [RECEIPT_ID])
        finally:
            worker.stop()
            dramatiq.set_broker(previous_broker)


if __name__ == "__main__":
    unittest.main(verbosity=2)
