from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import re
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping, Protocol, Sequence

from .errors import DramatiqError

__all__ = [
    "ARTIFACT_READY",
    "ARTIFACT_FAILED",
    "BATCH_PENDING",
    "BATCH_COMPLETE",
    "BATCH_PARTIAL",
    "RECEIPT_WRITTEN",
    "RECEIPT_SENT",
    "RECEIPT_CONFIRMED",
    "SYNTHESIS_COMPLETE_POINT",
    "RECEIPT_SEND_POINT",
    "CONFIRMATION_COMPLETE_POINT",
    "DeliveryError",
    "DeliveryTransientError",
    "BatchIncomplete",
    "ArtifactRecord",
    "BatchManifest",
    "Receipt",
    "ArtifactStore",
    "ReceiptStore",
    "ReceiptCourier",
    "FaultPlan",
    "FileSystemArtifactStore",
    "MemoryArtifactStore",
    "MemoryReceiptStore",
    "JsonReceiptStore",
    "StubReceiptCourier",
    "SynthesisStage",
    "DeliveryStage",
    "DeliveryService",
    "DeliveryPipeline",
]

# Artifact lifecycle states.
ARTIFACT_READY = "ready"
ARTIFACT_FAILED = "failed"

# Batch manifest lifecycle states.
BATCH_PENDING = "pending"
BATCH_COMPLETE = "complete"
BATCH_PARTIAL = "partial"

# Business receipt lifecycle states.
RECEIPT_WRITTEN = "written"
RECEIPT_SENT = "sent"
RECEIPT_CONFIRMED = "confirmed"

# Named choke points used by the in-memory fault double.
SYNTHESIS_COMPLETE_POINT = "synthesis_complete"
RECEIPT_SEND_POINT = "receipt_send"
CONFIRMATION_COMPLETE_POINT = "confirmation_complete"

FAULT_POINTS = (
    SYNTHESIS_COMPLETE_POINT,
    RECEIPT_SEND_POINT,
    CONFIRMATION_COMPLETE_POINT,
)

MANIFEST_NAME = "manifest.json"
_SAFE_SEGMENT_RE = re.compile(r"[^A-Za-z0-9._-]+")


def _safe_segment(value: str) -> str:
    """Return a filesystem-safe segment for a job or receipt id."""
    cleaned = _SAFE_SEGMENT_RE.sub("_", str(value)).strip("_.")
    return cleaned or "unnamed"


def _safe_filename(filename: str) -> str:
    """Return a deterministic, path-traversal-free artifact file name."""
    name = Path(str(filename)).name
    cleaned = _SAFE_SEGMENT_RE.sub("_", name).strip("_.")
    if not cleaned:
        cleaned = "artifact"
    if cleaned.startswith("."):
        cleaned = "artifact-" + cleaned
    return cleaned


def _atomic_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary_name = tempfile.mkstemp(prefix=".tmp-", dir=str(path.parent))
    temporary = Path(temporary_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    except BaseException:
        try:
            temporary.unlink()
        except OSError:
            pass
        raise


def _atomic_json(path: Path, payload: dict[str, Any]) -> None:
    data = json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    _atomic_write(path, data.encode("utf-8"))


class DeliveryError(DramatiqError):
    """Base class for errors raised by the delivery pipeline."""


class DeliveryTransientError(DeliveryError):
    """A failure that is safe to resolve by redelivering the same job."""


class BatchIncomplete(DeliveryError):
    """Raised when some artifacts failed, so the single receipt must wait.

    The manifest keeps the destination and error of every artifact, including
    the ones that failed, so operators can trace partial outcomes.
    """

    def __init__(self, job_id: str, failed_keys: Sequence[str]):
        self.job_id = job_id
        self.failed_keys = list(failed_keys)
        super().__init__(f"batch {job_id!r} is incomplete; failed artifacts: {', '.join(self.failed_keys)}")


@dataclass
class ArtifactRecord:
    """Destination and outcome of one synthesized artifact."""

    key: str
    filename: str
    destination: str
    status: str = ARTIFACT_READY
    checksum: str | None = None
    size: int = 0
    error: str | None = None
    attempts: int = 0

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "ArtifactRecord":
        fields = cls.__dataclass_fields__
        return cls(**{key: value for key, value in data.items() if key in fields})


@dataclass
class BatchManifest:
    """Persistent index of every artifact in a batch and its destination."""

    job_id: str
    artifacts: dict[str, ArtifactRecord] = field(default_factory=dict)
    status: str = BATCH_PENDING
    created_at: float = field(default_factory=time.time)
    updated_at: float = field(default_factory=time.time)

    def add(self, record: ArtifactRecord) -> None:
        self.artifacts[record.key] = record
        self.touch()

    def touch(self) -> None:
        self.updated_at = time.time()

    @property
    def ready(self) -> list[ArtifactRecord]:
        return [record for record in self.artifacts.values() if record.status == ARTIFACT_READY]

    @property
    def failed(self) -> list[ArtifactRecord]:
        return [record for record in self.artifacts.values() if record.status == ARTIFACT_FAILED]

    def to_dict(self) -> dict[str, Any]:
        return {
            "job_id": self.job_id,
            "status": self.status,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "artifacts": [record.to_dict() for record in self.artifacts.values()],
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "BatchManifest":
        manifest = cls(
            job_id=data["job_id"],
            status=data.get("status", BATCH_PENDING),
            created_at=data.get("created_at", time.time()),
            updated_at=data.get("updated_at", time.time()),
        )
        for item in data.get("artifacts", []):
            record = ArtifactRecord.from_dict(item)
            manifest.artifacts[record.key] = record
        return manifest


@dataclass
class Receipt:
    """The single business receipt handed to the initiator for a batch."""

    receipt_id: str
    job_id: str
    artifacts: list[dict[str, Any]]
    status: str = RECEIPT_WRITTEN
    created_at: float = field(default_factory=time.time)
    updated_at: float = field(default_factory=time.time)
    send_attempts: int = 0
    query_count: int = 0
    confirmed_at: float | None = None
    confirmation: dict[str, Any] = field(default_factory=dict)

    @staticmethod
    def receipt_id_for(job_id: str) -> str:
        return f"receipt-{_safe_segment(job_id)}"

    @classmethod
    def for_manifest(cls, manifest: BatchManifest) -> "Receipt":
        artifacts = [
            {
                "key": record.key,
                "filename": record.filename,
                "destination": record.destination,
                "checksum": record.checksum,
                "size": record.size,
            }
            for record in manifest.ready
        ]
        return cls(
            receipt_id=cls.receipt_id_for(manifest.job_id),
            job_id=manifest.job_id,
            artifacts=artifacts,
        )

    def touch(self) -> None:
        self.updated_at = time.time()

    def mark_sent(self) -> None:
        self.status = RECEIPT_SENT
        self.touch()

    def mark_confirmed(self, confirmation: Mapping[str, Any] | None = None) -> None:
        self.status = RECEIPT_CONFIRMED
        self.confirmed_at = time.time()
        if confirmation:
            self.confirmation = dict(confirmation)
        self.touch()

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "Receipt":
        fields = cls.__dataclass_fields__
        return cls(**{key: value for key, value in data.items() if key in fields})


class ArtifactStore(Protocol):
    """Destination and durability port for synthesized files."""

    def destination_for(self, job_id: str, filename: str) -> Path: ...

    def has_artifact(self, job_id: str, filename: str) -> bool: ...

    def put_artifact(self, job_id: str, key: str, filename: str, data: bytes) -> ArtifactRecord: ...

    def load_manifest(self, job_id: str) -> BatchManifest | None: ...

    def save_manifest(self, manifest: BatchManifest) -> None: ...


class ReceiptStore(Protocol):
    """Write-ahead storage for business receipts."""

    def put_receipt(self, receipt: Receipt) -> Receipt: ...

    def get_receipt(self, receipt_id: str) -> Receipt | None: ...

    def get_by_job(self, job_id: str) -> Receipt | None: ...


class ReceiptCourier(Protocol):
    """The external business receipt service (the customer-facing ticket)."""

    def send_receipt(self, receipt: Receipt) -> dict[str, Any]: ...

    def query_receipt(self, receipt_id: str) -> dict[str, Any] | None: ...

    def confirm_receipt(self, receipt_id: str) -> dict[str, Any]: ...


class FaultPlan:
    """Scripted one-shot failures at the three delivery choke points.

    The same plan is shared by the stages and the in-memory courier so a
    scenario can trip ``synthesis_complete``, ``receipt_send`` and
    ``confirmation_complete`` in order across redeliveries.
    """

    def __init__(self) -> None:
        self._remaining: dict[str, int] = {point: 0 for point in FAULT_POINTS}
        self._errors: dict[str, type[Exception]] = {}
        self._messages: dict[str, str] = {}
        self.fired_points: list[str] = []

    def fail_once(
        self,
        point: str,
        *,
        error: type[Exception] = DeliveryTransientError,
        message: str | None = None,
    ) -> "FaultPlan":
        return self.fail_times(point, 1, error=error, message=message)

    def fail_times(
        self,
        point: str,
        times: int,
        *,
        error: type[Exception] = DeliveryTransientError,
        message: str | None = None,
    ) -> "FaultPlan":
        if point not in FAULT_POINTS:
            raise ValueError(f"unknown fault point: {point!r}")
        self._remaining[point] = self._remaining.get(point, 0) + times
        self._errors[point] = error
        self._messages[point] = message or f"injected failure at {point}"
        return self

    def trip(self, point: str, **context: Any) -> None:
        remaining = self._remaining.get(point, 0)
        if remaining <= 0:
            return
        self._remaining[point] = remaining - 1
        self.fired_points.append(point)
        error_type = self._errors.get(point, DeliveryTransientError)
        message = self._messages.get(point, f"injected failure at {point}")
        if context:
            details = ", ".join(f"{key}={value}" for key, value in context.items())
            message = f"{message} ({details})"
        raise error_type(message)

    def hook(self, point: str, **context: Any) -> None:
        self.trip(point, **context)


class FileSystemArtifactStore:
    """Artifact store that writes real files under ``root``.

    Files land at deterministic destinations and are published via atomic
    replace, so retrying a batch never leaves duplicated or half-written
    artifacts behind.  ``manifest.json`` is the destination index used to
    trace every artifact, including failures.
    """

    def __init__(self, root: str | os.PathLike[str]) -> None:
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)

    def job_dir(self, job_id: str) -> Path:
        directory = self.root / _safe_segment(job_id)
        directory.mkdir(parents=True, exist_ok=True)
        return directory

    def destination_for(self, job_id: str, filename: str) -> Path:
        return self.job_dir(job_id) / _safe_filename(filename)

    def has_artifact(self, job_id: str, filename: str) -> bool:
        return self.destination_for(job_id, filename).is_file()

    def put_artifact(self, job_id: str, key: str, filename: str, data: bytes) -> ArtifactRecord:
        destination = self.destination_for(job_id, filename)
        _atomic_write(destination, data)
        return ArtifactRecord(
            key=key,
            filename=filename,
            destination=str(destination.resolve()),
            status=ARTIFACT_READY,
            checksum=hashlib.sha256(data).hexdigest(),
            size=len(data),
        )

    def manifest_path(self, job_id: str) -> Path:
        return self.job_dir(job_id) / MANIFEST_NAME

    def save_manifest(self, manifest: BatchManifest) -> None:
        _atomic_json(self.manifest_path(manifest.job_id), manifest.to_dict())

    def load_manifest(self, job_id: str) -> BatchManifest | None:
        path = self.manifest_path(job_id)
        if not path.is_file():
            return None
        return BatchManifest.from_dict(json.loads(path.read_text(encoding="utf-8")))

    def artifact_files(self, job_id: str) -> list[Path]:
        directory = self.job_dir(job_id)
        return [
            path
            for path in directory.iterdir()
            if path.is_file() and path.name != MANIFEST_NAME and not path.name.startswith(".tmp-")
        ]


class MemoryArtifactStore:
    """In-memory artifact store for fast, deterministic tests."""

    def __init__(self) -> None:
        self.files: dict[str, bytes] = {}
        self.manifests: dict[str, BatchManifest] = {}

    def _file_key(self, job_id: str, filename: str) -> str:
        return f"{_safe_segment(job_id)}/{_safe_filename(filename)}"

    def destination_for(self, job_id: str, filename: str) -> Path:
        return Path("<memory>") / _safe_segment(job_id) / _safe_filename(filename)

    def has_artifact(self, job_id: str, filename: str) -> bool:
        return self._file_key(job_id, filename) in self.files

    def put_artifact(self, job_id: str, key: str, filename: str, data: bytes) -> ArtifactRecord:
        self.files[self._file_key(job_id, filename)] = data
        destination = self.destination_for(job_id, filename)
        return ArtifactRecord(
            key=key,
            filename=filename,
            destination=str(destination),
            status=ARTIFACT_READY,
            checksum=hashlib.sha256(data).hexdigest(),
            size=len(data),
        )

    def save_manifest(self, manifest: BatchManifest) -> None:
        self.manifests[manifest.job_id] = manifest

    def load_manifest(self, job_id: str) -> BatchManifest | None:
        return self.manifests.get(job_id)

    def artifact_count(self, job_id: str) -> int:
        prefix = f"{_safe_segment(job_id)}/"
        return sum(1 for key in self.files if key.startswith(prefix))


class MemoryReceiptStore:
    """In-memory receipt store with at-most-one receipt per job."""

    def __init__(self) -> None:
        self.receipts: dict[str, Receipt] = {}

    def put_receipt(self, receipt: Receipt) -> Receipt:
        existing = self.receipts.get(receipt.receipt_id)
        if existing is not None and existing.job_id != receipt.job_id:
            raise DeliveryError(f"receipt id {receipt.receipt_id!r} is bound to job {existing.job_id!r}")
        self.receipts[receipt.receipt_id] = receipt
        return receipt

    def get_receipt(self, receipt_id: str) -> Receipt | None:
        return self.receipts.get(receipt_id)

    def get_by_job(self, job_id: str) -> Receipt | None:
        for receipt in self.receipts.values():
            if receipt.job_id == job_id:
                return receipt
        return None


class JsonReceiptStore:
    """Durable receipt store backed by one JSON file per receipt.

    This lets a redelivery run in a fresh worker process reconstruct the
    write-ahead receipt from disk.
    """

    def __init__(self, state_dir: str | os.PathLike[str]) -> None:
        self.state_dir = Path(state_dir)
        self.receipts_dir = self.state_dir / "receipts"
        self.receipts_dir.mkdir(parents=True, exist_ok=True)

    def _path(self, receipt_id: str) -> Path:
        return self.receipts_dir / f"{_safe_segment(receipt_id)}.json"

    def put_receipt(self, receipt: Receipt) -> Receipt:
        _atomic_json(self._path(receipt.receipt_id), receipt.to_dict())
        return receipt

    def get_receipt(self, receipt_id: str) -> Receipt | None:
        path = self._path(receipt_id)
        if not path.is_file():
            return None
        return Receipt.from_dict(json.loads(path.read_text(encoding="utf-8")))

    def get_by_job(self, job_id: str) -> Receipt | None:
        for path in sorted(self.receipts_dir.glob("*.json")):
            receipt = Receipt.from_dict(json.loads(path.read_text(encoding="utf-8")))
            if receipt.job_id == job_id:
                return receipt
        return None


class StubReceiptCourier:
    """In-memory stand-in for the customer/business receipt service.

    It records every operation for accounting and deduplicates accepted
    receipts by ``receipt_id``.  A shared :class:`FaultPlan` can make the
    send step fail at the ``receipt_send`` choke point.
    """

    def __init__(self, plan: FaultPlan | None = None) -> None:
        self.plan = plan or FaultPlan()
        self.remote: dict[str, dict[str, Any]] = {}
        self.calls: list[tuple[str, str]] = []
        self.send_calls = 0
        self.query_calls = 0
        self.confirm_calls = 0

    def _record(self, operation: str, receipt_id: str) -> None:
        self.calls.append((operation, receipt_id))

    def send_receipt(self, receipt: Receipt) -> dict[str, Any]:
        receipt_id = receipt.receipt_id
        self._record("send", receipt_id)
        self.send_calls += 1
        self.plan.trip(RECEIPT_SEND_POINT, receipt_id=receipt_id)

        state = self.remote.get(receipt_id)
        if state is None:
            state = {
                "receipt_id": receipt_id,
                "job_id": receipt.job_id,
                "status": RECEIPT_SENT,
                "confirmed": False,
                "artifacts": [dict(item) for item in receipt.artifacts],
            }
            self.remote[receipt_id] = state
        return dict(state)

    def query_receipt(self, receipt_id: str) -> dict[str, Any] | None:
        self._record("query", receipt_id)
        self.query_calls += 1
        state = self.remote.get(receipt_id)
        return None if state is None else dict(state)

    def confirm_receipt(self, receipt_id: str) -> dict[str, Any]:
        self._record("confirm", receipt_id)
        self.confirm_calls += 1
        state = self.remote.get(receipt_id)
        if state is None:
            raise DeliveryError(f"cannot confirm unknown receipt {receipt_id!r}")
        state["status"] = RECEIPT_CONFIRMED
        state["confirmed"] = True
        return dict(state)

    @property
    def accepted_receipt_ids(self) -> list[str]:
        return sorted(self.remote)


ArtifactProducer = Callable[[str, str], bytes]
BatchSpec = Sequence[tuple[str, str]]


class SynthesisStage:
    """Stage that synthesizes batch artifacts into an :class:`ArtifactStore`."""

    def __init__(self, service: "DeliveryService") -> None:
        self.service = service

    def __call__(self, job_id: str, specs: BatchSpec, producer: ArtifactProducer) -> BatchManifest:
        return self.service.synthesize(job_id, specs, producer)


class DeliveryStage:
    """Pluggable terminal delivery stage for a Dramatiq pipeline.

    It is a plain callable so it can be appended to a
    :class:`dramatiq.pipeline` after the synthesis actor or invoked directly
    from a Dramatiq actor.  The stage writes the receipt ahead of the
    external callback and reconciles against the business side before every
    handoff, making redelivery safe.
    """

    def __init__(self, service: "DeliveryService") -> None:
        self.service = service

    def __call__(
        self,
        job_id: str,
        specs: BatchSpec | None = None,
        producer: ArtifactProducer | None = None,
        *,
        manifest: BatchManifest | None = None,
    ) -> Receipt:
        return self.service.deliver_job(job_id, specs=specs, producer=producer, manifest=manifest)


class DeliveryService:
    """Coordinates synthesis, receipt write-ahead and business reconciliation.

    Parameters:
      artifacts: Destination store for real (or in-memory) artifacts.
      receipts: Durable store for the single business receipt per job.
      courier: The external business receipt service with query support.
      plan: Optional scripted fault plan shared with the courier.
    """

    def __init__(
        self,
        artifacts: ArtifactStore,
        receipts: ReceiptStore,
        courier: ReceiptCourier,
        plan: FaultPlan | None = None,
    ) -> None:
        self.artifacts = artifacts
        self.receipts = receipts
        self.courier = courier
        self.plan = plan or getattr(courier, "plan", None) or FaultPlan()
        self.producer_calls: dict[str, int] = {}

    def synthesize(self, job_id: str, specs: BatchSpec, producer: ArtifactProducer) -> BatchManifest:
        manifest = self.artifacts.load_manifest(job_id) or BatchManifest(job_id=job_id)
        self.producer_calls.setdefault(job_id, 0)

        for key, filename in specs:
            record = manifest.artifacts.get(key)
            if record is not None and record.status == ARTIFACT_READY:
                if self.artifacts.has_artifact(job_id, filename):
                    continue
                record.status = ARTIFACT_FAILED
                record.error = "destination missing after successful synthesis"

            if record is None:
                record = ArtifactRecord(
                    key=key,
                    filename=filename,
                    destination=str(self.artifacts.destination_for(job_id, filename)),
                )
                manifest.add(record)

            record.attempts += 1
            try:
                data = producer(key, filename)
                self.producer_calls[job_id] += 1
                written = self.artifacts.put_artifact(job_id, key, filename, data)
                record.status = ARTIFACT_READY
                record.checksum = written.checksum
                record.size = written.size
                record.destination = written.destination
                record.error = None
            except Exception as exc:  # noqa: BLE001 - partial failures are recorded
                record.status = ARTIFACT_FAILED
                record.error = f"{type(exc).__name__}: {exc}"
            manifest.status = BATCH_PARTIAL if manifest.failed else BATCH_COMPLETE
            self.artifacts.save_manifest(manifest)

        manifest.status = BATCH_PARTIAL if manifest.failed else BATCH_COMPLETE
        self.artifacts.save_manifest(manifest)
        self.plan.hook(SYNTHESIS_COMPLETE_POINT, job_id=job_id)
        return manifest

    def deliver_job(
        self,
        job_id: str,
        specs: BatchSpec | None = None,
        producer: ArtifactProducer | None = None,
        *,
        manifest: BatchManifest | None = None,
    ) -> Receipt:
        if manifest is None:
            if specs is None or producer is None:
                raise ValueError("specs and producer are required without a manifest")
            manifest = self.synthesize(job_id, specs, producer)

        if manifest.status != BATCH_COMPLETE or manifest.failed:
            raise BatchIncomplete(job_id, [record.key for record in manifest.failed])

        receipt = self.receipts.get_by_job(job_id)
        if receipt is None:
            receipt = Receipt.for_manifest(manifest)
            self.receipts.put_receipt(receipt)

        return self.reconcile(receipt)

    def reconcile(self, receipt: Receipt) -> Receipt:
        """Reconcile a durable receipt with the business side.

        The business service is always queried first.  An unknown receipt is
        delivered with the deterministic idempotency key; a receipt that is
        already sent or confirmed is adopted instead of being handed out
        again.
        """
        remote = self.courier.query_receipt(receipt.receipt_id)
        receipt.query_count += 1

        if remote is None:
            # The business side has no ticket yet.  Send with the
            # deterministic receipt id as the idempotency key and adopt
            # the state returned by the send.
            remote = self.courier.send_receipt(receipt)
            receipt.send_attempts += 1
            receipt.mark_sent()
            self.receipts.put_receipt(receipt)
        elif remote.get("status") == RECEIPT_SENT:
            receipt.mark_sent()
            self.receipts.put_receipt(receipt)
        elif remote.get("status") == RECEIPT_CONFIRMED:
            receipt.mark_sent()
            self.receipts.put_receipt(receipt)

        if not bool(remote.get("confirmed")):
            self.courier.confirm_receipt(receipt.receipt_id)
            # The external confirmation is already committed.  Tripping here
            # simulates a crash while completing the local confirmation; the
            # next redelivery recognizes the confirmed action via query.
            self.plan.hook(CONFIRMATION_COMPLETE_POINT, receipt_id=receipt.receipt_id)
            receipt.mark_confirmed({"remote_confirmed": True})
            self.receipts.put_receipt(receipt)
        else:
            receipt.mark_confirmed(dict(remote))
            self.receipts.put_receipt(receipt)

        return receipt

    def poll_receipt(self, job_id: str) -> Receipt:
        """Answer a customer/operator inquiry by querying the receipt.

        Polling never regenerates artifacts or resends the receipt; it only
        reconciles the local state with the business side.
        """
        receipt = self.receipts.get_by_job(job_id)
        if receipt is None:
            raise DeliveryError(f"no receipt has been written for job {job_id!r}")
        return self.reconcile(receipt)

    def trace_destinations(self, job_id: str) -> list[dict[str, Any]]:
        """Return the destination audit rows for a batch.

        Rows include failed artifacts with their planned destination and
        error, so partial failures remain traceable from the manifest.
        """
        manifest = self.artifacts.load_manifest(job_id)
        if manifest is None:
            return []
        return [record.to_dict() for record in manifest.artifacts.values()]


class DeliveryPipeline:
    """A pipeline with a pluggable terminal delivery stage.

    Parameters:
      artifacts: Artifact destination store.
      receipts: Receipt write-ahead store.
      courier: External business receipt double/service.
      plan: Optional fault plan for failure-injection scenarios.
      synthesis_stage: Override the synthesis stage.
      delivery_stage: Override the delivery stage (the pluggable point).
    """

    def __init__(
        self,
        artifacts: ArtifactStore,
        receipts: ReceiptStore,
        courier: ReceiptCourier,
        plan: FaultPlan | None = None,
        *,
        synthesis_stage: SynthesisStage | None = None,
        delivery_stage: DeliveryStage | None = None,
    ) -> None:
        self.service = DeliveryService(artifacts, receipts, courier, plan)
        self.synthesis = synthesis_stage or SynthesisStage(self.service)
        self.delivery = delivery_stage or DeliveryStage(self.service)

    def run(self, job_id: str, specs: BatchSpec, producer: ArtifactProducer) -> Receipt:
        """Run synthesis followed by the delivery stage for one batch."""
        manifest = self.synthesis(job_id, specs, producer)
        return self.delivery(job_id, manifest=manifest)

    def redeliver(self, job_id: str, specs: BatchSpec, producer: ArtifactProducer) -> Receipt:
        """Resume a batch after a failure; safe to call repeatedly."""
        return self.run(job_id, specs, producer)

    def poll_receipt(self, job_id: str) -> Receipt:
        return self.service.poll_receipt(job_id)

    def trace_destinations(self, job_id: str) -> list[dict[str, Any]]:
        return self.service.trace_destinations(job_id)
