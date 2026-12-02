"""Reference implementations of the three specimen-batch stages.

The stage-record/checkpoint/reuse mechanics are the subject of this change;
the image-codec/recognition/color logic here is a deterministic,
dependency-free reference stand-in so the restart-and-redelivery scenario is
reproducible offline.  Production deployments keep the same function
signatures and swap in a real transcoder / recognition model / color indexer.

Batch directory layout::

    <batch_dir>/
      raw/                     # original specimen images (stage 1 inputs)
      artifacts/
        transcode/             # stage 1: transcoded images + original_index.json
        sample/                # stage 2: selected.json + recognitions.json
        color/                 # stage 3: color_index.json
"""

from __future__ import annotations

import json
import math
import os
import random
import struct
import zlib
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from .hashing import (
    digest_entries,
    file_fingerprint,
    fingerprint_tree,
    sha256_bytes,
)
from .records import (
    STAGE_COLOR_INDEX,
    STAGE_SAMPLE_RECOGNIZE,
    STAGE_TRANSCODE,
)

RAW_DIR = Path("raw")
ARTIFACTS_DIR = Path("artifacts")
STAGE_OUTPUT_DIRS: dict[str, Path] = {
    STAGE_TRANSCODE: ARTIFACTS_DIR / "transcode",
    STAGE_SAMPLE_RECOGNIZE: ARTIFACTS_DIR / "sample",
    STAGE_COLOR_INDEX: ARTIFACTS_DIR / "color",
}
ORIGINAL_INDEX_NAME = "original_index.json"
SELECTED_NAME = "selected.json"
RECOGNITIONS_NAME = "recognitions.json"
COLOR_INDEX_NAME = "color_index.json"

TX_MAGIC = b"TX1\x01"

RECOGNITION_LABELS = (
    "鳞翅目标本",
    "鞘翅目标本",
    "植物叶片",
    "矿物切片",
    "织物样本",
)


# ---------------------------------------------------------------------------
# Stage configuration (the config snapshot is part of the input summary)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class TranscodeConfig:
    codec: str = "tx1-zlib-v1"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class SamplingConfig:
    """Sampling configuration for stage 2.

    sample_rate is the fraction of indexed specimens to recognize; seed
    makes the deterministic selection reproducible.
    """

    sample_rate: float = 0.5
    seed: int = 20261203
    min_samples: int = 1

    def __post_init__(self) -> None:
        if not 0.0 < self.sample_rate <= 1.0:
            raise ValueError("sample_rate must be in (0, 1]")
        if self.min_samples < 0:
            raise ValueError("min_samples must be non-negative")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ColorIndexConfig:
    bucket_step: int = 64

    def __post_init__(self) -> None:
        if self.bucket_step <= 0:
            raise ValueError("bucket_step must be positive")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


STAGE_CONFIG_TYPES = {
    STAGE_TRANSCODE: TranscodeConfig,
    STAGE_SAMPLE_RECOGNIZE: SamplingConfig,
    STAGE_COLOR_INDEX: ColorIndexConfig,
}


def config_from_dict(stage: str, data: dict[str, Any]) -> Any:
    return STAGE_CONFIG_TYPES[stage](**data)


# ---------------------------------------------------------------------------
# Deterministic helpers
# ---------------------------------------------------------------------------


def atomic_write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp-{random.randrange(1 << 30):08x}")
    try:
        with open(tmp, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            tmp.unlink()


def atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    atomic_write_bytes(
        path,
        (json.dumps(payload, ensure_ascii=False, indent=2) + "\n").encode("utf-8"),
    )


def mean_rgb(data: bytes, limit: int = 4096) -> list[int]:
    """Deterministic stand-in dominant-color feature.

    Real deployments decode pixels and build color histograms; the synthetic
    fixtures are not real images, so the profile blends coarse byte means
    with the content digest to keep the color index spread across buckets.
    """
    sample = data[:limit]
    if not sample:
        return [0, 0, 0]
    channels = [sample[channel::3] for channel in range(3)]
    channel_means = [
        sum(channel) // max(1, len(channel)) for channel in channels
    ]
    digest = bytes.fromhex(sha256_bytes(data))
    return [
        channel_means[index] // 2 + digest[index] // 2
        for index in range(3)
    ]


def transcode_bytes(raw: bytes, source_name: str, source_sha256: str,
                    codec: str) -> bytes:
    """Wrap raw specimen bytes in the deterministic TX1 container.

    The container records the codec, source name, source digest, original
    length and a zlib-compressed payload.  It stands in for a real image
    re-encode while producing real, checksumable artifacts.
    """
    name_bytes = source_name.encode("utf-8")
    payload = zlib.compress(raw, level=6)
    codec_field = codec.encode("ascii", errors="replace")[:16].ljust(16, b"\x00")
    out = bytearray()
    out += TX_MAGIC
    out += codec_field
    out += struct.pack(">H", len(name_bytes))
    out += name_bytes
    out += source_sha256.encode("ascii")
    out += struct.pack(">I", len(raw))
    out += struct.pack(">I", len(payload))
    out += payload
    return bytes(out)


def select_sample(images: list[dict[str, Any]],
                  config: SamplingConfig) -> list[dict[str, Any]]:
    """Deterministic seeded sampling of the indexed specimens."""
    count = len(images)
    wanted = math.ceil(count * config.sample_rate - 1e-9)
    k = min(count, max(config.min_samples, wanted)) if count else 0
    rng = random.Random(f"{config.seed}|{config.sample_rate}|{count}")
    return rng.sample(images, k)


def recognize(image: dict[str, Any]) -> dict[str, Any]:
    """Deterministic stand-in for the recognition model."""
    digest = bytes.fromhex(image["sha256"])
    label = RECOGNITION_LABELS[digest[0] % len(RECOGNITION_LABELS)]
    confidence = round(0.70 + (digest[1] / 255.0) * 0.29, 4)
    return {
        "image_id": image["id"],
        "label": label,
        "confidence": confidence,
        "dominant_rgb": list(image.get("mean_rgb", [0, 0, 0])),
        "feature_hash": image["sha256"][:16],
    }


def color_bucket(rgb: list[int], step: int) -> tuple[int, int, int]:
    return (rgb[0] // step, rgb[1] // step, rgb[2] // step)


# ---------------------------------------------------------------------------
# Stage 1: original-image transcoding and the original image index
# ---------------------------------------------------------------------------


def run_transcode(batch_dir: Path | str,
                  config: TranscodeConfig,
                  batch_id: str) -> dict[str, Any]:
    batch_dir = Path(batch_dir)
    raw_dir = batch_dir / RAW_DIR
    if not raw_dir.is_dir():
        raise FileNotFoundError(f"raw specimen directory missing: {raw_dir}")
    output_dir = batch_dir / STAGE_OUTPUT_DIRS[STAGE_TRANSCODE]
    output_dir.mkdir(parents=True, exist_ok=True)

    raw_files = sorted(
        path for path in raw_dir.iterdir()
        if path.is_file() and not path.name.startswith(".")
    )
    if not raw_files:
        raise ValueError(f"no raw specimen images under {raw_dir}")

    images: list[dict[str, Any]] = []
    for source in raw_files:
        raw = source.read_bytes()
        source_sha = sha256_bytes(raw)
        transcoded = transcode_bytes(raw, source.name, source_sha, config.codec)
        target = output_dir / f"{source.stem}.tx1"
        atomic_write_bytes(target, transcoded)
        images.append({
            "id": source.stem,
            "source_name": source.name,
            "source_relpath": source.relative_to(batch_dir).as_posix(),
            "size": len(raw),
            "sha256": source_sha,
            "transcoded_relpath": target.relative_to(batch_dir).as_posix(),
            "transcoded_sha256": sha256_bytes(transcoded),
            "mean_rgb": mean_rgb(raw),
        })

    index_payload = {
        "schema": "specimen-original-index/v1",
        "batch_id": batch_id,
        "codec": config.codec,
        "image_count": len(images),
        "images": images,
    }
    atomic_write_json(output_dir / ORIGINAL_INDEX_NAME, index_payload)

    manifest = fingerprint_tree(batch_dir, STAGE_OUTPUT_DIRS[STAGE_TRANSCODE])
    return {
        "stage": STAGE_TRANSCODE,
        "output_dir": str(output_dir),
        "key_file": ORIGINAL_INDEX_NAME,
        "output_files": manifest,
        "output_digest": digest_entries(manifest),
        "metrics": {"image_count": len(images)},
    }


# ---------------------------------------------------------------------------
# Stage 2: sampling recognition
# ---------------------------------------------------------------------------


def _load_original_index(batch_dir: Path) -> dict[str, Any]:
    path = batch_dir / STAGE_OUTPUT_DIRS[STAGE_TRANSCODE] / ORIGINAL_INDEX_NAME
    if not path.exists():
        raise FileNotFoundError(f"stage 1 original index missing: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def run_sample_recognize(batch_dir: Path | str,
                          config: SamplingConfig,
                          batch_id: str) -> dict[str, Any]:
    batch_dir = Path(batch_dir)
    index = _load_original_index(batch_dir)
    images = index["images"]
    selected = select_sample(images, config)
    results = [recognize(image) for image in selected]

    output_dir = batch_dir / STAGE_OUTPUT_DIRS[STAGE_SAMPLE_RECOGNIZE]
    output_dir.mkdir(parents=True, exist_ok=True)

    selected_payload = {
        "schema": "specimen-sampling/v1",
        "batch_id": batch_id,
        "config": config.to_dict(),
        "selected_count": len(selected),
        "selected_ids": [image["id"] for image in selected],
    }
    atomic_write_json(output_dir / SELECTED_NAME, selected_payload)

    recognition_payload = {
        "schema": "specimen-recognition/v1",
        "batch_id": batch_id,
        "config": config.to_dict(),
        "recognition_count": len(results),
        "results": results,
    }
    atomic_write_json(output_dir / RECOGNITIONS_NAME, recognition_payload)

    manifest = fingerprint_tree(batch_dir, STAGE_OUTPUT_DIRS[STAGE_SAMPLE_RECOGNIZE])
    return {
        "stage": STAGE_SAMPLE_RECOGNIZE,
        "output_dir": str(output_dir),
        "key_file": RECOGNITIONS_NAME,
        "output_files": manifest,
        "output_digest": digest_entries(manifest),
        "metrics": {
            "selected_count": len(selected),
            "sample_rate": config.sample_rate,
        },
    }


# ---------------------------------------------------------------------------
# Stage 3: color index
# ---------------------------------------------------------------------------


def run_color_index(batch_dir: Path | str,
                    config: ColorIndexConfig,
                    batch_id: str) -> dict[str, Any]:
    batch_dir = Path(batch_dir)
    recognition_path = (
        batch_dir / STAGE_OUTPUT_DIRS[STAGE_SAMPLE_RECOGNIZE] / RECOGNITIONS_NAME
    )
    if not recognition_path.exists():
        raise FileNotFoundError(f"stage 2 recognitions missing: {recognition_path}")
    recognitions = json.loads(recognition_path.read_text(encoding="utf-8"))
    index = _load_original_index(batch_dir)
    source_by_id = {image["id"]: image for image in index["images"]}

    buckets: dict[tuple[int, int, int], list[dict[str, Any]]] = {}
    for result in recognitions["results"]:
        key = color_bucket(result["dominant_rgb"], config.bucket_step)
        source = source_by_id.get(result["image_id"], {})
        buckets.setdefault(key, []).append({
            "image_id": result["image_id"],
            "label": result["label"],
            "source_name": source.get("source_name"),
        })

    bucket_payloads = []
    for key in sorted(buckets):
        entries = sorted(buckets[key], key=lambda item: item["image_id"])
        center = [
            min(255, channel * config.bucket_step + config.bucket_step // 2)
            for channel in key
        ]
        bucket_payloads.append({
            "bucket": f"r{key[0]}-g{key[1]}-b{key[2]}",
            "quantized_rgb": list(key),
            "center_rgb": center,
            "count": len(entries),
            "items": entries,
            "image_ids": [entry["image_id"] for entry in entries],
        })

    payload = {
        "schema": "specimen-color-index/v1",
        "batch_id": batch_id,
        "bucket_step": config.bucket_step,
        "recognized_count": len(recognitions["results"]),
        "bucket_count": len(bucket_payloads),
        "buckets": bucket_payloads,
    }
    output_dir = batch_dir / STAGE_OUTPUT_DIRS[STAGE_COLOR_INDEX]
    output_dir.mkdir(parents=True, exist_ok=True)
    atomic_write_json(output_dir / COLOR_INDEX_NAME, payload)

    manifest = fingerprint_tree(batch_dir, STAGE_OUTPUT_DIRS[STAGE_COLOR_INDEX])
    return {
        "stage": STAGE_COLOR_INDEX,
        "output_dir": str(output_dir),
        "key_file": COLOR_INDEX_NAME,
        "output_files": manifest,
        "output_digest": digest_entries(manifest),
        "metrics": {"bucket_count": len(bucket_payloads)},
    }


STAGE_RUNNERS = {
    STAGE_TRANSCODE: run_transcode,
    STAGE_SAMPLE_RECOGNIZE: run_sample_recognize,
    STAGE_COLOR_INDEX: run_color_index,
}


# ---------------------------------------------------------------------------
# Output validity checks (re-run on every redelivery candidate)
# ---------------------------------------------------------------------------


def verify_manifest(batch_dir: Path | str,
                    output_files: list[dict[str, Any]]) -> tuple[bool, list[str]]:
    """Check every manifest file exists with matching size and SHA-256."""
    batch_dir = Path(batch_dir)
    problems: list[str] = []
    for entry in output_files:
        path = batch_dir / entry["path"]
        if not path.is_file():
            problems.append(f"missing output file: {entry['path']}")
            continue
        actual = file_fingerprint(path, entry["path"])
        if actual["size"] != entry.get("size"):
            problems.append(
                f"size mismatch for {entry['path']}: "
                f"expected {entry.get('size')}, got {actual['size']}"
            )
        if actual["sha256"] != entry.get("sha256"):
            problems.append(f"checksum mismatch for {entry['path']}")
    return not problems, problems


def validate_stage_output(stage: str, batch_dir: Path | str,
                          config_data: dict[str, Any]) -> dict[str, Any]:
    """Stage-specific semantic validation of committed outputs.

    Returns ok flag plus human-readable checks/problems and metrics.
    """
    batch_dir = Path(batch_dir)
    checks: list[str] = []
    problems: list[str] = []
    metrics: dict[str, Any] = {}

    if stage == STAGE_TRANSCODE:
        index_path = batch_dir / STAGE_OUTPUT_DIRS[stage] / ORIGINAL_INDEX_NAME
        if not index_path.is_file():
            return {
                "ok": False,
                "checks": [f"missing {ORIGINAL_INDEX_NAME}"],
                "problems": [f"missing {ORIGINAL_INDEX_NAME}"],
                "metrics": {},
            }
        index = json.loads(index_path.read_text(encoding="utf-8"))
        images = index.get("images", [])
        metrics["image_count"] = len(images)
        if index.get("image_count") != len(images):
            problems.append("index image_count does not match images list")
        raw_dir = batch_dir / RAW_DIR
        raw_count = len([
            path for path in raw_dir.iterdir()
            if path.is_file() and not path.name.startswith(".")
        ]) if raw_dir.is_dir() else 0
        if raw_count != len(images):
            problems.append(
                f"raw count {raw_count} != indexed count {len(images)}"
            )
        for image in images:
            source = batch_dir / image["source_relpath"]
            transcoded = batch_dir / image["transcoded_relpath"]
            if not source.is_file():
                problems.append(f"raw source missing: {image['source_relpath']}")
            elif sha256_bytes(source.read_bytes()) != image["sha256"]:
                problems.append(f"raw checksum changed: {image['id']}")
            if not transcoded.is_file():
                problems.append(
                    f"transcoded artifact missing: {image['transcoded_relpath']}"
                )
            elif sha256_bytes(transcoded.read_bytes()) != image["transcoded_sha256"]:
                problems.append(f"transcoded checksum changed: {image['id']}")
        checks.append(f"validated original index with {len(images)} images")

    elif stage == STAGE_SAMPLE_RECOGNIZE:
        config = SamplingConfig(**config_data)
        index = _load_original_index(batch_dir)
        selected_path = batch_dir / STAGE_OUTPUT_DIRS[stage] / SELECTED_NAME
        recognitions_path = batch_dir / STAGE_OUTPUT_DIRS[stage] / RECOGNITIONS_NAME
        if not selected_path.is_file() or not recognitions_path.is_file():
            return {
                "ok": False,
                "checks": ["missing sampling outputs"],
                "problems": ["missing sampling outputs"],
                "metrics": {},
            }
        selected = json.loads(selected_path.read_text(encoding="utf-8"))
        recognitions = json.loads(recognitions_path.read_text(encoding="utf-8"))
        expected_ids = [image["id"] for image in select_sample(index["images"], config)]
        if selected.get("selected_ids") != expected_ids:
            problems.append("selected_ids do not match deterministic sampling config")
        results = recognitions.get("results", [])
        if len(results) != selected.get("selected_count"):
            problems.append("recognition count != selected count")
        result_ids = [item["image_id"] for item in results]
        if sorted(result_ids) != sorted(selected.get("selected_ids", [])):
            problems.append("recognition ids do not match selected ids")
        for item in results:
            if not item.get("label") or len(item.get("dominant_rgb", [])) != 3:
                problems.append(f"malformed recognition record: {item.get('image_id')}")
        metrics["selected_count"] = len(results)
        checks.append(f"validated sampling for {len(results)} specimens")

    elif stage == STAGE_COLOR_INDEX:
        config = ColorIndexConfig(**config_data)
        path = batch_dir / STAGE_OUTPUT_DIRS[stage] / COLOR_INDEX_NAME
        if not path.is_file():
            return {
                "ok": False,
                "checks": [f"missing {COLOR_INDEX_NAME}"],
                "problems": [f"missing {COLOR_INDEX_NAME}"],
                "metrics": {},
            }
        index_payload = json.loads(path.read_text(encoding="utf-8"))
        recognitions_path = (
            batch_dir / STAGE_OUTPUT_DIRS[STAGE_SAMPLE_RECOGNIZE] / RECOGNITIONS_NAME
        )
        recognitions = json.loads(recognitions_path.read_text(encoding="utf-8"))
        expected_buckets: dict[tuple[int, int, int], list[str]] = {}
        for result in recognitions["results"]:
            key = color_bucket(result["dominant_rgb"], config.bucket_step)
            expected_buckets.setdefault(key, []).append(result["image_id"])
        actual = {
            tuple(bucket["quantized_rgb"]): sorted(bucket["image_ids"])
            for bucket in index_payload.get("buckets", [])
        }
        expected = {key: sorted(ids) for key, ids in expected_buckets.items()}
        if actual != expected:
            problems.append("color buckets do not match recognition colors/config")
        if index_payload.get("bucket_step") != config.bucket_step:
            problems.append("bucket_step in index differs from record config")
        metrics["bucket_count"] = len(actual)
        checks.append(f"validated color index with {len(actual)} buckets")
    else:
        return {
            "ok": False,
            "checks": [f"unknown stage: {stage}"],
            "problems": [f"unknown stage: {stage}"],
            "metrics": {},
        }

    return {"ok": not problems, "checks": checks, "problems": problems,
            "metrics": metrics}
