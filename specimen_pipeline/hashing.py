"""Canonical hashing and file fingerprinting for stage input summaries.

The checkpoint mechanism binds every reusable stage record to an *input
summary*: a stable SHA-256 digest over the batch id, the stage name, the
fingerprints of all input files, the digests of upstream stage outputs and
the effective stage configuration.  Any change to one of those components
changes the summary and forces the stage to be recomputed.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Iterable

_CHUNK_SIZE = 1 << 20


def canonical_json(obj: Any) -> bytes:
    """Serialize ``obj`` to stable, sorted-key UTF-8 JSON bytes."""

    def default(value: Any) -> Any:
        if hasattr(value, "to_dict") and callable(value.to_dict):
            return value.to_dict()
        if isinstance(value, Path):
            return str(value)
        if isinstance(value, (set, frozenset, tuple)):
            return list(value)
        raise TypeError(f"Object of type {type(value).__name__} is not JSON serializable")

    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=default,
    ).encode("utf-8")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path | str, chunk_size: int = _CHUNK_SIZE) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(chunk_size), b""):
            digest.update(chunk)
    return digest.hexdigest()


def file_fingerprint(path: Path, relpath: str | None = None) -> dict[str, Any]:
    """Return the ``{path, size, sha256}`` fingerprint of one file."""
    stat = path.stat()
    return {
        "path": relpath or path.name,
        "size": stat.st_size,
        "sha256": sha256_file(path),
    }


def fingerprint_tree(root: Path | str, subdir: str | Path = ".") -> list[dict[str, Any]]:
    """Fingerprint every regular file under ``root/subdir``.

    Paths are reported relative to ``root`` so the summary is independent of
    the absolute workspace location (important when a batch directory is
    moved or the verification runs in a fresh temp directory).
    """
    root = Path(root)
    base = root / subdir
    if not base.exists():
        return []
    entries: list[dict[str, Any]] = []
    for path in sorted(base.rglob("*")):
        if not path.is_file() or path.name.startswith("."):
            continue
        relpath = path.relative_to(root).as_posix()
        entries.append(file_fingerprint(path, relpath))
    return sorted(entries, key=lambda entry: entry["path"])


def digest_entries(entries: Iterable[dict[str, Any]]) -> str:
    """Aggregate a list of file/manifest entries into one SHA-256 digest."""
    normalized = sorted(entries, key=lambda entry: str(entry.get("path", "")))
    return sha256_bytes(canonical_json(normalized))


def digest_detail(detail: dict[str, Any]) -> str:
    """Compute the stage input summary digest from a detail payload."""
    return sha256_bytes(canonical_json(detail))

