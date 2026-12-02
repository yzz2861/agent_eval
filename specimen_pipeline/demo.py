"""Deterministic synthetic specimen-batch fixtures for demos and tests."""

from __future__ import annotations

from pathlib import Path


def create_specimen_batch(batch_dir: Path | str,
                          count: int = 12,
                          prefix: str = "IMG") -> list[Path]:
    """Create count deterministic raw specimen files under raw/.

    The files mimic original camera inputs (a small text header plus a
    deterministic byte payload).  Content varies per index so fingerprints,
    color features and recognition labels differ across specimens.
    """
    batch_dir = Path(batch_dir)
    raw_dir = batch_dir / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)
    paths: list[Path] = []
    for index in range(1, count + 1):
        specimen_id = f"{prefix}-{index:04d}"
        payload = bytes(
            (index * 37 + position * 13 + (position // 7) * index) & 0xFF
            for position in range(256)
        )
        data = (
            b"SPECIMEN-RAW/v1\n"
            + f"id={specimen_id}\n".encode("utf-8")
            + b"source=demo-fixture\n"
            + payload
        )
        path = raw_dir / f"{specimen_id}.raw"
        path.write_bytes(data)
        paths.append(path)
    return paths
