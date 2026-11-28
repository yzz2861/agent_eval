# Copyright 2026, the TUF contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Pre-release quota checks for TUF targets metadata."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from tuf.api.metadata import TargetFile, Targets


class QuotaMaterial(StrEnum):
    """Material required to classify an incomplete target entry."""

    CHANNEL = "channel"
    LENGTH = "length"
    HASH = "hash"
    VERIFICATION = "verification"


@dataclass(frozen=True)
class QuotaLimits:
    """Release capacities for a set of channels."""

    channels: Mapping[str, int]
    region: str | None = None


@dataclass(frozen=True)
class MissingMaterial:
    """A target that cannot yet be classified as reusable storage."""

    target_path: str
    materials: tuple[QuotaMaterial, ...]
    reason: str


@dataclass(frozen=True)
class QuotaViolation:
    """The first channel whose upper-bound quota is exceeded."""

    channel: str
    region: str | None
    capacity: int
    reusable_bytes: int
    non_reusable_bytes: int
    upper_bound_bytes: int
    missing_materials: tuple[MissingMaterial, ...]


@dataclass(frozen=True)
class QuotaCheckResult:
    """Channel accounting produced by a release quota precheck."""

    allowed: bool
    first_violation: QuotaViolation | None = None
    reusable_bytes: Mapping[str, int] = field(default_factory=dict)
    non_reusable_bytes: Mapping[str, int] = field(default_factory=dict)
    upper_bound_bytes: Mapping[str, int] = field(default_factory=dict)
    missing_materials: Mapping[str, tuple[MissingMaterial, ...]] = field(
        default_factory=dict
    )
    unassigned_materials: tuple[MissingMaterial, ...] = ()


def _custom_value(custom: Any, key: str) -> Any:  # noqa: ANN401
    if not isinstance(custom, Mapping):
        return None
    nested = custom.get("custom")
    if isinstance(nested, Mapping) and key in nested:
        return nested[key]
    return custom.get(key)


def _as_bool(value: Any) -> bool:  # noqa: ANN401
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.lower() in {"1", "true", "yes", "on"}
    if isinstance(value, int):
        return value != 0
    return False


def _target_channels(target: TargetFile) -> tuple[str, ...]:
    value = _custom_value(target.custom, "channels")
    if value is None:
        value = _custom_value(target.custom, "channel")

    if isinstance(value, str):
        return tuple(part.strip() for part in value.split(",") if part.strip())
    if isinstance(value, Iterable) and not isinstance(value, (bytes, str)):
        return tuple(str(part) for part in value)
    if value is not None:
        return (str(value),)
    return ()


def _is_reuse_forbidden(target: TargetFile) -> bool:
    custom = target.custom
    candidates = (
        "reuse_forbidden",
        "no_reuse",
        "prevent_reuse",
        "reuse_prohibited",
        "channel_reuse_forbidden",
    )
    return any(_as_bool(_custom_value(custom, key)) for key in candidates)


def _is_verified(target: TargetFile) -> bool:
    custom = target.custom
    if _as_bool(_custom_value(custom, "verified")):
        return True
    if _as_bool(_custom_value(custom, "is_verified")):
        return True
    return _custom_value(custom, "verification_status") in {
        "verified",
        "complete",
        "passed",
    }


def _missing_materials(target: TargetFile) -> tuple[QuotaMaterial, ...]:
    materials: list[QuotaMaterial] = []
    if target.length < 0:
        materials.append(QuotaMaterial.LENGTH)
    if not target.hashes or not all(target.hashes.values()):
        materials.append(QuotaMaterial.HASH)
    if not _is_verified(target):
        materials.append(QuotaMaterial.VERIFICATION)
    return tuple(materials)


def _target_identity(
    target: TargetFile,
) -> tuple[int, frozenset[tuple[str, str]]]:
    return target.length, frozenset(target.hashes.items())


def _iter_targets(
    targets: Iterable[Targets],
) -> Iterable[tuple[str, TargetFile]]:
    for role_targets in targets:
        yield from role_targets.targets.items()


def _validate_channels(
    target_channels: tuple[str, ...],
    configured_channels: tuple[str, ...],
) -> tuple[str, ...]:
    unknown_channels = sorted(set(target_channels) - set(configured_channels))
    if unknown_channels:
        raise ValueError(
            "No quota configured for channels: " + ", ".join(unknown_channels)
        )
    return target_channels


def _account_target(
    target: TargetFile,
    channel: str,
    reusable: dict[str, int],
    non_reusable: dict[str, int],
    upper_bound: dict[str, int],
    missing: dict[str, list[MissingMaterial]],
    missing_entry: MissingMaterial | None,
    reused_identities: dict[str, set[tuple[int, frozenset[tuple[str, str]]]]],
) -> None:
    if missing_entry is not None:
        missing[channel].append(missing_entry)
        non_reusable[channel] += target.length
        upper_bound[channel] += target.length
        return

    if _is_reuse_forbidden(target):
        non_reusable[channel] += target.length
        upper_bound[channel] += target.length
        return

    identity = _target_identity(target)
    if identity not in reused_identities[channel]:
        reusable[channel] += target.length
        upper_bound[channel] += target.length
        reused_identities[channel].add(identity)


def check_release_quota(
    targets: Iterable[Targets],
    limits: QuotaLimits,
) -> QuotaCheckResult:
    """Check release target usage against per-channel byte capacities.

    Targets with identical length and hashes count once per channel when they
    are verified and their custom metadata does not forbid reuse. Targets that
    forbid reuse always occupy their own bytes. Unverified targets or targets
    without length/hash material are included in the conservative upper bound
    until the listed material is supplied.
    """

    channels = tuple(limits.channels)
    invalid_capacities = [
        channel for channel, capacity in limits.channels.items() if capacity < 0
    ]
    if invalid_capacities:
        raise ValueError(
            "Quota capacities must be non-negative: "
            + ", ".join(invalid_capacities)
        )

    reusable = dict.fromkeys(channels, 0)
    non_reusable = dict.fromkeys(channels, 0)
    upper_bound = dict.fromkeys(channels, 0)
    missing: dict[str, list[MissingMaterial]] = {
        channel: [] for channel in channels
    }
    unassigned_materials: list[MissingMaterial] = []
    reused_identities: dict[
        str, set[tuple[int, frozenset[tuple[str, str]]]]
    ] = {channel: set() for channel in channels}

    for path, target in _iter_targets(targets):
        target_channels = _validate_channels(_target_channels(target), channels)

        materials = _missing_materials(target)
        missing_entry: MissingMaterial | None = None
        if materials:
            missing_entry = MissingMaterial(
                path,
                materials,
                "Target cannot be deduplicated without complete material",
            )

        if not target_channels:
            unassigned_materials.append(
                MissingMaterial(
                    path,
                    (QuotaMaterial.CHANNEL,),
                    "Target cannot be assigned to a release channel",
                )
            )

        for channel in target_channels:
            _account_target(
                target,
                channel,
                reusable,
                non_reusable,
                upper_bound,
                missing,
                missing_entry,
                reused_identities,
            )

    missing_tuples = {
        channel: tuple(entries) for channel, entries in missing.items()
    }
    result = QuotaCheckResult(
        allowed=True,
        reusable_bytes=reusable,
        non_reusable_bytes=non_reusable,
        upper_bound_bytes=upper_bound,
        missing_materials=missing_tuples,
        unassigned_materials=tuple(unassigned_materials),
    )

    for channel, capacity in limits.channels.items():
        if upper_bound[channel] > capacity:
            return QuotaCheckResult(
                allowed=False,
                first_violation=QuotaViolation(
                    channel=channel,
                    region=limits.region,
                    capacity=capacity,
                    reusable_bytes=reusable[channel],
                    non_reusable_bytes=non_reusable[channel],
                    upper_bound_bytes=upper_bound[channel],
                    missing_materials=missing_tuples[channel],
                ),
                reusable_bytes=reusable,
                non_reusable_bytes=non_reusable,
                upper_bound_bytes=upper_bound,
                missing_materials=missing_tuples,
                unassigned_materials=tuple(unassigned_materials),
            )

    return result
