"""Conservative, offline reconciliation of multiple FAT copies.

FAT volumes normally contain two copies of the allocation table.  The copies can
be mirror images, or a FAT32 volume can declare that exactly one copy is active.
When copies disagree, the safe conclusion depends on three independent pieces of
evidence: the volume declaration (``BPB_NumFATs`` and, for FAT32,
``BPB_ExtFlags``), the visible directory entry (start cluster and attributes) and
the size declared by that entry.

This module deliberately never writes to the image and never concatenates parts
of different copies into a chain.  A chain is only accepted when it was observed
in full in a single FAT copy.  A common prefix is reported only for cluster links
that every examined copy observes identically; the first disagreement ends it.
That prefix describes observed agreement, not a reconstructed chain.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import TYPE_CHECKING

from dissect.fat.c_fat import (
    BAD_CLUSTER,
    DATA_CLUSTER_MIN,
    END_OF_CLUSTER_MAX,
    END_OF_CLUSTER_MIN,
    FAT12_EOC,
    FREE_CLUSTER,
    Fattype,
)
from dissect.fat.exceptions import MissingFATEntryError

if TYPE_CHECKING:
    from collections.abc import Iterable, Sequence

    from dissect.fat.fat import FAT, FATFS, DirectoryEntry, RootDirectory


FAT32_MIRRORING_DISABLED = 0x80
FAT32_ACTIVE_FAT_MASK = 0x0F


def _mask(value: int, bits: int) -> int:
    return value & ((1 << bits) - 1)


def _is_end_of_chain(value: int, bits: int) -> bool:
    if bits == 12 and value == FAT12_EOC:
        return True
    return _mask(END_OF_CLUSTER_MIN, bits) <= value <= _mask(END_OF_CLUSTER_MAX, bits)


@dataclass(frozen=True)
class FatDeclaration:
    """The FAT-copy policy declared by the boot sector."""

    num_fats: int
    mirrored: bool
    active_index: int | None
    valid: bool
    reason: str


def resolve_fat_declaration(fat_type: Fattype, num_fats: int, ext_flags: int | None) -> FatDeclaration:
    """Resolve which FAT copy the volume declaration says is authoritative.

    FAT12 and FAT16 have no active-FAT selector and always use mirrored FAT0.
    FAT32 uses ``BPB_ExtFlags``: bit 7 disables mirroring and bits 0-3 select the
    active copy.  An out-of-range active index is recorded as an invalid
    declaration instead of silently falling back to another copy.
    """
    if fat_type != Fattype.FAT32:
        return FatDeclaration(num_fats, True, 0, True, "FAT12/FAT16 volumes always mirror FAT0")

    if ext_flags is None:
        return FatDeclaration(num_fats, True, 0, False, "FAT32 volume has no readable BPB_ExtFlags")

    if not ext_flags & FAT32_MIRRORING_DISABLED:
        return FatDeclaration(num_fats, True, 0, True, "BPB_ExtFlags declares mirrored FAT copies")

    active = ext_flags & FAT32_ACTIVE_FAT_MASK
    if active >= num_fats:
        return FatDeclaration(
            num_fats,
            False,
            None,
            False,
            f"BPB_ExtFlags selects FAT{active}, but only {num_fats} copy/copies exist",
        )

    return FatDeclaration(
        num_fats,
        False,
        active,
        True,
        f"BPB_ExtFlags disables mirroring and selects FAT{active}",
    )


class ChainState(str, Enum):
    COMPLETE = "complete"
    EMPTY = "empty"
    LOOP = "loop"
    FREE = "free"
    BAD = "bad"
    MISSING = "missing"
    OUT_OF_RANGE = "out_of_range"
    INVALID = "invalid"


@dataclass(frozen=True)
class ChainWalk:
    """The part of one FAT copy's chain that could actually be observed."""

    fat_index: int
    start_cluster: int
    clusters: tuple[int, ...] = ()
    state: ChainState = ChainState.COMPLETE
    next_cluster: int | None = None
    error: str | None = None

    def __len__(self) -> int:
        return len(self.clusters)

    @property
    def complete(self) -> bool:
        return self.state is ChainState.COMPLETE


def walk_chain(fat: FAT, start_cluster: int | None, fat_index: int = 0) -> ChainWalk:
    """Walk a chain in a single FAT copy without ever leaving that copy.

    The returned ``clusters`` tuple contains only clusters whose membership was
    observed.  A loop records the unique clusters up to the first repeated
    cluster; a short or truncated table records the clusters that were observed
    before the missing entry.
    """
    if start_cluster is None:
        start_cluster = FREE_CLUSTER

    if start_cluster == FREE_CLUSTER:
        return ChainWalk(fat_index, start_cluster, (), ChainState.EMPTY)

    if start_cluster < DATA_CLUSTER_MIN:
        return ChainWalk(
            fat_index,
            start_cluster,
            (),
            ChainState.INVALID,
            next_cluster=start_cluster,
            error=f"start cluster {start_cluster} is reserved",
        )

    bits = fat.bits_per_entry
    clusters: list[int] = []
    seen: set[int] = set()
    current = start_cluster

    while True:
        if current in seen:
            return ChainWalk(
                fat_index,
                start_cluster,
                tuple(clusters),
                ChainState.LOOP,
                next_cluster=current,
                error=f"chain loops back to cluster {current}",
            )

        if current >= fat.entry_count:
            return ChainWalk(
                fat_index,
                start_cluster,
                tuple(clusters),
                ChainState.OUT_OF_RANGE,
                next_cluster=current,
                error=f"cluster {current} is outside the FAT ({fat.entry_count} entries)",
            )

        seen.add(current)
        clusters.append(current)

        try:
            value = fat.get(current)
        except MissingFATEntryError as exc:
            return ChainWalk(
                fat_index,
                start_cluster,
                tuple(clusters),
                ChainState.MISSING,
                next_cluster=current,
                error=str(exc),
            )
        except (EOFError, ValueError) as exc:
            return ChainWalk(
                fat_index,
                start_cluster,
                tuple(clusters),
                ChainState.MISSING,
                next_cluster=current,
                error=str(exc),
            )

        if _is_end_of_chain(value, bits):
            return ChainWalk(
                fat_index,
                start_cluster,
                tuple(clusters),
                ChainState.COMPLETE,
                next_cluster=value,
            )

        if value == _mask(BAD_CLUSTER, bits):
            return ChainWalk(
                fat_index,
                start_cluster,
                tuple(clusters),
                ChainState.BAD,
                next_cluster=value,
                error=f"cluster {current} is marked bad",
            )

        if value == FREE_CLUSTER:
            return ChainWalk(
                fat_index,
                start_cluster,
                tuple(clusters),
                ChainState.FREE,
                next_cluster=value,
                error=f"cluster {current} points to a free cluster",
            )

        if value < DATA_CLUSTER_MIN:
            return ChainWalk(
                fat_index,
                start_cluster,
                tuple(clusters),
                ChainState.INVALID,
                next_cluster=value,
                error=f"cluster {current} points to reserved cluster {value}",
            )

        current = value


@dataclass(frozen=True)
class CopyEvidence:
    """One FAT copy's observed chain, judged against the declared size."""

    walk: ChainWalk
    declared_size: int | None
    cluster_size: int

    @property
    def required_clusters(self) -> int | None:
        if self.declared_size is None:
            return None
        if self.cluster_size <= 0:
            raise ValueError(f"Invalid cluster size: {self.cluster_size}")
        return -(-self.declared_size // self.cluster_size)

    @property
    def chain_length(self) -> int:
        return len(self.walk.clusters)

    @property
    def short(self) -> bool:
        required = self.required_clusters
        return required is not None and self.chain_length < required

    @property
    def covers_size(self) -> bool:
        required = self.required_clusters
        return required is None or self.chain_length >= required

    @property
    def exact_size(self) -> bool:
        required = self.required_clusters
        return required is not None and self.chain_length == required

    @property
    def usable(self) -> bool:
        required = self.required_clusters
        if required == 0 and self.walk.state is ChainState.EMPTY:
            return True
        if required is not None and self.chain_length < required:
            return False
        return self.walk.state is ChainState.COMPLETE


class ReconciliationStatus(str, Enum):
    AGREED = "agreed"
    ACTIVE_FAT = "active_fat"
    SINGLE_VALID = "single_valid"
    CONFLICT = "conflict"
    UNRESOLVED = "unresolved"
    NO_CHAIN = "no_chain"


_RESOLVED_STATUSES = frozenset(
    {
        ReconciliationStatus.AGREED,
        ReconciliationStatus.ACTIVE_FAT,
        ReconciliationStatus.SINGLE_VALID,
        ReconciliationStatus.NO_CHAIN,
    }
)


@dataclass(frozen=True)
class Reconciliation:
    """The result of comparing all FAT copies for one visible item."""

    start_cluster: int
    declared_size: int | None
    cluster_size: int
    declaration: FatDeclaration
    evidence: tuple[CopyEvidence, ...]
    common_prefix: tuple[int, ...]
    status: ReconciliationStatus
    selected: CopyEvidence | None
    reason: str
    subject: str | None = None

    def __post_init__(self) -> None:
        observed = [evidence.walk.clusters for evidence in self.evidence]
        if self.selected is not None and self.selected.walk.clusters not in observed:
            raise ValueError("a selected chain must be an observed single-copy chain")
        for clusters in observed:
            if clusters[: len(self.common_prefix)] != self.common_prefix:
                raise ValueError("the common prefix must be observed identically in every copy")

    @property
    def resolved(self) -> bool:
        return self.status in _RESOLVED_STATUSES

    @property
    def has_basis(self) -> bool:
        return self.resolved

    @property
    def conflict(self) -> bool:
        return self.status is ReconciliationStatus.CONFLICT

    @property
    def selected_chain(self) -> tuple[int, ...] | None:
        return self.selected.walk.clusters if self.selected is not None else None

    @property
    def chain(self) -> tuple[int, ...] | None:
        return self.selected_chain

    @property
    def selected_fat(self) -> int | None:
        return self.selected.walk.fat_index if self.selected is not None else None

    @property
    def required_clusters(self) -> int | None:
        return self.evidence[0].required_clusters if self.evidence else None

    @property
    def prefix_covers_size(self) -> bool:
        if not self.evidence:
            return False
        required = self.required_clusters
        if required is None:
            return len({evidence.walk.clusters for evidence in self.evidence}) == 1
        return len(self.common_prefix) >= required

    @property
    def content_confirmed(self) -> bool:
        """Whether the declared file bytes are determined by the available evidence."""
        if self.status is ReconciliationStatus.NO_CHAIN:
            return True
        if self.selected is not None and self.selected.usable:
            return True
        return self.prefix_covers_size

    @property
    def prefix_confirms_content(self) -> bool:
        """Whether the agreed prefix alone covers every declared byte."""
        return self.status is ReconciliationStatus.NO_CHAIN or self.prefix_covers_size

    @property
    def confirmed_prefix(self) -> tuple[int, ...]:
        return self.common_prefix

    @property
    def confirmed_content_clusters(self) -> tuple[int, ...]:
        required = self.required_clusters
        if required is None:
            return self.common_prefix
        return self.common_prefix[:required]

    @property
    def spliced(self) -> bool:
        """Reconciliation never manufactures a chain from multiple copies."""
        return False


def common_cluster_prefix(chains: Iterable[Sequence[int]]) -> tuple[int, ...]:
    """Return the longest prefix observed identically in every supplied chain."""
    chains = tuple(tuple(chain) for chain in chains)
    if not chains:
        return ()

    prefix: list[int] = []
    for values in zip(*chains, strict=False):
        first = values[0]
        if any(value != first for value in values[1:]):
            break
        prefix.append(first)
    return tuple(prefix)


def _evidence_for(evidence: tuple[CopyEvidence, ...], fat_index: int | None) -> CopyEvidence | None:
    if fat_index is None:
        return None
    for item in evidence:
        if item.walk.fat_index == fat_index:
            return item
    return None


def _unique_usable(evidence: tuple[CopyEvidence, ...]) -> list[CopyEvidence]:
    unique: dict[tuple[int, ...], CopyEvidence] = {}
    for item in evidence:
        if item.usable:
            unique.setdefault(item.walk.clusters, item)
    return list(unique.values())


def _decide(
    evidence: tuple[CopyEvidence, ...], declaration: FatDeclaration
) -> tuple[ReconciliationStatus, CopyEvidence | None, str]:
    if not evidence:
        return ReconciliationStatus.UNRESOLVED, None, "no FAT copies were examined"

    required = evidence[0].required_clusters
    if all(item.walk.state is ChainState.EMPTY for item in evidence) and (required is None or required == 0):
        return ReconciliationStatus.NO_CHAIN, None, "no cluster chain is required"

    if len(evidence) == 1:
        item = evidence[0]
        if item.usable:
            return (
                ReconciliationStatus.SINGLE_VALID,
                item,
                f"only FAT{item.walk.fat_index} was examined and its chain is complete",
            )
        return (
            ReconciliationStatus.UNRESOLVED,
            None,
            f"only FAT{item.walk.fat_index} was examined and its chain is not usable",
        )

    chains = {item.walk.clusters for item in evidence}
    states = {item.walk.state for item in evidence}
    if len(chains) == 1 and len(states) == 1 and all(item.usable for item in evidence):
        selected = _evidence_for(evidence, declaration.active_index) if declaration.valid else None
        if selected is None or not selected.usable:
            selected = evidence[0]
        return (
            ReconciliationStatus.AGREED,
            selected,
            f"all {len(evidence)} FAT copies agree on a complete chain",
        )

    if not declaration.mirrored and declaration.valid and declaration.active_index is not None:
        active = _evidence_for(evidence, declaration.active_index)
        if active is None:
            return (
                ReconciliationStatus.UNRESOLVED,
                None,
                f"the volume declaration selects FAT{declaration.active_index}, which was not examined",
            )
        if active.usable:
            return (
                ReconciliationStatus.ACTIVE_FAT,
                active,
                f"the volume declaration selects FAT{declaration.active_index} and that copy is complete",
            )
        return (
            ReconciliationStatus.UNRESOLVED,
            None,
            f"the volume declaration selects FAT{declaration.active_index}, but that copy is "
            f"{active.walk.state.value}; refusing to substitute a stale mirror",
        )

    usable = _unique_usable(evidence)
    if len(usable) == 1:
        item = usable[0]
        return (
            ReconciliationStatus.SINGLE_VALID,
            item,
            f"only FAT{item.walk.fat_index} has a complete chain covering the declared size",
        )
    if len(usable) > 1:
        fats = ", ".join(f"FAT{item.walk.fat_index}" for item in usable)
        return (
            ReconciliationStatus.CONFLICT,
            None,
            f"{fats} have different complete chains covering the declared size; "
            "the volume declaration does not select one",
        )

    return (
        ReconciliationStatus.UNRESOLVED,
        None,
        "no FAT copy has a complete chain covering the declared size",
    )


def _add_context(
    reason: str,
    evidence: tuple[CopyEvidence, ...],
    declaration: FatDeclaration,
    prefix: tuple[int, ...],
) -> str:
    parts = [reason, declaration.reason]
    if evidence:
        required = evidence[0].required_clusters
        if required is None:
            parts.append("the visible item declares no size")
        else:
            parts.append(f"declared size {evidence[0].declared_size} needs {required} cluster(s)")
        parts.append(
            "; ".join(
                f"FAT{item.walk.fat_index}={item.walk.state.value} ({item.chain_length} cluster(s))"
                for item in evidence
            )
        )
    parts.append(f"common prefix={len(prefix)} cluster(s)")
    return "; ".join(part for part in parts if part)


def reconcile_chain(
    fs: FATFS,
    start_cluster: int | None,
    size: int | None = None,
    *,
    fat_indices: Iterable[int] | None = None,
    subject: str | None = None,
) -> Reconciliation:
    """Compare every FAT copy for a chain starting at ``start_cluster``.

    ``size`` is the size declared by the visible directory entry.  When it is
    ``None`` (for example a directory whose size is not meaningful), chains are
    only required to terminate cleanly.  The result never writes to ``fs``.
    """
    start = int(start_cluster or 0)
    fats = list(getattr(fs, "fats", None) or (fs.fat,))
    pairs = list(enumerate(fats)) if fat_indices is None else [(index, fats[index]) for index in fat_indices]

    evidence = tuple(CopyEvidence(walk_chain(fat, start, index), size, fs.cluster_size) for index, fat in pairs)

    declaration = getattr(fs, "fat_declaration", None)
    if declaration is None:
        declaration = FatDeclaration(len(fats), True, 0, True, "no volume FAT declaration; assuming mirrored copies")

    prefix = common_cluster_prefix(item.walk.clusters for item in evidence)
    status, selected, reason = _decide(evidence, declaration)

    return Reconciliation(
        start_cluster=start,
        declared_size=size,
        cluster_size=fs.cluster_size,
        declaration=declaration,
        evidence=evidence,
        common_prefix=prefix,
        status=status,
        selected=selected,
        reason=_add_context(reason, evidence, declaration, prefix),
        subject=subject,
    )


def reconcile_entry(
    fs: FATFS, entry: DirectoryEntry | RootDirectory, *, fat_indices: Iterable[int] | None = None
) -> Reconciliation:
    """Reconcile the chain referenced by a visible directory entry."""
    dirent = getattr(entry, "dirent", None)
    if entry.is_directory():
        declared_size = dirent.DIR_FileSize if dirent is not None and dirent.DIR_FileSize else None
    else:
        declared_size = entry.size

    cluster = getattr(entry, "cluster", None)
    subject = getattr(entry, "path", None) or getattr(entry, "name", None)
    return reconcile_chain(
        fs,
        0 if cluster is None else cluster,
        declared_size,
        fat_indices=fat_indices,
        subject=subject,
    )


reconcile_fat_copies = reconcile_entry


__all__ = [
    "FAT32_ACTIVE_FAT_MASK",
    "FAT32_MIRRORING_DISABLED",
    "ChainState",
    "ChainWalk",
    "CopyEvidence",
    "FatDeclaration",
    "Reconciliation",
    "ReconciliationStatus",
    "common_cluster_prefix",
    "reconcile_chain",
    "reconcile_entry",
    "reconcile_fat_copies",
    "resolve_fat_declaration",
    "walk_chain",
]
