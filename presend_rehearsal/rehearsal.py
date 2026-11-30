"""Offline pre-send rehearsal for multi-recipient OpenPGP exchange.

Parses the *declared* algorithm preferences that recipient public keys
carry in their self-signatures (via PGPy), separates caller-supplied
hard constraints from soft ordering preferences, and works out -
before anything is encrypted - which approved packages can be built so
that every approved recipient can read the package addressed to them.

Nothing here touches the network; it only inspects key material that
is already on disk.
"""

from __future__ import annotations

import dataclasses
import enum

import pgpy
from pgpy.constants import (
    CompressionAlgorithm,
    HashAlgorithm,
    SymmetricKeyAlgorithm,
)


class Dimension(enum.Enum):
    CIPHER = "cipher"
    HASH = "hash"
    COMPRESSION = "compression"


# RFC 4880 sections 9.2-9.4: an absent preference list implies a
# mandatory-to-implement fallback rather than "anything goes".
IMPLICIT_DEFAULTS = {
    Dimension.CIPHER: (SymmetricKeyAlgorithm.TripleDES,),
    Dimension.HASH: (HashAlgorithm.SHA1,),
    Dimension.COMPRESSION: (CompressionAlgorithm.Uncompressed,),
}


@dataclasses.dataclass(frozen=True)
class RecipientCaps:
    """Declared capabilities of one approved recipient, in declared order."""

    name: str
    fingerprint: str
    ciphers: tuple
    hashes: tuple
    compression: tuple

    def declared(self, dimension):
        return {
            Dimension.CIPHER: self.ciphers,
            Dimension.HASH: self.hashes,
            Dimension.COMPRESSION: self.compression,
        }[dimension]

    @classmethod
    def from_blob(cls, name, blob):
        key, _ = pgpy.PGPKey.from_blob(blob)
        selfsig = cls._find_selfsig(key)
        return cls(
            name=name,
            fingerprint=key.fingerprint,
            ciphers=tuple(selfsig.cipherprefs) or IMPLICIT_DEFAULTS[Dimension.CIPHER],
            hashes=tuple(selfsig.hashprefs) or IMPLICIT_DEFAULTS[Dimension.HASH],
            compression=tuple(selfsig.compprefs) or IMPLICIT_DEFAULTS[Dimension.COMPRESSION],
        )

    @staticmethod
    def _find_selfsig(key):
        uids = [uid for uid in key.userids if uid.selfsig is not None]
        if not uids:
            raise ValueError("key carries no self-signature to read preferences from")
        primary = [uid for uid in uids if uid.is_primary]
        return (primary or uids)[0].selfsig


@dataclasses.dataclass(frozen=True)
class Policy:
    """Caller-declared constraints for one rehearsal run.

    hard_* are allow-lists: a package may only use algorithms inside
    them (None means the caller imposes no hard constraint on that
    dimension). prefer_* are soft orderings, most preferred first;
    they only rank candidates that already survive the hard limits
    and every recipient declared set.
    """

    hard_ciphers: frozenset = None
    hard_hashes: frozenset = None
    hard_compression: frozenset = None
    prefer_ciphers: tuple = ()
    prefer_hashes: tuple = ()
    prefer_compression: tuple = ()

    def hard(self, dimension):
        return {
            Dimension.CIPHER: self.hard_ciphers,
            Dimension.HASH: self.hard_hashes,
            Dimension.COMPRESSION: self.hard_compression,
        }[dimension]

    def prefer(self, dimension):
        return {
            Dimension.CIPHER: self.prefer_ciphers,
            Dimension.HASH: self.prefer_hashes,
            Dimension.COMPRESSION: self.prefer_compression,
        }[dimension]


@dataclasses.dataclass
class Package:
    """One approved output package: a recipient group plus chosen algorithms."""

    members: list
    chosen: dict


@dataclasses.dataclass
class Rejection:
    """A recipient that cannot be approved under the current hard limits."""

    recipient: RecipientCaps
    reasons: list


@dataclasses.dataclass
class RehearsalResult:
    packages: list
    rejections: list


def effective_set(recipient, policy, dimension):
    declared = set(recipient.declared(dimension))
    hard = policy.hard(dimension)
    return declared if hard is None else declared & set(hard)


def _rank_candidates(candidates, members, policy, dimension):
    soft = list(policy.prefer(dimension))

    def score(alg):
        soft_rank = soft.index(alg) if alg in soft else len(soft)
        borda = 0
        for member in members:
            declared = list(member.declared(dimension))
            borda += declared.index(alg) if alg in declared else len(declared)
        return (soft_rank, borda, alg.name)

    return sorted(candidates, key=score)


def plan_packages(recipients, policy):
    """Group approved recipients into the fewest readable packages.

    A recipient is approved only if, per dimension, their declared set
    intersected with the caller hard allow-list is non-empty. Approved
    recipients are then grouped (most constrained first) so that each
    package has a non-empty common candidate set in every dimension, and
    one algorithm per dimension is chosen by soft order, then by the
    members own declared rankings.
    """
    approved = []
    rejections = []
    for recipient in recipients:
        reasons = [
            "no usable {dim}: declared {declared} vs hard limit {hard}".format(
                dim=dimension.value,
                declared=[a.name for a in recipient.declared(dimension)],
                hard=sorted(a.name for a in policy.hard(dimension)),
            )
            for dimension in Dimension
            if policy.hard(dimension) is not None
            and not effective_set(recipient, policy, dimension)
        ]
        if reasons:
            rejections.append(Rejection(recipient, reasons))
        else:
            approved.append(recipient)

    def fits(group, recipient):
        return all(
            set.intersection(
                *(effective_set(m, policy, d) for m in group),
                effective_set(recipient, policy, d),
            )
            for d in Dimension
        )

    def constraint_level(recipient):
        return tuple(len(effective_set(recipient, policy, d)) for d in Dimension)

    groups = []
    for recipient in sorted(approved, key=lambda r: (constraint_level(r), r.name)):
        for group in groups:
            if fits(group, recipient):
                group.append(recipient)
                break
        else:
            groups.append([recipient])

    packages = []
    for group in groups:
        group.sort(key=lambda r: r.name)
        chosen = {}
        for dimension in Dimension:
            common = set.intersection(
                *(effective_set(m, policy, dimension) for m in group)
            )
            ranked = _rank_candidates(common, group, policy, dimension)
            chosen[dimension] = ranked[0]
        for member in group:
            for dimension in Dimension:
                assert chosen[dimension] in effective_set(member, policy, dimension), (
                    "chosen %s %s is not readable by %s"
                    % (dimension.value, chosen[dimension].name, member.name)
                )
        packages.append(Package(members=group, chosen=chosen))

    return RehearsalResult(packages=packages, rejections=rejections)


def render_report(result):
    lines = []
    for index, package in enumerate(result.packages, start=1):
        lines.append("Package %d (approved):" % index)
        for member in package.members:
            lines.append("  recipient: %s (%s)" % (member.name, member.fingerprint))
        for dimension in Dimension:
            lines.append(
                "  %-11s -> %s" % (dimension.value, package.chosen[dimension].name)
            )
    for rejection in result.rejections:
        lines.append(
            "NOT APPROVABLE: %s (%s)"
            % (rejection.recipient.name, rejection.recipient.fingerprint)
        )
        lines.extend("  - %s" % reason for reason in rejection.reasons)
    return chr(10).join(lines)
