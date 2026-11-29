# This file is part of CycloneDX Python Library
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) OWASP Foundation. All Rights Reserved.

"""Domain model for local artifact digest verification."""

__all__ = [
    'AlgorithmSupport',
    'AlgorithmVerificationResult',
    'ArtifactEvidence',
    'ComponentVerificationResult',
    'ComponentVerificationState',
    'DigestClaim',
    'DigestVerificationState',
    'ProofStrength',
]

from dataclasses import dataclass, field
from enum import Enum
from typing import List, Optional

from ...model import HashAlgorithm


class AlgorithmSupport(str, Enum):
    """Whether the local verifier is able to compute a given algorithm."""

    SUPPORTED = 'supported'
    UNSUPPORTED = 'unsupported'


class DigestVerificationState(str, Enum):
    """Outcome of verifying the claims of one algorithm against the artifact."""

    #: every claim of this algorithm matches the actually computed digest
    MATCH = 'match'
    #: at least one claim of this algorithm differs from the computed digest
    MISMATCH = 'mismatch'
    #: contradictory claim values were declared for this same algorithm
    CONTRADICTORY = 'contradictory'
    #: the algorithm cannot be computed locally, so no proof exists
    UNSUPPORTED = 'unsupported'
    #: the artifact could not be read completely (truncated/interrupted)
    INCOMPLETE_READ = 'incomplete-read'
    #: no claim exists for this algorithm
    UNCLAIMED = 'unclaimed'


class ProofStrength(str, Enum):
    """How strongly an algorithm result proves the component identity."""

    #: full digest of the complete artifact was computed and all claims match
    FULL = 'full'
    #: only a prefix of the artifact was read; a full digest cannot be proven
    PARTIAL = 'partial'
    #: claims contradict each other or disagree with the computed digest
    CONFLICT = 'conflict'
    #: nothing could be proven (unsupported algorithm, or no claim)
    NONE = 'none'


class ComponentVerificationState(str, Enum):
    """Overall component identity conclusion across all declared algorithms."""

    #: every supported, readable algorithm fully matches its claims
    VERIFIED = 'verified'
    #: some claims could be fully proven, but others could not be proven yet
    PARTIALLY_VERIFIED = 'partially-verified'
    #: at least one algorithm contradicts its claims or the computed digest
    CONFLICT = 'conflict'
    #: no claim could be fully proven
    UNVERIFIED = 'unverified'


@dataclass(frozen=True)
class DigestClaim:
    """A single declared digest value.

    All claims are retained, including duplicates. Claims are never merged
    into a per-algorithm dictionary, so duplicate and contradictory
    declarations stay auditable.

    Args:
        alg: declared algorithm when it is a known :class:`HashAlgorithm`,
            else ``None``
        alg_name: algorithm name as declared (e.g. ``"SHA-256"`` or a custom
            name such as ``"frobnicate-512"``); always retained verbatim
        content: declared digest value (hex string)
        source: where the claim originates from, e.g. ``"manifest"`` or
            ``"lockfile"``
    """

    alg: Optional[HashAlgorithm]
    alg_name: str
    content: str
    source: str

    def __post_init__(self) -> None:
        if self.alg is not None and not isinstance(self.alg, HashAlgorithm):
            raise TypeError(
                f'alg must be a HashAlgorithm or None, got {type(self.alg).__name__}')
        if not isinstance(self.alg_name, str) or not self.alg_name:
            raise ValueError('alg_name must be a non-empty algorithm label')
        if not isinstance(self.content, str) or not self.content:
            raise ValueError('content must be a non-empty digest string')
        if not isinstance(self.source, str) or not self.source:
            raise ValueError('source must be a non-empty source label')

    @property
    def algorithm_label(self) -> str:
        """Stable display name of the declared algorithm."""
        return self.alg.value if self.alg is not None else self.alg_name

    @classmethod
    def create(
        cls,
        alg: object,
        content: str,
        source: str,
    ) -> 'DigestClaim':
        """Create a claim from either a :class:`HashAlgorithm` or a raw name.

        Unknown/unsupported algorithm names are kept as-is (with ``alg=None``)
        so they can still be represented and reported as unsupported.
        """
        if isinstance(alg, HashAlgorithm):
            return cls(alg=alg, alg_name=alg.value, content=content, source=source)
        if isinstance(alg, str) and alg:
            known = next(
                (candidate for candidate in HashAlgorithm
                 if candidate.value.lower() == alg.lower()),
                None,
            )
            return cls(alg=known, alg_name=alg, content=content, source=source)
        raise TypeError(
            f'alg must be a HashAlgorithm or non-empty str, got {type(alg).__name__}')


@dataclass(frozen=True)
class ArtifactEvidence:
    """Readable range of the local artifact that was actually hashed.

    Args:
        path: identifier/path of the artifact that was read
        bytes_read: number of bytes that were consumed before reading stopped
        expected_size: total size of the artifact when known, else ``None``
        complete: whether the whole artifact was read without interruption
        read_error: error that interrupted the read, if any
    """

    path: str
    bytes_read: int
    expected_size: Optional[int]
    complete: bool
    read_error: Optional[str] = None

    @property
    def readable_range(self) -> str:
        """Human-readable description of the bytes available for proof."""
        if self.complete:
            return f'0..{self.bytes_read} (complete artifact)'
        if self.expected_size is not None:
            return f'0..{self.bytes_read} of {self.expected_size} (truncated)'
        return f'0..{self.bytes_read} (interrupted before end-of-artifact)'


@dataclass
class AlgorithmVerificationResult:
    """Verification outcome for a single algorithm.

    Represents the four required aspects of a digest check:

    * :attr:`support` - whether the algorithm is locally computable
    * :attr:`claims` - every retained claim and its declaration source
    * :attr:`actual_digest` - the digest that was actually computed, if any
    * :attr:`evidence` - the readable range of the artifact that was hashed
    """

    alg: Optional[HashAlgorithm]
    alg_name: str
    support: AlgorithmSupport
    state: DigestVerificationState
    strength: ProofStrength
    claims: List[DigestClaim] = field(default_factory=list)
    actual_digest: Optional[str] = None
    evidence: Optional[ArtifactEvidence] = None
    contradictory: bool = False

    @property
    def algorithm_label(self) -> str:
        """Stable display name of the verified algorithm."""
        return self.alg.value if self.alg is not None else self.alg_name

    def explain(self) -> str:
        """Explain the proof strength of this algorithm in one sentence."""
        claim_sources = ', '.join(
            f'{claim.content}@{claim.source}' for claim in self.claims
        ) or 'no claims'
        evidence = self.evidence.readable_range if self.evidence is not None else 'no artifact read'
        head = f'{self.algorithm_label}: state={self.state.value}, strength={self.strength.value}'
        body = f'claims=[{claim_sources}], actual={self.actual_digest or "n/a"}, evidence={evidence}'
        return f'{head}; {body}'


@dataclass
class ComponentVerificationResult:
    """Component identity conclusion with a per-algorithm breakdown."""

    state: ComponentVerificationState
    evidence: ArtifactEvidence
    algorithm_results: List[AlgorithmVerificationResult] = field(default_factory=list)

    def by_algorithm(self, alg: HashAlgorithm) -> Optional[AlgorithmVerificationResult]:
        """Return the verification result of a specific algorithm, if present."""
        for result in self.algorithm_results:
            if result.alg is alg:
                return result
        return None

    def explain(self) -> List[str]:
        """Explain the proof strength of the component identity per algorithm."""
        lines = [
            f'component identity: {self.state.value}; '
            f'artifact evidence: {self.evidence.readable_range}'
        ]
        lines.extend(result.explain() for result in self.algorithm_results)
        return lines
