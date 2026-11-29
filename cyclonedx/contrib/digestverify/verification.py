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

"""Verification logic that checks component digest claims against a local artifact."""

__all__ = ['DigestVerifier']

from hashlib import new as hashlib_new
from os import fstat as os_fstat
from typing import Any, BinaryIO, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from ...exception.model import ContradictoryDigestClaimException
from ...model import HashAlgorithm, HashType
from .model import (
    AlgorithmSupport,
    AlgorithmVerificationResult,
    ArtifactEvidence,
    ComponentVerificationResult,
    ComponentVerificationState,
    DigestClaim,
    DigestVerificationState,
    ProofStrength,
)

#: hashlib construction arguments for the algorithms we can compute locally.
_HASHLIB_ARGS: Dict[HashAlgorithm, Tuple[str, Dict[str, int]]] = {
    # nosec B303, B324 - weak algorithms are intentionally verifiable,
    # they simply rank below the strong ones and cannot overrule conflicts
    HashAlgorithm.MD5: ('md5', {}),  # nosec B324
    HashAlgorithm.SHA_1: ('sha1', {}),  # nosec B324
    HashAlgorithm.SHA_256: ('sha256', {}),
    HashAlgorithm.SHA_384: ('sha384', {}),
    HashAlgorithm.SHA_512: ('sha512', {}),
    HashAlgorithm.SHA3_256: ('sha3_256', {}),
    HashAlgorithm.SHA3_384: ('sha3_384', {}),
    HashAlgorithm.SHA3_512: ('sha3_512', {}),
    HashAlgorithm.BLAKE2B_256: ('blake2b', {'digest_size': 32}),
    HashAlgorithm.BLAKE2B_384: ('blake2b', {'digest_size': 48}),
    HashAlgorithm.BLAKE2B_512: ('blake2b', {'digest_size': 64}),
}

#: relative cryptographic strength, weakest first; used to ensure that a
#: matching weak algorithm can never overrule a conflicting strong one.
ALGORITHM_STRENGTH_ORDER: Tuple[HashAlgorithm, ...] = (
    HashAlgorithm.MD5,
    HashAlgorithm.SHA_1,
    HashAlgorithm.BLAKE2B_256,
    HashAlgorithm.SHA_256,
    HashAlgorithm.SHA3_256,
    HashAlgorithm.STREEBOG_256,
    HashAlgorithm.BLAKE2B_384,
    HashAlgorithm.SHA_384,
    HashAlgorithm.SHA3_384,
    HashAlgorithm.BLAKE2B_512,
    HashAlgorithm.SHA_512,
    HashAlgorithm.SHA3_512,
    HashAlgorithm.STREEBOG_512,
    HashAlgorithm.BLAKE3,
)


def _algorithm_rank(alg: HashAlgorithm) -> int:
    try:
        return ALGORITHM_STRENGTH_ORDER.index(alg)
    except ValueError:
        return -1


def _claim_rank(alg: Optional[HashAlgorithm]) -> int:
    # unknown algorithms sort last and can never produce any proof
    return _algorithm_rank(alg) if alg is not None else len(ALGORITHM_STRENGTH_ORDER) + 1


class DigestVerifier:
    """Verify digest claims of a component against a locally readable artifact.

    The verifier preserves every claim it receives. Duplicate claims stay
    visible, contradictory claims of the same algorithm are flagged instead
    of silently overwriting each other, and a truncated artifact read can
    never produce a full-digest proof.
    """

    def __init__(self, *, chunk_size: int = 65536) -> None:
        if chunk_size <= 0:
            raise ValueError('chunk_size must be a positive integer')
        self._chunk_size = chunk_size

    def verify_artifact(
        self,
        artifact_path: str,
        claims: Iterable[DigestClaim],
        *,
        raise_on_contradiction: bool = False,
    ) -> ComponentVerificationResult:
        """Open ``artifact_path`` and verify all declared digest claims.

        Args:
            artifact_path: path of the local artifact to hash
            claims: digest claims declared for the component; every claim is
                retained, duplicates included
            raise_on_contradiction: when ``True``, raise
                :class:`ContradictoryDigestClaimException` instead of
                representing same-algorithm contradictions on the result

        Returns:
            a :class:`ComponentVerificationResult` whose per-algorithm
            results explain the proof strength of each declaration
        """
        with open(artifact_path, 'rb') as stream:
            return self.verify_stream(
                stream,
                claims,
                artifact_name=artifact_path,
                raise_on_contradiction=raise_on_contradiction,
            )

    def verify_stream(
        self,
        stream: BinaryIO,
        claims: Iterable[DigestClaim],
        *,
        artifact_name: str = '<stream>',
        raise_on_contradiction: bool = False,
    ) -> ComponentVerificationResult:
        """Verify claims against an already open binary stream.

        Read interruptions (any :class:`OSError` raised by the stream) are
        captured: the readable prefix is retained as partial evidence and no
        algorithm can claim a full proof from it.
        """
        retained_claims = list(claims)
        self._validate_claims(retained_claims, raise_on_contradiction)

        claimed_algs = self._distinct_algorithms(retained_claims)
        computable_algs = tuple(
            alg for alg in claimed_algs
            if alg is not None and self.is_supported(alg)
        )
        hashers = {
            alg: self._new_hasher(alg) for alg in computable_algs
        }

        expected_size = self._stream_size(stream)
        bytes_read = 0
        read_error: Optional[str] = None
        complete = True
        try:
            while True:
                chunk = stream.read(self._chunk_size)
                if not chunk:
                    break
                bytes_read += len(chunk)
                for hasher in hashers.values():
                    hasher.update(chunk)
        except OSError as exc:
            complete = False
            read_error = f'{type(exc).__name__}: {exc}'

        evidence = ArtifactEvidence(
            path=artifact_name,
            bytes_read=bytes_read,
            expected_size=expected_size,
            complete=complete,
            read_error=read_error,
        )
        actual: Dict[Optional[HashAlgorithm], Optional[str]] = {
            alg: (hasher.hexdigest() if complete else None)
            for alg, hasher in hashers.items()
        }

        algorithm_results = [
            self._verify_algorithm(alg, retained_claims, evidence, actual.get(alg))
            for alg in claimed_algs
        ]
        algorithm_results.sort(key=lambda result: _claim_rank(result.alg))

        state = self._component_state(algorithm_results)
        return ComponentVerificationResult(
            state=state,
            evidence=evidence,
            algorithm_results=algorithm_results,
        )

    @staticmethod
    def is_supported(alg: Optional[HashAlgorithm]) -> bool:
        """Return whether the verifier can compute ``alg`` locally."""
        return alg is not None and alg in _HASHLIB_ARGS

    @staticmethod
    def claims_from_hash_types(
        hash_types: Iterable[HashType],
        *,
        source: str,
    ) -> List[DigestClaim]:
        """Adapt core :class:`HashType` objects into retained digest claims."""
        return [
            DigestClaim(
                alg=hash_type.alg,
                alg_name=hash_type.alg.value,
                content=hash_type.content,
                source=source,
            )
            for hash_type in hash_types
        ]

    def _verify_algorithm(
        self,
        alg: Optional[HashAlgorithm],
        claims: Sequence[DigestClaim],
        evidence: ArtifactEvidence,
        actual_digest: Optional[str],
    ) -> AlgorithmVerificationResult:
        label = alg.value if alg is not None else next(
            claim.alg_name for claim in claims if claim.alg is alg
        )
        alg_claims = [claim for claim in claims if claim.alg is alg]
        distinct_values = {claim.content for claim in alg_claims}
        contradictory = len(distinct_values) > 1

        if not self.is_supported(alg):
            return AlgorithmVerificationResult(
                alg=alg,
                alg_name=label,
                support=AlgorithmSupport.UNSUPPORTED,
                state=DigestVerificationState.UNSUPPORTED,
                strength=ProofStrength.NONE,
                claims=alg_claims,
                actual_digest=None,
                evidence=evidence,
                contradictory=contradictory,
            )

        if not evidence.complete:
            return AlgorithmVerificationResult(
                alg=alg,
                alg_name=label,
                support=AlgorithmSupport.SUPPORTED,
                state=DigestVerificationState.INCOMPLETE_READ,
                strength=ProofStrength.PARTIAL,
                claims=alg_claims,
                actual_digest=None,
                evidence=evidence,
                contradictory=contradictory,
            )

        assert actual_digest is not None
        if contradictory:
            state = DigestVerificationState.CONTRADICTORY
            strength = ProofStrength.CONFLICT
        elif all(claim.content == actual_digest for claim in alg_claims):
            state = DigestVerificationState.MATCH
            strength = ProofStrength.FULL
        else:
            state = DigestVerificationState.MISMATCH
            strength = ProofStrength.CONFLICT

        return AlgorithmVerificationResult(
            alg=alg,
            alg_name=label,
            support=AlgorithmSupport.SUPPORTED,
            state=state,
            strength=strength,
            claims=alg_claims,
            actual_digest=actual_digest,
            evidence=evidence,
            contradictory=contradictory,
        )

    @staticmethod
    def _distinct_algorithms(
        claims: Sequence[DigestClaim],
    ) -> List[Optional[HashAlgorithm]]:
        seen: Dict[Optional[HashAlgorithm], None] = {}
        for claim in claims:
            seen.setdefault(claim.alg, None)
        return list(seen.keys())

    @staticmethod
    def _validate_claims(
        claims: Sequence[DigestClaim],
        raise_on_contradiction: bool,
    ) -> None:
        values_by_alg: Dict[Optional[HashAlgorithm], Set[str]] = {}
        for claim in claims:
            values_by_alg.setdefault(claim.alg, set()).add(claim.content)
        if raise_on_contradiction:
            for alg, values in values_by_alg.items():
                if len(values) > 1:
                    label = alg.value if alg is not None else 'unknown algorithm'
                    raise ContradictoryDigestClaimException(
                        f'mutually contradictory {label} digest claims: '
                        f'{sorted(values)}'
                    )

    @staticmethod
    def _new_hasher(alg: HashAlgorithm) -> Any:
        hashlib_name, kwargs = _HASHLIB_ARGS[alg]
        return hashlib_new(hashlib_name, **kwargs)  # nosec B324

    @staticmethod
    def _stream_size(stream: BinaryIO) -> Optional[int]:
        try:
            return os_fstat(stream.fileno()).st_size
        except (OSError, AttributeError):
            return None

    @staticmethod
    def _component_state(
        algorithm_results: Sequence[AlgorithmVerificationResult],
    ) -> ComponentVerificationState:
        if any(
            result.strength is ProofStrength.CONFLICT
            for result in algorithm_results
        ):
            return ComponentVerificationState.CONFLICT

        full = [
            result for result in algorithm_results
            if result.strength is ProofStrength.FULL
        ]
        if not full:
            return ComponentVerificationState.UNVERIFIED
        if len(full) == len(algorithm_results):
            return ComponentVerificationState.VERIFIED
        return ComponentVerificationState.PARTIALLY_VERIFIED
