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

import hashlib
import os
import tempfile
from typing import Optional
from unittest import TestCase

from cyclonedx.contrib.digestverify import (
    AlgorithmSupport,
    ComponentVerificationState,
    DigestClaim,
    DigestVerificationState,
    DigestVerifier,
    ProofStrength,
)
from cyclonedx.exception.model import ContradictoryDigestClaimException
from cyclonedx.model import HashAlgorithm, HashType


class _InterruptingStream:
    """Binary stream stand-in that raises after yielding a readable prefix."""

    def __init__(self, data: bytes, fail_after: int) -> None:
        self._data = data
        self._fail_after = fail_after
        self._position = 0

    def read(self, size: Optional[int] = -1) -> bytes:
        remaining = self._fail_after - self._position
        if remaining <= 0:
            raise OSError('simulated read interruption')
        take = min(size if size is not None and size > 0 else remaining, remaining)
        chunk = self._data[self._position:self._position + take]
        self._position += len(chunk)
        return chunk

    def fileno(self) -> int:
        raise AttributeError('no real file descriptor')


class TestDigestVerifier(TestCase):

    def setUp(self) -> None:
        self.verifier = DigestVerifier(chunk_size=4)
        self.payload = b'small artifact payload for digest verification'
        fd, self.artifact_path = tempfile.mkstemp(prefix='cdx-digest-')
        with os.fdopen(fd, 'wb') as handle:
            handle.write(self.payload)
        self.expected = {
            HashAlgorithm.MD5: hashlib.md5(self.payload).hexdigest(),  # nosec B324
            HashAlgorithm.SHA_1: hashlib.sha1(self.payload).hexdigest(),  # nosec B324
            HashAlgorithm.SHA_256: hashlib.sha256(self.payload).hexdigest(),
        }

    def tearDown(self) -> None:
        os.remove(self.artifact_path)

    def _claim(self, alg: object, content: str, source: str) -> DigestClaim:
        return DigestClaim.create(alg, content, source)

    def test_small_artifact_all_claims_match_is_verified_per_algorithm(self) -> None:
        claims = [
            self._claim(HashAlgorithm.MD5, self.expected[HashAlgorithm.MD5], 'manifest'),
            self._claim(HashAlgorithm.SHA_256, self.expected[HashAlgorithm.SHA_256], 'manifest'),
        ]

        result = self.verifier.verify_artifact(self.artifact_path, claims)

        self.assertEqual(ComponentVerificationState.VERIFIED, result.state)
        self.assertTrue(result.evidence.complete)
        self.assertEqual(len(self.payload), result.evidence.bytes_read)
        self.assertEqual(2, len(result.algorithm_results))
        for alg_result in result.algorithm_results:
            self.assertEqual(AlgorithmSupport.SUPPORTED, alg_result.support)
            self.assertEqual(DigestVerificationState.MATCH, alg_result.state)
            self.assertEqual(ProofStrength.FULL, alg_result.strength)
            self.assertEqual(1, len(alg_result.claims))
        explanation = '\n'.join(result.explain())
        self.assertIn('strength=full', explanation)
        self.assertIn('complete artifact', explanation)

    def test_duplicate_claims_are_retained_not_dictionary_overwritten(self) -> None:
        digest = self.expected[HashAlgorithm.SHA_256]
        claims = [
            self._claim(HashAlgorithm.SHA_256, digest, 'manifest'),
            self._claim(HashAlgorithm.SHA_256, digest, 'lockfile'),
        ]

        result = self.verifier.verify_artifact(self.artifact_path, claims)

        alg_result = result.by_algorithm(HashAlgorithm.SHA_256)
        self.assertIsNotNone(alg_result)
        assert alg_result is not None
        self.assertEqual(2, len(alg_result.claims), 'both duplicate claims must be retained')
        self.assertEqual(['manifest', 'lockfile'],
                         [claim.source for claim in alg_result.claims])
        self.assertFalse(alg_result.contradictory)
        self.assertEqual(DigestVerificationState.MATCH, alg_result.state)
        self.assertEqual(ProofStrength.FULL, alg_result.strength)
        self.assertEqual(ComponentVerificationState.VERIFIED, result.state)

    def test_contradictory_claims_of_same_algorithm_are_rejected(self) -> None:
        claims = [
            self._claim(HashAlgorithm.SHA_256, self.expected[HashAlgorithm.SHA_256], 'manifest'),
            self._claim(HashAlgorithm.SHA_256, 'deadbeef' * 8, 'lockfile'),
        ]

        result = self.verifier.verify_artifact(self.artifact_path, claims)

        alg_result = result.by_algorithm(HashAlgorithm.SHA_256)
        self.assertIsNotNone(alg_result)
        assert alg_result is not None
        self.assertTrue(alg_result.contradictory)
        self.assertEqual(2, len(alg_result.claims), 'contradictory claims stay retained')
        self.assertEqual(DigestVerificationState.CONTRADICTORY, alg_result.state)
        self.assertEqual(ProofStrength.CONFLICT, alg_result.strength)
        self.assertEqual(ComponentVerificationState.CONFLICT, result.state)
        self.assertIn('state=contradictory', '\n'.join(result.explain()))

        with self.assertRaises(ContradictoryDigestClaimException):
            self.verifier.verify_artifact(
                self.artifact_path, claims, raise_on_contradiction=True)

    def test_unknown_algorithm_is_unsupported_and_blocks_full_verification(self) -> None:
        claims = [
            self._claim(HashAlgorithm.SHA_256, self.expected[HashAlgorithm.SHA_256], 'manifest'),
            self._claim('frobnicate-512', '0123abcd', 'experimental-bom'),
        ]

        result = self.verifier.verify_artifact(self.artifact_path, claims)

        unknown = next(r for r in result.algorithm_results if r.alg is None)
        self.assertEqual('frobnicate-512', unknown.alg_name)
        self.assertEqual(AlgorithmSupport.UNSUPPORTED, unknown.support)
        self.assertEqual(DigestVerificationState.UNSUPPORTED, unknown.state)
        self.assertEqual(ProofStrength.NONE, unknown.strength)
        self.assertEqual('0123abcd', unknown.claims[0].content)
        self.assertEqual(ComponentVerificationState.PARTIALLY_VERIFIED, result.state)
        self.assertIn('frobnicate-512', '\n'.join(result.explain()))

    def test_interrupted_read_cannot_prove_full_digest(self) -> None:
        claims = [
            self._claim(HashAlgorithm.SHA_256, self.expected[HashAlgorithm.SHA_256], 'manifest'),
            self._claim(HashAlgorithm.MD5, self.expected[HashAlgorithm.MD5], 'manifest'),
        ]
        prefix = len(self.payload) // 2
        stream = _InterruptingStream(self.payload, prefix)

        result = self.verifier.verify_stream(stream, claims, artifact_name='truncated.bin')

        self.assertFalse(result.evidence.complete)
        self.assertEqual(prefix, result.evidence.bytes_read)
        self.assertIsNotNone(result.evidence.read_error)
        self.assertIn('interrupted', result.evidence.readable_range)
        for alg_result in result.algorithm_results:
            self.assertEqual(DigestVerificationState.INCOMPLETE_READ, alg_result.state)
            self.assertEqual(ProofStrength.PARTIAL, alg_result.strength)
            self.assertIsNone(alg_result.actual_digest)
        self.assertEqual(ComponentVerificationState.UNVERIFIED, result.state)
        explanation = '\n'.join(result.explain())
        self.assertIn('strength=partial', explanation)
        self.assertIn('interrupted', explanation)

    def test_mismatched_strong_algorithm_conflicts_even_if_weak_matches(self) -> None:
        claims = [
            self._claim(HashAlgorithm.MD5, self.expected[HashAlgorithm.MD5], 'manifest'),
            self._claim(HashAlgorithm.SHA_1, self.expected[HashAlgorithm.SHA_1], 'manifest'),
            self._claim(HashAlgorithm.SHA_256, 'cafebabe' * 8, 'manifest'),
        ]

        result = self.verifier.verify_artifact(self.artifact_path, claims)

        self.assertEqual(ComponentVerificationState.CONFLICT, result.state)
        by_alg = {r.alg: r for r in result.algorithm_results}
        self.assertEqual(ProofStrength.FULL, by_alg[HashAlgorithm.MD5].strength)
        self.assertEqual(ProofStrength.FULL, by_alg[HashAlgorithm.SHA_1].strength)
        strong = by_alg[HashAlgorithm.SHA_256]
        self.assertEqual(DigestVerificationState.MISMATCH, strong.state)
        self.assertEqual(ProofStrength.CONFLICT, strong.strength)
        self.assertEqual(self.expected[HashAlgorithm.SHA_256], strong.actual_digest)
        # strength order is reflected in the per-algorithm explanation order
        ordered = [r.alg for r in result.algorithm_results]
        self.assertLess(ordered.index(HashAlgorithm.MD5), ordered.index(HashAlgorithm.SHA_256))

    def test_one_of_two_digests_verifiable_is_only_partially_verified(self) -> None:
        # the exact scenario from the bug report: two digests on one record,
        # only one is locally verifiable - the component must not be "verified"
        claims = [
            self._claim(HashAlgorithm.SHA_256, self.expected[HashAlgorithm.SHA_256], 'manifest'),
            self._claim(HashAlgorithm.BLAKE3, '9f8e7d6c', 'manifest'),
        ]

        result = self.verifier.verify_artifact(self.artifact_path, claims)

        self.assertEqual(ComponentVerificationState.PARTIALLY_VERIFIED, result.state)
        blake3 = result.by_algorithm(HashAlgorithm.BLAKE3)
        self.assertIsNotNone(blake3)
        assert blake3 is not None
        self.assertEqual(AlgorithmSupport.UNSUPPORTED, blake3.support)
        self.assertEqual(ProofStrength.NONE, blake3.strength)
        sha256 = result.by_algorithm(HashAlgorithm.SHA_256)
        self.assertIsNotNone(sha256)
        assert sha256 is not None
        self.assertEqual(ProofStrength.FULL, sha256.strength)

    def test_claims_from_hash_types_preserves_all_entries(self) -> None:
        hash_types = [
            HashType(alg=HashAlgorithm.SHA_256, content=self.expected[HashAlgorithm.SHA_256]),
            HashType(alg=HashAlgorithm.SHA_256, content=self.expected[HashAlgorithm.SHA_256]),
        ]
        claims = DigestVerifier.claims_from_hash_types(hash_types, source='component-builder')

        self.assertEqual(2, len(claims))
        result = self.verifier.verify_artifact(self.artifact_path, claims)

        sha256 = result.by_algorithm(HashAlgorithm.SHA_256)
        self.assertIsNotNone(sha256)
        assert sha256 is not None
        self.assertEqual(2, len(sha256.claims))
        self.assertEqual(ComponentVerificationState.VERIFIED, result.state)

    def test_invalid_claim_inputs_are_rejected(self) -> None:
        with self.assertRaises(ValueError):
            DigestClaim(alg=HashAlgorithm.MD5, alg_name='MD5', content='', source='manifest')
        with self.assertRaises(ValueError):
            DigestClaim(alg=HashAlgorithm.MD5, alg_name='MD5', content='abc', source='')
        with self.assertRaises(TypeError):
            DigestClaim.create(123, 'abc', 'manifest')
