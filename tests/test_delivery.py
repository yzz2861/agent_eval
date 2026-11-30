# -*- coding: utf-8 -*-

from __future__ import absolute_import

import hashlib
import io
import os
import pathlib
import tempfile
import unittest

import filetype


PNG_HEADER = b'\x89PNG\r\n\x1a\n'

# Two tiny, valid-enough PNG samples with the same detected format but
# different content.  They are the acceptance pair: a proof for one must not
# authorize the other.
SAMPLE_A = PNG_HEADER + b'\x00\x00\x00\x0dIHDR' + b'A' * 64
SAMPLE_B = PNG_HEADER + b'\x00\x00\x00\x0dIHDR' + b'B' * 64

# These two share an identical inspected header (first 8192 bytes) and differ
# only after it, so filetype alone sees exactly the same type.
LONG_A = PNG_HEADER + b'\x00' * 8200 + b'A' * 32
LONG_B = PNG_HEADER + b'\x00' * 8200 + b'B' * 32


class DeliveryProofTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()

    def tearDown(self):
        self._tmp.cleanup()

    def write(self, name, data):
        path = os.path.join(self._tmp.name, name)
        with open(path, 'wb') as stream:
            stream.write(data)
        return path

    def test_issue_binds_detection_policy_and_content(self):
        proof = filetype.issue_proof(SAMPLE_A)

        self.assertEqual(proof['detected']['mime'], 'image/png')
        self.assertEqual(proof['detected']['extension'], 'png')
        self.assertEqual(proof.policy_revision, filetype.policy_revision())
        self.assertEqual(proof['policy_revision'], filetype.POLICY_REVISION)
        self.assertEqual(proof['mime'], 'image/png')
        self.assertEqual(
            proof['content']['digest'],
            hashlib.sha256(SAMPLE_A).hexdigest(),
        )
        self.assertEqual(
            proof['content_identity'],
            hashlib.sha256(SAMPLE_A).hexdigest(),
        )
        self.assertEqual(
            proof['input']['signature_digest'],
            hashlib.sha256(SAMPLE_A[:8192]).hexdigest(),
        )

        result = filetype.verify_proof(proof, self.write('a.png', SAMPLE_A))
        self.assertTrue(result)
        self.assertEqual(result.status, filetype.STATUS_VERIFIED)
        self.assertFalse(result.review_required)
        self.assertTrue(result.checks['type_match'])
        self.assertTrue(result.checks['content_match'])
        self.assertTrue(result.checks['policy_match'])

    def test_same_format_second_sample_rejects_first_proof(self):
        proof = filetype.issue_proof(SAMPLE_A)
        result = filetype.verify_proof(proof, self.write('b.png', SAMPLE_B))

        self.assertFalse(result)
        self.assertEqual(result.status, filetype.STATUS_CONTENT_REPLACED)
        self.assertTrue(result.review_required)
        # The type is identical, so type alone would have passed.
        self.assertTrue(result.checks['type_match'])
        self.assertFalse(result.checks['content_match'])
        self.assertIn('content_digest_mismatch', result.reasons)
        self.assertTrue(filetype.needs_review(
            proof, self.write('b2.png', SAMPLE_B)
        ))

    def test_type_only_proof_is_not_enough_to_deliver(self):
        proof = {
            'detected': {'mime': 'image/png', 'extension': 'png'},
        }
        result = filetype.verify_proof(proof, self.write('a.png', SAMPLE_A))

        self.assertFalse(result)
        self.assertEqual(result.status, filetype.STATUS_INSUFFICIENT)
        self.assertTrue(result.review_required)
        self.assertTrue(result.checks['type_match'])
        self.assertIn('missing_content_identity', result.reasons)
        self.assertIn('missing_policy_revision', result.reasons)
        self.assertFalse(filetype.is_deliverable(
            proof, self.write('a2.png', SAMPLE_A)
        ))

    def test_flat_three_part_proof_is_accepted(self):
        full = filetype.issue_proof(SAMPLE_A)
        flat = {
            'detected_input': full['detected_input'],
            'policy_revision': full['policy_revision'],
            'content_identity': full['content_identity'],
        }
        result = filetype.verify_proof(flat, self.write('a.png', SAMPLE_A))

        self.assertTrue(result)
        self.assertEqual(result.status, filetype.STATUS_VERIFIED)
        self.assertTrue(result.checks['content_match'])
        self.assertTrue(result.checks['policy_match'])

    def test_replaced_stored_object_must_be_reviewed_again(self):
        path = self.write('object.png', SAMPLE_A)
        proof = filetype.issue_proof(SAMPLE_A)
        self.assertTrue(filetype.verify_proof(proof, path))

        with open(path, 'wb') as stream:
            stream.write(SAMPLE_B)

        result = filetype.verify_proof(proof, path)
        self.assertFalse(result)
        self.assertTrue(result.review_required)
        self.assertEqual(result.status, filetype.STATUS_CONTENT_REPLACED)

        with self.assertRaises(filetype.ReviewRequiredError) as raised:
            filetype.require_proof(proof, path)
        self.assertTrue(raised.exception.result.review_required)

    def test_backend_can_process_the_exact_verified_bytes(self):
        proof = filetype.issue_proof(SAMPLE_A)
        path = self.write('a.png', SAMPLE_A)

        data, result = filetype.read_verified_bytes(proof, path)
        self.assertEqual(data, SAMPLE_A)
        self.assertTrue(result)

        with self.assertRaises(filetype.ReviewRequiredError):
            filetype.read_verified_bytes(proof, self.write('b.png', SAMPLE_B))

    def test_open_verified_returns_a_matching_handle(self):
        proof = filetype.issue_proof(SAMPLE_A)
        path = self.write('a.png', SAMPLE_A)

        stream, result = filetype.open_verified(proof, path)
        try:
            self.assertEqual(stream.tell(), 0)
            self.assertEqual(stream.read(), SAMPLE_A)
            self.assertTrue(result)
        finally:
            stream.close()

    def test_same_inspected_header_different_tail_is_rejected(self):
        proof = filetype.issue_proof(LONG_A)
        result = filetype.verify_proof(proof, self.write('long-b.png', LONG_B))

        self.assertFalse(result)
        self.assertEqual(result.status, filetype.STATUS_CONTENT_REPLACED)
        self.assertTrue(result.checks['type_match'])
        self.assertFalse(result.checks['content_match'])
        # The header seen by filetype was byte-for-byte the same; only the
        # final content identity exposes the replacement.
        self.assertEqual(
            result.actual['signature_digest'],
            proof['input']['signature_digest'],
        )

    def test_real_png_pair_with_one_changed_byte_is_rejected(self):
        fixture = os.path.join(
            os.path.dirname(os.path.abspath(__file__)),
            'fixtures',
            'sample.png',
        )
        with open(fixture, 'rb') as stream:
            sample_a = stream.read()
        sample_b = bytearray(sample_a)
        sample_b[-1] ^= 0xFF

        proof = filetype.issue_proof(sample_a)
        first = filetype.verify_proof(proof, self.write('real-a.png', sample_a))
        second = filetype.verify_proof(
            proof, self.write('real-b.png', bytes(sample_b))
        )

        self.assertTrue(first)
        self.assertFalse(second)
        self.assertEqual(second.status, filetype.STATUS_CONTENT_REPLACED)
        self.assertTrue(second.checks['type_match'])
        self.assertTrue(second.review_required)

    def test_policy_revision_change_requires_review(self):
        proof = filetype.issue_proof(SAMPLE_A, policy_revision='ft1-old')
        result = filetype.verify_proof(proof, self.write('a.png', SAMPLE_A))

        self.assertFalse(result)
        self.assertEqual(result.status, filetype.STATUS_POLICY_CHANGED)
        self.assertTrue(result.review_required)
        self.assertIn('policy_revision_changed', result.reasons)
        self.assertTrue(result.checks['content_match'])

    def test_policy_revision_tracks_matcher_table(self):
        current = filetype.policy()
        self.assertEqual(current['revision'], filetype.policy_revision())
        self.assertEqual(current['signature_bytes'], 8192)
        self.assertNotEqual(current['revision'], filetype.policy_revision([]))

    def test_json_roundtrip_and_tampering(self):
        proof = filetype.issue_proof(SAMPLE_A)
        path = self.write('a.png', SAMPLE_A)
        proof_path = os.path.join(self._tmp.name, 'proof.json')
        proof.save(proof_path)

        loaded = filetype.DeliveryProof.load(proof_path)
        self.assertTrue(filetype.verify_proof(loaded, path))

        tampered = filetype.DeliveryProof.from_dict(loaded)
        tampered['detected']['extension'] = 'jpg'
        result = filetype.verify_proof(tampered, path)
        self.assertFalse(result)
        self.assertEqual(result.status, filetype.STATUS_TAMPERED)
        self.assertIn('proof_id_mismatch', result.reasons)

    def test_hmac_signature_requires_the_shared_key(self):
        proof = filetype.issue_proof(SAMPLE_A, key=b'shared-secret')
        path = self.write('a.png', SAMPLE_A)

        self.assertTrue(filetype.verify_proof(proof, path, key=b'shared-secret'))
        unsigned = filetype.verify_proof(proof, path)
        self.assertEqual(unsigned.status, filetype.STATUS_SIGNATURE_INVALID)
        wrong_key = filetype.verify_proof(proof, path, key=b'wrong')
        self.assertEqual(wrong_key.status, filetype.STATUS_SIGNATURE_INVALID)

    def test_review_issues_a_superseding_proof(self):
        old = filetype.issue_proof(SAMPLE_A)
        new = filetype.reaudit(SAMPLE_B, previous=old)

        self.assertEqual(new['supersedes'], old['proof_id'])
        self.assertNotEqual(new['proof_id'], old['proof_id'])
        self.assertTrue(new.verify(self.write('b.png', SAMPLE_B)))

    def test_issue_accepts_streams_and_paths(self):
        path = self.write('a.png', SAMPLE_A)
        from_path = filetype.issue_proof(path)
        from_stream = filetype.issue_proof(io.BytesIO(SAMPLE_A))

        self.assertEqual(from_path['proof_id'], from_stream['proof_id'])
        self.assertEqual(from_path['content']['digest'], from_stream['content']['digest'])

        proof_path = pathlib.Path(self._tmp.name) / 'proof.json'
        from_path.save(str(proof_path))
        result = filetype.verify_proof(proof_path, pathlib.Path(path))
        self.assertTrue(result)

    def test_unknown_format_cannot_be_proved(self):
        with self.assertRaises(filetype.UnsupportedTypeError):
            filetype.issue_proof(b'definitely not a known file header')


if __name__ == '__main__':
    unittest.main()
