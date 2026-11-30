#!/usr/bin/env python
# -*- coding: utf-8 -*-

from __future__ import absolute_import

import os
import tempfile

import filetype


PNG_HEADER = b'\x89PNG\r\n\x1a\n'
SAMPLE_A = PNG_HEADER + b'\x00\x00\x00\x0dIHDR' + b'A' * 64
SAMPLE_B = PNG_HEADER + b'\x00\x00\x00\x0dIHDR' + b'B' * 64


def main():
    proof = filetype.issue_proof(SAMPLE_A)
    print('Detected: %s (%s)' % (proof['detected']['mime'],
                                proof['detected']['extension']))
    print('Policy revision: %s' % proof.policy_revision)
    print('Content identity: %s' % proof.content_digest)
    print('Proof id: %s' % proof.proof_id)

    with tempfile.TemporaryDirectory() as directory:
        path_a = os.path.join(directory, 'a.png')
        path_b = os.path.join(directory, 'b.png')
        with open(path_a, 'wb') as stream:
            stream.write(SAMPLE_A)
        with open(path_b, 'wb') as stream:
            stream.write(SAMPLE_B)

        first = filetype.verify_proof(proof, path_a)
        second = filetype.verify_proof(proof, path_b)
        print('Sample A: %s' % first.status)
        print('Sample B: %s (type match: %s, review required: %s)' % (
            second.status,
            second.checks['type_match'],
            second.review_required,
        ))


if __name__ == '__main__':
    main()
