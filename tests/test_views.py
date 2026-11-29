#!/usr/bin/env python
"""Threaded tests for request-scoped keystore views."""

from __future__ import print_function
import os
import threading
import unittest

import jks
from jks import jks as jks_module
from . import expected


CUR_PATH = os.path.dirname(os.path.abspath(__file__))
KS_PATH = os.path.join(CUR_PATH, 'keystores')


class KeyStoreViewTests(unittest.TestCase):
    def setUp(self):
        self.path = KS_PATH + '/jks/custom_entry_passwords.jks'
        with open(self.path, 'rb') as f:
            self.store_bytes = f.read()
        self.store = jks.KeyStore.loads(self.store_bytes, 'store_password',
                                        try_decrypt_keys=False)

    def assert_public_metadata(self, entry):
        self.assertEqual(len(entry.cert_chain), 1)
        self.assertEqual(entry.cert_chain[0][1],
                         expected.custom_entry_passwords.certs[0])

    def assert_encrypted_everywhere(self, *entries):
        for entry in entries:
            self.assertFalse(entry.is_decrypted())

    def test_wrong_password_and_public_cert_read_do_not_interfere(self):
        bad_view = self.store.open_view()
        public_view = self.store.open_view()
        bad_key = bad_view.private_keys['private']
        public_key = public_view.private_keys['private']
        trusted_cert = public_view.certs['cert']
        source_key = self.store.entries['private']

        barrier = threading.Barrier(2)
        failures = []

        def bad_decrypt():
            try:
                barrier.wait(timeout=10)
                bad_key.decrypt('wrong_password')
            except Exception as exc:
                failures.append(exc)

        def read_public_data():
            try:
                barrier.wait(timeout=10)
                for _ in range(100):
                    self.assert_public_metadata(public_key)
                    self.assertEqual(trusted_cert.cert,
                                     expected.custom_entry_passwords.certs[0])
            except Exception as exc:
                failures.append(exc)

        threads = [threading.Thread(target=bad_decrypt),
                   threading.Thread(target=read_public_data)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=20)
            self.assertFalse(thread.is_alive())

        self.assertEqual(len(failures), 1)
        self.assertIsInstance(failures[0], jks.DecryptionFailureException)
        self.assert_encrypted_everywhere(bad_key, public_key, source_key)
        self.assert_public_metadata(bad_key)
        self.assertEqual(len(trusted_cert.cert),
                         len(expected.custom_entry_passwords.certs[0]))

        # A successful unseal in the public-reading view stays there.
        public_key.decrypt('private_password')
        self.assertEqual(public_key.pkey_pkcs8,
                         expected.custom_entry_passwords.private_key)
        self.assert_encrypted_everywhere(bad_key, source_key)
        self.assertRaises(jks.NotYetDecryptedException,
                          getattr, bad_key, 'pkey')

        bad_view.close()
        public_view.close()

    def test_cancel_during_unseal_never_publishes_partial_plaintext(self):
        view = self.store.open_view()
        entry = view.private_keys['private']

        started = threading.Event()
        release = threading.Event()
        errors = []
        original_decrypt = jks_module.sun_crypto.jks_pkey_decrypt

        def blocked_decrypt(*args, **kwargs):
            started.set()
            if not release.wait(timeout=10):
                raise AssertionError('test barrier timed out')
            return original_decrypt(*args, **kwargs)

        def worker():
            try:
                entry.decrypt('private_password')
            except Exception as exc:
                errors.append(exc)

        jks_module.sun_crypto.jks_pkey_decrypt = blocked_decrypt
        thread = threading.Thread(target=worker)
        try:
            thread.start()
            self.assertTrue(started.wait(timeout=10))
            view.cancel()
            release.set()
            thread.join(timeout=20)
            self.assertFalse(thread.is_alive())
        finally:
            jks_module.sun_crypto.jks_pkey_decrypt = original_decrypt

        self.assertEqual(len(errors), 1)
        self.assertIsInstance(errors[0], jks.ViewCancelledException)
        self.assertIsNone(entry._target)
        self.assertRaises(jks.ViewCancelledException, entry.is_decrypted)
        self.assertRaises(jks.ViewClosedException, lambda: view.entries)

        source_key = self.store.entries['private']
        self.assertFalse(source_key.is_decrypted())

        # The failed/cancelled request left no half-unsealed object behind.
        fresh = self.store.open_view()
        fresh_key = fresh.private_keys['private']
        self.assertFalse(fresh_key.is_decrypted())
        fresh_key.decrypt('private_password')
        self.assertEqual(fresh_key.pkey_pkcs8,
                         expected.custom_entry_passwords.private_key)
        fresh.close()

    def test_interleaved_passwords_and_repeated_unseal(self):
        good = self.store.open_view()
        bad = self.store.open_view()
        good_key = good.private_keys['private']
        bad_key = bad.private_keys['private']
        barrier = threading.Barrier(2)
        outcome = {}

        def attempt(name, key, password):
            try:
                barrier.wait(timeout=10)
                key.decrypt(password)
                outcome[name] = None
            except Exception as exc:
                outcome[name] = exc

        threads = [threading.Thread(target=attempt,
                                    args=('good', good_key, 'private_password')),
                   threading.Thread(target=attempt,
                                    args=('bad', bad_key, 'wrong_password'))]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=20)
            self.assertFalse(thread.is_alive())

        self.assertIsNone(outcome['good'])
        self.assertIsInstance(outcome['bad'], jks.DecryptionFailureException)
        self.assertTrue(good_key.is_decrypted())
        self.assertFalse(bad_key.is_decrypted())
        self.assertFalse(self.store.entries['private'].is_decrypted())

        # Repeated unsealing in the same view remains a no-op.
        good_key.decrypt('private_password')
        good_key.decrypt('some_other_password')
        self.assertEqual(good_key.pkey_pkcs8,
                         expected.custom_entry_passwords.private_key)

        good.close()
        bad.close()

    def test_lazy_view_password_and_closed_view_denial(self):
        view = self.store.open_view(password='private_password')
        entry = view.private_keys['private']
        self.assertFalse(entry.is_decrypted())
        self.assertEqual(entry.pkey_pkcs8,
                         expected.custom_entry_passwords.private_key)
        self.assertTrue(entry.is_decrypted())
        view.close()

        self.assertTrue(view.closed)
        self.assertRaises(jks.ViewClosedException, lambda: view.entries)
        self.assertRaises(jks.ViewClosedException, entry.is_decrypted)
        self.assertRaises(jks.ViewClosedException, getattr, entry, 'pkey')

        # The source store and its direct decryption API remain independent.
        source_key = self.store.entries['private']
        self.assertFalse(source_key.is_decrypted())
        source_key.decrypt('private_password')
        self.assertEqual(source_key.pkey_pkcs8,
                         expected.custom_entry_passwords.private_key)

        # The original bytes can still be loaded and opened afresh.
        reloaded = jks.KeyStore.loads(self.store_bytes, 'store_password',
                                      try_decrypt_keys=False)
        reloaded_key = reloaded.private_keys['private']
        self.assertFalse(reloaded_key.is_decrypted())
        reloaded_key.decrypt('private_password')
        self.assertEqual(reloaded_key.pkey_pkcs8,
                         expected.custom_entry_passwords.private_key)


if __name__ == '__main__':
    unittest.main()
