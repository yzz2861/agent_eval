Concepts
========

Store and entry passwords
-------------------------

Java keystores usually involve two kinds of passwords:
    - Passwords to protect individual key entries
    - A password to protect the integrity of the keystore as a whole

These passwords serve different purposes: the individual key passwords serve as secret material for encrypting the
entries with a PBE algorithm (Password-Based Encryption). The store password is typically used to detect tampering of the
store by using it as part of the input to a cryptographic hash calculation or as a key for a MAC.

In the general case, each entry in the store can have a different password associated with it, with an additional final
password being used for the keystore integrity check. To reduce the amount of passwords that needs to be kept track of
though, it is common for a single password to be used for both the store integrity as well as all individual key entries.

To support the common case where key entries are protected using the store password, the ``load`` and ``loads`` class functions
exposed by the different supported store types in pyjks contain a ``try_decrypt_keys`` keyword argument.

If set to ``True``, the function will automatically try to decrypt each key entry it encounters using the store password.
Any entry that fails to decrypt with the store password must therefore have been stored using a different password,
and is left alone for the user to manually call ``decrypt()`` on afterwards.


Store types
-----------

JKS:
    - Key protection algorithm: proprietary JavaSoft algorithm (1.3.6.1.4.1.42.2.17.1.1)
    - Store signature algorithm: SHA-1 hash

JCEKS:
    - Key protection algorithm: proprietary PBE_WITH_MD5_AND_DES3_CBC (1.3.6.1.4.1.42.2.19.1)
    - Store signature algorithm: SHA-1 hash

BKS:
    - Key protection algorithm: PBEWithSHAAnd3KeyTripleDESCBC (1.2.840.113549.1.12.1.3)
    - Store signature algorithm: HMAC-SHA1

UBER:
    - Key protection algorithm: PBEWithSHAAnd3KeyTripleDESCBC (1.2.840.113549.1.12.1.3)
    - Store signature algorithm: SHA-1 hash
    - Store encryption algorithm: PBEWithSHAAndTwofishCBC (unknown OID, proprietary?)


.. _request-scoped-views:

Request-scoped views and ownership
----------------------------------

A single :class:`~jks.jks.KeyStore` may be shared by many requests, but its entry
objects must not be used as per-request state. Calling ``entry.decrypt()`` on a
shared entry replaces that entry's ciphertext with plaintext for every caller.
Instead, open one view per request::

    store = jks.KeyStore.load('keystore.jks', store_password,
                              try_decrypt_keys=False)

    with store.open_view() as view:
        key = view.private_keys['mykey']
        # Public data is available without unsealing.
        cert = key.cert_chain[0][1]
        # Plaintext is created only in this view.
        key.decrypt(entry_password)
        use(key.pkey_pkcs8)

``open_view()`` is lazy: it copies ciphertext and public metadata but does not
decrypt anything. ``decrypt()`` unseals a private staged clone and publishes it
to the view entry only after the complete decrypt succeeds and the view is still
open. A failed password, an unexpected algorithm, or a concurrent ``cancel()``
therefore leaves no partially decrypted object behind. Repeating a successful
``decrypt()`` is a no-op. Passing ``open_view(password=...)`` enables lazy
unsealing when protected attributes are first read.

Ownership rules:

* The original ``KeyStore`` owns its entries, their ciphertext and their public
  metadata. View operations never mutate those objects.
* A ``KeyStoreView`` owns one detached entry proxy per alias, the cloned public
  metadata, and any plaintext successfully unsealed through that view.
* The caller owns the view and must call ``close()`` (or ``cancel()``) when the
  request ends. Closing invalidates every entry handle obtained from the view
  and drops the view's plaintext references. Access afterwards raises
  :class:`~jks.util.ViewClosedException`; cancellation raises its
  :class:`~jks.util.ViewCancelledException` subclass.
* Views should not be shared between requests. Within one view, concurrent
  unsealing of the same entry is serialized, while reads of public metadata do
  not take the unsealing lock.
* The original store and the existing direct ``entry.decrypt(password)`` API
  remain fully usable after a view closes. The original bytes can also be loaded
  again independently with the original store password.
