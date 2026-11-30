Read-only deletion impact analysis
==================================

.. py:module:: jks.deletion

:func:`preview_delete_aliases` evaluates a proposed set of JKS alias deletions
without changing the loaded keystore. Callers supply the business purposes,
alias references, and offline trust relationships that should remain valid.

Purposes are mappings with an ``aliases`` list and an
``independent_backups`` count. The backup count is enforced against distinct
public keys. Two aliases containing duplicate certificates therefore share
availability for a purpose, but cannot twice satisfy an independent-backup
requirement.

Offline trust relationships are supplied as ``(subject, issuer)`` tuples or
equivalent mappings. Both values are public-key fingerprints returned by
:func:`public_key_fingerprint`.

Example::

    import jks

    keystore = jks.KeyStore.load("truststore.jks", "password")
    leaf_key = jks.public_key_fingerprint(keystore.entries["leaf_a"].cert)
    root_key = jks.public_key_fingerprint(keystore.entries["root"].cert)

    purposes = {
        "tls": {
            "aliases": ["leaf_a", "leaf_b", "root"],
            "independent_backups": 2,
        }
    }
    trust_relations = [(leaf_key, root_key)]

    first = keystore.preview_delete_aliases(["leaf_a"], purposes, trust_relations)
    second = keystore.preview_delete_aliases(["leaf_b"], purposes, trust_relations)
    combined = keystore.preview_delete_aliases(["leaf_a", "leaf_b"],
                                               purposes, trust_relations)

    assert first.authorized
    assert second.authorized
    assert not combined.authorized

.. autoclass:: DeleteImpact
    :members:

.. autofunction:: preview_delete_aliases

.. autofunction:: public_key_fingerprint
