Release sign-off receipts
=========================

The :py:mod:`pgpy.signoff` module answers a narrow release-review question:

    Given the artifacts in a release, the approval purposes each artifact needs,
    and the detached OpenPGP signatures that are already present, which clauses
    are satisfied and which sub-components still owe a signature?

It parses signature material statically.  No signed artifact is executed and no
key server or network service is contacted.  Verification happens against the
exact subject bytes that were supplied or discovered.

Model
-----

``Artifact``
    A sub-component of the release.  It has an ``id``, a ``role`` (``binary``,
    ``manual``, ``manifest``, ...), optional path/digest, and the clauses it
    needs to satisfy.

``ApprovalPolicy``
    Maps an artifact selector (id, role, or glob) and a signature
    ``purpose`` (for example ``release`` or ``manual-approval``) to the clauses
    that purpose is allowed to satisfy.

``SignatureMaterial``
    A detached OpenPGP signature, its public key, and the subject bytes.  The
    purpose and coverage can come from explicit arguments, a JSON side-car, or
    OpenPGP signature notations (``approval-purpose``, ``approval-covers``,
    ``approval-clauses``).

``ReleasePackage``
    Artifacts, policies, and materials.  ``split`` and ``merge`` return new
    packages whose declaration manifest has changed, so ``evaluate`` recomputes
    the whole receipt, including invalidating a signature that covered the old
    package manifest.

Manifest example
----------------

.. code-block:: json

    {
      "name": "acme-1.0",
      "artifacts": [
        {"id": "firmware.bin", "role": "binary", "path": "firmware.bin",
         "clauses": ["integrity", "provenance"]},
        {"id": "install-guide.pdf", "role": "manual", "path": "install-guide.pdf",
         "clauses": ["accuracy"]}
      ],
      "policies": [
        {"name": "release-integrity", "purpose": "release",
         "applies_to": ["role:binary"], "clauses": ["integrity", "provenance"]},
        {"name": "manual-accuracy", "purpose": "manual-approval",
         "applies_to": ["role:manual"], "clauses": ["accuracy"]}
      ],
      "signatures": [
        {"subject": "manifest", "signature": "release.sig.asc",
         "key": "release.key.asc", "purpose": "release", "covers": ["*"]},
        {"subject": "install-guide.pdf", "signature": "manual.sig.asc",
         "key": "docs.key.asc", "purpose": "manual-approval",
         "covers": ["install-guide.pdf"]}
      ]
    }

A signature whose ``covers`` contains ``"*"`` is the external, independent
signature over the package declarations.  It applies to every artifact but only
while the current declaration manifest is the one that was signed.  When the
package is split or merged, that manifest changes, the old material becomes
``stale``, and the affected clauses become missing again.

Python example
--------------

.. code-block:: python

    from pgpy.signoff import (ApprovalPolicy, Artifact, ReleasePackage,
                              SignatureMaterial, render_receipt)

    artifacts = [Artifact('firmware.bin', role='binary', clauses=['integrity'])]
    policies = [ApprovalPolicy('release-integrity', purpose='release',
                               applies_to=['role:binary'], clauses=['integrity'])]

    package = ReleasePackage('acme-1.0', artifacts=artifacts, policies=policies)
    declarations = package.canonical_manifest_bytes()

    signature = release_key.sign(
        declarations,
        notation={'approval-purpose': 'release', 'approval-covers': '*'})
    material = SignatureMaterial.from_blobs(declarations, signature,
                                            key=release_key, purpose='release',
                                            covers={'*'})
    package.materials.append(material)

    receipt = package.evaluate()
    print(render_receipt(receipt))                 # text table
    print(render_receipt(receipt, 'json'))         # machine-readable
    print(render_receipt(receipt, 'html'))         # UI fragment

Command line
------------

.. code-block:: bash

    python -m pgpy.signoff evaluate release.json
    python -m pgpy.signoff evaluate release.json --format json
    python -m pgpy.signoff split release.json --keep firmware.bin --output split.json
    python -m pgpy.signoff merge base.json addon.json --output merged.json

The text and HTML renders have a ``Missing sign-offs`` column.  It names the
sub-component, the approval purpose, and the policy that is still unsatisfied,
for example ``manual-approval (manual-accuracy)``.

Statuses
--------

``satisfied`` / ``partial`` / ``missing``
    Clauses are fully, partly, or not at all covered by valid material.

``invalid``
    Material is present but does not verify, is signed by the wrong key, or
    carries a fatal signature issue.

``pending_confirmation``
    Material has no declared purpose, no matching policy, or no subject bytes;
    or an artifact has clauses for which no approval policy exists.  This is a
    deliberate downgrade rather than silently treating unknown material as a
    pass.

``stale``
    The signature is cryptographically valid but covers an older manifest or
    bytes that no longer match the artifact digest.

``python -m pgpy.signoff evaluate release.json --strict`` exits non-zero unless
the overall receipt is ``satisfied``.
