Public certificate handoff
==========================

Rotating certificates for a dual-control service needs one more check than
reading a keystore: the receiver must be able to prove that the public aliases
and certificate order it received are exactly the object that both approvers
signed off on.  :mod:`jks.handoff` provides that check without decrypting or
exposing private keys.

The layer reads only public facts:

* aliases that carry certificate material,
* each alias's ordered certificate chain, and
* a SHA-256 digest of the exact source snapshot.

Private-key entries are parsed as opaque encrypted blobs; their ``pkey``,
``pkey_pkcs8`` and decryption APIs are never touched.

Building a plan
---------------

.. code-block:: python

    import jks

    source = jks.PublicProjection.from_file("service.jks")
    receiver = jks.PublicProjection.from_file("handoff-target.jks")

    plan = jks.HandoffPlan(source, "jks",
                           alias_order=["service", "intermediate", "root"])
    plan.approve("CHG-1042/1", "alice")
    plan.approve("CHG-1042/2", "bob")

    receipt = plan.issue_receipt()
    plan.verify_receiver(receiver, receipt=receipt)

``target_format``, the ordered alias/certificate list, and the ordered
approval sequence are bound into the plan digest.  Two distinct approvers are
required by default.  Change any of those inputs and the digest changes, so an
old receipt no longer matches.

Alias disputes
--------------

``verify_receiver()`` compares the receiver projection with the plan.  A
missing alias, an extra alias, a case-insensitive alias collision, or a
different certificate order raises :class:`~jks.handoff.AliasDisputeException`
(or its certificate-specific subclass) and voids the **whole plan**.

Once void, the plan cannot collect more approvals or issue receipts; already
issued receipts are marked stale.  This avoids the common failure mode where an
operator removes only the disputed entry and keeps reusing the rest of an
approval that never covered the resulting object.

Source changes and receipts
---------------------------

A receipt is tied to the exact source snapshot digest presented at handoff
time.  If the source keystore changes after approval:

* :meth:`~jks.handoff.HandoffPlan.verify_receipt` rejects the old receipt with
  :class:`~jks.handoff.SourceChangedException`, and
* :meth:`~jks.handoff.HandoffPlan.issue_receipt` marks the old receipt stale and
  issues a new one for the new snapshot.

Pass the newly presented snapshot as ``current_source=`` (or ``source=``) when
rechecking in the field; the plan does not silently re-read the old file path.

If the change also alters the public alias set or certificate order, the plan is
voided as an alias dispute instead; the old approvals cannot cover a different
public object.

Public audit material
---------------------

Every plan can write to a :class:`~jks.handoff.HandoffLedger`.  Share one ledger
across all plans in a handoff service so approval reuse across plan instances
is visible.  The ledger is an append-only hash-chained log containing aliases, SHA-256 certificate
fingerprints, approval identifiers, opaque digests and receipt identifiers.  It
never contains certificate bodies or private-key bytes, so it can be published
or handed to an independent reviewer.

When the same approval is redeemed for more than one receipt, the public log
records every redemption.  A reviewer can therefore see that an old approval
was written off repeatedly, even when the repeat happened during a legitimate
source-change reissue:

.. code-block:: python

    ledger = jks.HandoffLedger()
    # ... create plans with ledger=ledger and issue receipts ...
    public_json = ledger.dumps()

    audit = jks.audit_public_records(public_json)
    audit.ok
    audit.replayed_approvals
    audit.findings

Reusing an approval in a different plan or against a different public subject
is blocked and recorded as a critical ``approval-replay`` event.  The hash chain
also lets a reviewer detect post-hoc edits with ``ledger.verify()``.

API reference
-------------

.. automodule:: jks.handoff
    :members: PublicAlias, PublicProjection, Approval, HandoffPlan,
              HandoffReceipt, HandoffVerification, HandoffLedger, HandoffAudit,
              audit_public_records, audit_receipts
    :show-inheritance:
