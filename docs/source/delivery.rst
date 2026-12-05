.. include:: global.rst

Delivery Pipeline
=================

The :mod:`dramatiq.delivery` module provides a pluggable delivery stage for
batch jobs that synthesize real files and must hand the customer exactly one
business receipt once the last artifact is ready.

The stage is a plain callable, so it can be inserted as the terminal step
of a :class:`dramatiq.pipeline` after the synthesis actor.  All side effects
go through small ports (``ArtifactStore``, ``ReceiptStore`` and
``ReceiptCourier``), which makes the whole sequence exercisable with
in-memory doubles and scripted failures.

Reliability model
-----------------

- Artifacts are written to deterministic destinations with atomic replace,
  so redelivery never duplicates files.
- The receipt is persisted (write-ahead) before the external callback.
- Every handoff uses the deterministic receipt id as an idempotency key.
- Recovery always queries the business side first; an already sent or
  confirmed receipt is adopted instead of being delivered again.
- A per-artifact manifest records every destination, checksum and failure,
  so partial batch failures remain traceable.

The ``FaultPlan`` double trips the three choke points used by the scenario
tests: ``synthesis_complete``, ``receipt_send`` and
``confirmation_complete``.  ``tests/test_delivery.py`` drives the sequence
across redeliveries and asserts that recovery only repeats receipt queries
while the number of real files stays constant.

API
---

.. automodule:: dramatiq.delivery
   :members:
   :show-inheritance:
