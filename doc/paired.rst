.. _paired-changes:

Paired Forward and Reverse Changes
==================================

.. module:: dns.paired

Devices often own several A or AAAA records under one name, and every
address has a matching PTR record in a reverse zone.  When a service is
published or an address moves away, the forward records and the PTR records
must be changed together, and a deletion must remove exactly the record that
belongs to the managed device.

The :mod:`dns.paired` module plans these paired changes **offline**.  It
takes the current (observed) forward and reverse records, the desired target
state, and the forward and reverse origins, and returns a
:class:`PairedPlan` containing one :class:`dns.update.UpdateMessage` per
zone.  Every deletion is a precise RR/RDATA operation and is guarded by a
value-dependent prerequisite taken from the observed state, so a stale plan
is rejected instead of deleting broadly.

Safety rules
------------

- Only the exact A/AAAA RDATA that leaves the target set is deleted; other
  addresses of the same device are untouched.
- Only the exact PTR RDATA whose target is the managed device name is
  deleted at a reverse name.  The plan never emits ``ANY/ANY`` or
  ``CLASS=ANY`` deletion markers for a paired PTR cleanup.
- If a reverse name still carries other PTR records (another device or an
  alias), the plan reports a :class:`PairedConflict` with a human-readable
  reason and keeps those records; only the managed PTR is removed.
- If a departing address's reverse name is owned entirely by PTRs pointing
  at other names, the plan emits a ``ptr_owned_by_other`` blocker and performs
  no reverse deletion for that address.

Because a DNS Update message has a single ZONE section, the forward zone and
the reverse zone are two separate messages and cannot be committed as one
atomic DNS transaction.  The plan therefore defines an execution order
(forward first, then reverse) and an inverse :class:`CompensationAction`
for every step.  :meth:`PairedPlan.execute` applies the plan to in-memory
:class:`dns.zone.Zone` objects, checks prerequisites first, and returns an
:class:`ExecutionReport` that lists completed steps, steps needing review,
compensated steps, and failures separately.

Basic usage
-----------

.. code-block:: python

    import dns.paired
    import dns.zone

    forward = dns.zone.from_text(forward_zone_text, origin="example.")
    reverse = dns.zone.from_text(
        reverse_zone_text, origin="0.0.10.in-addr.arpa."
    )

    plan = dns.paired.plan_paired_changes(
        current_forward=forward,
        current_reverse=reverse,
        target={"web.example.": ["10.0.0.11"]},
        forward_origin="example.",
        reverse_origin="0.0.10.in-addr.arpa.",
    )

    # Inspect prerequisites, operations, conflicts and compensation.
    print(plan.describe())

    # Execute offline against the in-memory zones (useful for fixtures and
    # dry runs); the same Update objects can be sent with dns.query or
    # dns.asyncquery in production.
    report = plan.execute(forward, reverse)
    print(report.summary())

The current records may be :class:`dns.zone.Zone` objects,
:class:`RecordSnapshot` objects, or mappings of
``{owner: {"A": ["1.2.3.4"], "AAAA": ["2001:db8::1"]}}``.  The target may
be a mapping of device names to address lists, a sequence of
:class:`DeviceTarget`, or a forward :class:`dns.zone.Zone` /
:class:`RecordSnapshot` whose A/AAAA records define the desired state.

A delegated reverse apex such as ``0.0.10.in-addr.arpa.`` is supported; the
canonical ``in-addr.arpa.`` / ``ip6.arpa.`` names are used when the reverse
origin is a suffix of them, and otherwise the origin is treated as a
replacement suffix for the reversed address labels (see
:func:`reverse_name_for_address`).

The shorter :mod:`dns.pairing` module re-exports the same API under a few
alternative names (for example :func:`dns.pairing.plan_pair` and
:class:`dns.pairing.PairedPlanner`).  A generic offline Update applier is
also available as :func:`dns.paired.apply_update_to_zone` and as
:meth:`dns.zone.Zone.apply_update`.

See `RFC 2136 <https://tools.ietf.org/html/rfc2136>`_ for Dynamic Update
prerequisite and deletion semantics and `RFC 1035
<https://tools.ietf.org/html/rfc1035>`_ for A/AAAA/PTR record formats.

API reference
-------------

.. automodule:: dns.paired
   :members:
   :show-inheritance:
