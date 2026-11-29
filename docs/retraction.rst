Fact retraction review
======================

Asset collection occasionally contains a record that is later confirmed to be
attributed to the wrong machine.  Deleting every advisory that used that
record is not correct: an advisory may have independent support from another
record, and a negative advisory may have depended on a coverage promise rather
than on the retracted record itself.

The :mod:`cpe.retraction` module adds a provenance layer on top of the CPE 2.3
name matching relation.  It re-evaluates advisories as three-valued
propositions:

* ``holds`` (``TRUE``) - the advisory still has trustworthy support;
* ``unknown`` - the evidence is insufficient to decide; and
* ``refuted`` (``FALSE``) - counter-evidence proves the advisory false.

Each CPE fact keeps both its supporting records and its counter-evidence.
Retracting a record removes it from the support side and leaves the old
revision intact.  Only conclusions whose proofs actually depend on the record
(or on a coverage promise invalidated by it) change.

Creating a review
-----------------

.. code-block:: python

    from cpe.retraction import (Condition, CoveragePromise,
                                FactRetractionReview)

    widget_1 = 'cpe:2.3:a:acme:widget:1.0:*:*:*:*:*:*:*'
    widget_2 = 'cpe:2.3:a:acme:widget:2.0:*:*:*:*:*:*:*'
    other_1 = 'cpe:2.3:a:other:thing:1.0:*:*:*:*:*:*:*'

    inventory = {
        'asset-1': widget_1,
        'asset-2': widget_2,
        'asset-3': other_1,
    }

    # The same expression object can be shared by several advisories.  The
    # review evaluates it once and reuses the result.
    any_widget = Condition.any_of(
        Condition.fact(widget_1),
        Condition.fact(widget_2),
    )

    review = FactRetractionReview(
        inventory=inventory,
        expressions={
            'any-widget': any_widget,
            'widget-1': Condition.fact(widget_1),
            'no-widget-3': Condition.not_(Condition.fact(
                'cpe:2.3:a:acme:widget:3.0:*:*:*:*:*:*:*')),
        },
        advisories={
            'adv-any-widget': 'any-widget',
            'adv-widget-1': 'widget-1',
            'adv-no-widget-3': 'no-widget-3',
        },
        coverage=[CoveragePromise('inventory', inventory.keys())],
    )

Conditions can also be parsed from CPE Language XML with
``Condition.from_xml`` or from NVD-style JSON configuration nodes with
``Condition.from_nvd``.  A configuration entry with ``vulnerable: false`` is
represented as the negation of its CPE fact.

Retraction and restoration
--------------------------

.. code-block:: python

    old = review.assessment('adv-any-widget')
    review.retract('asset-1', 'misattributed machine')

    assert review.assessment('adv-any-widget').status == 'holds'
    assert review.assessment('adv-any-widget').reason.facts == (
        'record:asset-2',)
    assert review.assessment('adv-widget-1').status == 'unknown'
    assert review.assessment('adv-widget-1').reason.facts == (
        'record:asset-1',)

    # The old conclusion is still available at its original revision.
    assert review.assessment_at(old.revision,
                                'adv-any-widget').status == 'holds'

    review.restore('asset-1')

Batch operations are atomic: ``retract_many`` and ``restore_many`` validate
all record identifiers before changing anything and append one revision.
``preview_retract`` and ``preview_restore`` return the report a batch would
produce without committing it or changing the current conclusions.

Coverage and negation
---------------------

A negative conclusion ("no asset matches this CPE") is only justified when a
coverage promise covers the CPE and none of the records in the promise has
been retracted.  Retracting a covered record invalidates that promise, so a
previously true negation becomes ``unknown`` instead of silently turning into
a different conclusion.  Independent coverage promises can keep the negation
true if another valid promise still covers the scope.

This check applies to both an explicit ``NOT`` and to an NVD configuration
entry with ``vulnerable: false``.

Match evidence
--------------

``review.match_evidence(expression_or_advisory)`` returns one
``CPEMatchEvidence`` per distinct CPE fact.  Each object contains:

* ``supporting`` records and their pairwise relation details;
* ``counter`` records (disjoint evidence);
* ``ambiguous`` records that neither match nor refute;
* ``retracted`` records that would match if restored;
* valid and invalid coverage promises; and
* the resulting three-valued ``value``.

Reports
-------

``review.report()`` returns one entry per advisory.  Each entry reports the
current status and ``reason.facts``, the inclusion-minimal set of facts that
explains the status.  For example:

.. code-block:: text

    adv-any-widget: holds | holds (OR_HOLDS): record 'asset-2' matches ...
    adv-widget-1: unknown | unknown (RETRACTED_SUPPORT): record 'asset-1' ...

``review.compare_incremental_with_full()`` re-evaluates everything from the
current inventory and compares it advisory by advisory with the live
incremental result.  It returns an ``IncrementalComparison`` whose
``all_match`` attribute is true when status, minimal facts, and per-fact match
evidence agree.  ``assert_incremental_matches_full`` raises an assertion
instead.  ``report(compare=True)`` embeds the comparison in the serialisable
report.
