CVSS
====

This Python package contains CVSS v2, v3 and v4 computation utilities and
interactive calculator (for v2 and v3 only) compatible with Python 3. CVSS
(Common Vulnerability Scoring System) is an standardized method for rating
the severity of security issues on a scale from 0 (no impact) to 10 (critical).

The library is tested on all currently-supported Python versions available
via GitHub Actions but it is simple enough to run on even older versions.

Installation
------------

::

    # pip install cvss

Usage
-----

Library
~~~~~~~

.. code-block:: python

    from cvss import CVSS2, CVSS3, CVSS4


    vector = 'AV:L/AC:L/Au:M/C:N/I:P/A:C/E:U/RL:W/RC:ND/CDP:L/TD:H/CR:ND/IR:ND/AR:M'
    c = CVSS2(vector)
    print(vector)
    print(c.clean_vector())
    print(c.scores())
    print(c.severities())

    print()

    vector = 'CVSS:3.0/S:C/C:H/I:H/A:N/AV:P/AC:H/PR:H/UI:R/E:H/RL:O/RC:R/CR:H/IR:X/AR:X/MAC:H/MPR:X/MUI:X/MC:L/MA:X'
    c = CVSS3(vector)
    print(vector)
    print(c.clean_vector())
    print(c.scores())
    print(c.severities())

    print()

    vector = 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:N'
    c = CVSS4(vector)
    print(vector)
    print(c.clean_vector())
    print(c.scores())
    print(c.severities())

Sample output:

::

   AV:L/AC:L/Au:M/C:N/I:P/A:C/E:U/RL:W/RC:ND/CDP:L/TD:H/CR:ND/IR:ND/AR:M
   AV:L/AC:L/Au:M/C:N/I:P/A:C/E:U/RL:W/CDP:L/TD:H/AR:M
   (5.0, 4.0, 4.6)
   ('Medium', 'Medium', 'Medium')

   CVSS:3.0/S:C/C:H/I:H/A:N/AV:P/AC:H/PR:H/UI:R/E:H/RL:O/RC:R/CR:H/IR:X/AR:X/MAC:H/MPR:X/MUI:X/MC:L/MA:X
   CVSS:3.0/AV:P/AC:H/PR:H/UI:R/S:C/C:H/I:H/A:N/E:H/RL:O/RC:R/CR:H/MAC:H/MC:L
   (6.5, 6.0, 5.3)
   ('Medium', 'Medium', 'Medium')

   CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:N
   CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:N
   (9.9,)
   ('Critical',)

Batch migration explanations
~~~~~~~~~~~~~~~~~~~~~~~~~~~~

CVSS3 and CVSS4 scores are not interchangeable. A score difference caused only by
migrating a report from CVSS3 to CVSS4 is not a risk change, and numerically equal
scores from the two versions are still not comparable.

``explain_batch_migration()`` compares old CVSS3 reports with new CVSS4 reports and
returns an explanation per report. Metric correspondences are never inferred: the
caller must supply every CVSS3-to-CVSS4 metric pair (and, where value codes differ, the
explicit value mapping) that the comparison may use. Fields without a correspondence
are tracked as lost CVSS3 semantics or as added/unmapped CVSS4 metrics.

.. code-block:: python

    from cvss import MetricCorrespondence, explain_batch_migration

    correspondences = [
        MetricCorrespondence("AV", "AV"),
        MetricCorrespondence("AC", "AC"),
        MetricCorrespondence("PR", "PR"),
        MetricCorrespondence("UI", "UI", values={"N": "N", "R": "P"}),
        MetricCorrespondence("C", "VC", values={"H": "H", "L": "L", "N": "N"}),
        MetricCorrespondence("I", "VI", values={"H": "H", "L": "L", "N": "N"}),
        MetricCorrespondence("A", "VA", values={"H": "H", "L": "L", "N": "N"}),
    ]

    report = explain_batch_migration(
        old_reports={"CVE-1": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:L/A:N"},
        new_reports={
            "CVE-1": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:H/VI:L/VA:N/SC:L/SI:N/SA:N"
        },
        correspondences=correspondences,
        approval_line=7.0,
    )
    item = report["items"][0]
    print(item["score_comparison"])
    print(item["metric_changes"])
    print(item["added_metrics"])
    print(item["lost_semantics"])
    print(item["conclusion"])

The output always contains ``score_comparison["comparable"] == False`` for a CVSS3 to
CVSS4 migration and therefore ``risk_change is None``. ``raw_delta`` is reported only as
an observation; ``delta_meaning`` is ``not_a_risk_change``. The batch ``summary`` counts
reports with metric changes, approval-line crossings, and metric changes that did not
cross an approval line. ``schema_delta`` lists CVSS4-only, CVSS3-removed, and same-code
metrics whose semantics changed, while each item's ``added_metrics``/``lost_semantics``
explain the fields that were not covered by the caller's explicit correspondences.

The built-in ``demo_batch_migration()`` returns the two examples used above:

.. code-block:: python

    from cvss import demo_batch_migration

    report = demo_batch_migration(approval_line=7.0)
    for item in report["items"]:
        print(
            item["id"],
            item["score_comparison"]["raw_delta"],
            item["score_comparison"]["comparable"],
            item["risk_change"],
            item["conclusion"]["approval_crossed"],
        )

* ``same-score-not-comparable``: both base scores are ``7.1``, but
  ``score_comparison["comparable"]`` is ``False`` and ``risk_change`` is ``None``. Equal
  numbers from different CVSS versions are not evidence of equal risk.
* ``metric-change-no-approval-crossing``: the explicitly mapped ``UI:R -> UI:N`` metric
  changes and the score moves from ``5.4`` to ``6.9``, but both reports remain below the
  ``7.0`` approval line. ``approval_crossed`` is ``False`` and the score movement is still
  a migration artifact rather than a risk change.

Interactive calculator
~~~~~~~~~~~~~~~~~~~~~~

For interactive calculator run the following:

::

    $ cvss_calculator

For help on the calculator options run:

::

    $ cvss_calculator --help

Testing
-------

For extensive testing, the test vectors were generated using official
JavaScript generators and `cvsslib <https://github.com/ctxis/cvsslib>`_.

To run all tests using all supported versions of Python 2 and Python 3 installed:

::

    $ tox
    $ tox -e py311   # Run tests using a specific version of Python
