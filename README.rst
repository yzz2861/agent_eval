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

Interactive calculator
~~~~~~~~~~~~~~~~~~~~~~

For interactive calculator run the following:

::

    $ cvss_calculator

For help on the calculator options run:

::

    $ cvss_calculator --help

Fix ranking under a disputed metric
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

The ``cvss_rank`` command (also available as ``python -m cvss.ranking_cli``)
ranks fix options with the existing CVSS scorer while one or more metric values
are disputed.  Candidate vectors and the ranking rule are separate files so the
allowed alternatives and the tie-break priority can be reviewed on their own.

An example rule is in ``examples/ranking/rule.json``::

    {
      "scorer": "CVSS4",
      "top_n": 10,
      "disputed_metrics": [
        {
          "metric": "AC",
          "allowed_values": ["L", "H"],
          "applies_to": ["F-06", "F-08", "F-09", "F-10"]
        }
      ],
      "manual_priority": ["F-03", "F-04", "F-05", "F-06", "F-07", "F-08", "F-14", "F-09"],
      "max_scenarios": 64
    }

The first value in ``allowed_values`` is the baseline.  Every combination of
disputed values is a numbered condition, and ``S00`` is the baseline.  Ranking
is by CVSS base score (the first value returned by the existing scorer's
``scores()``) in descending order.  ``manual_priority`` is consulted only when
scores are exactly equal; earlier list position wins, and unlisted options fall
back to candidate id.  A rule expands to at most ``max_scenarios`` conditions.
Omit ``applies_to`` to dispute the metric for every candidate; use separate
dimensions with disjoint ``applies_to`` lists when different option groups have
different allowed value sets.

Membership is computed across every condition:

* ``required``: in the top ``top_n`` under every condition.
* ``possible``: in the top ``top_n`` under at least one condition, but not all.
* ``excluded``: never in the top ``top_n``.

For every option the report includes ``first_out`` (the earliest condition in
which its rank exceeds ``top_n``), plus ``first_drop`` and ``first_entry`` when
the option actually crosses the cutoff in the rule's condition order.

Run the short sample::

    $ cvss_rank --candidates examples/ranking/candidates.json \
                --rule examples/ranking/rule.json

The sample returns required ``F-01``..``F-08``, possible ``F-09``, ``F-10``,
``F-11``, ``F-14``, and excluded ``F-12``, ``F-13``.  Under ``AC=H``,
``F-08``, ``F-14`` and ``F-09`` all score 7.3; manual priority puts ``F-14``
at rank 10, so ``F-09``'s first outside condition is ``S01 (AC=H)``.

Use ``--format json`` for a self-contained audit record containing the rule
and its SHA-256 fingerprint, all condition rankings, the three sets, and every
first-out / transition witness.  ``--summary`` omits the full ranking table
from text output.

Testing
-------

For extensive testing, the test vectors were generated using official
JavaScript generators and `cvsslib <https://github.com/ctxis/cvsslib>`_.

To run all tests using all supported versions of Python 2 and Python 3 installed:

::

    $ tox
    $ tox -e py311   # Run tests using a specific version of Python
