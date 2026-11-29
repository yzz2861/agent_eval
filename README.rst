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

Control contributions
~~~~~~~~~~~~~~~~~~~~~

The contribution analyzer treats the complete CVSS scoring implementation as a black-box oracle.
Each control assigns one or more metrics, and the CVSS object is rebuilt and rescored after every
application. No metric weights or linear approximations are used.

.. code-block:: python

    from cvss import (
        CVSS3, Control, cvss_score_function,
        enumerate_permutation_distribution, marginal_contributions,
    )

    vector = (
        'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/'
        'E:H/RL:U/RC:C/CR:H/IR:H/AR:H/'
        'MAV:N/MAC:L/MPR:N/MUI:N/MS:U/MC:H/MI:H/MA:H'
    )
    metrics = dict(part.split(':') for part in vector.split('/')[1:])
    controls = (
        Control('reduce-confidentiality', 'red', {'MC': 'L'}),
        Control('remove-integrity', 'green', {'MI': 'N'}),
        Control(
            'dependent-control', 'blue', {'MA': 'N'},
            prerequisites=('remove-integrity',),
            exclusive_with=('reduce-confidentiality',),
        ),
    )

    # The caller supplies the distribution over candidate execution sequences. Constraint
    # failures are retained in sequence_results rather than removed from the distribution.
    distribution = enumerate_permutation_distribution(controls)
    environmental_score = cvss_score_function(
        CVSS3, score_index=2, prefix='CVSS:3.1/'
    )
    analysis = marginal_contributions(
        metrics, controls, distribution, environmental_score
    )
    print(analysis.team_contributions)
    print(analysis.total_contribution)

Controls also support prerequisites and mutual exclusions through ``prerequisites`` and
``exclusive_with``. Negative marginal contributions are preserved, and applications rejected by a
prerequisite, exclusion, or the CVSS parser remain present with an explanatory ``reason``. The
weighted team contributions sum to the weighted total risk change. For a small control set,
``exhaustive_marginal_contributions`` provides a non-cached brute-force oracle that can be
compared with the memoized result.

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

Testing
-------

For extensive testing, the test vectors were generated using official
JavaScript generators and `cvsslib <https://github.com/ctxis/cvsslib>`_.

To run all tests using all supported versions of Python 2 and Python 3 installed:

::

    $ tox
    $ tox -e py311   # Run tests using a specific version of Python
