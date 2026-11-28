.. _reports-chapter:

=====================
CSP Violation Reports
=====================

When something on a page violates the Content-Security-Policy, and the policy defines a
``report-uri`` directive, the user agent may POST a report_. Reports are JSON blobs containing
information about how the policy was violated.

Note: django-csp no longer handles report processing itself, so you will need to stand up your own
app to receive them, or else make use of a third-party report processing service.


Throttling the number of reports
--------------------------------
To throttle the number of requests made to your reporting endpoints, you can use
``csp.contrib.rate_limiting.RateLimitedCSPMiddleware`` instead of ``csp.middleware.CSPMiddleware``
and set the ``REPORT_PERCENTAGE`` option:

``REPORT_PERCENTAGE``
    Percentage of requests that should see the ``report-uri`` and ``report-to`` directives.  Use
    this to throttle the number of CSP violation reports. A **float** between 0.0 and 100.0
    (0.0 = no reports at all, 100.0 = always report).  Ignored if neither directive is set.

.. _report: http://www.w3.org/TR/CSP/#sample-violation-report


Endpoint registrations and legacy compatibility
--------------------------------------------------------

CSP reporting historically uses two endpoint-registration generations. ``Report-To`` is the older
JSON registration header; ``Reporting-Endpoints`` is the current structured header. Browsers do not
all switch at once, so deployments can emit both registrations while retaining a ``report-uri``
fallback for clients that only understand the original CSP reporting directive.

Endpoint registrations are read from ``CSP_REPORTING_ENDPOINTS`` (or from a ``REPORTING_ENDPOINTS``
entry inside a policy dictionary). A registration can record when it was approved and how long the
authorization remains valid::

    CSP_REPORTING_ENDPOINTS = {
        "report-to": {
            "csp-modern": {
                "url": "/csp-report/registration",
                "approved_at": "2026-11-01T00:00:00Z",
                "max_age": 45 * 24 * 60 * 60,
            }
        },
        "reporting-endpoints": {
            "csp-modern": {
                "url": "/csp-report/registration",
                "approved_at": "2026-12-01T00:00:00Z",
                "max_age": 90 * 24 * 60 * 60,
            }
        },
    }

The CSP policy refers to the registration group with ``report-to`` and keeps a direct legacy URI::

    CONTENT_SECURITY_POLICY = {
        "DIRECTIVES": {
            "default-src": [SELF],
            "report-uri": ["/csp-report/direct"],
            "report-to": "csp-modern",
        },
        "REPORTING_COMPATIBILITY_UNTIL": "2027-01-01T00:00:00Z",
    }

When configured, ``CSPMiddleware`` emits both ``Reporting-Endpoints`` and ``Report-To`` for the
registrations whose authorization is active at response time. Existing upstream values are not
overwritten. The registration tables can also be supplied as a flat group mapping; a group defined
that way is made available to both generations.

The two generations can instead be registered in separate settings: ``CSP_REPORT_TO_ENDPOINTS``
for the older JSON header and ``CSP_REPORTING_ENDPOINTS`` for the current structured header. A flat
``CSP_REPORT_ENDPOINTS`` mapping is registered in both generations.

.. note::

   ``max_age`` is measured from ``approved_at`` (or ``deployed_at``/``effective_from`` when supplied).
   If no start time is recorded, the audit uses the evaluation time as the start. Use
   ``valid_until``/``effective_until`` when an authorization has an explicit end.


Deployment checks and release preview
----------------------------------------

The security deployment checks audit the configured policies and registrations without network or
browser access. They report:

* ``csp.E003`` for malformed endpoint registrations;
* ``csp.E004`` when a policy's ``report-to`` group is not registered;
* ``csp.W001`` when a group is missing from one of the two registration generations;
* ``csp.W002`` when legacy clients are still supported but no ``report-uri`` fallback exists;
* ``csp.W003`` with the first scheduled release that can lose reports.

Release previews use ``CSP_REPORTING_RELEASES`` (or a ``RELEASES`` entry in
``CSP_REPORTING_CONFIG``). A release is a label and an ISO-8601 timestamp::

    CSP_REPORTING_RELEASES = [
        {"version": "2026.12.1", "at": "2026-12-20T10:00:00Z"},
        {"version": "2027.1.1", "at": "2027-01-10T10:00:00Z"},
    ]

The first release after an authorization gap is the first release that may lose reports. If no
release schedule is configured, the check still reports the first possible loss time. An approver
can preview the full audit, including both registration generations, effective windows, legacy
destinations and the first affected release, with::

    python manage.py csp_reporting_plan

Use ``--at 2026-12-20T10:00:00Z`` to evaluate a planned deployment time and ``--fail-on-loss`` to make
the command fail when the preview finds a reporting gap.

``CSP_REPORTING_NOW`` can pin the evaluation clock for reproducible local checks and tests.
