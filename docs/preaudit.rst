.. _csp-preaudit:

CSP script pre-audit
====================

A nonce in a template is not permission for every script that a loader later
creates. The pre-audit uses only explicit declarations to calculate which
scripts are trusted under ``'strict-dynamic'`` and what a browser without that
capability would do instead. It does not execute JavaScript or emulate a
browser. If a declaration does not establish an execution relationship, the
result stays ``unknown``.


Python API
----------

Pass a policy, the explicit template markup, the resource graph, dependency
edges, and target capabilities to :func:`csp.preaudit.preaudit` (also available
as ``csp.audit.preaudit``)::

    from csp.preaudit import BrowserCapabilities, preaudit

    report = preaudit(
        "script-src 'strict-dynamic' 'nonce-request-nonce' https://cdn.example",
        '<script id="loader" nonce="{{ CSP_NONCE }}" src="/loader.js"></script>',
        resources=[
            {"id": "widget", "src": "https://cdn.example/widget.js"},
        ],
        dependencies=[
            {"parent": "loader", "child": "widget", "insertion": "dynamic"},
        ],
        browsers=[
            BrowserCapabilities(name="modern", strict_dynamic=True, nonce=True),
            BrowserCapabilities(name="legacy", strict_dynamic=False, nonce=True),
        ],
    )

    print(report.format_text())

The template scanner recognizes explicit ``<script>`` elements and their
``nonce`` attributes only. It does not try to extract scripts from JavaScript
strings. Dynamic resources and their creator relationships must be declared in
the resource graph. A dependency can use ``insertion="parser"``,
``insertion="dynamic"``, or ``insertion="unknown"``. ``relation="unknown"``
also keeps the downstream result unknown.

Nonce usage points can come from the scanned template or from an explicit
``nonce_usages`` mapping/list when the resource graph is maintained separately.

If ``browsers`` is omitted, the report contains one strict-dynamic-capable
target and one fallback target. A caller can supply only the capabilities that
matter for its supported browser set.


Trust rules
-----------

Under an effective ``'strict-dynamic'`` policy:

* A matching nonce is a trust root. Host sources do not authorize a root script.
* Trust follows a declared, known dynamic insertion from a trusted script.
* Parser insertion does not inherit trust, even when its creator is trusted.
* A cycle with no nonce root cannot bootstrap trust. A cycle downstream of a
  root is reported, but does not create a second root.
* An unknown creator, insertion mode, or relation propagates ``unknown`` and is
  never upgraded to ``trusted`` by inference.

For a target without ``'strict-dynamic'`` support, the fallback analysis
evaluates each script directly. Matching nonces, hashes, and host allowlist
entries apply; a trusted loader does not authorize the scripts it creates. The
report keeps this fallback separate so a host needed only for compatibility is
not mistaken for a strict-dynamic trust grant.


Report output
-------------

``PreauditReport`` exposes machine-readable browser results and findings.
Every ``NodeResult`` and ``Finding`` has a ``path`` such as
``("loader", "runtime", "widget")`` and a ``response`` describing the action
for that exact path. Typical finding codes are:

* ``nonce-root-missing`` / ``nonce-root-not-effective``
* ``strict-dynamic-parser-blocked`` and ``strict-dynamic-downstream-blocked``
* ``cyclic-dynamic-dependency``
* ``unknown-execution-relation``
* ``fallback-host-blocked`` / ``fallback-host-unknown``

Use ``report.to_dict()`` for JSON-friendly output or ``report.to_json()`` for a
JSON string. The public properties ``report.strict`` and ``report.fallback``
select the corresponding browser reports when both target kinds are present.


Command line
------------

The module can audit a JSON document from a file or standard input::

    python -m csp.preaudit audit.json --json
    python -m csp.preaudit - < audit.json

The JSON document accepts ``policy``, ``template``, ``resources``,
``dependencies``, ``nonce_usages``, ``browsers``, and ``base_url``. The process exits with status
``0`` when no error-level finding is reported and ``1`` otherwise.
