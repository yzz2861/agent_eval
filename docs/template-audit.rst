Offline template audit
======================

Django applications often share templates between tenants while keeping a few
nested templates restricted to one tenant.  ``csp.template_audit`` reviews the
template graph without rendering a template, creating a request, or contacting
the resources named in the templates.  It combines three caller-supplied facts:

* the template manifest;
* the allowed tenant/parent/child relationships;
* the request contexts that must be proven.

The result contains the directives the templates require, the directives that
are covered by an approval, and every request context that could not be proven.


Quick example
-------------

.. code-block:: python

    from csp.template_audit import (
        AllowedRelationship,
        RequestContext,
        audit_template_dependencies,
    )

    manifest = {
        "pages/home.html": {
            "source": (
                "{% extends 'shared/base.html' %}"
                "{% include 'widgets/alpha.html' %}"
            ),
            "directives": {"img-src": ["https://img.example"]},
        },
        "shared/base.html": {
            "source": "<main></main>",
            "directives": {"default-src": ["'self'"]},
        },
        "widgets/alpha.html": {
            "source": "<script src='https://alpha.example/app.js'></script>",
            "directives": {"script-src": ["https://alpha.example"]},
        },
    }

    report = audit_template_dependencies(
        manifest,
        allowed_relationships=[
            AllowedRelationship(
                tenant="alpha",
                parent="pages/home.html",
                child="shared/base.html",
            ),
            AllowedRelationship(
                tenant="alpha",
                parent="pages/home.html",
                child="widgets/alpha.html",
                directives={"script-src": ["https://alpha.example"]},
            ),
            AllowedRelationship(
                tenant="beta",
                parent="pages/home.html",
                child="shared/base.html",
            ),
        ],
        request_contexts=[
            RequestContext("alpha", "pages/home.html"),
            RequestContext("beta", "pages/home.html"),
        ],
    )

    assert report.contexts["alpha:pages/home.html"].proven
    assert report.unproven_context_keys == ("beta:pages/home.html",)

Tenant ``beta`` can render the shared page and base template, but it has no
relationship that approves the alpha-only widget.  The beta context is reported
with a ``tenant_not_permitted`` reason instead of silently receiving the
widget's ``script-src`` requirement.


Template manifest
-----------------

The manifest may be a mapping of template keys to descriptions, a list of local
file paths, a :class:`~csp.template_audit.TemplateManifest`, or a path to a JSON
file.  A description can contain:

``path`` / ``origin``
    The local file that is the authoritative template identity.  Relative paths
    are made absolute.  When the file exists and ``read_sources=True`` (the
    default), its source is read locally.

``name`` / ``template_name``
    The logical template name used by ``{% extends %}`` or ``{% include %}``.
    It is an alias, not an approval identity.

``source`` / ``content``
    Inline template source.  Static ``extends``, ``include``, ``import`` and
    ``from`` dependencies are parsed from it.

``directives`` / ``policy`` / ``resources``
    A mapping of directive names to CSP sources that this template requires.

``dependencies`` / ``extends`` / ``includes`` / ``imports``
    Explicit dependency names.  These are unioned with dependencies found in
    the source.

``tenant`` / ``tenants``
    An optional tenant restriction attached directly to the template.  ``*``
    means unrestricted.

Directives are also inferred from common HTML resource references.  For
example, a ``script`` ``src`` requires ``script-src``, a stylesheet link or
inline style requires ``style-src``, and an ``iframe`` source requires
``frame-src``.  Pass ``infer_resources=False`` when the caller wants only the
explicit directive declarations.  Source inference normalizes absolute URLs to
their origin and relative assets to ``'self'``.


Relationship forms
------------------

The canonical form is :class:`~csp.template_audit.AllowedRelationship`:

.. code-block:: python

    AllowedRelationship(
        tenant="alpha",
        parent="pages/home.html",
        child="widgets/alpha.html",
        directives={"script-src": ["https://alpha.example"]},
    )

``tenant=None`` applies to every tenant.  ``parent=None`` approves an entry
template, and ``child="*"`` or ``parent="*"`` is an explicit wildcard.  A
missing child is not treated as a wildcard.  ``allowed=False`` records a denial;
denials take precedence over an allow from the same specificity level.

The audit also accepts compact forms such as::

    {"alpha": {"pages/home.html": ["shared/base.html", "widgets/alpha.html"]}}

    {("alpha", "pages/home.html", "widgets/alpha.html"): {
        "script-src": ["https://alpha.example"],
    }}

    [("pages/home.html", "shared/base.html")]


Origin identity and same-named templates
----------------------------------------

Two loader directories may both contain ``widgets/card.html``.  A relationship
that names only ``widgets/card.html`` cannot select between them, so the audit
records ``ambiguous_template`` and leaves the context unproven.  An approval
must name the resolved origin (or a manifest key that maps to exactly one
origin).

When the Django loader order is known, pass ``search_dirs`` in precedence order.
The name is then resolved the same way the loader would resolve it, and the
approval is checked against that resolved origin only.  The other same-named
template remains unapproved; it cannot inherit the first template's grant.

.. code-block:: python

    report = audit_template_dependencies(
        manifest,
        allowed_relationships,
        search_dirs=["/srv/templates/tenant-a", "/srv/templates/shared"],
    )


Report and unproven contexts
----------------------------

``report.required_directives``
    Union of directives required by all audited contexts.

``report.proven_directives``
    Union restricted to contexts with no unresolved evidence.

``report.contexts``
    Per-context :class:`~csp.template_audit.ContextAudit` values, including
    ``required_directives``, ``approved_directives``, ``visited``,
    ``dependencies`` and ``proven``.

``report.unproven_contexts``
    The contexts that could not be proven.

``report.unproven`` / ``report.unproven_context_keys``
    Flat reasons and context keys, useful for a CI or approval summary.

Reasons include ``missing_template``, ``ambiguous_template``,
``dynamic_dependency``, ``missing_approval``, ``denied_relationship``,
``tenant_not_permitted``, ``directive_not_allowed``, ``source_not_allowed``,
``dynamic_resource`` and ``cycle``.

``report.as_dict()`` returns a JSON-serializable form suitable for an offline
review artifact.
