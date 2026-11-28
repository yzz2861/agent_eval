Ancestor permission matrices
============================

``frame-ancestors`` controls which ancestor documents may embed a page. A deployment can
enforce several declarations for the same page: an edge or site policy, a per-view policy, or
the policies on nested documents. Browsers enforce each declaration independently, so the
effective set of allowed ancestors is the intersection of those declarations.

The ancestor matrix tools in ``csp.ancestors`` evaluate those declarations before deployment.
They are intentionally separate from the response-header builder: they read a small JSON
manifest, produce a page-by-entry matrix, and compare a candidate manifest with a baseline.

Semantics
---------

The evaluator distinguishes three layer states:

``undeclared``
    The layer has no ``frame-ancestors`` directive. It adds no constraint. In particular,
    ``frame-ancestors`` does **not** inherit from ``default-src``. A policy that only sets
    ``default-src`` is reported as undeclared and produces a warning.

``denied``
    The layer either uses ``frame-ancestors 'none'`` or has an allowlist that does not include
    every origin behind the entry. An explicit ``'none'`` vetoes every other layer.

``allowed``
    Every origin behind the entry matches the layer's allowlist.

In a rendered matrix, ``undeclared`` means the layer exists but has no ``frame-ancestors``
directive. A dash means the page does not have that layer at all, so there is nothing to
evaluate for that layer.

For each page and entry, the effective decision is:

* ``denied`` when any declared layer denies the entry;
* ``allowed`` when at least one layer explicitly allows the entry and no layer denies it;
* ``undeclared`` when no layer declares ``frame-ancestors`` at all.

An entry is a named ancestor origin, such as an internal shell or admin proxy. Entries may
have aliases. Aliases are global names: using the same alias in several pages or layers
resolves to the same entry. If an entry has more than one origin, every origin must match the
layer; a proxy that can be served by an origin outside the allowlist is treated as denied.

Manifest format
---------------

``default_origin`` is used when a page does not declare its own origin. ``entries`` maps a
canonical entry name to one or more origins and optional aliases. ``policies`` maps a policy
name to a directive object; only ``frame-ancestors`` participates in the matrix. A page lists
its layers in evaluation order. A layer value may be a named policy or an inline directive
object. Entry origins may include a path; path-qualified sources use CSP-style prefix matching.

.. code-block:: json

    {
      "default_origin": "https://knowledge.internal",
      "entries": {
        "kb-shell": {
          "origins": ["https://kb-shell.knowledge.internal"],
          "aliases": ["shell"]
        },
        "kb-admin": {
          "origins": ["https://kb-admin.knowledge.internal"],
          "aliases": ["admin"]
        }
      },
      "policies": {
        "site-full": {
          "frame-ancestors": ["'self'", "@shell", "@admin"]
        },
        "view-shell": {
          "frame-ancestors": ["'self'", "@shell"]
        },
        "deny-all": {
          "frame-ancestors": ["'none'"]
        },
        "default-only": {
          "default-src": ["'self'"]
        }
      },
      "pages": [
        {
          "path": "/articles",
          "layers": {
            "site": "site-full",
            "view": "view-shell"
          }
        },
        {
          "path": "/admin",
          "layers": {
            "site": "site-full",
            "view": "deny-all"
          }
        }
      ]
    }

Sources may be CSP host sources, scheme sources, ``'self'``, ``'none'``, or ``*``. An
``@name`` or ``entry:name`` source expands to the origins of a named entry or alias.

Command line
------------

Build a matrix from a manifest:

.. code-block:: console

    $ csp-ancestors matrix ancestor-manifest.json --format markdown
    $ csp-ancestors matrix ancestor-manifest.json --format json --output matrix.json
    $ csp-ancestors matrix ancestor-manifest.json --format csv --output matrix.csv

Compare a candidate with the last accepted deployment:

.. code-block:: console

    $ csp-ancestors compare baseline.json candidate.json --fail-on-loss

The same operations are available as a Django management command:

.. code-block:: console

    $ python manage.py csp_ancestor_matrix ancestor-manifest.json --format markdown
    $ python manage.py csp_ancestor_matrix candidate.json --baseline baseline.json --fail-on-loss

The comparison exits with status 1 when ``--fail-on-loss`` is set and any page/entry pair moves
to ``denied``. A change from ``allowed`` to ``undeclared`` is reported separately as a weakened
allowlist because the page remains embeddable, but it is no longer explicitly allowlisted. This
makes the matrix useful as a pre-deployment gate without conflating an open policy with a blocked
one.

Sample artifacts
----------------

``examples/ancestors/knowledge-center.json`` is the baseline for a knowledge center that permits
only the ``kb-shell`` and ``kb-admin`` internal entries. ``knowledge-center-view-regression.json``
is a candidate in which ``kb-admin`` loses the view-layer permission on ``/articles`` and
``/search``.

The generated files show the expected result:

* ``knowledge-center-matrix.md`` and ``.json`` contain the full baseline matrix;
* ``knowledge-center-regression.md`` and ``.json`` prove that only ``/articles`` and ``/search``
  lose ``kb-admin`` embedding. ``/`` keeps it because it has no view layer, ``/status`` keeps it
  because its view allows every entry, and ``/admin`` is already explicitly denied by
  ``frame-ancestors 'none'``.

The tests in ``csp/tests/test_ancestors.py`` re-render these artifacts and fail if the committed
files drift from the evaluator output.
