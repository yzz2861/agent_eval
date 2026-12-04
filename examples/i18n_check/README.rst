i18n Placeholder Contract Review Demo
======================================

This example demonstrates the optional ``jinja2.i18n_check`` deployment
review for the Jinja i18n extension.

Scenario
--------

``templates/email_subject.html`` renders an email subject for billing
period notifications. The ``{% pluralize %}`` branch is selected by the
invoice count; in the reported incident it is the branch hit for the even
billing periods. The ``zh_CN`` catalog entry for that plural message omits
the ``%(customer)s`` name placeholder, so the customer name is not replaced
on the plural branch, and it uses an undefined ``%(account)s``
placeholder.

``templates/welcome.html`` is a normal singular message whose
placeholders match the catalog exactly and is reported as clean.

Run the review
--------------

From the repository root, with Jinja importable (for example with
``PYTHONPATH=src`` or an installed Jinja)::

    python -m jinja2.i18n_check examples/i18n_check/templates \
        --catalog examples/i18n_check/locales/zh_CN/LC_MESSAGES/messages.po \
        --verbose

The report jumps back to the template call site using
``path:line:column`` locations and classifies every mismatch:

-   ``missing``: the template uses a named placeholder that the catalog
    message does not contain (the catalog translation omitted the
    parameter).
-   ``extra``: the catalog uses a named placeholder that the template
    call does not declare.

The command exits with status ``1`` when mismatches are found, ``0`` when
every contract matches, and ``2`` for usage or file errors. Pass
``--json`` for a machine-readable report and repeat ``--catalog`` for
multiple languages.

Expected output (abbreviated)::

    examples/i18n_check/templates/email_subject.html:6:4: MISSING zh_CN plural[0] placeholder 'customer'
        template placeholders: customer, period, count
        catalog placeholders:  period, count, account
    examples/i18n_check/templates/email_subject.html:6:4: EXTRA zh_CN plural[0] placeholder 'account'
        template placeholders: customer, period, count
        catalog placeholders:  period, count, account
    examples/i18n_check/templates/welcome.html:3:4: OK gettext placeholders [name] matched the catalog contract(s)
    Summary: 2 mismatch(es) (1 missing, 1 extra); 1/2 call site(s) affected.

The checker is read-only: it parses templates and catalogs but never
renders them, so the existing translation and escaping behavior of the
i18n extension is unchanged.
