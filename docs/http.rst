==============
HTTP Utilities
==============

.. module:: werkzeug.http

Werkzeug provides a couple of functions to parse and generate HTTP headers
that are useful when implementing WSGI middlewares or whenever you are
operating on a lower level layer.  All this functionality is also exposed
from request and response objects.


Datetime Functions
==================

These functions simplify working with times in an HTTP context. Werkzeug
produces timezone-aware :class:`~datetime.datetime` objects in UTC. When
passing datetime objects to Werkzeug, it assumes any naive datetime is
in UTC.

When comparing datetime values from Werkzeug, your own datetime objects
must also be timezone-aware, or you must make the values from Werkzeug
naive.

*   ``dt = datetime.now(timezone.utc)`` gets the current time in UTC.
*   ``dt = datetime(..., tzinfo=timezone.utc)`` creates a time in UTC.
*   ``dt = dt.replace(tzinfo=timezone.utc)`` makes a naive object aware
    by assuming it's in UTC.
*   ``dt = dt.replace(tzinfo=None)`` makes an aware object naive.

.. autofunction:: parse_date

.. autofunction:: http_date


Header Parsing
==============

The following functions can be used to parse incoming HTTP headers.
Because Python does not provide data structures with the semantics required
by :rfc:`2616`, Werkzeug implements some custom data structures that are
:ref:`documented separately <http-datastructures>`.

.. autofunction:: parse_options_header

Source-aware Content-Disposition
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

The ordinary parse_options_header result is a flat mapping. When a header
contains both a legacy filename parameter and an RFC 2231 filename*
parameter, both canonicalize to filename and the later value replaces the
earlier one. Use parse_content_disposition when a relay needs to retain which
source supplied each resolved file name and to report ambiguity.

The following example models an archive that has an English fallback name
containing a semicolon for an older receiver and an original Chinese name
with a Chinese extension for a newer receiver. The processing program changes
only the selected legacy extension. Forwarding the rendered header through
werkzeug.datastructures.Headers and parsing it again keeps the two sources
distinguishable.

.. code-block:: python

    from urllib.parse import quote

    from werkzeug.datastructures import Headers
    from werkzeug.http import parse_content_disposition
    from werkzeug.http import update_content_disposition

    safe_chars = "!#$&+-.^_`|~"
    chinese_name = "馆藏档案.卷宗"
    encoded_chinese = quote(chinese_name, safe=safe_chars)
    header = (
        'attachment; filename="museum; english-backup.txt"; '
        f"filename*=UTF-8''{encoded_chinese}; name=archive"
    )

    parsed = parse_content_disposition(header)
    [(name.source, name.value) for name in parsed.names]
    # [('plain', 'museum; english-backup.txt'),
    #  ('rfc2231', '馆藏档案.卷宗')]

    [diagnostic.code for diagnostic in parsed.diagnostics]
    # ['filename_source_ambiguity']

    forwarded_header = update_content_disposition(
        header, {"filename": "museum; english-backup.pdf"}
    )
    # attachment; filename="museum; english-backup.pdf";
    # filename*=UTF-8''%E9%A6%86%E8%97%8F%E6%A1%A3%E6%A1%88.%E5%8D%B7%E5%AE%97;
    # name=archive

    received_header = Headers(
        [("Content-Disposition", forwarded_header)]
    )["Content-Disposition"]
    reread = parse_content_disposition(received_header)
    [(name.source, name.value) for name in reread.names]
    # [('plain', 'museum; english-backup.pdf'),
    #  ('rfc2231', '馆藏档案.卷宗')]

The mapping passed to update_content_disposition selects parameters by wire
name, integer position, or a (name, source) tuple. Untouched parameters are
rendered from their original raw text, so quoted values and unknown
parameters retain their original syntax and semantics. Pass None as a value
to remove the selected parameter.

.. autofunction:: parse_content_disposition

.. autofunction:: update_content_disposition

.. autoclass:: ContentDisposition
    :members:

.. autoclass:: ContentDispositionName
    :members:

.. autoclass:: ContentDispositionParameter
    :members:

.. autoclass:: ContentDispositionDiagnostic
    :members:

.. autofunction:: parse_set_header

.. autofunction:: parse_list_header

.. autofunction:: parse_dict_header

.. autofunction:: parse_accept_header(value, [class])

.. autofunction:: parse_cache_control_header

.. autofunction:: parse_if_range_header

.. autofunction:: parse_range_header

.. autofunction:: parse_content_range_header

Header Utilities
================

The following utilities operate on HTTP headers well but do not parse
them.  They are useful if you're dealing with conditional responses or if
you want to proxy arbitrary requests but want to remove WSGI-unsupported
hop-by-hop headers.  Also there is a function to create HTTP header
strings from the parsed data.

.. autofunction:: is_entity_header

.. autofunction:: is_hop_by_hop_header

.. autofunction:: remove_entity_headers

.. autofunction:: remove_hop_by_hop_headers

.. autofunction:: is_byte_range_valid

.. autofunction:: quote_header_value

.. autofunction:: unquote_header_value

.. autofunction:: dump_header


Cookies
=======

.. autofunction:: parse_cookie

.. autofunction:: dump_cookie


Conditional Response Helpers
============================

For conditional responses the following functions might be useful:

.. autofunction:: parse_etags

.. autofunction:: quote_etag

.. autofunction:: unquote_etag

.. autofunction:: generate_etag

.. autofunction:: is_resource_modified

Constants
=========

.. data:: HTTP_STATUS_CODES

    A dict of status code -> default status message pairs.  This is used
    by the wrappers and other places where an integer status code is expanded
    to a string throughout Werkzeug.

    .. deprecated:: 3.2
        Will be removed in Werkzeug 3.3. Use :class:`http.HTTPStatus` instead.

.. autoclass:: COEP
    :show-inheritance:
    :members:
    :undoc-members:

.. autoclass:: COOP
    :show-inheritance:
    :members:
    :undoc-members:

.. autoclass:: CORP
    :show-inheritance:
    :members:
    :undoc-members:

.. autoclass:: SecFetchSite
    :show-inheritance:
    :members:
    :undoc-members:

.. autoclass:: SecFetchMode
    :show-inheritance:
    :members:
    :undoc-members:

.. autoclass:: SecFetchDest
    :show-inheritance:
    :members:
    :undoc-members:


Form Data Parsing
=================

.. module:: werkzeug.formparser

.. autoclass:: FormDataParser

.. autofunction:: parse_form_data
