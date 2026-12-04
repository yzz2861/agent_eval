.. _multi-collection-pagination-recipe:

Multi-Collection Pagination
===========================

A claim review can return several independently navigable lists in one
response: settlement summaries, issue rows, and raw reference values.
Pagination state must therefore be namespaced per collection rather than
represented by one global cursor or page parameter.

The recipe below implements a stateless convention for a Falcon responder.
Each collection has its own sort expression, filter summary, page limit, and
signed page anchor. The response binds those values to the returned items,
and one invalid collection parameter can be reported without discarding the
other collections.

Request convention
------------------

Use bracket-prefixed query parameters for every collection:

.. list-table::
   :header-rows: 1
   :widths: 28 20 52

   * - Parameter
     - Required
     - Meaning
   * - collection[sort]
     - No
     - Sort field. Prefix a field with a hyphen for descending order, for
       example issues[sort]=-id.
   * - collection[filter]
     - No
     - One or more validated field=value clauses separated by semicolons,
       for example issues[filter]=severity=high;status=open.
   * - collection[limit]
     - No
     - Number of items to return. The recipe accepts values from 1 through
       10 and defaults to 2.
   * - collection[cursor]
     - No
     - Opaque page anchor. Send pagination.next_anchor to advance a
       collection, or pagination.anchor to retain its current page when
       another collection is navigated. Omit it for the first page.

The supported collection names are settlements, issues, and references.
Anchor tokens are versioned, URL-safe, and HMAC-signed. Their signed payload
includes the collection name, canonical sort, direction, canonical filter
summary, and offset. An anchor created for one collection or query context
cannot be reused by another collection.

Response contract
-----------------

The top-level response contains a protocol identifier, a map of collection
results, and a convenient errors array. Each successful collection result
has status "ok", its current items, and a pagination object:

.. code-block:: json

   {
     "claim_id": "CLM-2026-001",
     "protocol": "namespaced-multi-collection-cursor/v1",
     "collections": {
       "issues": {
         "status": "ok",
         "items": [
           {"id": "ISS-01", "severity": "high", "status": "open"}
         ],
         "pagination": {
           "collection": "issues",
           "sort": "id",
           "filter": null,
           "limit": 2,
           "anchor": "mc1.<signed-current-page>",
           "next_anchor": "mc1.<signed-next-page>",
           "has_more": true,
           "returned": 2,
           "total": 8
         },
         "error": null
       }
     },
     "errors": []
   }

The pagination.anchor field identifies the page represented by the current
response. The pagination.next_anchor field is the only token a client should
send to request the following page. The canonical sort and filter values are
echoed so the client can verify that the anchor belongs to the same view.

When one collection has an invalid parameter, that collection returns
status "error", an empty items array, and a structured error object. The
other collections are still evaluated and returned. The aggregate response
uses HTTP 207 Multi-Status when at least one collection has a local parameter
error, and HTTP 200 OK when every collection is valid. An unknown claim still
produces the usual Falcon 404 Not Found response.

Independent navigation
----------------------

A client keeps the active pagination.anchor for each panel. When only the
issue panel is advanced, it sends the issue next_anchor as the issue cursor
and echoes the stored pagination.anchor values for the settlement and
reference panels. The server remains stateless; the client is responsible
for preserving and returning each untouched collection position.

Start the recipe server:

.. code-block:: shell

   python examples/recipes/multi_collection_pagination.py

Request the first page of all three collections:

.. code-block:: shell

   curl -g 'http://127.0.0.1:8000/claims/CLM-2026-001/review?settlements[limit]=2&issues[limit]=2&references[limit]=2'

The first response contains SET-07 and SET-06 for settlements, ISS-01 and
ISS-02 for issues, and REF-01 and REF-02 for references. To advance only
issues, replace issues-next-anchor with the issue next_anchor and send the
current anchors for the other two collections:

.. code-block:: shell

   curl -g 'http://127.0.0.1:8000/claims/CLM-2026-001/review?settlements[limit]=2&settlements[cursor]=settlements-current-anchor&issues[limit]=2&issues[cursor]=issues-next-anchor&references[limit]=2&references[cursor]=references-current-anchor'

The second issue page contains ISS-03 and ISS-04, while the settlement and
reference items remain unchanged.

If the reference next anchor is mistakenly sent as the issue cursor:

.. code-block:: shell

   curl -g 'http://127.0.0.1:8000/claims/CLM-2026-001/review?issues[limit]=2&issues[cursor]=references-next-anchor'

the response is 207 Multi-Status. The issue result contains
anchor_collection_mismatch with details.expected set to issues and
details.received set to references; the settlement and reference results
remain successful.

The same module provides both a WSGI application and an ASGI
asgi_application. The focused recipe tests exercise both flavors and the
full navigation and error scenarios:

.. code-block:: shell

   pytest tests/test_recipes.py::TestMultiCollectionPagination -q

Production notes
----------------

The demo uses deterministic in-memory records and offset-based anchors to
make the protocol easy to inspect. For mutable production data, keep the same
envelope and namespace contract but encode a stable keyset position (for
example, the last sort key and unique identifier) instead of an offset.
Configure a dedicated HMAC secret through FALCON_RECIPE_ANCHOR_SECRET or,
preferably, a secret manager, and add server-side allowlists for sort fields
and filter values as shown in the recipe.

.. literalinclude:: ../../../examples/recipes/multi_collection_pagination.py
   :caption: examples/recipes/multi_collection_pagination.py
   :language: python
