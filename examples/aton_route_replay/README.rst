AtoN Route Selection Replay
===========================

This self-contained example models the navigation-aid material interface
used by two client generations. The legacy client reaches the same
AtonMaterialResource through a route registered with suffix=legacy; the
current client uses the ordinary on_get and on_post responders on the
versioned route.

The replay entry does not maintain a parallel matcher. It calls the live
CompiledRouter.find contract through App._router_search and the same
App._get_responder resolution used by a real Falcon request. The explanation
records the matched template, converted path parameters, converter probes,
method naming/fallback rule, source location, and exact selected callable.

Files
-----

- service.py: AtoN records, custom aton_code converter, shared resource,
  diagnostic Falcon resource, and create_app().
- explain.py: trace builder, target descriptor, client-result comparison,
  credential loader, and report renderer.
- cli.py and __main__.py: explain, replay, and serve command-line entries.
- selection_credentials.json: exported replay bundle with the three required
  cases and the same-URI method matrix.

Run the exported credentials
----------------------------

From the repository root:

.. code-block:: console

    python -m examples.aton_route_replay.cli replay

The command exits non-zero if any expectation or explained-target comparison
fails. Add --format json for the full structured report, or
--report /path/to/aton-report.json to write it.

Explain one actual request
--------------------------

.. code-block:: console

    python -m examples.aton_route_replay.cli explain \
      --method GET \
      --path /api/aton/legacy/ATON-123456 \
      --format json

Use --export trace.json to save the request and trace as a reusable selection
credential.

Serve the service
-----------------

.. code-block:: console

    python -m examples.aton_route_replay.cli serve --host 127.0.0.1 --port 8000

The diagnostic HTTP entry is:

.. code-block:: console

    curl 'http://127.0.0.1:8000/__route-selection/explain?method=GET&path=/api/aton/legacy/ATON-123456'

Credential cases
----------------

- custom_converter_failure: GET /api/aton/v2/ATON-BAD. The custom converter
  returns None, the real router returns no route, and Falcon selects
  falcon.responders.path_not_found for a 404 response.
- suffix_method: GET /api/aton/legacy/ATON-123456. Falcon resolves
  on_get_legacy and the real client returns 200 with
  selected_target=on_get_legacy.
- default_method_resolution: DELETE /api/aton/legacy/ATON-123456. The route
  matches but no on_delete_legacy exists; Falcon's default 405 responder is
  selected and the real client receives 405 with
  Allow: GET, POST, OPTIONS.

Same URI, three methods
-----------------------

For /api/aton/legacy/ATON-123456:

- GET explains AtonMaterialResource.on_get_legacy and the real client returns
  200 with the same target marker.
- POST explains AtonMaterialResource.on_post_legacy and the real client
  returns 200 with the same target marker.
- DELETE explains the generated Falcon method_not_allowed default and the real
  client returns 405 with the allowed-method header.

The bundle also checks both generations against the same material record:
GET /api/aton/legacy/ATON-123456 selects on_get_legacy with
generation=legacy-v1, while GET /api/aton/v2/ATON-123456 selects on_get
with generation=current-v2.

Tests
-----

.. code-block:: console

    python -m pytest tests/test_aton_route_replay.py -q
