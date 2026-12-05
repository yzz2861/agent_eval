Response Header Contracts
=========================

.. module:: falcon.response_contract
   :no-index:

A response header contract lets a resource declare a business version, a set
of baseline headers, and how later values should be merged.  Contracts are
loaded onto :class:`~falcon.Response` instances before the responder runs, so
they also apply to automatic ``OPTIONS`` responses and error responses.

The baseline headers are normally protected from later writes.  Headers listed
in ``overridable`` may be replaced, while headers listed in ``multiple`` retain
their baseline value and append later values.  The :class:`HeaderRule` type can
also declare a policy for an individual header.

.. code:: python

    import falcon

    layers = falcon.ResponseContract(
        version='2026.12',
        version_header='X-Layer-Version',
        headers={
            'Cache-Control': 'max-age=60',
            'Vary': 'Accept',
        },
        overridable={'Cache-Control'},
        multiple={'Vary'},
        producer='layer-service',
    )

    class LayerResource:
        response_contract = layers

        def on_get(self, req, resp):
            resp.set_header('Cache-Control', 'no-store', producer='responder')
            resp.set_header('Vary', 'Origin', producer='responder')

The final ``Cache-Control`` value is ``no-store``, while ``Vary`` becomes
``Accept, Origin``.  The response records that the baseline values came from
``layer-service`` and the merged values came from ``responder``; middleware can
inspect the finalized headers through :attr:`falcon.Response.header_sources`
or :meth:`falcon.Response.get_header_producer`.

.. autoclass:: falcon.ResponseContract
   :members:

.. autoclass:: falcon.HeaderRule
   :members:

.. autoclass:: falcon.HeaderPolicy
   :members:
