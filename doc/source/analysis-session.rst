Analysis Sessions and Receipts
==============================

An analysis session pins the resources used by a plugin entry point so that a
change to a symbol directory, layer container or renderer configuration cannot
silently mix revisions in one result.

The session records three kinds of resources:

* ``layer``: the translation and physical layers reached from the plugin
  requirements.
* ``type_source``: the symbol tables used to interpret those layers, including
  the digest of the exact ISF bytes that were loaded.
* ``renderer``: the renderer class and the options that affect its output.

The command-line option ``--analysis-receipt FILE`` enables this behaviour and
writes the resulting JSON receipt after a successful run::

    vol.py --analysis-receipt receipt.json -f memory.raw windows.pslist.PsList

The same API is available to library users::

    from volatility3.framework import session

    analysis = session.AnalysisSession(name="investigation")
    analysis.bind_renderer(renderer_class, options={"width": 120})
    plugin = plugins.construct_plugin(..., analysis_session=analysis)
    result = analysis.seal(rows, task="pslist")

Resources that are not yet available can be deferred::

    handle = analysis.late_bind(
        session.ResourceKind.TYPE_SOURCE, "kernel", load_kernel_table
    )
    kernel = handle.resolve()  # The binding is recorded on first use only.

Receipts are ordered by resource key and contain no timestamps or load-order
information.  This means the same resource revisions produce the same digest
regardless of whether layers, type sources and renderers are loaded first or
last::

    first = receipt.recompute(resources, order=["layer:kernel", "type_source:kernel"])
    second = receipt.recompute(resources, order=["type_source:kernel", "layer:kernel"])
    assert first.digest == second.digest == receipt.digest

Parallel tasks each receive a child session.  A missing resource marks only that
task as incomplete; every other task can be sealed independently::

    result = analysis.seal_parallel({"pslist": run_pslist, "psscan": run_psscan})
    for name, output in result.items():
        output.write(f"{name}.json")
    for name, error in result.missing.items():
        print(f"{name}: {error}")

Every output row carries the receipt digest under which it was produced.  Row
sealing and TreeGrid generation reject a row whose resource bindings change
between the start and end of that row, so one output row can never combine two
resource revisions.
