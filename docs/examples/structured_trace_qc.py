"""Structured tracing for a quality-control page hook.

The QC page exposes a ``qc_page_value`` hook marked ``firstresult``.  A base
plugin computes the canonical value, while a try-first plugin re-enters the
*same* hook to obtain that base value and rewrites it for the page.  Plain
logs that only show the hook's final return cannot tell the two layers apart;
the structured tracer records each call span (``call_id`` / ``parent_call_id``
/ ``depth``), the concrete implementation that ran, the first-result
short-circuit and any wrapper value change.

Run with the checkout on ``PYTHONPATH`` (or with pluggy installed)::

    PYTHONPATH=src python docs/examples/structured_trace_qc.py
"""

from __future__ import annotations

import json

from pluggy import HookimplMarker
from pluggy import HookspecMarker
from pluggy import PluginManager
from pluggy import StructuredTracer


hookspec = HookspecMarker("qc_page")
hookimpl = HookimplMarker("qc_page")


class QcPageSpec:
    @hookspec(firstresult=True)
    def qc_page_value(self, value: object) -> object:
        """Return the final quality-control page value for ``value``."""


class BaseQcPlugin:
    """Provides the canonical quality-control value."""

    @hookimpl
    def qc_page_value(self, value: object, depth: int = 0) -> str:
        return f"raw:{value}"


class ReviewRewritePlugin:
    """Re-enters the same hook and rewrites the value for the page.

    At depth 0 it calls ``qc_page_value`` recursively (depth 1); at depth 1
    it declines (returns ``None``) so the base plugin produces the inner
    layer's result.
    """

    def __init__(self, manager: PluginManager) -> None:
        self.manager = manager

    @hookimpl(tryfirst=True)
    def qc_page_value(self, value: object, depth: int = 0) -> object:
        if depth == 0:
            base_value = self.manager.hook.qc_page_value(value=value, depth=1)
            return f"QC reviewed ({base_value})"
        return None


def broken_sink(event: dict[str, object]) -> None:
    """A trace callback that fails; tracing must isolate this."""
    raise RuntimeError("trace sink failure (simulated logging backend down)")


def main() -> None:
    pm = PluginManager("qc_page")
    pm.add_hookspecs(QcPageSpec)
    pm.register(BaseQcPlugin(), name="qc-base")
    pm.register(ReviewRewritePlugin(pm), name="qc-review-rewrite")

    tracer: StructuredTracer = pm.start_structured_trace(broken_sink)
    page_value = pm.hook.qc_page_value(value=2026)

    print("Final QC page value:", page_value)
    print()
    print(tracer.render())
    print()

    calls = [e for e in tracer.events if e["kind"] == "hook_call_start"]
    for call in calls:
        end = next(
            e
            for e in tracer.events
            if e["kind"] == "hook_call_end" and e["call_id"] == call["call_id"]
        )
        winner = next(
            (
                e
                for e in tracer.events
                if e["kind"] == "firstresult_short_circuit"
                and e["call_id"] == call["call_id"]
            ),
            None,
        )
        producer = winner["winning_plugin_name"] if winner else "<none>"
        print(
            f"layer depth={call['depth']} {call['call_id']} "
            f"parent={call['parent_call_id']} producer={producer} "
            f"result={end['result_repr']}"
        )

    print()
    print(
        "Failing trace callbacks captured (business result unchanged):",
        len(tracer.errors),
        "error(s)",
    )
    print("Sample structured event:")
    print(json.dumps(calls[0], ensure_ascii=False, indent=2))

    tracer.stop()

    # Self-check: the two layers must be attributed to different producers.
    assert page_value == "QC reviewed (raw:2026)"
    assert len(calls) == 2
    inner = calls[1]
    assert inner["depth"] == 1
    assert inner["parent_call_id"] == calls[0]["call_id"]
    inner_sc = next(
        e
        for e in tracer.events
        if e["kind"] == "firstresult_short_circuit" and e["call_id"] == inner["call_id"]
    )
    outer_sc = next(
        e
        for e in tracer.events
        if e["kind"] == "firstresult_short_circuit"
        and e["call_id"] == calls[0]["call_id"]
    )
    assert inner_sc["winning_plugin_name"] == "qc-base"
    assert outer_sc["winning_plugin_name"] == "qc-review-rewrite"
    assert tracer.errors


if __name__ == "__main__":
    main()
