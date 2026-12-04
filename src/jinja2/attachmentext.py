"""Extension providing the ``attachment`` template tag."""

from __future__ import annotations

import typing as t

from . import nodes
from .attachments import emit_attachment
from .attachments import emit_attachment_async
from .ext import Extension

if t.TYPE_CHECKING:
    import typing_extensions as te

    from .environment import Environment
    from .parser import Parser


class AttachmentExtension(Extension):
    """Add an explicit, named attachment output channel to templates.

    The extension registers a global ``emit_attachment`` function and an
    ``attachment`` block tag.  Everything inside the tag is rendered in the
    current scope but, instead of being appended to the rendered body, it
    is submitted to the active
    :class:`~jinja2.attachments.AttachmentCollector`::

        {% attachment "summary" %}
            ... content using any variable in scope ...
        {% endattachment %}

    Optional keyword arguments become attachment metadata::

        {% attachment "summary", format="text" %}...{% endattachment %}

    Attachments are only collected when the template is rendered with a
    collector, typically through
    :meth:`~jinja2.Template.render_attachments`.  A normal
    :meth:`~jinja2.Template.render` call still returns only the body
    string; attachment tags evaluate to an empty string.
    """

    tags = {"attachment"}

    def __init__(self, environment: Environment) -> None:
        super().__init__(environment)
        self._register(environment)

    def bind(self, environment: Environment) -> te.Self:
        # An overlay may enable or disable async mode. Re-register the
        # matching helper on the new environment so attachments keep
        # working after `Environment.overlay(enable_async=...)`.
        extension = super().bind(environment)
        extension._register(environment)
        return extension

    def _register(self, environment: Environment) -> None:
        # Overlays share the parent's globals mapping. Copy it before
        # swapping the helper so a sync/async overlay does not mutate the
        # original environment's globals.
        if getattr(environment, "overlayed", False):
            environment.globals = environment.globals.copy()
        environment.globals["emit_attachment"] = (
            emit_attachment_async if environment.is_async else emit_attachment
        )

    def parse(self, parser: Parser) -> nodes.Node:
        lineno = next(parser.stream).lineno
        name = parser.parse_expression()

        kwargs: list[nodes.Keyword] = []
        while parser.stream.current.type != "block_end":
            parser.stream.skip_if("comma")
            key = parser.stream.expect("name").value
            parser.stream.expect("assign")
            value = parser.parse_expression()
            kwargs.append(nodes.Keyword(key, value, lineno=value.lineno))

        call = nodes.Call(
            nodes.Name("emit_attachment", "load", lineno=lineno),
            [name],
            kwargs,
            None,
            None,
            lineno=lineno,
        )
        node = nodes.CallBlock(call, [], [], [], lineno=lineno)
        node.body = parser.parse_statements(("name:endattachment",), drop_needle=True)
        return node
