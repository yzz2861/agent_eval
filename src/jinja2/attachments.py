"""Named attachment output for templates.

Templates normally render a single string. Some documents, such as a
notification that is rendered together with a number of summary files,
need to produce extra outputs alongside the main body.  The
:class:`~jinja2.attachments.AttachmentExtension` adds an explicit
``attachment`` tag that writes a named attachment without relying on
global callbacks or other side effects.

The collected outputs live on an
:class:`~jinja2.attachments.AttachmentCollector` that is exposed to the
template as a context variable.  A collector is created automatically by
:meth:`Template.render_attachments` and
:meth:`Environment.render_attachments`, so ordinary
:meth:`~jinja2.Template.render` calls keep returning only the rendered
body string.
"""

from __future__ import annotations

import typing as t

from .exceptions import TemplateRuntimeError
from .utils import pass_context

if t.TYPE_CHECKING:
    from .runtime import Context

#: Name of the context variable that holds the active collector.
ATTACHMENT_CONTEXT_VAR = "_jinja_attachment_collector"


class AttachmentError(TemplateRuntimeError):
    """Raised when attachment handling fails at render time."""


class AttachmentConflictError(AttachmentError):
    """Raised when two attachments are submitted under the same name.

    The render is not interrupted.  The conflicting submission is left
    uncommitted and the collector records the conflict so that the caller
    can inspect both the explanation and the uncommitted output.
    """

    def __init__(
        self,
        name: str,
        message: str | None = None,
        attachment: Attachment | None = None,
    ) -> None:
        self.name = name
        self.attachment = attachment
        if message is None:
            message = (
                f"attachment {name!r} was submitted more than once; the"
                " duplicate was left uncommitted"
            )
        super().__init__(message)


class Attachment(t.NamedTuple):
    """A single named attachment produced while rendering a template.

    ``name`` is the name requested in the template, ``content`` is the
    rendered body and ``template`` is the name (if any) of the template
    that submitted it.  The optional ``metadata`` mapping carries keyword
    arguments passed to the tag.
    """

    name: str
    content: str
    template: str | None = None
    metadata: t.Mapping[str, t.Any] = t.cast(t.Mapping[str, t.Any], {})


class AttachmentCollector:
    """Collects named attachments produced during a single render.

    A collector behaves like a stack.  Each attachment is rendered inside a
    savepoint; nested attachments get their own savepoints.  When rendering
    fails the current savepoint and every savepoint created inside it is
    rolled back, so partially generated output never becomes visible.

    Submissions are first staged as pending.  They become committed only
    once their savepoint closes without an error and the name does not
    collide with an attachment that was already committed.
    """

    def __init__(self) -> None:
        self._committed: list[Attachment] = []
        self._pending: dict[int, list[Attachment]] = {}
        self._uncommitted: list[Attachment] = []
        self._conflicts: list[str] = []
        self._next_savepoint = 0
        self._stack: list[int] = []
        self._render_active = False

    # -- savepoint handling -------------------------------------------------

    def savepoint(self) -> _Savepoint:
        """Return a context manager opening a new savepoint."""
        return _Savepoint(self)

    def begin_render(self) -> None:
        """Open the transaction that wraps a complete template render.

        Everything submitted during the render stays inside this outer
        savepoint.  A successful render commits it atomically; if rendering
        raises, the whole transaction is rolled back so no attachment from
        the failed render becomes visible.
        """
        if self._render_active:
            raise AttachmentError("a render transaction is already active")
        self._render_active = True
        self._enter_savepoint()

    def commit_render(self) -> None:
        """Commit every attachment produced by the current render."""
        if not self._render_active:
            raise AttachmentError("no active render transaction")
        self._render_active = False
        self._exit_savepoint(self._stack[0])

    def rollback_render(self) -> None:
        """Discard every attachment produced by the failed render."""
        if not self._render_active:
            return
        self._render_active = False
        self._rollback_savepoint(self._stack[0])

    def _enter_savepoint(self) -> int:
        savepoint = self._next_savepoint
        self._next_savepoint += 1
        self._pending[savepoint] = []
        self._stack.append(savepoint)
        return savepoint

    def _exit_savepoint(self, savepoint: int) -> None:
        staged = self._pending.pop(savepoint, [])
        self._stack.remove(savepoint)
        if self._stack:
            # Propagate to the enclosing savepoint; it is committed or
            # rolled back together with its parent.
            self._pending[self._stack[-1]].extend(staged)
            return

        for attachment in staged:
            self._commit(attachment)

    def _rollback_savepoint(self, savepoint: int) -> None:
        # The failing savepoint and every nested savepoint created while it
        # was active are discarded.
        start = self._stack.index(savepoint)
        nested = self._stack[start:]
        for sp in nested:
            for attachment in self._pending.pop(sp, []):
                self._uncommitted.append(attachment)
        for sp in reversed(nested):
            self._stack.remove(sp)

    # -- submission ---------------------------------------------------------

    def submit(
        self,
        name: str,
        content: str,
        template: str | None = None,
        metadata: t.Mapping[str, t.Any] | None = None,
    ) -> Attachment:
        """Stage an attachment for the active savepoint."""
        attachment = Attachment(
            name=name,
            content=content,
            template=template,
            metadata=dict(metadata or ()),
        )
        existing = {item.name for item in self._committed}
        for staged in self._pending.values():
            existing.update(item.name for item in staged)
        if name in existing:
            # A conflict does not invalidate the surrounding output. Keep
            # the duplicate separate and let rendering continue.
            self._reject(attachment)
            return attachment
        if not self._stack:
            # No active savepoint (for example, called directly from
            # Python). Commit immediately while still detecting conflicts.
            self._commit(attachment)
            return attachment
        self._pending[self._stack[-1]].append(attachment)
        return attachment

    def _reject(self, attachment: Attachment) -> None:
        self._uncommitted.append(attachment)
        message = (
            f"attachment {attachment.name!r} conflicts with an attachment"
            " of the same name; the duplicate submitted by"
            f" {attachment.template or '<string>'!r} was left uncommitted"
        )
        self._conflicts.append(message)

    def _commit(self, attachment: Attachment) -> None:
        existing = {item.name for item in self._committed}
        if attachment.name in existing:
            self._reject(attachment)
            raise AttachmentConflictError(attachment.name, attachment=attachment)
        self._committed.append(attachment)

    # -- result access ------------------------------------------------------

    @property
    def attachments(self) -> list[Attachment]:
        """The attachments committed in submission order."""
        return list(self._committed)

    @property
    def uncommitted(self) -> list[Attachment]:
        """Outputs that could not be committed.

        This includes attachments rolled back after a failure and duplicate
        submissions rejected because of a name conflict.
        """
        return list(self._uncommitted)

    @property
    def conflicts(self) -> list[str]:
        """Human-readable explanations of name conflicts."""
        return list(self._conflicts)

    @property
    def committed(self) -> bool:
        """``True`` when no conflict or rollback left output uncommitted."""
        return not self._conflicts and not self._uncommitted

    def get(self, name: str) -> Attachment | None:
        """Return the committed attachment with ``name``, if present."""
        for attachment in self._committed:
            if attachment.name == name:
                return attachment
        return None

    def names(self) -> list[str]:
        """Committed attachment names in submission order."""
        return [attachment.name for attachment in self._committed]

    def to_dict(self) -> dict[str, str]:
        """Map committed attachment names to their rendered content."""
        return {item.name: item.content for item in self._committed}

    def finalize(self, body: str) -> RenderResult:
        """Build the immutable result returned to the caller."""
        return RenderResult(body=body, collector=self)


class _Savepoint:
    def __init__(self, collector: AttachmentCollector) -> None:
        self._collector = collector
        self._savepoint: int | None = None

    def __enter__(self) -> int:
        self._savepoint = self._collector._enter_savepoint()
        return self._savepoint

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        if exc_type is None:
            self._collector._exit_savepoint(  # type: ignore[arg-type]
                self._savepoint
            )
        else:
            self._collector._rollback_savepoint(  # type: ignore[arg-type]
                self._savepoint
            )
        return None


class RenderResult:
    """Outcome of rendering a template that produces attachments.

    ``body`` is the ordinary rendered template string.  Attachments are
    available through the collector and a few convenience properties.
    ``committed`` is ``False`` whenever a conflict or a rolled-back failure
    left output uncommitted.
    """

    def __init__(self, body: str, collector: AttachmentCollector) -> None:
        self.body: str = body
        self.collector: AttachmentCollector = collector
        self.attachments: t.Sequence[Attachment] = collector.attachments
        self.uncommitted: t.Sequence[Attachment] = collector.uncommitted
        self.conflicts: t.Sequence[str] = collector.conflicts
        self.committed: bool = collector.committed

    @property
    def conflict(self) -> str | None:
        """The first conflict explanation, if any."""
        return self.conflicts[0] if self.conflicts else None

    def __str__(self) -> str:
        return self.body

    def __repr__(self) -> str:
        return (
            f"<RenderResult committed={self.committed!r}"
            f" attachments={len(self.attachments)} body={self.body!r}>"
        )


@pass_context
def emit_attachment(
    context: Context,
    name: str,
    caller: t.Callable[[], str],
    **metadata: t.Any,
) -> str:
    """Runtime helper backing the ``attachment`` tag.

    ``caller`` is the anonymous macro generated for the tag body.  Calling
    it renders the body in the current scope.  The output is staged on the
    active collector inside a savepoint and never written to the main body,
    so an empty string is returned.
    """
    collector = context.resolve_or_missing(ATTACHMENT_CONTEXT_VAR)
    if not isinstance(collector, AttachmentCollector):
        # No active collector (a plain Template.render() call). The body is
        # still evaluated so any side effects and errors behave normally,
        # but nothing is appended to the rendered output.
        context.call(caller)
        return ""

    with collector.savepoint():
        content = context.call(caller)
        try:
            collector.submit(
                str(name),
                content,
                template=context.name,
                metadata=metadata,
            )
        except AttachmentConflictError:
            # The collector recorded the conflict and kept the duplicate
            # uncommitted. Rendering the body continues normally.
            pass
    return ""


@pass_context
async def emit_attachment_async(
    context: Context,
    name: str,
    caller: t.Callable[[], t.Any],
    **metadata: t.Any,
) -> str:
    """Async variant of :func:`emit_attachment`."""
    from .async_utils import auto_await

    collector = context.resolve_or_missing(ATTACHMENT_CONTEXT_VAR)
    if not isinstance(collector, AttachmentCollector):
        await auto_await(context.call(caller))
        return ""

    with collector.savepoint():
        content = await auto_await(context.call(caller))
        try:
            collector.submit(
                str(name),
                content,
                template=context.name,
                metadata=metadata,
            )
        except AttachmentConflictError:
            pass
    return ""
