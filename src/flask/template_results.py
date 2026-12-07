from __future__ import annotations

import typing as t
import uuid
from contextvars import ContextVar
from dataclasses import dataclass
from dataclasses import field

from .globals import app_ctx

if t.TYPE_CHECKING:  # pragma: no cover
    from .ctx import AppContext
    from .sansio.scaffold import Scaffold
    from .wrappers import Response


_current_registration: ContextVar[TemplateResultReceipt | None] = ContextVar(
    "flask_template_result_registration", default=None
)


def _as_text(value: t.Any) -> str | None:
    if value is None:
        return None

    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")

    if isinstance(value, str):
        return value

    return None


def _as_bytes(value: t.Any) -> bytes | None:
    if value is None:
        return None

    if isinstance(value, str):
        return value.encode("utf-8")

    if isinstance(value, bytes):
        return value

    return None


def _blueprint_name(blueprint: t.Any) -> str | None:
    if blueprint is None:
        return None

    name = getattr(blueprint, "name", blueprint)
    return name if isinstance(name, str) else None


def _sent_prefix(body: bytes, part: str) -> str | None:
    part_bytes = _as_bytes(part)

    if not part_bytes or not body:
        return None

    if part_bytes in body:
        return part

    for size in range(min(len(part_bytes), len(body)), 0, -1):
        if body.endswith(part_bytes[:size]):
            return part_bytes[:size].decode("utf-8", "replace")

    return None


@dataclass
class TemplateResultReceipt:
    """A record of a template result that was explicitly registered for a
    request.

    The receipt is live: ``outbound`` only becomes true once the final
    response has been produced and the registered part was actually found in
    it. A render or stream that fails is never reported as outbound.
    """

    fragment_id: str
    """The identifier the application assigned to the rendered fragment."""

    blueprint: str | None = None
    """The blueprint that owns the rendered fragment."""

    part: str = ""
    """The rendered portion that was intended to enter the response."""

    rendered: str | None = None
    """The complete rendered result, when it differs from ``part``."""

    template_name: str | None = None
    """The Jinja template name, when it is known."""

    template: object | None = field(default=None, repr=False)
    """The Jinja template that produced the fragment, when it is known."""

    response_part: str | None = None
    """The portion of the registered result found in the final response."""

    error: BaseException | None = None
    """The error that prevented the render from being sent, if any."""

    _state: str = field(default="pending", repr=False)
    _final: bool = field(default=False, repr=False)
    _token: t.Any = field(default=None, repr=False)

    def __enter__(self) -> TemplateResultReceipt:
        self._token = _current_registration.set(self)
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: object | None,
    ) -> None:
        _current_registration.reset(self._token)
        self._token = None

        if exc_value is not None:
            self.mark_failed(exc_value)

    def mark_failed(
        self,
        error: BaseException | None = None,
        response_part: str | None = None,
    ) -> None:
        """Mark this render as failed so it can never be reported outbound."""
        if self._final:
            return

        self._final = True
        self._state = "failed"
        self.error = error

        if response_part is not None and self.response_part is None:
            self.response_part = response_part

    def capture(
        self,
        rendered: str | bytes | None = None,
        *,
        part: str | bytes | None = None,
    ) -> TemplateResultReceipt:
        """Record the rendered text after a context-managed render."""
        rendered_text = _as_text(rendered)
        part_text = _as_text(part)

        if rendered_text is not None:
            self.rendered = rendered_text

        if part_text is None:
            if self.part or rendered_text is None:
                return self

            part_text = rendered_text

        if part_text is not None:
            self.part = part_text

        return self

    @property
    def status(self) -> str:
        """``pending``, ``outbound``, or ``failed``."""
        return self._state

    @property
    def registered(self) -> bool:
        """Whether the result was registered for this request."""
        return True

    @property
    def outbound(self) -> bool:
        """Whether the registered part actually entered the response."""
        return self._state == "outbound"

    @property
    def delivered(self) -> bool:
        """Alias for :attr:`outbound`."""
        return self.outbound

    @property
    def failed(self) -> bool:
        """Whether rendering or sending the result failed."""
        return self._state == "failed"

    @property
    def pending(self) -> bool:
        """Whether the final response has not decided this receipt yet."""
        return self._state == "pending"

    @property
    def not_sent(self) -> bool:
        """Whether the final response did not include the registered part."""
        return self._state == "not_sent"

    @property
    def sent(self) -> bool:
        """Alias for :attr:`outbound`."""
        return self.outbound

    @property
    def template_id(self) -> str:
        """Alias for :attr:`fragment_id`."""
        return self.fragment_id

    @property
    def render_id(self) -> str:
        """Alias for :attr:`fragment_id`."""
        return self.fragment_id

    @property
    def reference_id(self) -> str:
        """Alias for :attr:`fragment_id`."""
        return self.fragment_id

    @property
    def confirmation_id(self) -> str:
        """Alias for :attr:`fragment_id`."""
        return self.fragment_id

    @property
    def fragment(self) -> str:
        """Alias for :attr:`part`."""
        return self.part

    @property
    def body(self) -> str:
        """Alias for :attr:`part`."""
        return self.part

    @property
    def outbound_part(self) -> str | None:
        """Alias for :attr:`response_part`."""
        return self.response_part

    @property
    def blueprint_name(self) -> str | None:
        """Alias for :attr:`blueprint`."""
        return self.blueprint

    def as_dict(self) -> dict[str, t.Any]:
        """Return a plain dictionary snapshot of the receipt."""
        return {
            "fragment_id": self.fragment_id,
            "blueprint": self.blueprint,
            "part": self.part,
            "rendered": self.rendered,
            "template_name": self.template_name,
            "response_part": self.response_part,
            "outbound": self.outbound,
            "failed": self.failed,
            "pending": self.pending,
            "not_sent": self.not_sent,
            "status": self.status,
        }

    to_dict = as_dict

    def __getitem__(self, key: str) -> t.Any:
        return getattr(self, key)

    def get(self, key: str, default: t.Any = None) -> t.Any:
        return getattr(self, key, default)

    def keys(self) -> t.KeysView[str]:
        return self.as_dict().keys()

    def __eq__(self, other: object) -> bool:
        if isinstance(other, TemplateResultReceipt):
            return self.as_dict() == other.as_dict()

        if isinstance(other, dict):
            return self.as_dict() == other

        return NotImplemented


def _current_template_result() -> TemplateResultReceipt | None:
    return _current_registration.get()


def _capture_current_render(
    rendered: str,
    template: object | None = None,
    receipt: TemplateResultReceipt | None = None,
) -> None:
    if receipt is None:
        receipt = _current_registration.get()

    if receipt is None or receipt._final:
        return

    if receipt.template_name is None and template is not None:
        receipt.template_name = getattr(template, "name", None)

    if receipt.template is None and not isinstance(template, str):
        receipt.template = template

    receipt.capture(rendered)


class TemplateResultRegistry:
    """Request scoped collection of explicitly registered template results."""

    def __init__(self) -> None:
        self.receipts: list[TemplateResultReceipt] = []
        self._finalized = False

    def register(
        self,
        fragment_id: str | None = None,
        *,
        blueprint: str | Scaffold | None = None,
        part: str | bytes | None = None,
        rendered: str | bytes | None = None,
        template: str | object | None = None,
        template_name: str | None = None,
        response_part: str | bytes | None = None,
        reference: str | bytes | None = None,
    ) -> TemplateResultReceipt:
        if fragment_id is None:
            fragment_id = template_name if template_name is not None else None

        if fragment_id is None and template is not None:
            fragment_id = getattr(template, "name", None)

        if fragment_id is None:
            fragment_id = uuid.uuid4().hex

        if template_name is None:
            template_name = getattr(template, "name", None)

        rendered_text = _as_text(reference if reference is not None else rendered)
        part_text = _as_text(response_part if response_part is not None else part)

        if part_text is None:
            part_text = rendered_text

        if part_text is None:
            part_text = ""

        if rendered_text is None:
            rendered_text = part_text

        receipt = TemplateResultReceipt(
            fragment_id=str(fragment_id),
            blueprint=_blueprint_name(blueprint),
            part=part_text,
            rendered=rendered_text,
            template_name=template_name,
            template=template if not isinstance(template, str) else None,
        )
        self.receipts.append(receipt)
        return receipt

    def __iter__(self) -> t.Iterator[TemplateResultReceipt]:
        return iter(self.receipts)

    def __len__(self) -> int:
        return len(self.receipts)

    def __getitem__(self, index: int) -> TemplateResultReceipt:
        return self.receipts[index]

    @property
    def outbound_receipts(self) -> list[TemplateResultReceipt]:
        """Receipts whose registered part entered the final response."""
        return [receipt for receipt in self.receipts if receipt.outbound]

    @property
    def failed_receipts(self) -> list[TemplateResultReceipt]:
        """Receipts whose render or stream failed."""
        return [receipt for receipt in self.receipts if receipt.failed]

    def get(
        self, fragment_id: str, blueprint: str | None = None
    ) -> list[TemplateResultReceipt]:
        """Return receipts matching a fragment id and optional blueprint."""
        return [
            receipt
            for receipt in self.receipts
            if receipt.fragment_id == fragment_id
            and (blueprint is None or receipt.blueprint == blueprint)
        ]

    def _mark_outbound(self, receipt: TemplateResultReceipt, part: str) -> None:
        if receipt._final:
            return

        receipt._final = True
        receipt._state = "outbound"
        receipt.response_part = part

    def _mark_failed(
        self,
        receipt: TemplateResultReceipt,
        error: BaseException | None,
        body: bytes | None = None,
    ) -> None:
        if receipt._final:
            return

        receipt._final = True
        receipt._state = "failed"
        receipt.error = error

        if body is not None and receipt.response_part is None:
            receipt.response_part = _sent_prefix(body, receipt.part)

    def _finish_with_body(self, body: bytes) -> None:
        """Mark receipts based on a fully produced response body."""
        self._finalized = True

        for receipt in self.receipts:
            if receipt._final:
                continue

            part = receipt.part
            matched = False

            if part:
                try:
                    matched = _as_bytes(part) in body  # type: ignore[operator]
                except TypeError:
                    matched = False

            if matched:
                self._mark_outbound(receipt, part)
            else:
                receipt._final = True
                receipt._state = "not_sent"

    def _finish_stream(self, body: bytes) -> None:
        """Mark receipts after a stream completed without error."""
        self._finalized = True
        self._finish_with_body(body)

    def _fail_stream(
        self, error: BaseException | None, body: bytes | None = None
    ) -> None:
        """Mark every undecided receipt as failed after a stream error."""
        self._finalized = True

        for receipt in self.receipts:
            if not receipt._final:
                self._mark_failed(receipt, error, body)

    def _cancel_stream(self) -> None:
        """Mark undecided receipts as not sent when a stream is not consumed."""
        self._finalized = True

        for receipt in self.receipts:
            if not receipt._final:
                receipt._final = True
                receipt._state = "not_sent"


def get_template_result_registry() -> TemplateResultRegistry:
    """Return the template result registry for the current request."""
    ctx = app_ctx._get_current_object()
    registry = getattr(ctx, "_template_results", None)

    if registry is None:
        registry = TemplateResultRegistry()
        ctx._template_results = registry

    return registry


def register_template_result(
    fragment_id_or_rendered: str | bytes | None = None,
    blueprint: str | Scaffold | None = None,
    part: str | bytes | None = None,
    *,
    fragment_id: str | None = None,
    rendered: str | bytes | None = None,
    response_part: str | bytes | None = None,
    template: str | object | None = None,
    template_name: str | None = None,
    reference: str | bytes | None = None,
    **aliases: t.Any,
) -> TemplateResultReceipt:
    """Explicitly register a rendered template result for this request.

    The registration does not assert that anything was sent. The returned
    receipt is decided when Flask has the final response: it is ``outbound``
    only if the registered ``part`` actually appears in that response. If a
    template or stream fails while producing the fragment, the receipt is
    marked ``failed`` instead.

    It can also be used as a context manager around ``render_template`` or
    ``stream_template``. The rendered output is then captured automatically
    and a failed render is marked as failed.

    :param fragment_id_or_rendered: The fragment identifier, or the rendered
        text when ``fragment_id`` is given as a keyword.
    :param blueprint: The owning blueprint. Defaults to the current request's
        blueprint when available.
    :param fragment_id: The identifier for the rendered fragment.
    :param part: The rendered portion that is expected to enter the response.
        Defaults to the full rendered value.
    :param rendered: The complete rendered result.
    :param response_part: Alias for ``part``.
    :param template: A Jinja template, or template name, used to derive the
        fragment identifier.
    :param template_name: The Jinja template name.
    :param reference: Alias for ``rendered``.
    """
    fragment_id = (
        fragment_id
        or aliases.pop("template_id", None)
        or aliases.pop("render_id", None)
        or aliases.pop("reference_id", None)
        or aliases.pop("confirmation_id", None)
        or aliases.pop("fragment_identifier", None)
        or aliases.pop("fragment_key", None)
    )

    if rendered is None:
        rendered = aliases.pop("fragment", None)

    if rendered is None:
        rendered = aliases.pop("output", None)

    if rendered is None:
        rendered = aliases.pop("rendered_result", None)

    if rendered is None:
        rendered = aliases.pop("rendered_text", None)

    if part is None:
        part = aliases.pop("body", None)

    if part is None:
        part = aliases.pop("text", None)

    if part is None:
        part = aliases.pop("content", None)

    if part is None:
        part = aliases.pop("rendered_part", None)

    if response_part is None:
        response_part = aliases.pop("outbound_part", None)

    if aliases:
        name = next(iter(aliases))
        raise TypeError(f"unexpected keyword argument {name!r}")

    if fragment_id is not None:
        if rendered is None and reference is None:
            rendered = fragment_id_or_rendered
        elif part is None and response_part is None:
            part = fragment_id_or_rendered
    elif fragment_id_or_rendered is not None:
        value = fragment_id_or_rendered

        # A rendered value can be passed positionally when a blueprint is
        # also passed positionally. Identifiers are normally short, single
        # line strings, so use that to disambiguate the unambiguous cases.
        if blueprint is not None and (
            isinstance(value, bytes)
            or any(marker in value for marker in ("\n", "<", " "))
        ):
            rendered = value
        else:
            fragment_id = str(value)

    if fragment_id is None and rendered is None:
        fragment_id = getattr(template, "name", None)

    if blueprint is None:
        ctx = app_ctx._get_current_object()

        if ctx.has_request:
            blueprint = ctx.request.blueprint

    if template_name is None and template is not None and not isinstance(template, str):
        template_name = getattr(template, "name", None)

    if template_name is None and isinstance(template, str):
        template_name = template

    return get_template_result_registry().register(
        fragment_id=fragment_id,
        blueprint=blueprint,
        part=part,
        rendered=rendered,
        template=template,
        template_name=template_name,
        response_part=response_part,
        reference=reference,
    )


def get_template_result_receipts() -> list[TemplateResultReceipt]:
    """Return all template result receipts for the current request."""
    return get_template_result_registry().receipts


def current_template_results() -> list[TemplateResultReceipt]:
    """Alias for :func:`get_template_result_receipts`."""
    return get_template_result_receipts()


def _finalize_template_results(ctx: AppContext, response: Response) -> Response:
    """Decide registered template results against the final response."""
    registry = getattr(ctx, "_template_results", None)

    if registry is None or registry._finalized:
        return response

    response._template_result_receipts = registry.receipts

    if response.direct_passthrough:
        registry._finalized = True

        for receipt in registry.receipts:
            if not receipt._final:
                receipt._final = True
                receipt._state = "not_sent"

        return response

    if response.is_streamed:
        original = response.response
        original_iterator = response.iter_encoded()

        def tracking_iterator() -> t.Iterator[bytes]:
            chunks: list[bytes] = []
            completed = False

            try:
                for chunk in original_iterator:
                    chunks.append(chunk)
                    yield chunk

                completed = True
            except GeneratorExit:
                if registry._finalized is False:
                    registry._cancel_stream()

                raise
            except BaseException as e:
                registry._fail_stream(e, b"".join(chunks))
                raise
            else:
                registry._finish_stream(b"".join(chunks))
            finally:
                close = getattr(original, "close", None)

                if close is not None:
                    close()

                if not completed and registry._finalized is False:
                    registry._cancel_stream()

        response.response = tracking_iterator()
        return response

    registry._finish_with_body(response.get_data())
    return response


def _discard_template_results(ctx: AppContext) -> None:
    """Mark undecided results as not sent before an error response replaces
    the response the view was building.

    A result that already failed during rendering stays failed. Results
    registered by a later error handler are unaffected because they do not
    exist yet when this is called.
    """
    registry = getattr(ctx, "_template_results", None)

    if registry is None or registry._finalized:
        return

    for receipt in registry.receipts:
        if not receipt._final:
            receipt._final = True
            receipt._state = "not_sent"


# Descriptive aliases for applications that prefer different public names.
register_template_render = register_template_result
register_rendered_template = register_template_result
register_template_reference = register_template_result
register_template_output = register_template_result
record_template_result = register_template_result
get_template_results = get_template_result_receipts
template_results = get_template_result_receipts
TemplateResult = TemplateResultReceipt
TemplateRenderReceipt = TemplateResultReceipt


__all__ = [
    "TemplateRenderReceipt",
    "TemplateResult",
    "TemplateResultReceipt",
    "TemplateResultRegistry",
    "current_template_results",
    "get_template_result_receipts",
    "get_template_result_registry",
    "get_template_results",
    "record_template_result",
    "register_rendered_template",
    "register_template_reference",
    "register_template_render",
    "register_template_output",
    "register_template_result",
    "template_results",
]
