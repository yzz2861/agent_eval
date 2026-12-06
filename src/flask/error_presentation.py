"""Explicit business-error presentation negotiation for Flask.

This module provides an opt-in layer on top of Flask's normal error
handling. It lets three parties jointly decide how a business error is
presented:

- the hosting blueprint declares the shared exception contract and the
  default provider catalog / policy;
- the business model (a BusinessError or one of its subclasses) carries
  the stable error code, the instrument/device kind that shapes the
  report, structured details and an optional report ticket;
- the request preferences select the media type (Accept, an explicit
  format selector or the X-Error-Format header) and whether the raw
  exception is attached (raw/attach_exception or X-Attach-Exception).

An ErrorPresentation is the negotiator and also works as a Flask error
handler. Providers render a negotiated ErrorPresentationContext into the
response body. Because the negotiator is resolved per request and the
ticket is stored on g, the error code and the fault-report ticket always
belong to the same request, even when one shared blueprint and one
exception class are mounted by several applications that bind different
providers (for example two workshops).

.. versionadded:: 3.2
"""

from __future__ import annotations

import dataclasses
import itertools
import threading
import traceback
import uuid
import weakref
from typing import Any
from typing import Protocol
from typing import runtime_checkable
from typing import TYPE_CHECKING

from .globals import current_app
from .globals import g
from .globals import request
from .helpers import make_response
from .json import jsonify
from .templating import render_template_string

if TYPE_CHECKING:
    from .typing import ResponseReturnValue
    from .wrappers import Request

__all__ = [
    "BusinessError",
    "ErrorPresentation",
    "ErrorPresentationContext",
    "ErrorReportProvider",
    "HtmlErrorReportProvider",
    "JsonErrorReportProvider",
    "TextErrorReportProvider",
    "TicketIssuer",
    "UuidTicketIssuer",
    "SequenceTicketIssuer",
    "install_error_presentation",
    "bind_error_presentation",
    "get_bound_error_presentation",
    "current_report_ticket",
]

#: Default HTML report skeleton. Dynamic values are passed through Jinja's
#: autoescaping; only developer-provided guide HTML is marked safe.
DEFAULT_HTML_REPORT_TEMPLATE = """<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>故障报告 {{ ctx.ticket }}</title>
  <style>
    body {
      font-family: -apple-system, "PingFang SC", "Microsoft YaHei", sans-serif;
      margin: 0;
      background: #f4f6f8;
      color: #1f2933;
    }
    main.fault-report {
      max-width: 760px;
      margin: 24px auto;
      background: #fff;
      border: 1px solid #d9e2ec;
      border-radius: 10px;
      padding: 28px 32px;
      box-shadow: 0 2px 8px rgba(15, 23, 42, .06);
    }
    header h1 { margin: 0 0 4px; font-size: 22px; }
    .ticket { margin: 0 0 12px; color: #52606d; }
    .ticket code { background: #eef2f7; padding: 2px 8px; border-radius: 4px; }
    .workshop { margin: 0; color: #0b6bcb; font-weight: 600; }
    .code { font-size: 14px; color: #7b8794; }
    .code strong {
      color: #b42318;
      font-size: 16px;
      letter-spacing: .5px;
    }
    h2.message { margin: 8px 0 16px; font-size: 18px; }
    .instrument {
      display: inline-block;
      background: #fff4e5;
      color: #b54708;
      border: 1px solid #f7c98b;
      border-radius: 999px;
      padding: 2px 12px;
      font-size: 13px;
    }
    section { margin-top: 20px; }
    h3 {
      font-size: 15px;
      margin: 0 0 8px;
      border-left: 3px solid #0b6bcb;
      padding-left: 8px;
    }
    .guidance {
      background: #f0f7ff;
      border: 1px solid #bfdbfe;
      border-radius: 8px;
      padding: 12px 16px;
      line-height: 1.7;
    }
    dl.details {
      display: grid;
      grid-template-columns: 160px 1fr;
      gap: 6px 12px;
      margin: 0;
    }
    dl.details dt { color: #52606d; }
    dl.details dd { margin: 0; word-break: break-word; }
    .raw-exception {
      background: #fef3f2;
      border: 1px solid #fecdca;
      border-radius: 8px;
      padding: 12px 16px;
    }
    pre {
      white-space: pre-wrap;
      word-break: break-all;
      background: #101828;
      color: #e4e7ec;
      padding: 12px;
      border-radius: 6px;
      font-size: 12px;
      overflow-x: auto;
    }
    footer { margin-top: 24px; color: #9aa5b1; font-size: 12px; }
  </style>
</head>
<body>
  <main class="fault-report"
        data-ticket="{{ ctx.ticket }}"
        data-error-code="{{ ctx.error.error_code }}"
        data-instrument="{{ ctx.error.instrument or '' }}"
        data-workshop="{{ ctx.workshop or '' }}"
        data-provider="{{ ctx.provider.format_name }}">
    <header>
      <h1>维修故障报告</h1>
      <p class="ticket">报告票号：<code>{{ ctx.ticket }}</code></p>
      {% if ctx.workshop %}
      <p class="workshop">承载车间：{{ ctx.workshop }}</p>
      {% endif %}
    </header>
    <section class="summary">
      <p class="code">错误码：<strong>{{ ctx.error.error_code }}</strong></p>
      <h2 class="message">{{ ctx.error.message }}</h2>
      {% if ctx.error.instrument %}
      <p class="instrument">仪器类型：{{ ctx.error.instrument }}</p>
      {% endif %}
    </section>
    <section
      class="guidance-section instrument-{{ ctx.error.instrument or 'generic' }}">
      <h3>仪器处置建议</h3>
      <div class="guidance">{{ guide | safe }}</div>
    </section>
    {% if ctx.error.details %}
    <section class="details-section">
      <h3>故障细节</h3>
      <dl class="details">
        {% for key, value in ctx.error.details.items() %}
        <dt>{{ key }}</dt><dd>{{ value }}</dd>
        {% endfor %}
      </dl>
    </section>
    {% endif %}
    {% if ctx.include_raw_exception and ctx.raw_exception is not none %}
    <section class="raw-exception">
      <h3>原始异常附件</h3>
      <p class="raw-type">{{ raw_type }}：{{ raw_message }}</p>
      {% if ctx.traceback_text %}
      <pre>{{ ctx.traceback_text }}</pre>
      {% endif %}
    </section>
    {% endif %}
    <footer>
      由 {{ ctx.provider.__class__.__name__ }} 渲染 ·
      {{ ctx.request.method }} {{ ctx.request.path }} ·
      票号与错误码同属本请求
    </footer>
  </main>
</body>
</html>
"""


def _truthy(value: Any) -> bool:
    return str(value).strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
        "attach",
        "raw",
        "include",
    }


def _format_traceback(error: BaseException) -> str:
    return "".join(traceback.format_exception(type(error), error, error.__traceback__))


class BusinessError(Exception):
    """Structured business fault used by shared blueprints and domain models.

    The business code (error_code) is a stable domain identifier and is kept
    separate from the HTTP status returned to the client. Subclasses usually
    bind a fixed error_code and an instrument/device kind.

    :param message: Human readable fault message. Defaults to error_code.
    :param error_code: Stable business error code, e.g. INSTRUMENT_FAULT.
    :param http_status: HTTP status used for the rendered response.
    :param instrument: Internal instrument/device model that selects the
        slightly different report flavor.
    :param details: Structured, JSON-serializable fault details.
    :param ticket: Explicit report ticket. When omitted the negotiator mints
        one per request and reuses it from g within the request.
    :param attach_raw_exception: Tri-state override for raw-exception
        attachment (True/False forces it, None lets request and profile
        policy decide).
    :param media_type: Optional model-declared preferred media type / format
        selector used during negotiation.
    """

    def __init__(
        self,
        message: str | None = None,
        *,
        error_code: str = "BUSINESS_ERROR",
        http_status: int = 422,
        instrument: str | None = None,
        details: dict[str, Any] | None = None,
        ticket: str | None = None,
        attach_raw_exception: bool | None = None,
        media_type: str | None = None,
    ) -> None:
        self.error_code = error_code
        self.http_status = http_status
        self.instrument = instrument
        self.details: dict[str, Any] = dict(details or {})
        self.ticket = ticket
        self.attach_raw_exception = attach_raw_exception
        self.media_type = media_type
        text = message if message is not None else error_code
        self.message = text
        super().__init__(text)


@runtime_checkable
class TicketIssuer(Protocol):
    """Issues the fault-report ticket for one handled request."""

    def issue(self, *, error: BusinessError, request: Request) -> str: ...


class UuidTicketIssuer:
    """Default ticket issuer: PREFIX-<12 hex chars> from a UUID4."""

    def __init__(self, prefix: str = "FR") -> None:
        self.prefix = prefix

    def issue(self, *, error: BusinessError, request: Request) -> str:
        return f"{self.prefix}-{uuid.uuid4().hex[:12].upper()}"


class SequenceTicketIssuer:
    """Deterministic, thread-safe ticket issuer with an attribution ledger.

    The events list records every issued ticket together with the request
    method/path and the active application name, which makes request
    attribution directly testable.
    """

    def __init__(self, prefix: str = "RPT", start: int = 0) -> None:
        self.prefix = prefix
        self._counter = itertools.count(start + 1)
        self._lock = threading.Lock()
        self.events: list[dict[str, str]] = []

    def issue(self, *, error: BusinessError, request: Request) -> str:
        with self._lock:
            number = next(self._counter)
            ticket = f"{self.prefix}-{number:06d}"
            app_name = ""
            try:
                app_name = current_app.name
            except RuntimeError:
                app_name = ""
            self.events.append(
                {
                    "ticket": ticket,
                    "method": request.method,
                    "path": request.path,
                    "app": app_name,
                    "error_code": error.error_code,
                    "instrument": error.instrument or "",
                }
            )
            return ticket


@dataclasses.dataclass
class ErrorPresentationContext:
    """The single negotiation transaction handed to a provider."""

    error: BusinessError
    request: Request
    provider: ErrorReportProvider
    media_type: str
    ticket: str
    include_raw_exception: bool
    raw_exception: BaseException | None
    traceback_text: str | None
    blueprint_name: str | None
    workshop: str | None = None
    preferences: dict[str, str] = dataclasses.field(default_factory=dict)


class ErrorReportProvider:
    """Renders a negotiated ErrorPresentationContext.

    Subclasses declare the media_type they produce and a short format_name
    used by explicit format selectors.
    """

    media_type: str = "application/octet-stream"
    format_name: str = "raw"

    def render(self, ctx: ErrorPresentationContext) -> ResponseReturnValue:
        raise NotImplementedError(f"{type(self).__name__} must implement render().")


class JsonErrorReportProvider(ErrorReportProvider):
    """Renders the fault report as a JSON envelope, optionally with the raw
    exception attachment (type, message and, when enabled, traceback).
    """

    media_type = "application/json"
    format_name = "json"

    def __init__(self, *, include_traceback: bool = False) -> None:
        self.include_traceback = include_traceback

    def render(self, ctx: ErrorPresentationContext) -> ResponseReturnValue:
        error = ctx.error
        report: dict[str, Any] = {
            "ticket": ctx.ticket,
            "error_code": error.error_code,
            "message": error.message,
            "instrument": error.instrument,
            "details": error.details,
        }
        payload: dict[str, Any] = {"report": report}
        if ctx.workshop:
            payload["workshop"] = ctx.workshop
        if ctx.include_raw_exception and ctx.raw_exception is not None:
            raw = ctx.raw_exception
            attachment: dict[str, Any] = {
                "type": type(raw).__name__,
                "message": str(raw),
            }
            if self.include_traceback and ctx.traceback_text:
                attachment["traceback"] = ctx.traceback_text
            payload["raw_exception"] = attachment
        response = jsonify(payload)
        response.headers["Content-Type"] = f"{self.media_type}; charset=utf-8"
        return response


class HtmlErrorReportProvider(ErrorReportProvider):
    """Renders the HTML fault report.

    instrument_guides maps an internal instrument key to the slightly
    different guidance paragraph shown for that instrument; instruments not
    in the map receive default_guide. The shared report skeleton stays the
    same across instrument types and workshops.
    """

    media_type = "text/html"
    format_name = "html"

    def __init__(
        self,
        *,
        template: str | None = None,
        instrument_guides: dict[str, str] | None = None,
        default_guide: str = "请按标准维修流程核对设备状态并记录故障票号。",
    ) -> None:
        self.template = template or DEFAULT_HTML_REPORT_TEMPLATE
        self.instrument_guides = dict(instrument_guides or {})
        self.default_guide = default_guide

    def guide_for(self, instrument: str | None) -> str:
        if instrument is None:
            return self.default_guide
        return self.instrument_guides.get(instrument, self.default_guide)

    def render(self, ctx: ErrorPresentationContext) -> ResponseReturnValue:
        raw = ctx.raw_exception
        return render_template_string(
            self.template,
            ctx=ctx,
            guide=self.guide_for(ctx.error.instrument),
            raw_type=type(raw).__name__ if raw is not None else "",
            raw_message=str(raw) if raw is not None else "",
        )


class TextErrorReportProvider(ErrorReportProvider):
    """Renders a plain-text fault report for CLI and text/plain preferences."""

    media_type = "text/plain"
    format_name = "text"

    def render(self, ctx: ErrorPresentationContext) -> ResponseReturnValue:
        error = ctx.error
        lines = [
            f"Fault report {ctx.ticket}",
            f"Error code: {error.error_code}",
            f"Message: {error.message}",
        ]
        if error.instrument:
            lines.append(f"Instrument: {error.instrument}")
        if ctx.workshop:
            lines.append(f"Workshop: {ctx.workshop}")
        for key, value in error.details.items():
            lines.append(f"{key}: {value}")
        if ctx.include_raw_exception and ctx.raw_exception is not None:
            lines.append("Raw exception:")
            lines.append(f"  {type(ctx.raw_exception).__name__}: {ctx.raw_exception}")
            if ctx.traceback_text:
                lines.append(ctx.traceback_text)
        return chr(10).join(lines) + chr(10)


#: Profiles bound to a Flask app or Blueprint so a shared blueprint handler
#: can pick up the mounting application's provider overrides at request time.
_BOUND_PRESENTATIONS: weakref.WeakKeyDictionary[Any, ErrorPresentation] = (
    weakref.WeakKeyDictionary()
)


def bind_error_presentation(
    scaffold: Any, presentation: ErrorPresentation
) -> ErrorPresentation:
    """Bind a presentation profile to a Flask app or Blueprint."""
    _BOUND_PRESENTATIONS[scaffold] = presentation
    return presentation


def get_bound_error_presentation(scaffold: Any) -> ErrorPresentation | None:
    """Return the presentation bound to an app or Blueprint, if any."""
    return _BOUND_PRESENTATIONS.get(scaffold)


def current_report_ticket() -> str | None:
    """Return the ticket minted for the current request, if negotiation ran."""
    return g.get("error_report_ticket")


class ErrorPresentation:
    """Explicit business-error presentation negotiator and Flask handler.

    One instance holds the provider catalog and policy defaults for a
    hosting blueprint or a mounting application. It is callable as a Flask
    error handler for BusinessError::

        presentation = ErrorPresentation(providers=[
            HtmlErrorReportProvider(), JsonErrorReportProvider()])
        app.register_error_handler(BusinessError, presentation)

    Use install_error_presentation to bind and register in one step. When
    the handler runs on a blueprint mounted by an application with its own
    bound presentation, the application/mount profile is merged on top of
    the blueprint profile: mount providers are preferred for the requested
    media while blueprint providers remain the fallback, and the mount
    default media type becomes the outer response type.
    """

    def __init__(
        self,
        *,
        providers: list[ErrorReportProvider] | None = None,
        ticket_issuer: TicketIssuer | None = None,
        default_media_type: str | None = None,
        attach_raw_exception: bool | None = None,
        allow_request_raw: bool = True,
        format_param: str = "format",
        media_param: str = "media",
        format_header: str = "X-Error-Format",
        raw_params: tuple[str, ...] = (
            "raw",
            "attach_exception",
            "include_raw",
            "attach_raw",
        ),
        raw_header: str = "X-Attach-Exception",
        workshop: str | None = None,
        name: str = "error-presentation",
    ) -> None:
        self.providers: list[ErrorReportProvider] = list(providers or [])
        self._by_media: dict[str, ErrorReportProvider] = {}
        self._by_format: dict[str, ErrorReportProvider] = {}
        for provider in self.providers:
            self._index_provider(provider)

        self._ticket_issuer_explicit = ticket_issuer is not None
        self.ticket_issuer: TicketIssuer = ticket_issuer or UuidTicketIssuer()

        self._default_media_explicit = default_media_type is not None
        if default_media_type is not None:
            self.default_media_type = default_media_type
        elif self.providers:
            self.default_media_type = self.providers[0].media_type
        else:
            self.default_media_type = JsonErrorReportProvider.media_type

        # Tri-state: None means the profile has no opinion and request
        # preferences decide; True/False are profile-level defaults.
        self.attach_raw_exception: bool | None = attach_raw_exception
        self.allow_request_raw = allow_request_raw
        self.format_param = format_param
        self.media_param = media_param
        self.format_header = format_header
        self.raw_params = tuple(raw_params)
        self.raw_header = raw_header
        self.workshop = workshop
        self.name = name

    def _index_provider(self, provider: ErrorReportProvider) -> None:
        self._by_media[provider.media_type] = provider
        self._by_format[provider.format_name.lower()] = provider

    def add_provider(self, provider: ErrorReportProvider) -> ErrorReportProvider:
        """Register a provider; later providers win media ties."""
        self.providers.append(provider)
        self._index_provider(provider)
        if not self._default_media_explicit and len(self.providers) == 1:
            self.default_media_type = provider.media_type
        return provider

    def __call__(self, error: BusinessError) -> ResponseReturnValue:
        return self.handle(error)

    def handle(self, error: BusinessError) -> ResponseReturnValue:
        """Flask error-handler entry point; resolves the effective profile."""
        return self._effective_profile().render_error(error)

    def _effective_profile(self) -> ErrorPresentation:
        try:
            app = current_app._get_current_object()
        except RuntimeError:
            return self
        app_profile = _BOUND_PRESENTATIONS.get(app)
        if app_profile is None or app_profile is self:
            return self
        return self.merge(app_profile)

    def merge(self, override: ErrorPresentation) -> ErrorPresentation:
        """Combine self (blueprint/base) with override (application/mount).

        Override providers come first and win media selection; base
        providers remain as fallbacks.
        """
        providers: list[ErrorReportProvider] = []
        seen_media: set[str] = set()
        for provider in (*override.providers, *self.providers):
            if provider.media_type in seen_media:
                continue
            seen_media.add(provider.media_type)
            providers.append(provider)

        return ErrorPresentation(
            providers=providers,
            ticket_issuer=(
                override.ticket_issuer
                if override._ticket_issuer_explicit
                else self.ticket_issuer
            ),
            default_media_type=(
                override.default_media_type
                if override._default_media_explicit
                else self.default_media_type
            ),
            attach_raw_exception=(
                override.attach_raw_exception
                if override.attach_raw_exception is not None
                else self.attach_raw_exception
            ),
            allow_request_raw=override.allow_request_raw and self.allow_request_raw,
            format_param=override.format_param,
            media_param=override.media_param,
            format_header=override.format_header,
            raw_params=override.raw_params,
            raw_header=override.raw_header,
            workshop=override.workshop
            if override.workshop is not None
            else self.workshop,
            name=f"{self.name}+{override.name}",
        )

    def render_error(self, error: BusinessError) -> ResponseReturnValue:
        """Negotiate and render the error, adding attribution headers."""
        ctx = self.negotiate(error)
        response = make_response(ctx.provider.render(ctx))
        response.status_code = int(getattr(error, "http_status", 500) or 500)
        response.headers["X-Error-Code"] = str(error.error_code)
        response.headers["X-Error-Report-Ticket"] = ctx.ticket
        response.headers["X-Error-Presentation"] = ctx.provider.format_name
        response.headers["X-Error-Media-Type"] = ctx.media_type
        if ctx.include_raw_exception:
            response.headers["X-Raw-Exception-Attached"] = "1"
        return response

    def negotiate(self, error: BusinessError) -> ErrorPresentationContext:
        """Run the single negotiation transaction for the current request."""
        if not self.providers:
            raise RuntimeError(
                "ErrorPresentation requires at least one ErrorReportProvider."
            )

        media_type, provider, preferences = self._select_provider(request, error)
        ticket = self._resolve_ticket(error)
        include_raw = self._resolve_raw_exception(request, error)
        traceback_text = _format_traceback(error) if include_raw else None
        blueprint_name = request.blueprints[0] if request.blueprints else None

        return ErrorPresentationContext(
            error=error,
            request=request,
            provider=provider,
            media_type=media_type,
            ticket=ticket,
            include_raw_exception=include_raw,
            raw_exception=error if include_raw else None,
            traceback_text=traceback_text,
            blueprint_name=blueprint_name,
            workshop=self.workshop,
            preferences=preferences,
        )

    def _resolve_ticket(self, error: BusinessError) -> str:
        if error.ticket:
            return str(error.ticket)
        cached = g.get("error_report_ticket")
        if cached:
            return str(cached)
        ticket = self.ticket_issuer.issue(error=error, request=request)
        g.error_report_ticket = ticket
        return ticket

    def _select_provider(
        self, req: Request, error: BusinessError
    ) -> tuple[str, ErrorReportProvider, dict[str, str]]:
        preferences: dict[str, str] = {}

        # 1. Explicit request selector (query parameter or header).
        selector = req.args.get(self.format_param) or req.args.get(self.media_param)
        source = "format_param"
        if not selector:
            selector = req.headers.get(self.format_header)
            source = "format_header"
        if selector:
            preferences[source] = str(selector)
            provider = self._provider_for_selector(str(selector))
            if provider is not None:
                return provider.media_type, provider, preferences
            preferences["unknown_selector"] = str(selector)

        # 2. HTTP content negotiation from Accept. A bare */* wildcard is
        #    treated as no preference so the mount default decides.
        accept = req.headers.get("Accept", "")
        if accept and not self._is_wildcard_only_accept(accept):
            offered = [provider.media_type for provider in self.providers]
            chosen = req.accept_mimetypes.best_match(offered)
            if chosen is not None and chosen in self._by_media:
                preferences["accept"] = accept
                return chosen, self._by_media[chosen], preferences

        # 3. Business model hint: the exception/domain model may declare a
        #    native representation, e.g. an instrument-specific format.
        if error.media_type:
            provider = self._provider_for_selector(error.media_type)
            if provider is not None:
                preferences["model_media_type"] = error.media_type
                return provider.media_type, provider, preferences

        # 4. Effective profile / mount default (the outer response type).
        provider = self._by_media.get(self.default_media_type)
        if provider is None:
            provider = self.providers[0]
            self.default_media_type = provider.media_type
        preferences["default"] = provider.media_type
        return provider.media_type, provider, preferences

    def _provider_for_selector(self, selector: str) -> ErrorReportProvider | None:
        token = selector.strip().lower()
        if not token:
            return None
        if token in self._by_media:
            return self._by_media[token]
        if token in self._by_format:
            return self._by_format[token]
        if "/" not in token:
            for provider in self.providers:
                subtype = provider.media_type.split("/", 1)[1].lower()
                if subtype == token:
                    return provider
        return None

    @staticmethod
    def _is_wildcard_only_accept(accept: str) -> bool:
        for part in accept.split(","):
            media_range = part.split(";", 1)[0].strip()
            if media_range and media_range != "*/*":
                return False
        return True

    def _resolve_raw_exception(self, req: Request, error: BusinessError) -> bool:
        # Exception/model override has the highest precedence.
        if error.attach_raw_exception is not None:
            return bool(error.attach_raw_exception)

        requested = self._request_raw_preference(req)
        if requested is not None:
            return requested and self.allow_request_raw

        return bool(self.attach_raw_exception)

    def _request_raw_preference(self, req: Request) -> bool | None:
        for name in self.raw_params:
            if name in req.args:
                return _truthy(req.args.get(name))
        header_value = req.headers.get(self.raw_header)
        if header_value is not None:
            return _truthy(header_value)
        return None


# Alias for the negotiator vocabulary used by the task specification.
ErrorNegotiator = ErrorPresentation


def install_error_presentation(
    scaffold: Any,
    presentation: ErrorPresentation | None = None,
    *,
    exception: type[BusinessError] = BusinessError,
    **options: Any,
) -> ErrorPresentation:
    """Bind a presentation profile to an app or blueprint and register its
    handler for exception (default BusinessError).

    This is the explicit wiring entry point::

        presentation = install_error_presentation(
            shared_blueprint,
            providers=[HtmlErrorReportProvider(), JsonErrorReportProvider()],
        )

    The same shared blueprint can then be registered on several apps; each
    app may call install_error_presentation with its own provider catalog to
    choose the workshop-specific rendering.
    """
    if presentation is None:
        presentation = ErrorPresentation(**options)
    bind_error_presentation(scaffold, presentation)
    scaffold.register_error_handler(exception, presentation)
    return presentation
