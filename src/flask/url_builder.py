from __future__ import annotations

import collections.abc as cabc
import sys
import typing as t
from dataclasses import dataclass
from types import MappingProxyType
from urllib.parse import quote as _url_quote

from werkzeug.routing import BuildError
from werkzeug.routing import Map
from werkzeug.routing import MapAdapter
from werkzeug.routing import Rule

if t.TYPE_CHECKING:  # pragma: no cover
    from .app import Flask
    from .wrappers import Request


def _normalize_prefix(prefix: str | None) -> str:
    """Normalize a mount prefix to the form used by ``Map.bind``."""
    if not prefix:
        return "/"

    if not prefix.startswith("/"):
        prefix = f"/{prefix}"

    if len(prefix) > 1:
        prefix = prefix.rstrip("/")

    return prefix


def _split_blueprint_path(name: str) -> list[str]:
    """Return the dotted blueprint path, from the innermost name out."""
    names = [name]

    if "." in name:
        names.extend(_split_blueprint_path(name.rpartition(".")[0]))

    return names


@dataclass(frozen=True, slots=True)
class URLDeployment(cabc.Mapping[str, t.Any]):
    """The deployment settings captured by a :class:`URLBuilder`.

    This is a read-only mapping and also exposes the values as attributes.
    ``application_root`` is the path the app is mounted under when no request
    is active. ``server_name`` and ``url_scheme`` are the configured host and
    scheme used for external URLs. ``label`` is an optional name for the
    deployment chosen by the application.
    """

    server_name: str | None = None
    application_root: str = "/"
    url_scheme: str = "http"
    label: str | None = None

    _keys: t.ClassVar[tuple[str, ...]] = (
        "server_name",
        "application_root",
        "url_scheme",
        "label",
    )

    def __getitem__(self, key: str) -> t.Any:
        if key not in self._keys:
            raise KeyError(key)

        return getattr(self, key)

    def __iter__(self) -> t.Iterator[str]:
        return iter(self._keys)

    def __len__(self) -> int:
        return len(self._keys)

    def as_dict(self) -> dict[str, t.Any]:
        return {key: getattr(self, key) for key in self._keys}


@dataclass(frozen=True, slots=True)
class URLContext(cabc.Mapping[str, t.Any]):
    """The context that a :class:`URLBuilder` was created from.

    ``kind`` is one of ``"request"``, ``"app"``, or ``"configured"``.
    ``script_name`` is the actual mount prefix used for building URLs.
    ``source`` records where that prefix came from: ``"script_name"`` for a
    request, ``"application_root"`` for configuration, or ``"explicit"`` when
    the caller passed one directly. ``host`` and ``url_scheme`` describe the
    request or configured deployment used for external links. ``blueprint``
    is the active blueprint, if any.
    """

    kind: str
    script_name: str
    source: str
    host: str | None = None
    url_scheme: str = "http"
    subdomain: str | None = None
    blueprint: str | None = None

    _keys: t.ClassVar[tuple[str, ...]] = (
        "kind",
        "script_name",
        "source",
        "host",
        "url_scheme",
        "subdomain",
        "blueprint",
    )

    def __getitem__(self, key: str) -> t.Any:
        if key not in self._keys:
            raise KeyError(key)

        return getattr(self, key)

    def __iter__(self) -> t.Iterator[str]:
        return iter(self._keys)

    def __len__(self) -> int:
        return len(self._keys)

    @property
    def prefix(self) -> str:
        """Alias for the mount prefix used while building."""
        return self.script_name

    def as_dict(self) -> dict[str, t.Any]:
        return {key: getattr(self, key) for key in self._keys}


@dataclass(frozen=True, slots=True)
class BuiltLink:
    """A generated URL together with the deployment and context used for it."""

    url: str
    endpoint: str
    deployment: URLDeployment
    context: URLContext
    values: cabc.Mapping[str, t.Any]

    def __str__(self) -> str:
        return self.url

    def as_dict(self) -> dict[str, t.Any]:
        return {
            "url": self.url,
            "endpoint": self.endpoint,
            "deployment": self.deployment.as_dict(),
            "context": self.context.as_dict(),
            "values": dict(self.values),
        }


def _freeze_url_map(url_map: Map) -> Map:
    """Return an independent copy of ``url_map`` and all of its rules."""
    frozen = Map(
        default_subdomain=url_map.default_subdomain,
        strict_slashes=url_map.strict_slashes,
        merge_slashes=url_map.merge_slashes,
        redirect_defaults=url_map.redirect_defaults,
        converters=dict(url_map.converters),
        sort_parameters=url_map.sort_parameters,
        sort_key=url_map.sort_key,
        host_matching=url_map.host_matching,
    )

    for rule in url_map.iter_rules():
        rule_copy = rule.empty()
        rule_copy.merge_slashes = rule.merge_slashes
        rule_copy.websocket = rule.websocket
        frozen.add(rule_copy)

    frozen.update()
    return frozen


class URLBuilder:
    """A read-only snapshot of a URL map and its deployment context.

    A builder is created with :meth:`Flask.url_builder` (or the
    :meth:`Flask.url_snapshot` alias). It records the deployment settings and
    the request/app context used to create it, and copies the current URL map
    and URL default functions. Later blueprint registration or config changes
    are not visible through the builder, so links generated for a background
    job stay stable after they have been handed off.

    The builder can be used from any thread without a Flask app or request
    context. Call :meth:`url_for` (or :meth:`build`) just like
    :func:`flask.url_for`. Use :meth:`build_with_provenance` when the caller
    needs the generated URL together with its deployment and context.

    .. versionadded:: 3.2
    """

    __slots__ = (
        "_adapter",
        "_can_build_external",
        "_context",
        "_deployment",
        "_external_default",
        "_url_build_error_handlers",
        "_url_default_functions",
        "_url_map",
    )

    def __init__(
        self,
        *,
        deployment: URLDeployment,
        context: URLContext,
        url_map: Map,
        adapter: MapAdapter,
        url_default_functions: cabc.Mapping[str, tuple[t.Any, ...]],
        url_build_error_handlers: tuple[t.Any, ...],
        external_default: bool,
        can_build_external: bool,
    ) -> None:
        object.__setattr__(self, "_deployment", deployment)
        object.__setattr__(self, "_context", context)
        object.__setattr__(self, "_url_map", url_map)
        object.__setattr__(self, "_adapter", adapter)
        object.__setattr__(
            self,
            "_url_default_functions",
            MappingProxyType(dict(url_default_functions)),
        )
        object.__setattr__(self, "_url_build_error_handlers", url_build_error_handlers)
        object.__setattr__(self, "_external_default", external_default)
        object.__setattr__(self, "_can_build_external", can_build_external)

    def __setattr__(self, name: str, value: t.Any) -> t.NoReturn:
        raise AttributeError(f"URLBuilder snapshots are read-only; cannot set {name!r}")

    @classmethod
    def from_app(
        cls,
        app: Flask,
        *,
        request: Request | None = None,
        server_name: str | None = None,
        application_root: str | None = None,
        url_scheme: str | None = None,
        script_name: str | None = None,
        subdomain: str | None = None,
        label: str | None = None,
    ) -> URLBuilder:
        """Create a builder for ``app`` from the active context or config."""
        from .globals import _cv_app

        ctx = _cv_app.get(None)

        if ctx is not None and ctx.app is not app:
            ctx = None

        active_request = ctx.request if ctx is not None and ctx.has_request else None

        if request is not None:
            request_context = "request"
        elif active_request is not None:
            request = active_request
            request_context = "request"
        else:
            request_context = "app" if ctx is not None else "configured"

        config_server_name = app.config["SERVER_NAME"]
        deployment = URLDeployment(
            server_name=(
                server_name if server_name is not None else config_server_name
            ),
            application_root=_normalize_prefix(
                application_root
                if application_root is not None
                else app.config["APPLICATION_ROOT"]
            ),
            url_scheme=(
                url_scheme
                if url_scheme is not None
                else app.config["PREFERRED_URL_SCHEME"]
            ),
            label=label,
        )

        request_adapter: MapAdapter | None = None

        if request is not None:
            if (
                ctx is not None
                and ctx.has_request
                and ctx.request is request
            ):
                request_adapter = ctx.url_adapter
            else:
                try:
                    request_adapter = app.create_url_adapter(request)
                except Exception:
                    request_adapter = None

        if script_name is not None:
            prefix = _normalize_prefix(script_name)
            prefix_source = "explicit"
        elif request_adapter is not None:
            prefix = _normalize_prefix(request_adapter.script_name)
            prefix_source = "script_name"
        elif request is not None:
            prefix = _normalize_prefix(request.script_root)
            prefix_source = "script_name"
        else:
            prefix = deployment.application_root
            prefix_source = "application_root"

        if request is not None:
            host = server_name if server_name is not None else request.host
            actual_scheme = url_scheme if url_scheme is not None else request.scheme
            request_blueprint = request.blueprint
            adapter_subdomain = (
                request_adapter.subdomain if request_adapter is not None else None
            )
            bind_subdomain = (
                subdomain if subdomain is not None else adapter_subdomain
            )
        else:
            host = deployment.server_name
            actual_scheme = deployment.url_scheme
            request_blueprint = None
            bind_subdomain = subdomain

        context = URLContext(
            kind=request_context,
            script_name=prefix,
            source=prefix_source,
            host=host,
            url_scheme=actual_scheme,
            subdomain=bind_subdomain,
            blueprint=request_blueprint,
        )

        if request_adapter is not None:
            bind_server_name = (
                server_name if server_name is not None else request_adapter.server_name
            )
            bind_script_name = (
                prefix if script_name is not None else request_adapter.script_name
            )
            bind_scheme = (
                url_scheme if url_scheme is not None else request_adapter.url_scheme
            )
            bind_path_info = request_adapter.path_info
            bind_query_args = request_adapter.query_args
            bind_default_method = request_adapter.default_method
            can_build_external = True
        else:
            bind_server_name = deployment.server_name or "localhost"
            bind_script_name = prefix
            bind_scheme = deployment.url_scheme
            bind_path_info = "/"
            bind_query_args = None
            bind_default_method = "GET"
            can_build_external = deployment.server_name is not None

        frozen_map = _freeze_url_map(app.url_map)
        adapter = frozen_map.bind(
            bind_server_name,
            script_name=bind_script_name,
            subdomain=bind_subdomain,
            url_scheme=bind_scheme,
            path_info=bind_path_info,
            query_args=bind_query_args,
            default_method=bind_default_method,
        )

        url_default_functions = {
            name: tuple(funcs) for name, funcs in app.url_default_functions.items()
        }

        return cls(
            deployment=deployment,
            context=context,
            url_map=frozen_map,
            adapter=adapter,
            url_default_functions=url_default_functions,
            url_build_error_handlers=tuple(app.url_build_error_handlers),
            external_default=request_context != "request" and can_build_external,
            can_build_external=can_build_external,
        )

    @property
    def deployment(self) -> URLDeployment:
        """The deployment settings captured for this builder."""
        return self._deployment

    @property
    def context(self) -> URLContext:
        """The request/app context captured for this builder."""
        return self._context

    @property
    def provenance(self) -> cabc.Mapping[str, t.Any]:
        """A read-only mapping that records how this builder was created."""
        return MappingProxyType(
            {"deployment": self._deployment, "context": self._context}
        )

    @property
    def server_name(self) -> str | None:
        return self._deployment.server_name

    @property
    def application_root(self) -> str:
        return self._deployment.application_root

    @property
    def url_scheme(self) -> str:
        return self._deployment.url_scheme

    @property
    def script_name(self) -> str:
        return self._context.script_name

    @property
    def blueprint(self) -> str | None:
        return self._context.blueprint

    @property
    def host(self) -> str | None:
        return self._context.host

    @property
    def effective_server_name(self) -> str | None:
        """The host used for links, from the request or the config."""
        return self._context.host

    @property
    def effective_url_scheme(self) -> str:
        """The scheme used for external links."""
        return self._context.url_scheme

    @property
    def effective_script_name(self) -> str:
        """The mount prefix used while building links."""
        return self._context.script_name

    @property
    def subdomain(self) -> str | None:
        return self._context.subdomain

    @property
    def context_kind(self) -> str:
        return self._context.kind

    @property
    def prefix_source(self) -> str:
        return self._context.source

    @property
    def deployment_label(self) -> str | None:
        return self._deployment.label

    @property
    def url_map(self) -> Map:
        """A fresh read-only copy of the URL map captured by the builder."""
        return _freeze_url_map(self._url_map)

    @property
    def rules(self) -> tuple[Rule, ...]:
        """The captured rules as independent, unbound copies."""
        return tuple(rule.empty() for rule in self._url_map.iter_rules())

    @property
    def adapter(self) -> MapAdapter:
        """A fresh adapter bound to the captured deployment and rules."""
        return _freeze_url_map(self._url_map).bind(
            self._adapter.server_name,
            script_name=self._adapter.script_name,
            subdomain=self._adapter.subdomain,
            url_scheme=self._adapter.url_scheme,
            path_info=self._adapter.path_info,
            query_args=self._adapter.query_args,
            default_method=self._adapter.default_method,
        )

    def _inject_url_defaults(self, endpoint: str, values: dict[str, t.Any]) -> None:
        names: t.Iterable[str | None] = (None,)

        if "." in endpoint:
            names = (
                *names,
                *reversed(_split_blueprint_path(endpoint.rpartition(".")[0])),
            )

        for name in names:
            if name in self._url_default_functions:
                for func in self._url_default_functions[name]:
                    func(endpoint, values)

    def _handle_url_build_error(
        self,
        error: BuildError,
        endpoint: str,
        values: dict[str, t.Any],
    ) -> str:
        for handler in self._url_build_error_handlers:
            try:
                rv = handler(error, endpoint, values)
            except BuildError as e:
                error = e
            else:
                if rv is not None:
                    return rv

        if error is sys.exc_info()[1]:
            raise

        raise error

    def _build(
        self,
        endpoint: str,
        *,
        _anchor: str | None = None,
        _method: str | None = None,
        _scheme: str | None = None,
        _external: bool | None = None,
        **values: t.Any,
    ) -> str:
        if endpoint[:1] == ".":
            if self._context.blueprint is not None:
                endpoint = f"{self._context.blueprint}{endpoint}"
            else:
                endpoint = endpoint[1:]

        if _external is None:
            _external = True if _scheme is not None else self._external_default

        if _external and not self._can_build_external:
            raise RuntimeError(
                "Unable to build an external URL without a server name."
                " Configure 'SERVER_NAME' or pass 'server_name' to"
                " 'url_builder'."
            )

        if _scheme is not None and not _external:
            raise ValueError("When specifying '_scheme', '_external' must be True.")

        self._inject_url_defaults(endpoint, values)

        try:
            rv = self._adapter.build(
                endpoint,
                values,
                method=_method,
                url_scheme=_scheme,
                force_external=_external,
            )
        except BuildError as error:
            values.update(
                _anchor=_anchor, _method=_method, _scheme=_scheme, _external=_external
            )
            return self._handle_url_build_error(error, endpoint, values)

        if _anchor is not None:
            _anchor = _url_quote(_anchor, safe="%!#$&'()*+,/:;=?@")
            rv = f"{rv}#{_anchor}"

        return rv

    def url_for(
        self,
        endpoint: str,
        /,
        *,
        _anchor: str | None = None,
        _method: str | None = None,
        _scheme: str | None = None,
        _external: bool | None = None,
        **values: t.Any,
    ) -> str:
        """Generate a URL from the captured snapshot."""
        return self._build(
            endpoint,
            _anchor=_anchor,
            _method=_method,
            _scheme=_scheme,
            _external=_external,
            **values,
        )

    def build(
        self,
        endpoint: str,
        /,
        values: cabc.Mapping[str, t.Any] | None = None,
        *,
        _anchor: str | None = None,
        _method: str | None = None,
        _scheme: str | None = None,
        _external: bool | None = None,
        **values_kw: t.Any,
    ) -> str:
        """Build a URL, accepting values as a mapping or keyword arguments."""
        if values is not None:
            values_kw = {**values, **values_kw}

        return self.url_for(
            endpoint,
            _anchor=_anchor,
            _method=_method,
            _scheme=_scheme,
            _external=_external,
            **values_kw,
        )

    def build_with_provenance(
        self,
        endpoint: str,
        /,
        values: cabc.Mapping[str, t.Any] | None = None,
        *,
        _anchor: str | None = None,
        _method: str | None = None,
        _scheme: str | None = None,
        _external: bool | None = None,
        **values_kw: t.Any,
    ) -> BuiltLink:
        """Build a URL and return it with the deployment and context used."""
        if values is not None:
            values_kw = {**values, **values_kw}

        url = self.url_for(
            endpoint,
            _anchor=_anchor,
            _method=_method,
            _scheme=_scheme,
            _external=_external,
            **values_kw,
        )

        return BuiltLink(
            url=url,
            endpoint=endpoint,
            deployment=self._deployment,
            context=self._context,
            values=MappingProxyType(dict(values_kw)),
        )

    def describe(self) -> str:
        """Return a short human-readable description of the snapshot."""
        label = f" ({self._deployment.label})" if self._deployment.label else ""
        return (
            f"deployment{label}: server_name={self._deployment.server_name!r},"
            f" application_root={self._deployment.application_root!r},"
            f" url_scheme={self._deployment.url_scheme!r};"
            f" context: kind={self._context.kind!r},"
            f" script_name={self._context.script_name!r},"
            f" source={self._context.source!r}"
        )

    def __repr__(self) -> str:
        return (
            f"<{type(self).__name__} deployment={self._deployment!r}"
            f" context={self._context!r}>"
        )


URLSnapshot = URLBuilder
LinkSnapshot = URLBuilder
