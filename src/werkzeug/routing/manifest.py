"""Readable routing operation manifests for :class:`~.MapAdapter`.

This module is intended for gateways and error pages that need to explain
which methods a path can dispatch and why.  It keeps HTTP and WebSocket
rules separate and preserves the provenance of automatic ``HEAD`` and
upper-layer ``OPTIONS`` methods.
"""

from __future__ import annotations

import json
import re
import typing as t
from dataclasses import dataclass
from dataclasses import field

if t.TYPE_CHECKING:
    from .map import MapAdapter
    from .rules import Rule

PROTOCOL_HTTP = "http"
PROTOCOL_WEBSOCKET = "websocket"

STATUS_MATCHED = "matched"
STATUS_REDIRECT = "redirect"
STATUS_NOT_FOUND = "not_found"
STATUS_METHOD_NOT_ALLOWED = "method_not_allowed"

SOURCE_DECLARED = "declared"
SOURCE_IMPLICIT_HEAD = "implicit_head"
SOURCE_UPPER_OPTIONS = "upper_automatic_options"
SOURCE_CATCH_ALL = "catch_all"
SOURCE_EFFECTIVE = "effective"

REASON_MATCHED = "PATH_MATCHED"
REASON_REDIRECT = "ROUTING_REDIRECT"
REASON_NOT_FOUND = "NO_MATCHING_RULE"
REASON_METHOD_NOT_ALLOWED = "METHOD_NOT_ALLOWED"

REDIRECT_TRAILING_SLASH = "trailing_slash_redirect"
REDIRECT_MERGE_SLASHES = "merge_slashes_redirect"
REDIRECT_ALIAS = "alias_redirect"
REDIRECT_DEFAULT = "default_redirect"
REDIRECT_RULE = "rule_redirect"

_METHOD_ORDER = {
    "GET": 0,
    "HEAD": 1,
    "POST": 2,
    "PUT": 3,
    "PATCH": 4,
    "DELETE": 5,
    "OPTIONS": 6,
    "TRACE": 7,
    "CONNECT": 8,
}

_REDIRECT_REASONS = {
    REDIRECT_TRAILING_SLASH: "The canonical rule has a trailing slash; redirect to it.",
    REDIRECT_MERGE_SLASHES: "Repeated slashes are normalized and redirected.",
    REDIRECT_ALIAS: "The alias rule redirects to its canonical endpoint URL.",
    REDIRECT_DEFAULT: "Redirect defaults selects the canonical rule for these values.",
    REDIRECT_RULE: "The matched rule declares a ``redirect_to`` destination.",
    REASON_REDIRECT: "Routing requested a redirect.",
}


def normalize_protocol(
    protocol: str | None = None,
    websocket: bool | None = None,
) -> tuple[str, bool]:
    """Normalize the two public protocol selectors."""
    is_websocket: bool | None = None
    protocol_name = PROTOCOL_HTTP

    if protocol is not None:
        normalized = protocol.strip().lower().replace("_", "-")
        if normalized in {PROTOCOL_HTTP, "https", "wsgi"}:
            is_websocket = False
            protocol_name = PROTOCOL_HTTP
        elif normalized in {PROTOCOL_WEBSOCKET, "ws", "wss"}:
            is_websocket = True
            protocol_name = PROTOCOL_WEBSOCKET
        else:
            raise ValueError(f"Unsupported routing protocol {protocol!r}.")

    if websocket is not None:
        is_websocket = bool(websocket)
        protocol_name = PROTOCOL_WEBSOCKET if is_websocket else PROTOCOL_HTTP

    if is_websocket is None:
        is_websocket = False

    return protocol_name, is_websocket


def sort_methods(methods: t.Iterable[str]) -> list[str]:
    """Return methods in conventional HTTP order, then alphabetically."""
    return sorted(
        {method.upper() for method in methods},
        key=lambda method: (_METHOD_ORDER.get(method, 100), method),
    )


@dataclass(frozen=True, slots=True)
class RouteOperation:
    """One method that a rule can accept, including its provenance."""

    method: str
    source: str
    reason_code: str
    reason: str
    dispatchable: bool = True
    explicit: bool = False
    implicit_head: bool = False
    automatic_options: bool = False
    endpoint: t.Any = None
    rule: str | None = None
    host: str | None = None
    websocket: bool = False

    def to_dict(self) -> dict[str, t.Any]:
        return {
            "method": self.method,
            "source": self.source,
            "reason_code": self.reason_code,
            "reason": self.reason,
            "dispatchable": self.dispatchable,
            "explicit": self.explicit,
            "implicit_head": self.implicit_head,
            "automatic_options": self.automatic_options,
            "endpoint": self.endpoint,
            "rule": self.rule,
            "host": self.host,
            "websocket": self.websocket,
        }


@dataclass(frozen=True, slots=True)
class RouteRedirect:
    """A redirect resolution for the queried path."""

    url: str
    reason_code: str
    reason: str
    kind: str
    status_code: int = 308
    endpoint: t.Any = None
    rule: str | None = None

    def to_dict(self) -> dict[str, t.Any]:
        return {
            "url": self.url,
            "reason_code": self.reason_code,
            "reason": self.reason,
            "kind": self.kind,
            "status_code": self.status_code,
            "endpoint": self.endpoint,
            "rule": self.rule,
        }


@dataclass(slots=True)
class RouteRuleManifest:
    """The method checklist contributed by one matching rule."""

    endpoint: t.Any
    rule: str
    websocket: bool
    operations: list[RouteOperation]
    reason_code: str
    reason: str
    host: str | None = None
    subdomain: str | None = None
    methods: list[str] = field(default_factory=list)
    declared_methods: list[str] | None = None
    match_location: str = "exact"
    redirect: RouteRedirect | None = None
    rule_object: Rule | None = field(default=None, repr=False, compare=False)

    def to_dict(self) -> dict[str, t.Any]:
        return {
            "endpoint": self.endpoint,
            "rule": self.rule,
            "websocket": self.websocket,
            "host": self.host,
            "subdomain": self.subdomain,
            "methods": list(self.methods),
            "declared_methods": (
                list(self.declared_methods)
                if self.declared_methods is not None
                else None
            ),
            "match_location": self.match_location,
            "reason_code": self.reason_code,
            "reason": self.reason,
            "operations": [operation.to_dict() for operation in self.operations],
            "redirect": self.redirect.to_dict() if self.redirect is not None else None,
        }


class RouteManifest(t.Mapping[str, t.Any]):
    """A protocol-specific readable route operation manifest."""

    def __init__(
        self,
        *,
        path: str,
        protocol: str,
        websocket: bool,
        domain: str,
        server_name: str,
        status: str,
        reason_code: str,
        reason: str,
        methods: list[str],
        operations: list[RouteOperation],
        rules: list[RouteRuleManifest],
        redirect: RouteRedirect | None = None,
        request_method: str | None = None,
        method_allowed: bool | None = None,
    ) -> None:
        self.path = path
        self.protocol = protocol
        self.websocket = websocket
        self.domain = domain
        self.server_name = server_name
        self.status = status
        self.reason_code = reason_code
        self.reason = reason
        self.methods = methods
        self.operations = operations
        self.rules = rules
        self.redirect = redirect
        self.request_method = request_method
        self.method_allowed = method_allowed

    def to_dict(self) -> dict[str, t.Any]:
        return {
            "path": self.path,
            "protocol": self.protocol,
            "websocket": self.websocket,
            "domain": self.domain,
            "server_name": self.server_name,
            "status": self.status,
            "ok": self.status == STATUS_MATCHED,
            "found": self.status != STATUS_NOT_FOUND,
            "reason_code": self.reason_code,
            "reason": self.reason,
            "methods": list(self.methods),
            "operations": [operation.to_dict() for operation in self.operations],
            "rules": [rule.to_dict() for rule in self.rules],
            "redirect": self.redirect.to_dict() if self.redirect is not None else None,
            "request_method": self.request_method,
            "method_allowed": self.method_allowed,
        }

    def to_json(self, *, indent: int | None = 2) -> str:
        return json.dumps(
            self.to_dict(),
            ensure_ascii=False,
            indent=indent,
            default=str,
        )

    def allow_header(self) -> str:
        return ", ".join(self.methods)

    def render(self) -> str:
        """Render a compact, human-readable operation checklist."""
        protocol_label = "WebSocket" if self.websocket else "HTTP"
        lines = [
            f"{protocol_label} route manifest for {self.path}",
            f"Status: {self.status} ({self.reason_code})",
            f"Reason: {self.reason}",
        ]

        if self.redirect is not None:
            lines.append(f"Redirect: {self.redirect.url} [{self.redirect.reason_code}]")

        if self.methods:
            lines.append(f"Allow: {self.allow_header()}")

        if self.operations:
            lines.append("Operations:")
            for operation in self.operations:
                state = "dispatchable" if operation.dispatchable else "not dispatchable"
                flags = []
                if operation.explicit:
                    flags.append("explicit")
                if operation.implicit_head:
                    flags.append("implicit HEAD fallback")
                if operation.automatic_options:
                    flags.append("upper-layer OPTIONS")
                flag_text = f" ({', '.join(flags)})" if flags else ""
                lines.append(
                    f"  - {operation.method}: {state}{flag_text} — {operation.reason}"
                )

        return "\n".join(lines)

    def __str__(self) -> str:
        return self.render()

    def __getitem__(self, key: str) -> t.Any:
        return self.to_dict()[key]

    def __iter__(self) -> t.Iterator[str]:
        return iter(self.to_dict())

    def __len__(self) -> int:
        return len(self.to_dict())


@dataclass(slots=True)
class _ProbeResult:
    status: str
    rule: Rule | None = None
    values: t.Mapping[str, t.Any] | None = None
    redirect: t.Any = None
    error: Exception | None = None


def _domain_part(adapter: MapAdapter) -> str:
    if adapter.map.subdomain_matching:
        return adapter.subdomain
    if adapter.map.host_matching:
        return adapter.server_name
    return ""


def _path_part(path_info: str) -> str:
    return f"/{path_info.lstrip('/')}" if path_info else ""


def _representative_method(rules: list[Rule]) -> str | None:
    for rule in rules:
        if rule.methods is None:
            return "GET"
    for preferred in ("GET", "HEAD", "OPTIONS"):
        for rule in rules:
            if rule.methods and preferred in rule.methods:
                return preferred
    for rule in rules:
        if rule.methods:
            return sort_methods(rule.methods)[0]
    return None


def _operation(
    rule: Rule,
    method: str,
    *,
    source: str,
    reason_code: str,
    reason: str,
    dispatchable: bool = True,
    automatic_options: bool = False,
) -> RouteOperation:
    declared = rule.declared_methods or frozenset()
    return RouteOperation(
        method=method,
        source=source,
        reason_code=reason_code,
        reason=reason,
        dispatchable=dispatchable,
        explicit=source == SOURCE_DECLARED and method in declared,
        implicit_head=method == "HEAD" and source == SOURCE_IMPLICIT_HEAD,
        automatic_options=automatic_options or source == SOURCE_UPPER_OPTIONS,
        endpoint=rule.endpoint,
        rule=rule.rule,
        host=rule.host or rule.subdomain,
        websocket=rule.websocket,
    )


def _operations_for_rule(
    rule: Rule,
    *,
    automatic_options: str | bool,
    dispatchable: bool,
) -> list[RouteOperation]:
    if rule.methods is None:
        return [
            _operation(
                rule,
                "*",
                source=SOURCE_CATCH_ALL,
                reason_code=SOURCE_CATCH_ALL,
                reason="The rule has no method restriction; every method is accepted.",
                dispatchable=dispatchable,
            )
        ]

    operations: list[RouteOperation] = []
    declared = rule.declared_methods or frozenset()
    upper_options_marker = bool(getattr(rule, "provide_automatic_options", False))

    for method in sort_methods(rule.methods):
        if method == "HEAD" and method not in declared and "GET" in declared:
            operations.append(
                _operation(
                    rule,
                    method,
                    source=SOURCE_IMPLICIT_HEAD,
                    reason_code=SOURCE_IMPLICIT_HEAD,
                    reason=(
                        "HEAD is added by Werkzeug because GET is declared; "
                        "it dispatches to the same GET rule."
                    ),
                    dispatchable=dispatchable,
                )
            )
        elif method == "OPTIONS" and (upper_options_marker or method not in declared):
            if upper_options_marker:
                options_reason = (
                    "The upper layer enabled automatic OPTIONS collaboration and "
                    "added OPTIONS to the dispatchable method set."
                )
            else:
                options_reason = (
                    "OPTIONS is part of the effective rule methods but was not "
                    "declared to Rule; the upper routing/dispatch layer supplies it."
                )
            operations.append(
                _operation(
                    rule,
                    method,
                    source=SOURCE_UPPER_OPTIONS,
                    reason_code=SOURCE_UPPER_OPTIONS,
                    reason=options_reason,
                    dispatchable=dispatchable,
                    automatic_options=True,
                )
            )
        elif method in declared:
            reason = "The method was explicitly declared on the rule."
            if method == "HEAD":
                reason = (
                    "HEAD was explicitly declared, rather than added as a GET fallback."
                )
            operations.append(
                _operation(
                    rule,
                    method,
                    source=SOURCE_DECLARED,
                    reason_code=SOURCE_DECLARED,
                    reason=reason,
                    dispatchable=dispatchable,
                    automatic_options=(method == "OPTIONS" and upper_options_marker),
                )
            )
        else:
            operations.append(
                _operation(
                    rule,
                    method,
                    source=SOURCE_EFFECTIVE,
                    reason_code=SOURCE_EFFECTIVE,
                    reason="The method is present in the bound effective method set.",
                    dispatchable=dispatchable,
                )
            )

    supports_get = "GET" in rule.methods
    has_options = "OPTIONS" in rule.methods
    add_upper_options = automatic_options is True and not has_options and supports_get
    if add_upper_options:
        operations.append(
            _operation(
                rule,
                "OPTIONS",
                source=SOURCE_UPPER_OPTIONS,
                reason_code=SOURCE_UPPER_OPTIONS,
                reason=(
                    "The caller declares upper-layer automatic OPTIONS handling; "
                    "this operation is part of the gateway dispatch contract."
                ),
                dispatchable=dispatchable,
                automatic_options=True,
            )
        )

    return operations


def _redirect_from_probe(probe: _ProbeResult) -> RouteRedirect | None:
    redirect = probe.redirect
    if redirect is None:
        return None

    reason_code = getattr(redirect, "reason_code", REASON_REDIRECT)
    kind = getattr(redirect, "redirect_kind", reason_code)
    reason = _REDIRECT_REASONS.get(reason_code, _REDIRECT_REASONS[REASON_REDIRECT])
    endpoint = getattr(redirect, "endpoint", None)
    rule = getattr(redirect, "rule", None)
    return RouteRedirect(
        url=str(redirect.new_url),
        reason_code=reason_code,
        reason=reason,
        kind=str(kind),
        status_code=int(getattr(redirect, "code", 308) or 308),
        endpoint=endpoint,
        rule=getattr(rule, "rule", rule),
    )


def _probe(
    adapter: MapAdapter,
    path_info: str,
    method: str,
    websocket: bool,
    query_args: t.Mapping[str, t.Any] | str | None,
) -> _ProbeResult:
    from ..exceptions import MethodNotAllowed
    from ..exceptions import NotFound
    from .exceptions import RequestRedirect
    from .exceptions import WebsocketMismatch

    try:
        rule, values = adapter.match(
            path_info,
            method=method,
            return_rule=True,
            query_args=query_args,
            websocket=websocket,
        )
    except RequestRedirect as exc:
        return _ProbeResult(STATUS_REDIRECT, redirect=exc)
    except MethodNotAllowed as exc:
        return _ProbeResult(STATUS_METHOD_NOT_ALLOWED, error=exc)
    except WebsocketMismatch as exc:
        return _ProbeResult("protocol_mismatch", error=exc)
    except NotFound as exc:
        return _ProbeResult(STATUS_NOT_FOUND, error=exc)
    except Exception as exc:  # pragma: no cover - defensive routing boundary
        return _ProbeResult("error", error=exc)
    else:
        return _ProbeResult(STATUS_MATCHED, rule=rule, values=values)


def build_route_manifest(
    adapter: MapAdapter,
    path_info: str | None = None,
    *,
    method: str | None = None,
    protocol: str | None = None,
    websocket: bool | None = None,
    automatic_options: str | bool = "detect",
    query_args: t.Mapping[str, t.Any] | str | None = None,
) -> RouteManifest:
    """Build a protocol-specific manifest for one path on a bound adapter.

    ``websocket=False`` queries HTTP rules and ``websocket=True`` queries
    WebSocket rules.  The two results are always separate and never merge
    their method sets.
    """
    if automatic_options not in {"detect", True, False}:
        raise ValueError("automatic_options must be 'detect', True, or False.")

    adapter.map.update()
    if protocol is None and websocket is None:
        websocket = adapter.websocket
    protocol_name, is_websocket = normalize_protocol(protocol, websocket)

    if path_info is None:
        path_info = adapter.path_info
    if query_args is None:
        query_args = adapter.query_args or {}

    domain = _domain_part(adapter)
    path_part = _path_part(path_info)
    inspection = adapter.map._matcher.inspect_path(domain, path_part)
    normalized_part = re.sub(r"/{2,}", "/", path_part)
    normalized_inspection = (
        inspection
        if normalized_part == path_part
        else adapter.map._matcher.inspect_path(domain, normalized_part)
    )

    exact_rules = [
        rule for rule in inspection.exact_rules if rule.websocket == is_websocket
    ]
    slash_rules = [
        rule
        for rule in inspection.trailing_slash_rules
        if rule.websocket == is_websocket
    ]
    extra_slash_rules = [
        rule for rule in inspection.extra_slash_rules if rule.websocket == is_websocket
    ]
    merged_rules = [
        rule
        for rule in normalized_inspection.exact_rules
        if rule.websocket == is_websocket and rule not in exact_rules
    ]
    merged_slash_rules = [
        rule
        for rule in normalized_inspection.trailing_slash_rules
        if rule.websocket == is_websocket and rule not in slash_rules
    ]

    primary_rules: list[tuple[Rule, str]] = []
    seen_rule_ids: set[int] = set()

    def add_primary(rules: list[Rule], location: str) -> None:
        for rule in rules:
            if id(rule) not in seen_rule_ids:
                seen_rule_ids.add(id(rule))
                primary_rules.append((rule, location))

    if exact_rules:
        add_primary(exact_rules, "exact")
    else:
        add_primary(slash_rules, REDIRECT_TRAILING_SLASH)
        add_primary(merged_rules, REDIRECT_MERGE_SLASHES)
        add_primary(merged_slash_rules, REDIRECT_TRAILING_SLASH)
        add_primary(extra_slash_rules, "extra_slash")

    candidate_rules = [rule for rule, _ in primary_rules]
    probe_method = (
        method.upper()
        if method is not None
        else _representative_method(candidate_rules)
    )
    if probe_method is None:
        probe_method = "GET"

    probe = _probe(adapter, path_info, probe_method, is_websocket, query_args)
    redirect = _redirect_from_probe(probe) if probe.status == STATUS_REDIRECT else None

    if method is not None and probe.status == STATUS_METHOD_NOT_ALLOWED:
        status = STATUS_METHOD_NOT_ALLOWED
        reason_code = REASON_METHOD_NOT_ALLOWED
        reason = (
            "The path matches this protocol, but the requested method is not allowed."
        )
        method_allowed = False
    elif probe.status == STATUS_REDIRECT:
        status = STATUS_REDIRECT
        reason_code = redirect.reason_code if redirect is not None else REASON_REDIRECT
        reason = (
            redirect.reason
            if redirect is not None
            else _REDIRECT_REASONS[REASON_REDIRECT]
        )
        method_allowed = None
    elif probe.status == STATUS_MATCHED:
        status = STATUS_MATCHED
        reason_code = REASON_MATCHED
        reason = "The path matches the requested protocol and probe method dispatches."
        method_allowed = True if method is not None else None
    elif candidate_rules:
        status = STATUS_MATCHED
        reason_code = REASON_MATCHED
        reason = "The path matches rules for the requested protocol."
        method_allowed = False if method is not None else None
    else:
        status = STATUS_NOT_FOUND
        reason_code = REASON_NOT_FOUND
        reason = "No rule for the requested protocol and bound host matches this path."
        method_allowed = None

    rule_manifests: list[RouteRuleManifest] = []
    all_operations: list[RouteOperation] = []
    all_methods: set[str] = set()

    for rule, location in primary_rules:
        rule_is_redirect_entry = rule.redirect_to is not None or (
            rule.alias and adapter.map.redirect_defaults
        )
        rule_dispatches = (
            status == STATUS_MATCHED
            and location == "exact"
            and not rule_is_redirect_entry
        )

        if location == REDIRECT_TRAILING_SLASH:
            rule_reason_code = REDIRECT_TRAILING_SLASH
            rule_reason = (
                "The requested path is the no-slash entry to this trailing-slash rule."
            )
        elif location == REDIRECT_MERGE_SLASHES:
            rule_reason_code = REDIRECT_MERGE_SLASHES
            rule_reason = "Repeated slashes in the path normalize to this rule."
        elif location == "extra_slash":
            rule_reason_code = REASON_MATCHED
            rule_reason = (
                "A non-strict-slash rule accepts the additional trailing slash."
            )
        elif rule_is_redirect_entry:
            rule_reason_code = (
                REDIRECT_RULE if rule.redirect_to is not None else REDIRECT_ALIAS
            )
            rule_reason = "The rule resolves to a redirect rather than a view dispatch."
        else:
            rule_reason_code = REASON_MATCHED
            rule_reason = "The bound domain and path pattern match this rule."

        operations = _operations_for_rule(
            rule,
            automatic_options=automatic_options,
            dispatchable=rule_dispatches,
        )
        rule_methods = sort_methods(
            operation.method for operation in operations if operation.method != "*"
        )
        if any(operation.method == "*" for operation in operations):
            rule_methods = ["*"]

        rule_redirect = None
        if (
            rule_is_redirect_entry
            and probe.status == STATUS_REDIRECT
            and redirect is not None
        ):
            rule_redirect = redirect

        rule_manifests.append(
            RouteRuleManifest(
                endpoint=rule.endpoint,
                rule=rule.rule,
                websocket=rule.websocket,
                operations=operations,
                reason_code=rule_reason_code,
                reason=rule_reason,
                host=rule.host,
                subdomain=rule.subdomain,
                methods=rule_methods,
                declared_methods=(
                    sort_methods(rule.declared_methods)
                    if rule.declared_methods is not None
                    else None
                ),
                match_location=location,
                redirect=rule_redirect,
                rule_object=rule,
            )
        )

        if rule_dispatches:
            all_operations.extend(operations)
            all_methods.update(rule_methods)

    if status == STATUS_METHOD_NOT_ALLOWED:
        # The path exists; expose every protocol-specific candidate method even
        # though the caller's selected method is not one of them.
        for rule_manifest in rule_manifests:
            all_operations.extend(rule_manifest.operations)
            all_methods.update(rule_manifest.methods)

    methods = sort_methods(all_methods)
    if "*" in all_methods:
        methods = ["*"]

    return RouteManifest(
        path=path_info,
        protocol=protocol_name,
        websocket=is_websocket,
        domain=domain,
        server_name=adapter.server_name,
        status=status,
        reason_code=reason_code,
        reason=reason,
        methods=methods,
        operations=all_operations,
        rules=rule_manifests,
        redirect=redirect,
        request_method=method.upper() if method is not None else None,
        method_allowed=method_allowed,
    )


def describe_both_protocols(
    adapter: MapAdapter,
    path_info: str | None = None,
    *,
    method: str | None = None,
    automatic_options: str | bool = "detect",
    query_args: t.Mapping[str, t.Any] | str | None = None,
) -> dict[str, RouteManifest]:
    """Return separate HTTP and WebSocket manifests for one shared path."""
    return {
        PROTOCOL_HTTP: build_route_manifest(
            adapter,
            path_info,
            method=method,
            protocol=PROTOCOL_HTTP,
            automatic_options=automatic_options,
            query_args=query_args,
        ),
        PROTOCOL_WEBSOCKET: build_route_manifest(
            adapter,
            path_info,
            method=method,
            protocol=PROTOCOL_WEBSOCKET,
            automatic_options=automatic_options,
            query_args=query_args,
        ),
    }
