"""Static CSP pre-audit for explicitly declared script resources.

This module deliberately does not execute JavaScript or emulate a browser.  It
only reasons about declarations supplied by the caller: script elements found
in a template, nonce usage points, dependency edges, insertion modes, and the
capabilities of target browsers.  Relationships which cannot be established
from those declarations are reported as ``unknown``.

The main entry point is :func:`preaudit`.  See :class:`PreauditReport` for the
machine-readable result and :meth:`PreauditReport.format_text` for a concise
review output.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import sys
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urljoin, urlsplit

from django.conf import settings

from csp.constants import NONCE, STRICT_DYNAMIC

TRUSTED = "trusted"
UNTRUSTED = "untrusted"
UNKNOWN = "unknown"
TrustStatus = str

PARSER = "parser"
DYNAMIC = "dynamic"
InsertionMode = str

ERROR = "error"
WARNING = "warning"
INFO = "info"

_NONCE_RE = re.compile(r"^'nonce-(.*)'$")
_HASH_RE = re.compile(r"^'sha(?:256|384|512)-[^']+'$")
_TEMPLATE_MARKER_RE = re.compile(r"(\{\{.*?\}\}|\{%.*?%\}|<%.*?%>|\$\{.*?\})")
_DYNAMIC_WORDS = {
    "dynamic",
    "dynamic-import",
    "script",
    "createelement",
    "create-element",
    "appendchild",
    "append-child",
    "insertbefore",
    "insert-before",
    "after",
    "before",
    "prepend",
    "replacechildren",
    "replace-children",
}
_PARSER_WORDS = {
    "parser",
    "parser-inserted",
    "parserinserted",
    "markup",
    "document-write-parser",
    "html",
}
_UNKNOWN_WORDS = {"unknown", "unresolved", "indeterminate", "none"}


def _as_tuple(value: Any) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,)
    if isinstance(value, bool):
        return (str(value),)
    if isinstance(value, (list, tuple, set, frozenset)):
        return tuple(str(item) for item in value)
    return (str(value),)


def _has_template_marker(value: str | None) -> bool:
    return bool(value and _TEMPLATE_MARKER_RE.search(value))


def _normalize_insertion(value: Any, parser_inserted: bool | None = None) -> InsertionMode:
    if isinstance(value, bool):
        return DYNAMIC if value is False else PARSER
    if value is None:
        if parser_inserted is True:
            return PARSER
        if parser_inserted is False:
            return DYNAMIC
        return UNKNOWN
    normalized = str(value).strip().lower().replace("_", "-")
    if normalized in _PARSER_WORDS:
        return PARSER
    if normalized in _DYNAMIC_WORDS:
        return DYNAMIC
    if normalized in _UNKNOWN_WORDS or not normalized:
        return UNKNOWN
    return UNKNOWN


def _relation_is_known(value: Any) -> bool:
    if value is None:
        return True
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() not in {"unknown", "unresolved", "indeterminate", "false", "none"}


@dataclass(frozen=True)
class BrowserCapabilities:
    """Script-CSP capabilities relevant to a target browser.

    ``strict_dynamic`` says whether the browser implements CSP3 trust
    propagation.  ``nonce`` says whether nonce source expressions are honored.
    """

    name: str = "strict-dynamic"
    strict_dynamic: bool = True
    nonce: bool = True

    @property
    def supports_strict_dynamic(self) -> bool:
        return self.strict_dynamic

    @property
    def supports_nonce(self) -> bool:
        return self.nonce

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "strict_dynamic": self.strict_dynamic,
            "nonce": self.nonce,
        }

    @classmethod
    def from_value(cls, value: Any) -> BrowserCapabilities:
        if isinstance(value, cls):
            return value
        if isinstance(value, str):
            return cls(name=value, strict_dynamic=True, nonce=True)
        if isinstance(value, Mapping):
            strict_dynamic = value.get("strict_dynamic", value.get("supports_strict_dynamic", True))
            nonce = value.get("nonce", value.get("supports_nonce", True))
            return cls(
                name=str(value.get("name", value.get("browser", "custom"))),
                strict_dynamic=bool(strict_dynamic),
                nonce=bool(nonce),
            )
        raise TypeError(f"Unsupported browser capability declaration: {value!r}")


@dataclass(frozen=True)
class ScriptResource:
    """An explicitly declared script resource or inline script element."""

    name: str
    src: str | None = None
    nonce: str | bool | None = None
    parser_inserted: bool | None = None
    inline: str | None = None
    line: int | None = None
    source: str = "graph"

    @property
    def id(self) -> str:
        return self.name

    @property
    def node_id(self) -> str:
        return self.name

    @property
    def has_nonce(self) -> bool:
        return self.nonce is not None and self.nonce is not False

    @property
    def nonce_usage(self) -> str | bool | None:
        return self.nonce

    @property
    def insertion(self) -> InsertionMode:
        return _normalize_insertion(None, self.parser_inserted)

    @property
    def is_inline(self) -> bool:
        return self.src is None

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "src": self.src,
            "nonce": self.nonce,
            "parser_inserted": self.parser_inserted,
            "line": self.line,
            "source": self.source,
        }

    @classmethod
    def from_value(cls, value: Any, *, default_source: str = "graph") -> ScriptResource:
        if isinstance(value, cls):
            return value
        if not isinstance(value, Mapping):
            raise TypeError(f"Script resource must be a mapping or ScriptResource: {value!r}")

        line = value.get("line")
        src = value.get("src", value.get("url"))
        inline = value.get("inline", value.get("content"))
        name = value.get("name", value.get("id", value.get("script", value.get("key"))))
        if not name:
            name = src or (f"inline@{line}" if line is not None else "inline")

        nonce = value.get("nonce", value.get("nonce_usage"))
        if "has_nonce" in value:
            nonce = bool(value["has_nonce"])

        parser_inserted = value.get("parser_inserted", value.get("parser"))
        if "insertion" in value:
            insertion = _normalize_insertion(value["insertion"], parser_inserted)
            parser_inserted = True if insertion == PARSER else False if insertion == DYNAMIC else None
        elif parser_inserted is not None:
            parser_inserted = bool(parser_inserted)

        return cls(
            name=str(name),
            src=None if src is None else str(src),
            nonce=nonce if nonce is None or isinstance(nonce, bool) else str(nonce),
            parser_inserted=parser_inserted,
            inline=None if inline is None else str(inline),
            line=None if line is None else int(line),
            source=str(value.get("source", default_source)),
        )


@dataclass(frozen=True)
class ScriptDependency:
    """A declared creator -> dependent-script relationship."""

    parent: str
    child: str
    insertion: str | bool | None = DYNAMIC
    relation: str | bool | None = "known"

    @property
    def known(self) -> bool:
        return _relation_is_known(self.relation)

    def as_dict(self) -> dict[str, Any]:
        return {
            "parent": self.parent,
            "child": self.child,
            "insertion": self.insertion,
            "relation": self.relation,
        }

    @classmethod
    def from_value(cls, value: Any) -> ScriptDependency:
        if isinstance(value, cls):
            return value
        if isinstance(value, Mapping):
            parent = value.get("parent", value.get("from", value.get("source")))
            child = value.get("child", value.get("to", value.get("target")))
            if parent is None or child is None:
                raise ValueError(f"Dependency requires parent and child: {value!r}")
            insertion = value.get("insertion", value.get("method"))
            if "dynamic" in value:
                insertion = bool(value["dynamic"])
            return cls(
                parent=str(parent),
                child=str(child),
                insertion=insertion,
                relation=value.get("relation", value.get("known", "known")),
            )
        if isinstance(value, Sequence) and not isinstance(value, (str, bytes)) and len(value) == 2:
            return cls(parent=str(value[0]), child=str(value[1]))
        raise TypeError(f"Dependency must be a mapping or a (parent, child) pair: {value!r}")


def _effective_insertion(edge: ScriptDependency, child: ScriptResource | None) -> InsertionMode:
    child_mode = _normalize_insertion(None, child.parser_inserted if child else None)
    edge_mode = _normalize_insertion(edge.insertion, child.parser_inserted if child else None)
    if child_mode == PARSER or edge_mode == PARSER:
        return PARSER
    if edge.insertion is None:
        return child_mode
    return edge_mode


@dataclass(frozen=True)
class NonceUsage:
    """A place where a template or resource declaration carries a nonce."""

    value: str | bool | None
    script: str | None = None
    line: int | None = None
    tag: str = "script"
    applies_to_script: bool = True

    def as_dict(self) -> dict[str, Any]:
        return {
            "value": self.value,
            "script": self.script,
            "line": self.line,
            "tag": self.tag,
            "applies_to_script": self.applies_to_script,
        }

    @classmethod
    def from_value(cls, value: Any) -> NonceUsage:
        if isinstance(value, cls):
            return value
        if isinstance(value, Mapping):
            return cls(
                value=value.get("value", value.get("nonce", True)),
                script=value.get("script", value.get("id")),
                line=None if value.get("line") is None else int(value["line"]),
                tag=str(value.get("tag", "script")),
                applies_to_script=bool(value.get("applies_to_script", value.get("tag", "script") == "script")),
            )
        if isinstance(value, (str, bool)):
            return cls(value=value)
        raise TypeError(f"Nonce usage must be a mapping or NonceUsage: {value!r}")


@dataclass(frozen=True)
class TemplateScan:
    scripts: tuple[ScriptResource, ...] = ()
    nonce_usages: tuple[NonceUsage, ...] = ()


@dataclass(frozen=True)
class ResourceGraph:
    scripts: tuple[ScriptResource, ...] = ()
    dependencies: tuple[ScriptDependency, ...] = ()


@dataclass(frozen=True)
class CSPPolicy:
    """The script-relevant part of a CSP policy."""

    directives: dict[str, tuple[Any, ...]] = field(default_factory=dict)
    effective_directive: str = "default-src"
    strict_dynamic: bool = False
    nonces: frozenset[str] = frozenset()
    hosts: tuple[str, ...] = ()
    hashes: tuple[str, ...] = ()
    unsafe_inline: bool = False
    nonce_sentinel: bool = False

    def as_dict(self) -> dict[str, Any]:
        return {
            "directives": {key: list(value) for key, value in self.directives.items()},
            "effective_directive": self.effective_directive,
            "strict_dynamic": self.strict_dynamic,
            "nonces": sorted(self.nonces),
            "hosts": list(self.hosts),
            "hashes": list(self.hashes),
            "unsafe_inline": self.unsafe_inline,
            "nonce_sentinel": self.nonce_sentinel,
        }

    @classmethod
    def from_value(cls, value: Any) -> CSPPolicy:
        if isinstance(value, cls):
            return value
        if value is None:
            value = getattr(settings, "CONTENT_SECURITY_POLICY", None) or {}

        if isinstance(value, str):
            directives: dict[str, tuple[Any, ...]] = {}
            for part in value.split(";"):
                tokens = part.strip().split()
                if tokens:
                    directives[tokens[0].lower()] = tuple(tokens[1:])
        elif isinstance(value, Mapping):
            raw: Any = value.get("DIRECTIVES", value)
            if not isinstance(raw, Mapping):
                raw = {}
            directives = {str(key).lower(): tuple(item.split()) if isinstance(item, str) else _as_tuple(item) for key, item in raw.items()}
        else:
            raise TypeError(f"CSP policy must be a string, mapping, or CSPPolicy: {value!r}")

        effective = "script-src-elem" if directives.get("script-src-elem") else "script-src"
        if not directives.get(effective):
            effective = "default-src"
        sources = directives.get(effective, ())

        nonces: set[str] = set()
        hosts: list[str] = []
        hashes: list[str] = []
        nonce_sentinel = False
        for source in sources:
            if source is NONCE:
                nonce_sentinel = True
                continue
            if source == STRICT_DYNAMIC:
                continue
            match = _NONCE_RE.match(source)
            if match:
                nonces.add(match.group(1))
                continue
            if _HASH_RE.match(source):
                hashes.append(source)
                continue
            if source.startswith("'") and source.endswith("'"):
                continue
            hosts.append(source)

        # A raw NONCE sentinel may also have been stringified by a caller.
        if any(source in {str(NONCE), repr(NONCE)} for source in sources):
            nonce_sentinel = True

        return cls(
            directives=directives,
            effective_directive=effective,
            strict_dynamic=STRICT_DYNAMIC in sources,
            nonces=frozenset(nonces),
            hosts=tuple(dict.fromkeys(hosts)),
            hashes=tuple(hashes),
            unsafe_inline="'unsafe-inline'" in sources,
            nonce_sentinel=nonce_sentinel,
        )


class _ScriptTemplateParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.scripts: list[ScriptResource] = []
        self.nonce_usages: list[NonceUsage] = []
        self._current: dict[str, Any] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self._start(tag, attrs)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self._start(tag, attrs)
        if tag.lower() == "script":
            self._finish()

    def _start(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {name.lower(): value for name, value in attrs}
        line, _ = self.getpos()
        nonce_present = "nonce" in attr_map
        nonce = "" if nonce_present and attr_map.get("nonce") is None else attr_map.get("nonce")
        is_script = tag.lower() == "script"
        if nonce_present:
            self.nonce_usages.append(NonceUsage(value=nonce, script=None, line=line, tag=tag.lower(), applies_to_script=is_script))
        if not is_script:
            return

        src = attr_map.get("src")
        explicit_id = attr_map.get("id")
        name = explicit_id or src or f"inline@{line}"
        self._current = {
            "name": name,
            "src": src,
            "nonce": nonce,
            "line": line,
            "chars": [],
        }

    def handle_data(self, data: str) -> None:
        if self._current is not None:
            self._current["chars"].append(data)

    def handle_entityref(self, name: str) -> None:
        if self._current is not None:
            self._current["chars"].append(f"&{name};")

    def handle_charref(self, name: str) -> None:
        if self._current is not None:
            self._current["chars"].append(f"&#{name};")

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "script":
            self._finish()

    def _finish(self) -> None:
        if self._current is None:
            return
        current = self._current
        self._current = None
        inline = None if current["src"] is not None else "".join(current["chars"])
        script = ScriptResource(
            name=str(current["name"]),
            src=current["src"],
            nonce=current["nonce"],
            parser_inserted=True,
            inline=inline,
            line=current["line"],
            source="template",
        )
        self.scripts.append(script)
        if current["nonce"] is not None:
            self.nonce_usages[-1] = NonceUsage(
                value=current["nonce"],
                script=script.name,
                line=script.line,
                tag="script",
                applies_to_script=True,
            )


def scan_template(template: str | None) -> TemplateScan:
    """Extract explicit ``script`` declarations and nonce usage points."""

    if not template:
        return TemplateScan()
    parser = _ScriptTemplateParser()
    parser.feed(template)
    parser.close()
    if parser._current is not None:
        parser._finish()
    return TemplateScan(tuple(parser.scripts), tuple(parser.nonce_usages))


def _coerce_resources(value: Any) -> tuple[ScriptResource, ...]:
    if value is None:
        return ()
    if isinstance(value, ResourceGraph):
        return value.scripts
    if isinstance(value, ScriptResource):
        return (value,)
    if isinstance(value, Mapping):
        if "scripts" in value or "resources" in value:
            return _coerce_resources(value.get("scripts", value.get("resources")))
        if any(key in value for key in ("id", "name", "src", "url", "inline", "content")):
            return (ScriptResource.from_value(value),)
        resources: list[ScriptResource] = []
        for key, item in value.items():
            if isinstance(item, Mapping):
                item = dict(item)
                item.setdefault("id", key)
                resources.append(ScriptResource.from_value(item))
            elif isinstance(item, str):
                resources.append(ScriptResource(name=str(key), src=item))
            else:
                resources.append(ScriptResource(name=str(key)))
        return tuple(resources)
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes)):
        return tuple(ScriptResource.from_value(item) for item in value)
    raise TypeError(f"Unsupported resources declaration: {value!r}")


def _coerce_dependencies(value: Any) -> tuple[ScriptDependency, ...]:
    if value is None:
        return ()
    if isinstance(value, ScriptDependency):
        return (value,)
    if isinstance(value, Mapping):
        if "dependencies" in value:
            return _coerce_dependencies(value["dependencies"])
        if "parent" in value or "child" in value:
            return (ScriptDependency.from_value(value),)
        dependencies: list[ScriptDependency] = []
        for parent, children in value.items():
            if isinstance(children, Mapping):
                dependency = dict(children)
                dependency["parent"] = parent
                dependencies.append(ScriptDependency.from_value(dependency))
                continue
            for child in _as_tuple(children):
                dependencies.append(ScriptDependency(parent=str(parent), child=child))
        return tuple(dependencies)
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes)):
        dependencies = []
        for item in value:
            if isinstance(item, Mapping) and "dependencies" in item:
                dependencies.extend(_coerce_dependencies(item["dependencies"]))
            else:
                dependencies.append(ScriptDependency.from_value(item))
        return tuple(dependencies)
    raise TypeError(f"Unsupported dependency declaration: {value!r}")


def _coerce_nonce_usages(value: Any) -> tuple[NonceUsage, ...]:
    if value is None:
        return ()
    if isinstance(value, NonceUsage):
        return (value,)
    if isinstance(value, Mapping):
        usages: list[NonceUsage] = []
        for key, item in value.items():
            if isinstance(item, Mapping):
                declaration = dict(item)
                declaration.setdefault("script", key)
                usages.append(NonceUsage.from_value(declaration))
            else:
                usages.append(NonceUsage.from_value({"script": key, "value": item}))
        return tuple(usages)
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes)):
        return tuple(NonceUsage.from_value(item) for item in value)
    raise TypeError(f"Unsupported nonce usage declaration: {value!r}")


def _merge_scripts(scanned: Sequence[ScriptResource], declared: Sequence[ScriptResource]) -> tuple[ScriptResource, ...]:
    merged: list[ScriptResource] = []
    by_id: dict[str, int] = {}
    by_src: dict[str, int] = {}

    def add(item: ScriptResource) -> None:
        if item.name in by_id:
            index = by_id[item.name]
            previous = merged[index]
            combined = ScriptResource(
                name=previous.name,
                src=previous.src or item.src,
                nonce=previous.nonce if previous.nonce is not None else item.nonce,
                parser_inserted=previous.parser_inserted if previous.parser_inserted is not None else item.parser_inserted,
                inline=previous.inline if previous.inline is not None else item.inline,
                line=previous.line if previous.line is not None else item.line,
                source=previous.source if previous.source == "template" else item.source,
            )
            merged[index] = combined
            if combined.src:
                by_src.setdefault(combined.src, index)
            return
        index = len(merged)
        merged.append(item)
        by_id[item.name] = index
        if item.src:
            by_src.setdefault(item.src, index)

    for item in declared:
        add(item)
    for item in scanned:
        existing = by_id.get(item.name)
        if existing is None and item.src:
            existing = by_src.get(item.src)
        if existing is not None:
            previous = merged[existing]
            # A script element emitted by the template is necessarily parser inserted.
            combined = ScriptResource(
                name=previous.name,
                src=previous.src or item.src,
                nonce=item.nonce if item.nonce is not None else previous.nonce,
                parser_inserted=True,
                inline=previous.inline if previous.inline is not None else item.inline,
                line=item.line if item.line is not None else previous.line,
                source="template",
            )
            merged[existing] = combined
            by_id.setdefault(item.name, existing)
            if combined.src:
                by_src.setdefault(combined.src, existing)
        else:
            add(item)
    return tuple(merged)


def _resolve_endpoint(name: str, merged: Sequence[ScriptResource]) -> str:
    names = {item.name for item in merged}
    if name in names:
        return name
    for item in merged:
        if item.src == name:
            return item.name
    return name


def _nonce_state(script: ScriptResource, policy: CSPPolicy, capabilities: BrowserCapabilities) -> tuple[str, str]:
    if not script.has_nonce:
        return "none", "no nonce on this script"
    if not capabilities.nonce:
        return "unsupported", "target browser does not honor nonce sources"
    if not policy.nonces and not policy.nonce_sentinel:
        return "policy-missing", "policy has no nonce source expression"

    value = script.nonce
    if value is True:
        if policy.nonce_sentinel or policy.nonces:
            return "match", "declared nonce usage"
        return "policy-missing", "policy has no nonce source expression"
    assert isinstance(value, str)
    if value == "":
        return "mismatch", "empty nonce attribute"
    if value in policy.nonces:
        return "match", "nonce matches the policy"
    if _has_template_marker(value) and (policy.nonce_sentinel or policy.nonces):
        return "match", "template nonce placeholder is assumed to be populated with the response nonce"
    if policy.nonce_sentinel:
        return "match", "template nonce declaration uses the configured NONCE sentinel"
    return "mismatch", "nonce attribute does not match a policy nonce"


def _hash_root(script: ScriptResource, policy: CSPPolicy) -> str | None:
    if not script.is_inline or script.inline is None or not policy.hashes:
        return None
    content = script.inline.encode("utf-8")
    for source in policy.hashes:
        algorithm = source[1 : source.index("-")]
        digest = base64.b64encode(hashlib.new(algorithm, content).digest()).decode("ascii")
        if source == f"'{algorithm}-{digest}'":
            return source
    return None


def _origin(url: Any) -> tuple[str, str, int | None] | None:
    try:
        port = url.port
    except ValueError:
        return None
    return (url.scheme.lower(), (url.hostname or "").lower(), port)


def _default_port(scheme: str) -> int | None:
    return {"http": 80, "https": 443, "ws": 80, "wss": 443}.get(scheme)


def _source_matches(source: str, url: Any, base_url: Any) -> bool | None:
    if source == "'self'":
        if base_url is None:
            if not url.netloc:
                return True
            return None
        return _origin(url) == _origin(base_url)
    if source == "*":
        return url.scheme.lower() in {"http", "https", "ws", "wss"}

    source = source.strip()
    if _has_template_marker(source):
        return None
    if source.startswith(("data:", "blob:", "filesystem:")):
        return url.scheme == source.split(":", 1)[0]
    if source.endswith(":") and "/" not in source:
        return url.scheme.lower() == source[:-1].lower()

    if "://" in source:
        parsed_source = urlsplit(source)
    elif source.startswith("//"):
        parsed_source = urlsplit(f"{url.scheme or 'https'}:{source}")
    else:
        parsed_source = urlsplit(f"//{source}")

    source_scheme = parsed_source.scheme.lower()
    if source_scheme and source_scheme != url.scheme.lower():
        return False
    if not source_scheme and url.scheme.lower() not in {"http", "https", "ws", "wss"}:
        return False

    source_host = (parsed_source.hostname or "").lower()
    host = (url.hostname or "").lower()
    if not source_host:
        return None
    if source_host.startswith("*."):
        if not host.endswith(source_host[1:]) or host == source_host[2:]:
            return False
    elif source_host != "*" and host != source_host:
        return False

    try:
        source_port = parsed_source.port
        url_port = url.port
    except ValueError:
        return False
    expected_port = source_port if source_port is not None else _default_port(source_scheme or url.scheme.lower())
    actual_port = url_port if url_port is not None else _default_port(url.scheme.lower())
    if expected_port is not None and actual_port != expected_port:
        return False

    source_path = parsed_source.path
    if source_path and source_path != "/" and not url.path.startswith(source_path):
        return False
    return True


def _host_match(src: str | None, policy: CSPPolicy, base_url: str | None) -> tuple[bool | None, str]:
    if src is None:
        return False, "inline script cannot be allowed by a host allowlist"
    if _has_template_marker(src):
        return None, f"source URL {src!r} contains an unresolved template value"
    parsed_base = urlsplit(base_url) if base_url else None
    parsed_url = urlsplit(src)
    if not parsed_url.netloc and base_url:
        parsed_url = urlsplit(urljoin(base_url, src))
    if not parsed_url.scheme and not parsed_url.netloc:
        # A relative URL with no known document base is still same-origin, but
        # only an explicit 'self' declaration establishes that relationship.
        if "'self'" in policy.hosts:
            return True, "'self' matches a relative script URL"
        if "*" in policy.hosts:
            return True, "* matches a relative network script URL"
        if not policy.hosts:
            return False, "relative script URL has no matching host allowlist entry"
        return None, f"relative source URL {src!r} has no origin context"

    unknown = False
    for source in policy.hosts:
        matched = _source_matches(source, parsed_url, parsed_base)
        if matched is True:
            return True, source
        if matched is None:
            unknown = True
    if unknown:
        return None, "host allowlist matching is inconclusive"
    return False, "source does not match the script host allowlist"


def _fallback_source_label(src: str | None) -> str:
    if not src:
        return "inline"
    parsed = urlsplit(src)
    if not parsed.scheme and not parsed.netloc:
        return "'self'"
    return parsed.hostname or src


def _cycle_paths(nodes: Sequence[str], edges: Sequence[ScriptDependency]) -> tuple[tuple[str, ...], ...]:
    adjacency: dict[str, list[str]] = {node: [] for node in nodes}
    for edge in edges:
        adjacency.setdefault(edge.parent, []).append(edge.child)
        adjacency.setdefault(edge.child, [])

    cycles: set[tuple[str, ...]] = set()
    visiting: set[str] = set()
    visited: set[str] = set()
    stack: list[str] = []

    def visit(node: str) -> None:
        visiting.add(node)
        stack.append(node)
        for child in adjacency.get(node, ()):
            if child in visiting:
                index = stack.index(child)
                cycle = tuple(stack[index:] + [child])
                cycles.add(cycle)
            elif child not in visited:
                visit(child)
        stack.pop()
        visiting.remove(node)
        visited.add(node)

    for node in adjacency:
        if node not in visited:
            visit(node)
    return tuple(sorted(cycles, key=lambda item: (len(item), item)))


def _context_paths(nodes: Sequence[str], edges: Sequence[ScriptDependency], seeds: Iterable[str]) -> dict[str, tuple[str, ...]]:
    adjacency: dict[str, list[str]] = {node: [] for node in nodes}
    indegree: dict[str, int] = dict.fromkeys(nodes, 0)
    for edge in edges:
        adjacency.setdefault(edge.parent, []).append(edge.child)
        adjacency.setdefault(edge.child, [])
        indegree[edge.child] = indegree.get(edge.child, 0) + 1

    paths: dict[str, tuple[str, ...]] = {}

    def walk(start: str) -> None:
        stack = [start]
        paths.setdefault(start, (start,))
        while stack:
            node = stack.pop()
            base_path = paths[node]
            for child in reversed(adjacency.get(node, ())):
                if child in paths:
                    continue
                paths[child] = base_path + (child,)
                stack.append(child)

    seed_values = tuple(seeds)
    for seed in seed_values:
        if seed not in paths:
            walk(seed)
    # Start remaining acyclic components at their declared creators so blocked
    # paths still point from loader to dependent instead of starting mid-chain.
    remaining = [node for node in nodes if node not in seed_values]
    remaining.sort(key=lambda node: (indegree.get(node, 0), nodes.index(node)))
    for node in remaining:
        if node not in paths:
            walk(node)
    return paths


@dataclass(frozen=True)
class NodeResult:
    script: str
    status: TrustStatus
    path: tuple[str, ...]
    reason: str
    response: str
    src: str | None = None
    parser_inserted: bool | None = None

    @property
    def trusted(self) -> bool:
        return self.status == TRUSTED

    @property
    def trust(self) -> TrustStatus:
        return self.status

    @property
    def strategy(self) -> str:
        return self.response

    @property
    def recommendation(self) -> str:
        return self.response

    def as_dict(self) -> dict[str, Any]:
        return {
            "script": self.script,
            "status": self.status,
            "path": list(self.path),
            "reason": self.reason,
            "response": self.response,
            "src": self.src,
            "parser_inserted": self.parser_inserted,
        }


@dataclass(frozen=True)
class Finding:
    code: str
    severity: str
    message: str
    response: str
    script: str | None = None
    path: tuple[str, ...] = ()
    browser: str | None = None

    @property
    def strategy(self) -> str:
        return self.response

    @property
    def recommendation(self) -> str:
        return self.response

    def as_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "severity": self.severity,
            "message": self.message,
            "response": self.response,
            "script": self.script,
            "path": list(self.path),
            "browser": self.browser,
        }


@dataclass(frozen=True)
class BrowserReport:
    browser: BrowserCapabilities
    mode: str
    results: dict[str, NodeResult]
    explanation: str
    findings: tuple[Finding, ...] = ()

    @property
    def name(self) -> str:
        return self.browser.name

    @property
    def strict_dynamic(self) -> bool:
        return self.mode == "strict-dynamic"

    @property
    def allowed_scripts(self) -> tuple[str, ...]:
        return tuple(name for name, result in self.results.items() if result.status == TRUSTED)

    @property
    def blocked_scripts(self) -> tuple[str, ...]:
        return tuple(name for name, result in self.results.items() if result.status == UNTRUSTED)

    @property
    def unknown_scripts(self) -> tuple[str, ...]:
        return tuple(name for name, result in self.results.items() if result.status == UNKNOWN)

    @property
    def statuses(self) -> dict[str, str]:
        return {name: result.status for name, result in self.results.items()}

    @property
    def paths(self) -> dict[str, tuple[str, ...]]:
        return {name: result.path for name, result in self.results.items()}

    def as_dict(self) -> dict[str, Any]:
        return {
            "browser": self.browser.as_dict(),
            "mode": self.mode,
            "strict_dynamic": self.strict_dynamic,
            "explanation": self.explanation,
            "scripts": {name: result.as_dict() for name, result in self.results.items()},
            "findings": [finding.as_dict() for finding in self.findings],
        }


@dataclass(frozen=True)
class PreauditReport:
    policy: CSPPolicy
    scripts: tuple[ScriptResource, ...]
    dependencies: tuple[ScriptDependency, ...]
    nonce_usages: tuple[NonceUsage, ...]
    nonce_roots: tuple[str, ...]
    browser_reports: tuple[BrowserReport, ...]
    findings: tuple[Finding, ...]
    cycles: tuple[tuple[str, ...], ...]

    @property
    def browsers(self) -> tuple[BrowserReport, ...]:
        return self.browser_reports

    @property
    def strict(self) -> BrowserReport | None:
        return next((report for report in self.browser_reports if report.mode == "strict-dynamic"), None)

    @property
    def fallback(self) -> BrowserReport | None:
        return next((report for report in self.browser_reports if report.mode == "fallback"), None)

    @property
    def trust_paths(self) -> dict[str, tuple[str, ...]]:
        report = self.strict or (self.browser_reports[0] if self.browser_reports else None)
        return {} if report is None else {name: result.path for name, result in report.results.items()}

    @property
    def results(self) -> dict[str, NodeResult]:
        report = self.strict or (self.browser_reports[0] if self.browser_reports else None)
        return {} if report is None else report.results

    @property
    def statuses(self) -> dict[str, str]:
        return {name: result.status for name, result in self.results.items()}

    @property
    def response_policies(self) -> dict[str, str]:
        return {name: result.response for name, result in self.results.items()}

    @property
    def fallback_policy(self) -> str:
        report = self.fallback
        if report is not None:
            return report.explanation
        return (
            "If a target lacks strict-dynamic support, nonces/hashes and host sources are evaluated directly for every script. "
            "Trusted-loader inheritance is unavailable, so each dynamically created script needs an allowed host or its own nonce/hash."
        )

    @property
    def ok(self) -> bool:
        return not any(finding.severity == ERROR for finding in self.findings)

    def as_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "policy": self.policy.as_dict(),
            "scripts": [script.as_dict() for script in self.scripts],
            "dependencies": [dependency.as_dict() for dependency in self.dependencies],
            "nonce_usages": [usage.as_dict() for usage in self.nonce_usages],
            "nonce_roots": list(self.nonce_roots),
            "fallback_policy": self.fallback_policy,
            "cycles": [list(cycle) for cycle in self.cycles],
            "browsers": [report.as_dict() for report in self.browser_reports],
            "findings": [finding.as_dict() for finding in self.findings],
        }

    def to_dict(self) -> dict[str, Any]:
        return self.as_dict()

    def to_json(self, *, indent: int | None = 2) -> str:
        return json.dumps(self.as_dict(), indent=indent, sort_keys=True)

    def format_text(self) -> str:
        lines = [
            f"CSP pre-audit: {len(self.scripts)} explicit scripts, {len(self.dependencies)} declared dependencies",
            f"effective directive: {self.policy.effective_directive}; strict-dynamic: {str(self.policy.strict_dynamic).lower()}",
            f"nonce roots: {', '.join(self.nonce_roots) if self.nonce_roots else '(none)'}",
        ]
        for report in self.browser_reports:
            lines.append("")
            lines.append(f"[{report.mode}] {report.browser.name}")
            for name, result in report.results.items():
                path = " -> ".join(result.path)
                lines.append(f"  {result.status.upper():9} {name}  path={path}")
                lines.append(f"            {result.reason}")
                lines.append(f"            response: {result.response}")
        if self.findings:
            lines.append("")
            lines.append("Findings:")
            for finding in self.findings:
                location = f" script={finding.script}" if finding.script else ""
                browser = f" browser={finding.browser}" if finding.browser else ""
                path = f" path={' -> '.join(finding.path)}" if finding.path else ""
                lines.append(f"  {finding.severity.upper():7} {finding.code}{location}{browser}{path}")
                lines.append(f"          {finding.message}")
                lines.append(f"          response: {finding.response}")
        return "\n".join(lines)


def _analyze_strict(
    browser: BrowserCapabilities,
    nodes: Sequence[ScriptResource],
    edges: Sequence[ScriptDependency],
    policy: CSPPolicy,
    paths: dict[str, tuple[str, ...]],
) -> BrowserReport:
    statuses: dict[str, str] = {script.name: UNTRUSTED for script in nodes}
    nonce_reasons: dict[str, tuple[str, str, str]] = {}
    roots: list[str] = []
    for script in nodes:
        state, reason = _nonce_state(script, policy, browser)
        hash_root = _hash_root(script, policy)
        if hash_root:
            state, reason = "hash-match", f"matching inline hash {hash_root}"
        nonce_reasons[script.name] = (state, reason, _nonce_response(state))
        if state in {"match", "hash-match"}:
            statuses[script.name] = TRUSTED
            roots.append(script.name)
        elif state == "unknown":
            statuses[script.name] = UNKNOWN

    trusted_paths: dict[str, tuple[str, ...]] = {root: (root,) for root in roots}
    normalized: list[tuple[ScriptDependency, InsertionMode]] = []
    for edge in edges:
        child = next((script for script in nodes if script.name == edge.child), None)
        insertion = _effective_insertion(edge, child)
        normalized.append((edge, insertion))

    changed = True
    while changed:
        changed = False
        for edge, insertion in normalized:
            parent_status = statuses.get(edge.parent, UNTRUSTED)
            child_status = statuses.get(edge.child, UNTRUSTED)
            candidate = UNTRUSTED
            if insertion == DYNAMIC and edge.known and parent_status in {TRUSTED, UNKNOWN}:
                candidate = parent_status
            elif insertion != PARSER and (not edge.known or insertion == UNKNOWN) and parent_status in {TRUSTED, UNKNOWN}:
                candidate = UNKNOWN
            if candidate == UNTRUSTED:
                continue
            if candidate == TRUSTED and child_status != TRUSTED:
                statuses[edge.child] = TRUSTED
                parent_path = trusted_paths.get(edge.parent, paths.get(edge.parent, (edge.parent,)))
                trusted_paths[edge.child] = parent_path if edge.child in parent_path else parent_path + (edge.child,)
                changed = True
            elif candidate == UNKNOWN and child_status == UNTRUSTED:
                statuses[edge.child] = UNKNOWN
                changed = True

    predecessors: dict[str, list[tuple[str, InsertionMode]]] = {script.name: [] for script in nodes}
    for edge, insertion in normalized:
        predecessors.setdefault(edge.child, []).append((edge.parent, insertion))

    results: dict[str, NodeResult] = {}
    for script in nodes:
        status = statuses.get(script.name, UNTRUSTED)
        path = trusted_paths.get(script.name, paths.get(script.name, (script.name,)))
        state, nonce_reason, nonce_response = nonce_reasons[script.name]
        if status == TRUSTED and script.name in roots:
            reason = f"matching hash root ({nonce_reason})" if state == "hash-match" else f"matching nonce root ({nonce_reason})"
            response = nonce_response
        elif status == TRUSTED:
            parent = path[-2] if len(path) > 1 else None
            reason = f"dynamic insertion inherited from trusted creator {parent}" if parent else "trusted root"
            response = "Allowed by strict-dynamic through this path; keep the creator trusted and the declared insertion accurate."
        elif status == UNKNOWN:
            if state == "unknown":
                reason = nonce_reason
            else:
                parent = next((item for item, _ in predecessors.get(script.name, []) if statuses.get(item) in {TRUSTED, UNKNOWN}), None)
                reason = f"execution relationship from {parent} is unresolved" if parent else "trust cannot be established from declarations"
            response = "Resolve the nonce or execution relationship before relying on it; keep this script untrusted."
        else:
            parser_parents = [parent for parent, insertion in predecessors.get(script.name, []) if insertion == PARSER]
            trusted_parents = [
                parent for parent, insertion in predecessors.get(script.name, []) if statuses.get(parent) == TRUSTED and insertion == DYNAMIC
            ]
            if state == "mismatch":
                reason = nonce_reason
                response = "Make the nonce attribute match the response CSP nonce, or load this script through a trusted explicit dependency."
            elif state == "unsupported":
                reason = nonce_reason
                response = "Do not use nonce-only rooting for this target; use its supported fallback host policy or upgrade the target."
            elif parser_parents:
                reason = f"parser-inserted below {parser_parents[0]}; strict-dynamic does not transfer trust to parser insertion"
                response = "Add a matching nonce/hash to this parser-inserted script; host sources are ignored for this element under strict-dynamic."
            elif trusted_parents:
                reason = f"declared dependency from {trusted_parents[0]} is not an executable dynamic insertion"
                response = "Declare the insertion mode explicitly as dynamic, or nonce this script; do not assume inheritance."
            elif predecessors.get(script.name):
                reason = "no trusted nonce/hash root reaches this dependency path"
                response = (
                    "Nonce/hash the root of this path or keep the chain blocked; strict-dynamic does not bootstrap trust from an untrusted loader."
                )
            elif script.has_nonce:
                reason = nonce_reason
                response = nonce_response
            else:
                reason = (
                    "parser-inserted script has no nonce/hash root" if script.parser_inserted is True else "script declaration has no nonce/hash root"
                )
                response = "Add a per-response nonce or a matching hash to this explicit script declaration."
        results[script.name] = NodeResult(
            script=script.name,
            status=status,
            path=path,
            reason=reason,
            response=response,
            src=script.src,
            parser_inserted=script.parser_inserted,
        )

    explanation = (
        "strict-dynamic is active: matching nonce/hash roots are trusted, and trust follows declared dynamic insertions only. "
        "Parser insertion never inherits trust, host allowlist entries do not authorize strict-dynamic scripts, and unresolved edges remain unknown."
    )
    return BrowserReport(browser=browser, mode="strict-dynamic", results=results, explanation=explanation)


def _nonce_response(state: str) -> str:
    if state == "match":
        return "Allowed by the matching nonce; keep the nonce unique per response and do not expose it to untrusted markup."
    if state == "mismatch":
        return "Fix the nonce so it matches the generated response nonce; a stale nonce does not establish trust."
    if state == "unsupported":
        return "This target ignores nonce sources; use its host allowlist fallback or stop treating the script as trusted."
    if state == "policy-missing":
        return "Add a nonce source expression to the effective script directive if nonce rooting is intended."
    if state == "hash-match":
        return "Allowed by the matching inline hash; keep the inline content byte-for-byte identical."
    return "Add an explicit nonce usage if this script is intended to be a trust root."


def _analyze_fallback(
    browser: BrowserCapabilities,
    nodes: Sequence[ScriptResource],
    edges: Sequence[ScriptDependency],
    policy: CSPPolicy,
    paths: dict[str, tuple[str, ...]],
    base_url: str | None,
) -> BrowserReport:
    results: dict[str, NodeResult] = {}
    findings: list[Finding] = []
    for script in nodes:
        state, nonce_reason = _nonce_state(script, policy, browser)
        hash_root = _hash_root(script, policy)
        path = paths.get(script.name, (script.name,))
        if hash_root:
            status = TRUSTED
            reason = f"matching inline hash is honored without strict-dynamic ({hash_root})"
            response = "Allowed by the inline hash in the fallback policy; no strict-dynamic trust inheritance occurred."
        elif state == "match":
            status = TRUSTED
            reason = f"matching nonce is honored without strict-dynamic ({nonce_reason})"
            response = "Allowed by the nonce in the fallback policy; no strict-dynamic trust inheritance occurred."
        elif script.is_inline:
            if policy.unsafe_inline and not policy.nonces and not policy.hashes:
                status = TRUSTED
                reason = "inline script is allowed by 'unsafe-inline' in the fallback policy"
                response = "Allowed by 'unsafe-inline'; do not treat this as nonce or strict-dynamic trust."
            else:
                status = UNTRUSTED
                reason = "inline script has no usable nonce/hash in the fallback policy"
                response = (
                    "For clients without strict-dynamic, inline scripts still need a supported nonce/hash; "
                    "a host allowlist cannot authorize inline code."
                )
                findings.append(
                    Finding(
                        code="fallback-inline-blocked",
                        severity=WARNING,
                        message=f"Inline script {script.name} is not allowed by the fallback policy.",
                        response=response,
                        script=script.name,
                        path=path,
                        browser=browser.name,
                    )
                )
        else:
            matched, source = _host_match(script.src, policy, base_url)
            if matched is True:
                status = TRUSTED
                reason = f"source matches fallback host allowlist entry {source}"
                response = "Allowed by the host allowlist fallback; this allowance is independent of the trusted parent."
            elif matched is False:
                status = UNTRUSTED
                host = _fallback_source_label(script.src)
                reason = f"source {script.src!r} is not in the fallback host allowlist"
                response = (
                    f"For clients without strict-dynamic, add an explicit script-src host for {host}, serve the script with a supported nonce/hash, "
                    "or keep it blocked; trusted-loader inheritance is unavailable on this path."
                )
                findings.append(
                    Finding(
                        code="fallback-host-blocked",
                        severity=WARNING,
                        message=f"The fallback host policy blocks {script.name} on the declared dependency path.",
                        response=response,
                        script=script.name,
                        path=path,
                        browser=browser.name,
                    )
                )
            else:
                status = UNKNOWN
                reason = source
                response = "Declare a concrete source URL or explicit host allowlist entry; fallback authorization cannot be determined."
                findings.append(
                    Finding(
                        code="fallback-host-unknown",
                        severity=WARNING,
                        message=f"Fallback host authorization for {script.name} is unknown.",
                        response=response,
                        script=script.name,
                        path=path,
                        browser=browser.name,
                    )
                )
        results[script.name] = NodeResult(
            script=script.name,
            status=status,
            path=path,
            reason=reason,
            response=response,
            src=script.src,
            parser_inserted=script.parser_inserted,
        )

    explanation = (
        "strict-dynamic is unavailable or inactive for this target. Nonces/hashes and the host allowlist are evaluated directly for every script; "
        "a trusted loader does not authorize scripts it creates. Parser vs dynamic insertion does not change host-source matching here."
    )
    return BrowserReport(browser=browser, mode="fallback", results=results, explanation=explanation, findings=tuple(findings))


def _dedupe_findings(findings: Iterable[Finding]) -> tuple[Finding, ...]:
    seen: set[tuple[Any, ...]] = set()
    result: list[Finding] = []
    for finding in findings:
        key = (finding.code, finding.script, finding.path, finding.browser)
        if key in seen:
            continue
        seen.add(key)
        result.append(finding)
    return tuple(result)


def preaudit(
    policy: Any = None,
    template: str | None = None,
    *,
    resources: Any = None,
    dependencies: Any = None,
    nonce_usages: Any = None,
    browsers: Any = None,
    graph: Any = None,
    base_url: str | None = None,
) -> PreauditReport:
    """Audit explicit script trust propagation without executing a browser.

    ``policy`` accepts a CSP header string, a directive mapping, a settings
    ``{"DIRECTIVES": ...}`` mapping, or :class:`CSPPolicy`.  ``template`` is
    scanned only for explicit ``<script>`` elements and nonce attributes.
    ``resources``/``dependencies`` accept the dataclasses in this module as
    well as JSON-friendly mappings and ``parent -> children`` mappings.

    If ``browsers`` is omitted, one strict-dynamic-capable target and one
    fallback target are audited.  Unknown execution declarations are never
    upgraded to trusted by inference.
    """

    policy_obj = CSPPolicy.from_value(policy)
    if graph is not None:
        if isinstance(graph, ResourceGraph):
            graph_resources = graph.scripts
            graph_dependencies = graph.dependencies
        elif isinstance(graph, Mapping):
            graph_resources = graph.get("scripts", graph.get("resources"))
            graph_dependencies = graph.get("dependencies")
        else:
            graph_resources = graph
            graph_dependencies = None
        if resources is None:
            resources = graph_resources
        if dependencies is None:
            dependencies = graph_dependencies

    scan = scan_template(template)
    declared = _coerce_resources(resources)
    nodes = _merge_scripts(scan.scripts, declared)
    declared_usages = _coerce_nonce_usages(nonce_usages)
    if declared_usages:
        by_name = {node.name: index for index, node in enumerate(nodes)}
        by_src = {node.src: index for index, node in enumerate(nodes) if node.src}
        updated_nodes = list(nodes)
        for usage in declared_usages:
            if not usage.applies_to_script or not usage.script:
                continue
            index = by_name.get(usage.script)
            if index is None:
                index = by_src.get(usage.script)
            if index is None:
                continue
            node = updated_nodes[index]
            if node.has_nonce:
                continue
            updated_nodes[index] = ScriptResource(
                name=node.name,
                src=node.src,
                nonce=usage.value,
                parser_inserted=node.parser_inserted,
                inline=node.inline,
                line=node.line if node.line is not None else usage.line,
                source=node.source,
            )
        nodes = tuple(updated_nodes)
    edge_values = _coerce_dependencies(dependencies)
    edges = tuple(
        ScriptDependency(
            parent=_resolve_endpoint(edge.parent, nodes),
            child=_resolve_endpoint(edge.child, nodes),
            insertion=edge.insertion,
            relation=edge.relation,
        )
        for edge in edge_values
    )

    if browsers is None:
        browser_values: tuple[Any, ...] = (
            BrowserCapabilities(name="strict-dynamic", strict_dynamic=True, nonce=True),
            BrowserCapabilities(name="without-strict-dynamic", strict_dynamic=False, nonce=True),
        )
    elif isinstance(browsers, (str, Mapping, BrowserCapabilities)):
        browser_values = (browsers,)
    else:
        browser_values = tuple(browsers)
    capabilities = tuple(BrowserCapabilities.from_value(item) for item in browser_values)

    nonce_usages = list(scan.nonce_usages) + list(declared_usages)
    for script in nodes:
        if script.has_nonce and not any(usage.script == script.name and usage.applies_to_script for usage in nonce_usages):
            nonce_usages.append(NonceUsage(value=script.nonce, script=script.name, line=script.line, tag="script", applies_to_script=True))

    nonce_roots = tuple(
        script.name
        for script in nodes
        if _nonce_state(script, policy_obj, BrowserCapabilities(name="preaudit", strict_dynamic=True, nonce=True))[0] == "match"
    )
    hash_roots = tuple(script.name for script in nodes if _hash_root(script, policy_obj))
    cycles = _cycle_paths([script.name for script in nodes], edges)
    context_paths = _context_paths([script.name for script in nodes], edges, nonce_roots + hash_roots)

    browser_reports: list[BrowserReport] = []
    for browser in capabilities:
        if policy_obj.strict_dynamic and browser.strict_dynamic:
            browser_reports.append(_analyze_strict(browser, nodes, edges, policy_obj, context_paths))
        else:
            browser_reports.append(_analyze_fallback(browser, nodes, edges, policy_obj, context_paths, base_url))

    findings: list[Finding] = []
    if policy_obj.strict_dynamic and not nonce_roots and not hash_roots:
        incoming = {edge.child for edge in edges}
        root_candidates = [script.name for script in nodes if script.name not in incoming]
        root_path = (root_candidates[0],) if root_candidates else ((nodes[0].name,) if nodes else ())
        if not nonce_usages:
            message = "The policy contains strict-dynamic but the template has no explicit script nonce root."
            code = "nonce-root-missing"
        else:
            message = "Nonce usage points exist, but none matches a policy nonce usable by the target."
            code = "nonce-root-not-effective"
        findings.append(
            Finding(
                code=code,
                severity=ERROR,
                message=message,
                response=(
                    "Add a matching per-response nonce (or a matching hash) to an explicit root script. Do not assume every dynamically loaded "
                    "script becomes trusted from the presence of a nonce elsewhere in the template."
                ),
                path=root_path,
            )
        )

    for usage in nonce_usages:
        if not usage.applies_to_script:
            findings.append(
                Finding(
                    code="nonce-not-on-script",
                    severity=WARNING,
                    message=f"Nonce at template line {usage.line} is attached to <{usage.tag}>, not a script element.",
                    response="A nonce on another element does not create script trust; attach it to the intended script or remove it.",
                    script=usage.script,
                )
            )

    strict_report = next((item for item in browser_reports if item.mode == "strict-dynamic"), None)
    for cycle in cycles:
        cycle_has_root = any(name in nonce_roots for name in cycle) or bool(
            strict_report and any(strict_report.results[name].status == TRUSTED for name in cycle if name in strict_report.results)
        )
        if cycle_has_root:
            message = "A cyclic dynamic dependency is downstream of a nonce root; the cycle does not create additional roots."
            response = "Keep the explicit nonce root and remove the cycle when possible; losing the root will collapse trust for the whole cycle."
            severity = INFO
        else:
            message = "A cyclic dynamic dependency has no nonce/hash root and cannot bootstrap trust."
            response = "Do not synthesize a root for the cycle; add a real nonce/hash root or keep every member of the cycle untrusted."
            severity = WARNING
        findings.append(
            Finding(
                code="cyclic-dynamic-dependency",
                severity=severity,
                message=message,
                response=response,
                script=cycle[0],
                path=cycle,
            )
        )

    for edge in edges:
        if not edge.known:
            findings.append(
                Finding(
                    code="unknown-execution-relation",
                    severity=WARNING,
                    message=f"Execution relationship {edge.parent} -> {edge.child} is explicitly unknown.",
                    response="Resolve the creator/insertion declaration or keep this edge untrusted; no browser execution is inferred.",
                    script=edge.child,
                    path=context_paths.get(edge.child, (edge.parent, edge.child)),
                )
            )

    for report in browser_reports:
        findings.extend(report.findings)
        if report.mode == "strict-dynamic":
            for script in nodes:
                result = report.results[script.name]
                if result.status == UNTRUSTED and any(edge.child == script.name for edge in edges):
                    parser_blocked = result.reason.startswith("parser-inserted below")
                    code = "strict-dynamic-parser-blocked" if parser_blocked else "strict-dynamic-downstream-blocked"
                    findings.append(
                        Finding(
                            code=code,
                            severity=WARNING,
                            message=f"Declared dependency does not authorize {script.name} under strict-dynamic: {result.reason}",
                            response=result.response,
                            script=script.name,
                            path=result.path,
                            browser=report.browser.name,
                        )
                    )
                elif result.status == UNKNOWN and any(edge.child == script.name for edge in edges):
                    findings.append(
                        Finding(
                            code="strict-dynamic-downstream-unknown",
                            severity=WARNING,
                            message=f"Trust for {script.name} remains unknown under strict-dynamic: {result.reason}",
                            response=result.response,
                            script=script.name,
                            path=result.path,
                            browser=report.browser.name,
                        )
                    )

    # Stable, de-duplicated findings keep test and review output deterministic.
    findings = list(_dedupe_findings(findings))
    return PreauditReport(
        policy=policy_obj,
        scripts=nodes,
        dependencies=edges,
        nonce_usages=tuple(nonce_usages),
        nonce_roots=nonce_roots,
        browser_reports=tuple(browser_reports),
        findings=tuple(findings),
        cycles=cycles,
    )


def audit_csp(
    policy: Any = None,
    template: str | None = None,
    **kwargs: Any,
) -> PreauditReport:
    """Alias for :func:`preaudit` with a more explicit public name."""

    return preaudit(policy, template, **kwargs)


preaudit_csp = preaudit
audit = preaudit


class CSPPreaudit:
    """Reusable pre-audit configuration.

    This wrapper is useful when the same policy and resource graph are audited
    against several template variants.
    """

    def __init__(
        self,
        policy: Any = None,
        template: str | None = None,
        *,
        resources: Any = None,
        dependencies: Any = None,
        nonce_usages: Any = None,
        browsers: Any = None,
        graph: Any = None,
        base_url: str | None = None,
    ) -> None:
        self.policy = policy
        self.template = template
        self.resources = resources
        self.dependencies = dependencies
        self.nonce_usages = nonce_usages
        self.browsers = browsers
        self.graph = graph
        self.base_url = base_url

    def run(self) -> PreauditReport:
        return preaudit(
            self.policy,
            self.template,
            resources=self.resources,
            dependencies=self.dependencies,
            nonce_usages=self.nonce_usages,
            browsers=self.browsers,
            graph=self.graph,
            base_url=self.base_url,
        )

    def audit(self) -> PreauditReport:
        return self.run()

    def __call__(self) -> PreauditReport:
        return self.run()


def audit_from_dict(data: Mapping[str, Any]) -> PreauditReport:
    """Run a pre-audit from a JSON-compatible mapping."""

    return preaudit(
        data.get("policy"),
        data.get("template"),
        resources=data.get("resources", data.get("scripts")),
        dependencies=data.get("dependencies"),
        nonce_usages=data.get("nonce_usages"),
        browsers=data.get("browsers"),
        base_url=data.get("base_url"),
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Static CSP pre-audit for explicit script resources")
    parser.add_argument("input", nargs="?", default="-", help="JSON input file, or - for stdin")
    parser.add_argument("--json", action="store_true", help="emit JSON instead of human-readable text")
    args = parser.parse_args(argv)

    if args.input == "-":
        data = json.load(sys.stdin)
    else:
        with open(args.input, encoding="utf-8") as handle:
            data = json.load(handle)
    report = audit_from_dict(data)
    sys.stdout.write(report.to_json() if args.json else report.format_text())
    sys.stdout.write("\n")
    return 0 if report.ok else 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
