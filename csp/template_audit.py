"""Offline review of Django template dependencies and CSP requirements.

The audit is deliberately independent of a live request.  A caller supplies a
template manifest (or a set of local template files), the relationships that
have been approved for each tenant, and the request contexts to prove.  The
result records both the directives the templates actually require and the
contexts for which that requirement could *not* be proven from the supplied
evidence.

Template identity matters here.  A template's logical name is not enough to
approve it: two loader directories may both contain ``widgets/card.html`` and
only one of them may be approved for a tenant.  The :class:`TemplateManifest`
therefore indexes files by their resolved origin first and only falls back to a
name when that name identifies exactly one origin (or the supplied search-dir
order resolves the loader precedence).
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from html.parser import HTMLParser
from pathlib import Path
from types import MappingProxyType
from typing import Any
from urllib.parse import urlsplit

from csp.constants import NONCE, SELF, UNSAFE_INLINE
from csp.exceptions import TemplateAuditError
from csp.utils import DEFAULT_DIRECTIVES

__all__ = [
    "AllowedRelationship",
    "AuditResult",
    "ContextAudit",
    "DynamicResource",
    "RequestContext",
    "TemplateAuditError",
    "TemplateAuditReport",
    "TemplateAuditResult",
    "TemplateDependencyAudit",
    "TemplateManifest",
    "TemplateResolution",
    "TemplateSpec",
    "Unproven",
    "analyze_template_dependencies",
    "analyze_templates",
    "audit_template_dependencies",
    "audit_templates",
    "infer_resource_directives",
    "load_manifest",
    "review_template_dependencies",
    "review_templates",
]


_SPECIAL_MANIFEST_KEYS = {
    "allowed_relationships",
    "allow_relationships",
    "contexts",
    "directories",
    "relationships",
    "request_contexts",
    "search_dirs",
    "template_dirs",
    "templates",
}

_SPEC_KEYS = {
    "aliases",
    "children",
    "content",
    "csp",
    "dependencies",
    "depends_on",
    "dir",
    "directives",
    "directory",
    "dynamic_dependencies",
    "dynamic_includes",
    "extends",
    "file",
    "filename",
    "full_path",
    "id",
    "import",
    "imports",
    "include",
    "includes",
    "key",
    "logical_name",
    "metadata",
    "name",
    "nested",
    "origin",
    "owner",
    "owners",
    "path",
    "policies",
    "policy",
    "required_directives",
    "requirements",
    "requires",
    "resources",
    "source",
    "template",
    "template_name",
    "tenants",
    "tenant",
    "text",
}

_DEPENDENCY_KEYS = (
    "dependencies",
    "depends_on",
    "requires",
    "includes",
    "include",
    "extends",
    "imports",
    "import",
    "nested",
    "children",
)

_DIRECTIVE_KEYS = (
    "directives",
    "required_directives",
    "requirements",
    "policy",
    "policies",
    "resources",
    "csp",
)

_DYNAMIC_MARKERS = ("{{", "{%", "{#")
_DIRECTIVE_NAMES = frozenset(DEFAULT_DIRECTIVES)

_TEMPLATE_DEPENDENCY_RE = re.compile(
    r"{%-?\s*(extends|include|import|from|ssi)\b(.*?)-?%}",
    re.DOTALL | re.IGNORECASE,
)
_TEMPLATE_STRING_RE = re.compile(r"^\s*(['\"])(.*?)\1", re.DOTALL)
_COMMENT_RE = re.compile(r"{#.*?#}", re.DOTALL)
_COMMENT_BLOCK_RE = re.compile(r"{%\s*comment\s*%}.*?{%\s*endcomment\s*%}", re.DOTALL | re.IGNORECASE)


def _as_tuple(value: Any) -> tuple[Any, ...]:
    if value is None:
        return ()
    if isinstance(value, (str, bytes)):
        return (value,)
    if isinstance(value, Mapping):
        return tuple(value)
    if isinstance(value, Iterable):
        return tuple(value)
    return (value,)


def _dedupe(items: Iterable[Any]) -> tuple[Any, ...]:
    return tuple(dict.fromkeys(items))


def _is_dynamic(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    return any(marker in value for marker in _DYNAMIC_MARKERS)


def _looks_like_directives(value: Mapping[Any, Any]) -> bool:
    if not value:
        return False
    keys = [str(key).lower() for key in value]
    if any(key in _SPEC_KEYS for key in keys):
        return False
    return all(key in _DIRECTIVE_NAMES or key.endswith("-src") for key in keys)


def _coerce_sources(value: Any) -> tuple[str, ...]:
    if value is None or value is False:
        return ()
    if isinstance(value, str):
        return (value,)
    if value is True:
        return ()
    if isinstance(value, Mapping):
        for key in ("sources", "source", "values", "value"):
            if key in value:
                return _coerce_sources(value[key])
        raise TemplateAuditError(f"Cannot interpret directive sources from mapping: {value!r}")
    if isinstance(value, Iterable):
        sources = []
        for source in value:
            if source is None or source is False:
                continue
            if isinstance(source, (str, bytes)):
                sources.append(os.fsdecode(source))
            else:
                sources.append(str(source))
        return _dedupe(sources)
    return (str(value),)


def _coerce_directives(value: Any) -> dict[str, tuple[str, ...]]:
    """Normalize directive declarations without discarding empty-source directives."""

    if value is None or value is False:
        return {}
    if isinstance(value, str):
        return {value.strip().lower(): ()} if value.strip() else {}
    if isinstance(value, Mapping):
        directives: dict[str, tuple[str, ...]] = {}
        for directive, sources in value.items():
            name = str(directive).strip().lower()
            if not name:
                continue
            directives[name] = _coerce_sources(sources)
        return directives
    if isinstance(value, Iterable):
        directives = {}
        for item in value:
            if isinstance(item, str):
                name = item.strip().lower()
                if name:
                    directives[name] = ()
            elif isinstance(item, Mapping):
                directives.update(_coerce_directives(item))
            else:
                raise TemplateAuditError(f"Cannot interpret directive declaration: {item!r}")
        return directives
    raise TemplateAuditError(f"Cannot interpret directive declaration: {value!r}")


def _merge_directives(*values: Mapping[str, Iterable[str]]) -> dict[str, tuple[str, ...]]:
    merged: dict[str, list[str]] = {}
    for value in values:
        for directive, sources in value.items():
            bucket = merged.setdefault(str(directive).lower(), [])
            bucket.extend(str(source) for source in sources)
    return {directive: _dedupe(sources) for directive, sources in merged.items()}


def _canonical_path(value: str | os.PathLike[str]) -> str:
    return os.path.normpath(os.path.abspath(os.path.expanduser(os.fspath(value))))


def _normalize_name(value: str) -> str:
    value = value.replace("\\", "/").strip()
    while value.startswith("./"):
        value = value[2:]
    return os.path.normpath(value).replace("\\", "/")


def _freeze_directives(value: Mapping[str, Iterable[str]]) -> Mapping[str, tuple[str, ...]]:
    normalized = {str(directive).lower(): _dedupe(str(source) for source in sources) for directive, sources in value.items()}
    return MappingProxyType(dict(sorted(normalized.items())))


def _normalize_source(value: str) -> str | None:
    source = value.strip()
    if not source:
        return None
    lowered = source.lower()
    if source.startswith("#") or lowered.startswith(("javascript:void", "about:blank")):
        return None
    if lowered.startswith("javascript:"):
        return UNSAFE_INLINE
    if source.startswith("/"):
        return SELF
    if lowered.startswith(("data:", "blob:", "filesystem:")):
        return lowered.split(";", 1)[0]
    if lowered.startswith(("mailto:", "tel:")):
        return None
    if source.startswith("//"):
        parsed = urlsplit("https:" + source)
        return f"//{parsed.netloc}" if parsed.netloc else source
    parsed = urlsplit(source)
    if parsed.scheme and parsed.netloc:
        return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"
    if parsed.scheme:
        return f"{parsed.scheme.lower()}:"
    # A relative asset is covered by 'self' in the normal deployment case.
    return SELF


def _first_srcset_url(value: str) -> str:
    return value.split(",", 1)[0].strip().split()[0] if value.strip() else ""


@dataclass(frozen=True)
class DynamicResource:
    """A resource reference whose effective source cannot be known offline."""

    directive: str
    tag: str
    attribute: str
    value: str

    def as_dict(self) -> dict[str, str]:
        return {
            "directive": self.directive,
            "tag": self.tag,
            "attribute": self.attribute,
            "value": self.value,
        }


class _ResourceParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.directives: dict[str, list[str]] = {}
        self.dynamic: list[DynamicResource] = []

    def _add(self, directive: str, raw_value: str | None, tag: str, attribute: str) -> None:
        directive = directive.lower()
        bucket = self.directives.setdefault(directive, [])
        if raw_value is None:
            if tag in {"script", "style"} or attribute.startswith("on") or attribute == "style":
                bucket.append(UNSAFE_INLINE)
            return
        if raw_value is NONCE:
            bucket.append(str(NONCE))
            return
        if not isinstance(raw_value, str):
            raw_value = str(raw_value)
        if _is_dynamic(raw_value):
            self.dynamic.append(DynamicResource(directive, tag, attribute, raw_value))
            return
        source = _normalize_source(raw_value)
        if source is not None:
            bucket.append(source)

    def _add_many(self, directive: str, raw_value: str | None, tag: str, attribute: str) -> None:
        if raw_value is None:
            self._add(directive, raw_value, tag, attribute)
            return
        if _is_dynamic(raw_value):
            self._add(directive, raw_value, tag, attribute)
            return
        for part in raw_value.split(","):
            part = part.strip()
            if part:
                self._add(directive, part, tag, attribute)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        attributes = {name.lower(): value for name, value in attrs}
        for name, value in attributes.items():
            if name.startswith("on") and value is not None:
                self._add("script-src-attr", None, tag, name)
            if name == "style":
                self._add("style-src-attr", None, tag, name)

        if tag == "script":
            if "src" in attributes:
                self._add("script-src", attributes["src"], tag, "src")
            else:
                script_type = (attributes.get("type") or "").lower()
                if not script_type or "javascript" in script_type or script_type in {"module", "text/ecmascript"}:
                    self._add("script-src", NONCE if "nonce" in attributes else None, tag, "nonce")
        elif tag == "style":
            self._add("style-src", NONCE if "nonce" in attributes else None, tag, "nonce")
        elif tag == "link":
            rel = (attributes.get("rel") or "").lower()
            href = attributes.get("href")
            if "stylesheet" in rel:
                self._add("style-src", href, tag, "href")
            elif any(item in rel for item in ("icon", "preload", "modulepreload")):
                as_value = (attributes.get("as") or "").lower()
                if "style" in as_value:
                    self._add("style-src", href, tag, "href")
                elif "font" in as_value:
                    self._add("font-src", href, tag, "href")
                else:
                    self._add("img-src" if "icon" in rel else "script-src", href, tag, "href")
        elif tag in {"img", "input"}:
            if tag == "input" and (attributes.get("type") or "").lower() != "image":
                return
            self._add("img-src", attributes.get("src"), tag, "src")
            if "srcset" in attributes:
                self._add_many("img-src", attributes["srcset"], tag, "srcset")
        elif tag in {"iframe", "frame"}:
            self._add("frame-src", attributes.get("src"), tag, "src")
        elif tag == "form":
            self._add("form-action", attributes.get("action") or SELF, tag, "action")
        elif tag == "base":
            self._add("base-uri", attributes.get("href"), tag, "href")
        elif tag in {"object", "embed"}:
            self._add("object-src", attributes.get("data") or attributes.get("src"), tag, "data")
        elif tag in {"audio", "video", "source", "track"}:
            self._add("media-src", attributes.get("src"), tag, "src")
            if tag == "video" and "poster" in attributes:
                self._add("img-src", attributes["poster"], tag, "poster")
        elif tag == "use":
            self._add("img-src", attributes.get("href") or attributes.get("xlink:href"), tag, "href")

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)


def infer_resource_directives(source: str) -> dict[str, tuple[str, ...]]:
    """Infer coarse CSP directives from static resource references in a template.

    Dynamic attribute values are intentionally *not* guessed.  They are retained
    on :class:`TemplateSpec` so the audit can mark the affected request context
    unproven while still recording the directive that the tag needs.
    """

    parser = _ResourceParser()
    try:
        parser.feed(source)
        parser.close()
    except Exception as exc:  # pragma: no cover - HTMLParser is deliberately forgiving
        raise TemplateAuditError(f"Unable to inspect template resources: {exc}") from exc
    directives = _merge_directives({directive: tuple(sources) for directive, sources in parser.directives.items()})
    for item in parser.dynamic:
        directives.setdefault(item.directive, ())
    return directives


def _inferred_dynamic_resources(source: str) -> tuple[DynamicResource, ...]:
    parser = _ResourceParser()
    parser.feed(source)
    parser.close()
    return tuple(parser.dynamic)


def _strip_template_comments(source: str) -> str:
    source = _COMMENT_RE.sub("", source)
    return _COMMENT_BLOCK_RE.sub("", source)


def _extract_template_dependencies(source: str) -> tuple[tuple[str, ...], tuple[str, ...]]:
    static: list[str] = []
    dynamic: list[str] = []
    source = _strip_template_comments(source)
    for match in _TEMPLATE_DEPENDENCY_RE.finditer(source):
        tag, arguments = match.groups()
        arguments = arguments.strip()
        literal = _TEMPLATE_STRING_RE.match(arguments)
        if not literal:
            dynamic.append(f"{tag.lower()} {arguments}".strip())
            continue
        reference = literal.group(2).strip()
        if not reference or _is_dynamic(reference):
            dynamic.append(f"{tag.lower()} {arguments}".strip())
            continue
        static.append(reference)
    return _dedupe(static), _dedupe(dynamic)


@dataclass(frozen=True)
class TemplateSpec:
    """A caller-supplied description of one template file or logical node."""

    key: str
    name: str
    origin: str | None = None
    source: str | None = None
    dependencies: tuple[str, ...] = ()
    dynamic_dependencies: tuple[str, ...] = ()
    directives: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    dynamic_resources: tuple[DynamicResource, ...] = ()
    tenants: tuple[str, ...] = ()
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "directives", _freeze_directives(self.directives))
        object.__setattr__(self, "metadata", MappingProxyType(dict(self.metadata)))

    @property
    def identity(self) -> str:
        return self.origin or self.key

    @property
    def basename(self) -> str:
        return os.path.basename(self.name.replace("\\", "/"))


@dataclass(frozen=True)
class TemplateResolution:
    """Result of resolving a template reference against the manifest."""

    reference: str
    key: str | None = None
    candidates: tuple[str, ...] = ()

    @property
    def found(self) -> bool:
        return self.key is not None

    @property
    def ambiguous(self) -> bool:
        return self.key is None and len(self.candidates) > 1

    @property
    def missing(self) -> bool:
        return self.key is None and not self.candidates


@dataclass(frozen=True)
class TemplateManifest:
    """An origin-aware inventory of templates used by the offline audit."""

    templates: Mapping[str, TemplateSpec]
    search_dirs: tuple[str, ...] = ()
    request_contexts: tuple[RequestContext, ...] = ()
    warnings: tuple[str, ...] = ()
    _aliases: Mapping[str, tuple[str, ...]] = field(default_factory=dict, init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "templates", MappingProxyType(dict(self.templates)))
        aliases: dict[str, list[str]] = {}
        basename_groups: dict[str, list[str]] = {}
        for key, spec in self.templates.items():
            for alias in _template_aliases(key, spec, self.search_dirs):
                aliases.setdefault(alias, []).append(key)
            basename_groups.setdefault(spec.basename, []).append(key)
        # A basename is only a useful *ambiguous* alias when two origins share
        # it.  A unique nested name such as ``shared/base.html`` must not make a
        # dependency on ``base.html`` look approved just by filename.
        for basename, keys in basename_groups.items():
            if len(keys) > 1:
                for key in keys:
                    aliases.setdefault(basename, []).append(key)
        object.__setattr__(self, "_aliases", {name: _dedupe(keys) for name, keys in aliases.items()})

    def __getitem__(self, key: str) -> TemplateSpec:
        return self.templates[key]

    def __iter__(self) -> Iterator[str]:
        return iter(self.templates)

    def __len__(self) -> int:
        return len(self.templates)

    @property
    def aliases(self) -> Mapping[str, tuple[str, ...]]:
        return MappingProxyType(dict(self._aliases))

    def resolve(self, reference: str | os.PathLike[str]) -> TemplateResolution:
        text = os.fspath(reference).replace("\\", "/").strip()
        if not text:
            return TemplateResolution(str(reference))

        # Exact manifest keys are already an explicit identity.  A logical key
        # named ``base.html`` must not silently absorb an origin-keyed file in a
        # different directory with the same basename.
        if text in self.templates:
            return TemplateResolution(text, text)

        normalized = _normalize_name(text)
        if normalized in self.templates:
            return TemplateResolution(text, normalized)

        candidates = list(self._aliases.get(text, ()))
        if not candidates:
            candidates = list(self._aliases.get(normalized, ()))
        if len(candidates) == 1:
            return TemplateResolution(text, candidates[0])
        if not candidates and os.path.isabs(text):
            canonical = _canonical_path(text)
            candidates = list(self._aliases.get(canonical, ()))
            if len(candidates) == 1:
                return TemplateResolution(text, candidates[0])
        if not candidates:
            return TemplateResolution(text)

        # When Django's loader order is known, resolve like Django would.  The
        # *resolved origin* is then the thing the approval must name.
        for directory in self.search_dirs:
            directory = _canonical_path(directory)
            if not os.path.isabs(text):
                expected = _canonical_path(os.path.join(directory, text))
                for key in candidates:
                    spec = self.templates[key]
                    if spec.origin and spec.origin == expected:
                        return TemplateResolution(text, key)
            for key in candidates:
                spec = self.templates[key]
                if spec.origin and _is_relative_to(spec.origin, directory):
                    relative = os.path.relpath(spec.origin, directory).replace("\\", "/")
                    if relative == normalized:
                        return TemplateResolution(text, key)

        return TemplateResolution(text, None, _dedupe(candidates))

    def require(self, reference: str | os.PathLike[str]) -> TemplateSpec:
        resolution = self.resolve(reference)
        if resolution.key is not None:
            return self.templates[resolution.key]
        if resolution.ambiguous:
            raise TemplateAuditError(f"Template reference {resolution.reference!r} is ambiguous between {resolution.candidates!r}")
        raise TemplateAuditError(f"Template reference {resolution.reference!r} is not present in the manifest")


def _is_relative_to(path: str, directory: str) -> bool:
    try:
        return os.path.commonpath([path, directory]) == directory
    except ValueError:
        return False


def _template_aliases(key: str, spec: TemplateSpec, search_dirs: Sequence[str]) -> tuple[str, ...]:
    aliases: list[str] = [key, _normalize_name(key)]
    if spec.name:
        aliases.extend((spec.name, _normalize_name(spec.name)))
    if spec.origin:
        aliases.extend((spec.origin, _canonical_path(spec.origin)))
        for directory in search_dirs:
            directory = _canonical_path(directory)
            if _is_relative_to(spec.origin, directory):
                aliases.append(os.path.relpath(spec.origin, directory).replace("\\", "/"))
    return _dedupe(alias for alias in aliases if alias)


@dataclass(frozen=True)
class RequestContext:
    """A tenant/template pair whose requirements should be proven offline."""

    tenant: str
    template: str
    name: str | None = None

    @property
    def key(self) -> str:
        if self.name:
            return self.name
        tenant = self.tenant or "*"
        return f"{tenant}:{self.template}"


@dataclass(frozen=True)
class AllowedRelationship:
    """An approval edge for a tenant, or for every tenant when tenant is None."""

    tenant: str | None = None
    parent: str | None = None
    child: str | None = None
    directives: Mapping[str, tuple[str, ...]] | None = None
    allowed: bool = True
    context: str | None = None

    def __post_init__(self) -> None:
        if self.directives is not None:
            object.__setattr__(self, "directives", _freeze_directives(self.directives))


@dataclass(frozen=True)
class _ResolvedRule:
    parent: str | None
    child: str | None
    tenant: str | None
    directives: Mapping[str, tuple[str, ...]] | None
    allowed: bool
    context: str | None
    source: str


@dataclass(frozen=True)
class _RuleDecision:
    allowed: bool
    directives: Mapping[str, tuple[str, ...]] | None
    rules: tuple[_ResolvedRule, ...]


def _load_json(path: str | os.PathLike[str]) -> Any:
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def load_manifest(path: str | os.PathLike[str]) -> Any:
    """Load a JSON manifest file for callers that keep audit inputs on disk."""

    return _load_json(path)


def _manifest_parts(manifest: Any) -> tuple[Any, tuple[str, ...], Any, Any]:
    if isinstance(manifest, TemplateManifest):
        return manifest.templates, manifest.search_dirs, manifest.request_contexts, None
    if isinstance(manifest, (str, os.PathLike)):
        path = os.fspath(manifest)
        if str(path).lower().endswith(".json"):
            return _manifest_parts(load_manifest(path))
        return [path], (), None, None
    if isinstance(manifest, Mapping):
        if "templates" in manifest and isinstance(manifest["templates"], (Mapping, list, tuple, set)):
            search_dirs = _as_tuple(manifest.get("search_dirs") or manifest.get("template_dirs") or manifest.get("directories"))
            contexts = manifest.get("request_contexts") or manifest.get("contexts")
            relationships = manifest.get("allowed_relationships") or manifest.get("allow_relationships") or manifest.get("relationships")
            return manifest["templates"], tuple(str(item) for item in search_dirs), contexts, relationships
        return manifest, (), None, None
    if isinstance(manifest, Iterable):
        return list(manifest), (), None, None
    raise TemplateAuditError(f"Unsupported template manifest: {manifest!r}")


def _read_source(origin: str | None, read_sources: bool, warnings: list[str]) -> str | None:
    if not origin or not read_sources:
        return None
    if not os.path.isfile(origin):
        return None
    try:
        return Path(origin).read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        warnings.append(f"Could not read template {origin!r}: {exc}")
        return None


def _coerce_refs(value: Any) -> tuple[str, ...]:
    if value is None or value is False:
        return ()
    if isinstance(value, str):
        return (value,)
    if isinstance(value, Mapping):
        refs = []
        for key, item in value.items():
            if item is False:
                continue
            refs.append(str(key))
        return _dedupe(refs)
    if isinstance(value, Iterable):
        return _dedupe(str(item) for item in value if item is not None and item is not False)
    return (str(value),)


def _normalize_spec(
    key: str,
    value: Any,
    *,
    search_dirs: Sequence[str],
    read_sources: bool,
    infer_resources: bool,
    warnings: list[str],
) -> TemplateSpec:
    if isinstance(value, TemplateSpec):
        if value.key == key:
            return value
        return replace(value, key=key)

    raw: Mapping[str, Any] = value if isinstance(value, Mapping) else {}
    if value is None:
        raw = {}
    elif isinstance(value, (str, os.PathLike)):
        text = os.fspath(value)
        source_markers = ("<", "{", "%", "\n", "\r")
        if isinstance(value, Path) or (os.path.isfile(text) and not any(marker in text for marker in source_markers)):
            raw = {"path": text}
        else:
            raw = {"source": text}
    elif isinstance(value, Iterable) and not isinstance(value, (bytes, Mapping)):
        raw = {"dependencies": list(value)}
    elif not isinstance(value, Mapping):
        raw = {"source": str(value)}

    key_text = os.fspath(key).replace("\\", "/")
    explicit_name = raw.get("name") or raw.get("template_name") or raw.get("logical_name") or raw.get("id")
    origin_value = raw.get("origin") or raw.get("path") or raw.get("file") or raw.get("filename") or raw.get("full_path")
    directory = raw.get("directory") or raw.get("dir")

    if origin_value is not None:
        origin = _canonical_path(os.fspath(origin_value))
    elif os.path.isabs(key_text):
        origin = _canonical_path(key_text)
    elif directory is not None:
        origin = _canonical_path(os.path.join(os.fspath(directory), key_text))
    else:
        origin = None

    if explicit_name is not None:
        name = _normalize_name(os.fspath(explicit_name))
    elif os.path.isabs(key_text):
        name = os.path.basename(key_text)
    else:
        name = _normalize_name(key_text)

    source_value = raw.get("source")
    if source_value is None:
        source_value = raw.get("content") or raw.get("text") or raw.get("template")
    source = os.fsdecode(source_value) if isinstance(source_value, (str, bytes, os.PathLike)) else None
    if source is None:
        source = _read_source(origin, read_sources, warnings)

    dependencies: list[str] = []
    dynamic_dependencies: list[str] = list(_coerce_refs(raw.get("dynamic_dependencies") or raw.get("dynamic_includes")))
    for field_name in _DEPENDENCY_KEYS:
        dependencies.extend(_coerce_refs(raw.get(field_name)))

    directives = _merge_directives(*(_coerce_directives(raw.get(field_name)) for field_name in _DIRECTIVE_KEYS))
    if _looks_like_directives(raw):
        directives = _merge_directives(directives, _coerce_directives(raw))

    dynamic_resources: tuple[DynamicResource, ...] = ()
    if source:
        parsed_dependencies, parsed_dynamic = _extract_template_dependencies(source)
        dependencies.extend(parsed_dependencies)
        dynamic_dependencies.extend(parsed_dynamic)
        if infer_resources:
            directives = _merge_directives(directives, infer_resource_directives(source))
            dynamic_resources = _inferred_dynamic_resources(source)

    tenants = _coerce_refs(raw.get("tenants") or raw.get("tenant") or raw.get("owners") or raw.get("owner"))
    if "*" in tenants:
        tenants = ()
    metadata = raw.get("metadata")
    if not isinstance(metadata, Mapping):
        metadata = {}

    return TemplateSpec(
        key=key_text,
        name=name,
        origin=origin,
        source=source,
        dependencies=_dedupe(dependencies),
        dynamic_dependencies=_dedupe(dynamic_dependencies),
        directives=directives,
        dynamic_resources=dynamic_resources,
        tenants=tenants,
        metadata=metadata,
    )


def _build_manifest(
    manifest: Any,
    *,
    search_dirs: Sequence[str] | None,
    read_sources: bool,
    infer_resources: bool,
) -> tuple[TemplateManifest, Any]:
    templates_value, manifest_dirs, manifest_contexts, embedded_relationships = _manifest_parts(manifest)
    warnings: list[str] = []
    directories = tuple(_canonical_path(item) for item in (list(manifest_dirs) + list(_as_tuple(search_dirs))))
    directories = tuple(dict.fromkeys(directories))

    specs: dict[str, TemplateSpec] = {}
    items: list[tuple[str, Any]] = []
    if isinstance(templates_value, Mapping):
        items.extend((os.fspath(key), value) for key, value in templates_value.items())
    elif isinstance(templates_value, Iterable) and not isinstance(templates_value, (str, bytes)):
        for index, value in enumerate(templates_value):
            if isinstance(value, TemplateSpec):
                key = value.key
            elif isinstance(value, Mapping):
                key_value = value.get("key") or value.get("path") or value.get("origin") or value.get("name")
                key = os.fspath(key_value) if key_value is not None else f"template-{index}"
            elif isinstance(value, (str, os.PathLike)):
                key = os.fspath(value)
                if not (os.path.isabs(key) or os.path.isfile(key)):
                    warnings.append(f"Manifest entry {key!r} is not an existing local file; it is treated as a logical template.")
                value = {"path": key}
            elif isinstance(value, Sequence) and len(value) == 2:
                key = os.fspath(value[0])
                value = value[1]
            else:
                key = f"template-{index}"
                warnings.append(f"Manifest entry {value!r} has no key; using {key!r}.")
            items.append((key, value))
    else:
        raise TemplateAuditError(f"Unsupported templates collection: {templates_value!r}")

    for key, value in items:
        if key in specs:
            warnings.append(f"Duplicate manifest key {key!r}; the later entry replaces the earlier one.")
        specs[key] = _normalize_spec(
            key,
            value,
            search_dirs=directories,
            read_sources=read_sources,
            infer_resources=infer_resources,
            warnings=warnings,
        )

    contexts_value = manifest_contexts
    if isinstance(manifest, TemplateManifest):
        contexts_value = manifest.request_contexts

    result = TemplateManifest(
        templates=specs,
        search_dirs=directories,
        request_contexts=_normalize_contexts(contexts_value),
        warnings=tuple(warnings),
    )

    duplicate_origins: dict[str, list[str]] = {}
    for key, spec in specs.items():
        if spec.origin:
            duplicate_origins.setdefault(spec.origin, []).append(key)
    for origin, keys in duplicate_origins.items():
        if len(keys) > 1:
            result = replace(result, warnings=result.warnings + (f"Several manifest keys point at origin {origin!r}: {tuple(keys)!r}",))
    return result, embedded_relationships


def _normalize_contexts(value: Any) -> tuple[RequestContext, ...]:
    if value is None:
        return ()
    if isinstance(value, RequestContext):
        return (value,)
    if isinstance(value, Mapping):
        if "request_contexts" in value or "contexts" in value:
            return _normalize_contexts(value.get("request_contexts") or value.get("contexts"))
        tenant = value.get("tenant")
        template = value.get("template") or value.get("entry") or value.get("name") or value.get("path")
        if template is not None:
            return (RequestContext(str(tenant or ""), os.fspath(template), value.get("context") or value.get("id")),)
        contexts: list[RequestContext] = []
        for key, item in value.items():
            if isinstance(item, Mapping):
                contexts.extend(_normalize_contexts({**item, "tenant": item.get("tenant", key)}))
            elif isinstance(item, (str, os.PathLike)):
                contexts.append(RequestContext(str(key), os.fspath(item)))
        return tuple(contexts)
    if isinstance(value, Iterable):
        contexts = []
        for item in value:
            if isinstance(item, RequestContext):
                contexts.append(item)
            elif isinstance(item, Mapping):
                contexts.extend(_normalize_contexts(item))
            elif isinstance(item, Sequence) and not isinstance(item, (str, bytes)):
                if len(item) >= 2:
                    contexts.append(RequestContext(str(item[0]), os.fspath(item[1]), str(item[2]) if len(item) > 2 else None))
                elif len(item) == 1:
                    contexts.append(RequestContext("", os.fspath(item[0])))
            elif isinstance(item, (str, os.PathLike)):
                contexts.append(RequestContext("", os.fspath(item)))
        return tuple(contexts)
    raise TemplateAuditError(f"Unsupported request contexts: {value!r}")


def _rule_policy(value: Any) -> Mapping[str, tuple[str, ...]] | None:
    if value is None or value is True:
        return None
    if value is False:
        return MappingProxyType({})
    return _freeze_directives(_coerce_directives(value))


def _looks_like_rule_mapping(value: Mapping[Any, Any]) -> bool:
    keys = {str(key).lower() for key in value}
    return bool(keys & {"parent", "child", "from", "to", "tenant", "audience", "template", "dependency"})


def _rule_from_mapping(value: Mapping[Any, Any], warnings: list[str]) -> list[AllowedRelationship]:
    child = (
        value.get("child") or value.get("target") or value.get("to") or value.get("dependency") or value.get("callee") or value.get("child_template")
    )
    parent = value.get("parent") or value.get("source") or value.get("from") or value.get("caller") or value.get("parent_template")
    if "entry" in value:
        child = value["entry"]
        parent = None
    if "template" in value and child is None:
        child = value.get("template")
        if parent is None and "relationship" in value:
            parent = value["relationship"]
    if child is None:
        warnings.append(f"Ignoring relationship without a child/template: {dict(value)!r}")
        return []
    tenant = value.get("tenant") or value.get("audience") or value.get("for_tenant")
    if tenant == "*":
        tenant = None
    directives_value = None
    for key in ("directives", "policy", "policies", "allowed_directives", "resources"):
        if key in value:
            directives_value = value[key]
            break
    allowed = not bool(value.get("denied", False))
    if "allowed" in value:
        allowed = bool(value["allowed"])
    context = value.get("context") or value.get("request_context")
    return [
        AllowedRelationship(
            child=os.fspath(child),
            parent=os.fspath(parent) if parent is not None else None,
            tenant=str(tenant) if tenant is not None else None,
            directives=_rule_policy(directives_value) if directives_value is not None else None,
            allowed=allowed,
            context=str(context) if context is not None else None,
        )
    ]


def _normalize_relationships(
    raw: Any,
    manifest: TemplateManifest | None = None,
) -> tuple[tuple[AllowedRelationship, ...], tuple[str, ...]]:
    if raw is None:
        return (), ()
    warnings: list[str] = []
    relationships: list[AllowedRelationship] = []

    def is_template(reference: Any) -> bool:
        if reference is None:
            return False
        if manifest is not None:
            return manifest.resolve(reference).key is not None
        text = os.fspath(reference)
        return "/" in text or text.endswith((".html", ".htm", ".jinja", ".jinja2", ".txt"))

    def emit(
        *,
        parent: Any = None,
        child: Any = None,
        tenant: Any = None,
        directives: Any = None,
        allowed: bool = True,
        context: Any = None,
    ) -> None:
        if parent is None and child is None:
            warnings.append("Ignoring relationship that names neither a parent nor a child.")
            return
        relationships.append(
            AllowedRelationship(
                parent=os.fspath(parent) if parent is not None else None,
                child=os.fspath(child) if child is not None else None,
                tenant=str(tenant) if tenant is not None else None,
                directives=_rule_policy(directives) if directives is not None else None,
                allowed=allowed,
                context=str(context) if context is not None else None,
            )
        )

    def add_rule_mapping(value: Mapping[Any, Any], *, tenant: Any = None, parent: Any = None, child: Any = None) -> None:
        merged = dict(value)
        if tenant is not None:
            merged.setdefault("tenant", tenant)
        if parent is not None:
            merged.setdefault("parent", parent)
        if child is not None:
            merged.setdefault("child", child)
        for relationship in _rule_from_mapping(merged, warnings):
            relationships.append(relationship)

    def add_child_policy(parent: Any, child: Any, policy: Any, *, tenant: Any = None) -> None:
        if isinstance(policy, Mapping) and _looks_like_rule_mapping(policy):
            add_rule_mapping(policy, tenant=tenant, parent=parent, child=child)
        elif isinstance(policy, bool):
            emit(tenant=tenant, parent=parent, child=child, allowed=policy)
        elif policy is None:
            emit(tenant=tenant, parent=parent, child=child)
        elif isinstance(policy, Mapping) and _looks_like_directives(policy):
            emit(tenant=tenant, parent=parent, child=child, directives=policy)
        elif isinstance(policy, (list, tuple, set)):
            # A sequence under a child is ambiguous.  Treat a plain sequence as
            # additional children and a mapping as the only policy form.
            for extra_child in policy:
                emit(tenant=tenant, parent=parent, child=extra_child)
        elif isinstance(policy, str):
            emit(tenant=tenant, parent=parent, child=child, directives={"*": (policy,)})
        else:
            emit(tenant=tenant, parent=parent, child=child)

    def handle_tuple(value: tuple[Any, ...], policy: Any = None) -> None:
        if policy is not None:
            if len(value) == 2:
                first, second = value
                if isinstance(policy, Mapping) and not _looks_like_rule_mapping(policy) and not _looks_like_directives(policy):
                    for child, child_policy in policy.items():
                        add_child_policy(second, child, child_policy, tenant=first)
                elif isinstance(policy, (list, tuple, set)) and not isinstance(policy, Mapping):
                    for child in policy:
                        emit(tenant=first, parent=second, child=child)
                else:
                    emit(parent=first, child=second, directives=policy)
                return
            if len(value) == 3:
                emit(tenant=value[0], parent=value[1], child=value[2], directives=policy)
                return
        if len(value) == 1:
            emit(child=value[0])
        elif len(value) == 2:
            emit(parent=value[0], child=value[1])
        elif len(value) == 3:
            first, second, third = value
            if isinstance(third, Mapping) or isinstance(third, bool) or third is None:
                emit(parent=first, child=second, directives=third)
            else:
                emit(tenant=first, parent=second, child=third)
        elif len(value) == 4:
            emit(tenant=value[0], parent=value[1], child=value[2], directives=value[3])
        else:
            warnings.append(f"Ignoring unsupported relationship tuple: {value!r}")

    def handle_mapping_entry(key: Any, value: Any) -> None:
        if isinstance(key, tuple):
            handle_tuple(key, value)
            return
        key_text = os.fspath(key) if isinstance(key, (str, os.PathLike)) else str(key)
        key_is_template = is_template(key_text)
        if isinstance(value, Mapping):
            if _looks_like_rule_mapping(value):
                if key_is_template:
                    add_rule_mapping(value, parent=key_text)
                else:
                    add_rule_mapping(value, tenant=key_text)
            elif _looks_like_directives(value):
                if key_is_template:
                    emit(child=key_text, directives=value)
                else:
                    warnings.append(f"Ignoring tenant-level directive mapping for {key_text!r} without a template.")
            elif key_is_template:
                for child, policy in value.items():
                    add_child_policy(key_text, child, policy)
            else:
                for parent, children in value.items():
                    if isinstance(children, Mapping):
                        if _looks_like_rule_mapping(children):
                            add_rule_mapping(children, tenant=key_text, parent=parent)
                        elif _looks_like_directives(children):
                            emit(tenant=key_text, child=parent, directives=children)
                        else:
                            for child, policy in children.items():
                                add_child_policy(parent, child, policy, tenant=key_text)
                    elif isinstance(children, (list, tuple, set)):
                        for child in children:
                            emit(tenant=key_text, parent=parent, child=child)
                    elif children is True or children is None:
                        emit(tenant=key_text, child=parent)
                    elif children is False:
                        emit(tenant=key_text, child=parent, allowed=False)
                    else:
                        emit(tenant=key_text, parent=parent, child=children)
        elif isinstance(value, (list, tuple, set)):
            if key_is_template:
                for child in value:
                    emit(parent=key_text, child=child)
            else:
                for child in value:
                    emit(tenant=key_text, child=child)
        elif isinstance(value, (str, os.PathLike)):
            if key_is_template:
                emit(parent=key_text, child=value)
            else:
                emit(tenant=key_text, child=value)
        elif isinstance(value, bool):
            if key_is_template:
                emit(child=key_text, allowed=value)
            else:
                warnings.append(f"Ignoring tenant-level boolean relationship for {key_text!r}.")
        else:
            warnings.append(f"Ignoring unsupported relationship value for {key_text!r}: {value!r}")

    def add(items: Any) -> None:
        if items is None:
            return
        if isinstance(items, AllowedRelationship):
            relationships.append(items)
            return
        if isinstance(items, Mapping):
            for key in ("relationships", "rules", "allowed_relationships", "allow_relationships", "allowed"):
                if key in items and not _looks_like_rule_mapping(items):
                    add(items[key])
                    return
            if _looks_like_rule_mapping(items):
                add_rule_mapping(items)
                return
            for key, value in items.items():
                handle_mapping_entry(key, value)
            return
        if isinstance(items, tuple):
            handle_tuple(items)
            return
        if isinstance(items, Sequence) and not isinstance(items, (str, bytes)):
            if len(items) == 4 and all(isinstance(item, (str, os.PathLike)) for item in items[:3]) and isinstance(items[3], Mapping):
                handle_tuple(tuple(items))
                return
            if len(items) in (2, 3) and all(isinstance(item, (str, os.PathLike, bool, type(None))) for item in items):
                handle_tuple(tuple(items))
                return
            for item in items:
                add(item)
            return
        if isinstance(items, (str, os.PathLike)):
            emit(child=items)
            return
        if isinstance(items, Iterable) and not isinstance(items, (str, bytes, Mapping)):
            for item in items:
                add(item)
            return
        warnings.append(f"Ignoring unsupported relationships: {items!r}")

    add(raw)
    return tuple(relationships), tuple(warnings)


def _resolve_rules(manifest: TemplateManifest, relationships: Iterable[AllowedRelationship]) -> tuple[tuple[_ResolvedRule, ...], tuple[str, ...]]:
    rules: list[_ResolvedRule] = []
    warnings: list[str] = []
    for relationship in relationships:
        parent_key: str | None = None
        child_key: str | None = None
        if relationship.parent in (None, "", "*"):
            parent_key = None if relationship.parent in (None, "") else "*"
        else:
            resolution = manifest.resolve(relationship.parent)
            if resolution.key is None:
                warnings.append(
                    f"Relationship parent {relationship.parent!r} could not be resolved uniquely "
                    f"(candidates={resolution.candidates!r}); it is not used as evidence."
                )
                continue
            parent_key = resolution.key
        if relationship.child in (None, "", "*"):
            child_key = None if relationship.child in (None, "") else "*"
        else:
            resolution = manifest.resolve(relationship.child)
            if resolution.key is None:
                warnings.append(
                    f"Relationship child {relationship.child!r} could not be resolved uniquely "
                    f"(candidates={resolution.candidates!r}); it is not used as evidence."
                )
                continue
            child_key = resolution.key
        if parent_key is None and child_key is None:
            warnings.append("Ignoring relationship that names neither a parent nor a child.")
            continue
        if parent_key is not None and child_key is None:
            warnings.append("Ignoring relationship without a child; a missing child is not a wildcard.")
            continue
        rules.append(
            _ResolvedRule(
                parent=parent_key,
                child=child_key,
                tenant=relationship.tenant,
                directives=relationship.directives,
                allowed=relationship.allowed,
                context=relationship.context,
                source=repr(relationship),
            )
        )
    return tuple(rules), tuple(warnings)


def _source_is_allowed(required: str, allowed: str) -> bool:
    required = required.strip()
    allowed = allowed.strip()
    if required == allowed or allowed == "*":
        return True
    if not required or not allowed:
        return False
    required_url = urlsplit(required)
    allowed_url = urlsplit(allowed)
    if required_url.scheme and allowed_url.scheme:
        if required_url.scheme.lower() != allowed_url.scheme.lower():
            return False
        if not allowed_url.netloc:
            return True
        required_host = required_url.netloc.lower()
        allowed_host = allowed_url.netloc.lower()
        if allowed_host.startswith("*."):
            suffix = allowed_host[2:]
            if required_host != suffix and not required_host.endswith("." + suffix):
                return False
        elif required_host != allowed_host:
            return False
        allowed_path = allowed_url.path.rstrip("/")
        if not allowed_path:
            return True
        required_path = required_url.path.rstrip("/")
        if not required_path:
            return True
        return required_path == allowed_path or required_path.startswith(allowed_path + "/")
    if allowed.startswith("*."):
        host = required_url.netloc.lower() or required.lower()
        suffix = allowed[2:].lower()
        return host == suffix or host.endswith("." + suffix)
    if allowed.endswith("/") and required.startswith(allowed):
        return True
    if not allowed_url.scheme and not allowed.startswith("'"):
        host = required_url.netloc.lower()
        allowed_host = allowed.lower().split("/", 1)[0]
        return bool(host) and (host == allowed_host or host.endswith("." + allowed_host))
    return False


@dataclass(frozen=True)
class Unproven:
    """One reason a request context could not be approved offline."""

    context: str
    kind: str
    detail: str
    template: str | None = None
    dependency: str | None = None
    directive: str | None = None
    candidates: tuple[str, ...] = ()

    def as_dict(self) -> dict[str, Any]:
        return {
            "context": self.context,
            "kind": self.kind,
            "detail": self.detail,
            "template": self.template,
            "dependency": self.dependency,
            "directive": self.directive,
            "candidates": list(self.candidates),
        }


@dataclass(frozen=True)
class ContextAudit:
    """The audit result for one tenant/entry-template request context."""

    context_id: str
    request_context: RequestContext
    entry: str
    required_directives: Mapping[str, tuple[str, ...]]
    approved_directives: Mapping[str, tuple[str, ...]]
    unproven: tuple[Unproven, ...]
    visited: tuple[str, ...]
    dependencies: tuple[tuple[str, str], ...]

    @property
    def proven(self) -> bool:
        return not self.unproven

    @property
    def directives(self) -> Mapping[str, tuple[str, ...]]:
        return self.required_directives

    @property
    def directive_names(self) -> tuple[str, ...]:
        return tuple(self.required_directives)

    @property
    def unresolved(self) -> tuple[Unproven, ...]:
        return self.unproven

    def as_dict(self) -> dict[str, Any]:
        return {
            "context": self.request_context.key,
            "tenant": self.request_context.tenant,
            "entry": self.entry,
            "proven": self.proven,
            "required_directives": {key: list(value) for key, value in self.required_directives.items()},
            "approved_directives": {key: list(value) for key, value in self.approved_directives.items()},
            "unproven": [item.as_dict() for item in self.unproven],
            "visited": list(self.visited),
            "dependencies": [list(item) for item in self.dependencies],
        }


@dataclass(frozen=True)
class TemplateAuditReport:
    """Aggregate result of an offline template dependency review."""

    contexts: Mapping[str, ContextAudit]
    required_directives: Mapping[str, tuple[str, ...]]
    proven_directives: Mapping[str, tuple[str, ...]]
    unproven: tuple[Unproven, ...]
    templates: Mapping[str, TemplateSpec]
    warnings: tuple[str, ...] = ()

    @property
    def proven(self) -> bool:
        return not self.unproven

    @property
    def unproven_contexts(self) -> tuple[ContextAudit, ...]:
        return tuple(item for item in self.contexts.values() if not item.proven)

    @property
    def unproven_request_contexts(self) -> tuple[str, ...]:
        return self.unproven_context_keys

    @property
    def unproven_context_keys(self) -> tuple[str, ...]:
        return tuple(item.context_id for item in self.unproven_contexts)

    @property
    def required_directive_names(self) -> tuple[str, ...]:
        return tuple(self.required_directives)

    def __getitem__(self, key: str) -> Any:
        aliases = {
            "required": self.required_directives,
            "directives": self.required_directives,
            "required_directive_names": self.required_directive_names,
            "proven_required_directives": self.proven_directives,
            "unproven_contexts": self.unproven_contexts,
            "unproven_request_contexts": self.unproven_request_contexts,
            "unresolved": self.unproven,
            "unresolved_contexts": self.unproven_contexts,
            "manifest": self.templates,
        }
        if key in aliases:
            return aliases[key]
        return getattr(self, key)

    def get(self, key: str, default: Any = None) -> Any:
        try:
            return self[key]
        except (AttributeError, KeyError):
            return default

    def as_dict(self) -> dict[str, Any]:
        return {
            "proven": self.proven,
            "required_directives": {key: list(value) for key, value in self.required_directives.items()},
            "proven_directives": {key: list(value) for key, value in self.proven_directives.items()},
            "contexts": {key: item.as_dict() for key, item in self.contexts.items()},
            "unproven": [item.as_dict() for item in self.unproven],
            "unproven_contexts": list(self.unproven_context_keys),
            "warnings": list(self.warnings),
            "templates": {
                key: {
                    "name": spec.name,
                    "origin": spec.origin,
                    "dependencies": list(spec.dependencies),
                    "dynamic_dependencies": list(spec.dynamic_dependencies),
                    "directives": {name: list(sources) for name, sources in spec.directives.items()},
                }
                for key, spec in self.templates.items()
            },
        }

    def to_dict(self) -> dict[str, Any]:
        return self.as_dict()


AuditResult = TemplateAuditReport
TemplateAuditResult = TemplateAuditReport
TemplateDependencyAudit = TemplateAuditReport


class _Auditor:
    def __init__(
        self,
        manifest: TemplateManifest,
        rules: Sequence[_ResolvedRule],
    ) -> None:
        self.manifest = manifest
        self.rules = tuple(rules)

    def _rule_decision(self, context: RequestContext, parent: str | None, child: str | None) -> _RuleDecision | None:
        matches: list[_ResolvedRule] = []
        for rule in self.rules:
            if rule.context and rule.context not in {context.name, context.key, context.tenant}:
                continue
            if rule.tenant not in (None, context.tenant):
                continue
            if rule.parent not in (None, "*", parent):
                continue
            if rule.child not in ("*", child):
                continue
            matches.append(rule)
        if not matches:
            return None
        exact = [rule for rule in matches if rule.tenant == context.tenant]
        selected = exact or [rule for rule in matches if rule.tenant is None]
        if not selected:
            return None
        if any(not rule.allowed for rule in selected):
            return _RuleDecision(False, MappingProxyType({}), tuple(selected))
        policies = [rule.directives for rule in selected]
        directives: Mapping[str, tuple[str, ...]] | None
        if any(policy is None for policy in policies):
            directives = None
        else:
            merged: dict[str, list[str]] = {}
            for policy in policies:
                assert policy is not None
                for directive, sources in policy.items():
                    merged.setdefault(directive, []).extend(sources)
            directives = {directive: _dedupe(sources) for directive, sources in merged.items()}
        return _RuleDecision(True, directives, tuple(selected))

    def _other_tenant_rule(self, context: RequestContext, parent: str | None, child: str | None) -> tuple[str, ...]:
        return _dedupe(
            rule.tenant
            for rule in self.rules
            if rule.tenant not in (None, context.tenant) and rule.parent in (None, "*", parent) and rule.child in ("*", child) and rule.allowed
        )

    def audit_context(self, context: RequestContext, context_id: str) -> ContextAudit:
        required: dict[str, list[str]] = {}
        approved: dict[str, list[str]] = {}
        unproven: list[Unproven] = []
        seen_unproven: set[Unproven] = set()
        visited: list[str] = []
        dependencies: list[tuple[str, str]] = []
        stack: list[str] = []

        def mark(
            kind: str,
            detail: str,
            *,
            template: str | None = None,
            dependency: str | None = None,
            directive: str | None = None,
            candidates: Sequence[str] = (),
        ) -> None:
            item = Unproven(context_id, kind, detail, template, dependency, directive, tuple(candidates))
            if item not in seen_unproven:
                seen_unproven.add(item)
                unproven.append(item)

        def record_required(directives: Mapping[str, Iterable[str]]) -> None:
            for directive, sources in directives.items():
                required.setdefault(str(directive).lower(), []).extend(str(source) for source in sources)

        def approve(directives: Mapping[str, Iterable[str]]) -> None:
            for directive, sources in directives.items():
                approved.setdefault(str(directive).lower(), []).extend(str(source) for source in sources)

        def check_policy(spec: TemplateSpec, policy: Mapping[str, Iterable[str]] | None) -> None:
            if policy is None:
                approve(spec.directives)
                return
            normalized_policy = {str(key).lower(): tuple(str(source) for source in sources) for key, sources in policy.items()}
            for directive, sources in spec.directives.items():
                allowed_sources = normalized_policy.get(directive)
                if allowed_sources is None:
                    mark(
                        "directive_not_allowed",
                        f"Directive {directive!r} is not covered by the tenant relationship for this template.",
                        template=spec.key,
                        directive=directive,
                    )
                    continue
                if not sources:
                    approved.setdefault(directive, [])
                    continue
                for source in sources:
                    if any(_source_is_allowed(source, allowed) for allowed in allowed_sources):
                        approved.setdefault(directive, []).append(source)
                    else:
                        mark(
                            "source_not_allowed",
                            f"Source {source!r} is not in the approved policy for directive {directive!r}.",
                            template=spec.key,
                            directive=directive,
                        )

        def visit(key: str, incoming: _RuleDecision | None) -> None:
            spec = self.manifest.templates[key]
            record_required(spec.directives)
            if spec.tenants and context.tenant not in spec.tenants:
                mark(
                    "tenant_not_permitted",
                    f"Template {spec.name!r} is restricted to tenants {spec.tenants!r}.",
                    template=key,
                )
            for resource in spec.dynamic_resources:
                mark(
                    "dynamic_resource",
                    f"The {resource.tag} {resource.attribute} value cannot be resolved offline: {resource.value!r}.",
                    template=key,
                    directive=resource.directive,
                )
            check_policy(spec, incoming.directives if incoming is not None else None)

            if key in stack:
                mark("cycle", f"Template dependency cycle detected at {key!r}.", template=key)
                return
            if key in visited:
                return
            visited.append(key)
            stack.append(key)
            for dependency in spec.dynamic_dependencies:
                mark(
                    "dynamic_dependency",
                    f"Template dependency cannot be resolved offline: {dependency!r}.",
                    template=key,
                    dependency=dependency,
                )
            for dependency in spec.dependencies:
                resolution = self.manifest.resolve(dependency)
                if resolution.key is None:
                    if resolution.ambiguous:
                        mark(
                            "ambiguous_template",
                            f"Template reference {dependency!r} matches several origins; an approval cannot select one by name.",
                            template=key,
                            dependency=dependency,
                            candidates=resolution.candidates,
                        )
                    else:
                        mark(
                            "missing_template",
                            f"Template reference {dependency!r} is not present in the manifest.",
                            template=key,
                            dependency=dependency,
                        )
                    continue
                child = resolution.key
                dependencies.append((key, child))
                decision = self._rule_decision(context, key, child)
                if decision is None:
                    other_tenants = self._other_tenant_rule(context, key, child)
                    if other_tenants:
                        mark(
                            "tenant_not_permitted",
                            f"Dependency {child!r} is approved only for tenants {other_tenants!r}, not {context.tenant!r}.",
                            template=key,
                            dependency=child,
                            candidates=other_tenants,
                        )
                    else:
                        mark(
                            "missing_approval",
                            f"No allowed relationship proves {key!r} may include {child!r} for this tenant.",
                            template=key,
                            dependency=child,
                        )
                    continue
                if not decision.allowed:
                    mark(
                        "denied_relationship",
                        f"The relationship for {key!r} -> {child!r} is explicitly denied.",
                        template=key,
                        dependency=child,
                    )
                    continue
                visit(child, decision)
            stack.pop()

        resolution = self.manifest.resolve(context.template)
        if resolution.key is None:
            if resolution.ambiguous:
                mark(
                    "ambiguous_template",
                    f"Request entry {context.template!r} matches several origins; a tenant approval cannot rely on the name.",
                    dependency=context.template,
                    candidates=resolution.candidates,
                )
            else:
                mark(
                    "missing_template",
                    f"Request entry {context.template!r} is not present in the manifest.",
                    dependency=context.template,
                )
            entry = context.template
        else:
            entry = resolution.key
            entry_decision = self._rule_decision(context, None, entry)
            if entry_decision is not None and not entry_decision.allowed:
                mark(
                    "denied_relationship",
                    f"The entry template {entry!r} is explicitly denied for this tenant.",
                    template=entry,
                )
            else:
                visit(entry, entry_decision)

        return ContextAudit(
            context_id=context_id,
            request_context=context,
            entry=entry,
            required_directives=_freeze_directives(required),
            approved_directives=_freeze_directives(approved),
            unproven=tuple(unproven),
            visited=tuple(visited),
            dependencies=tuple(dependencies),
        )


def _derive_contexts(manifest: TemplateManifest, rules: Sequence[_ResolvedRule]) -> tuple[RequestContext, ...]:
    if manifest.request_contexts:
        return manifest.request_contexts
    if rules:
        contexts = [
            RequestContext(rule.tenant or "", rule.child, None) for rule in rules if rule.parent is None and rule.child is not None and rule.allowed
        ]
        if contexts:
            return tuple(contexts)
        tenants = _dedupe(rule.tenant or "" for rule in rules)
        nested = {rule.child for rule in rules if rule.parent not in (None, "*") and rule.child not in (None, "*")}
        roots = [key for key in manifest.templates if key not in nested]
        if not roots:
            roots = list(manifest.templates)
        return tuple(RequestContext(tenant, key) for tenant in tenants for key in roots)
    return tuple(RequestContext("", key) for key in manifest.templates)


def audit_template_dependencies(
    manifest: Any = None,
    allowed_relationships: Any = None,
    *,
    template_manifest: Any = None,
    allow_relationships: Any = None,
    request_contexts: Any = None,
    search_dirs: Sequence[str] | None = None,
    infer_resources: bool = True,
    read_sources: bool = True,
) -> TemplateAuditReport:
    """Review template dependencies without rendering a template or making a request.

    Args:
        manifest: A mapping/list of templates, a :class:`TemplateManifest`, or a
            path to a JSON file.  A template value may be a source string, a
            dependency list, or a mapping with ``path``/``source``/``extends``/
            ``includes``/``directives`` keys.
        allowed_relationships: Tenant/parent/child approval edges.  Accepted
            forms include :class:`AllowedRelationship` instances, dictionaries,
            ``(parent, child)`` pairs, and ``(tenant, parent, child)`` triples.
        request_contexts: Tenant/template pairs to prove.  When omitted, entry
            relationships are used; absent those, every manifest template is
            reviewed for each tenant known to the relationships.
        search_dirs: Template loader directories in precedence order.  Used only
            to resolve a name to the same origin Django's loader would select.
        infer_resources: Infer directives from HTML tags and attributes.
        read_sources: Read local files named by manifest origins when no source
            was supplied inline.

    Returns:
        A :class:`TemplateAuditReport`.  The report separates required
        directives from the request contexts that could not be proven and keeps
        every relationship check tied to a resolved template origin.
    """

    if manifest is not None and template_manifest is not None and manifest is not template_manifest:
        raise TemplateAuditError("Pass either manifest or template_manifest, not both.")
    if manifest is None:
        manifest = template_manifest
    if manifest is None:
        raise TemplateAuditError("A template manifest is required.")
    if allowed_relationships is None and allow_relationships is not None:
        allowed_relationships = allow_relationships

    manifest_object, embedded_relationships = _build_manifest(
        manifest,
        search_dirs=search_dirs,
        read_sources=read_sources,
        infer_resources=infer_resources,
    )
    if allowed_relationships is None:
        allowed_relationships = embedded_relationships
    relationships, relationship_warnings = _normalize_relationships(allowed_relationships, manifest_object)
    rules, rule_warnings = _resolve_rules(manifest_object, relationships)
    contexts = _normalize_contexts(request_contexts) if request_contexts is not None else _derive_contexts(manifest_object, rules)
    if not contexts:
        contexts = _derive_contexts(manifest_object, rules)

    auditor = _Auditor(manifest_object, rules)
    indexed_contexts: dict[str, ContextAudit] = {}
    for context in contexts:
        context_id = context.key
        base_id = context_id
        suffix = 2
        while context_id in indexed_contexts:
            context_id = f"{base_id}#{suffix}"
            suffix += 1
        indexed_contexts[context_id] = auditor.audit_context(context, context_id)

    required = _merge_directives(*(item.required_directives for item in indexed_contexts.values()))
    proven = _merge_directives(*(item.required_directives for item in indexed_contexts.values() if item.proven))
    unproven = tuple(item for audit in indexed_contexts.values() for item in audit.unproven)
    warnings = manifest_object.warnings + relationship_warnings + rule_warnings

    return TemplateAuditReport(
        contexts=MappingProxyType(indexed_contexts),
        required_directives=_freeze_directives(required),
        proven_directives=_freeze_directives(proven),
        unproven=unproven,
        templates=manifest_object.templates,
        warnings=warnings,
    )


def review_template_dependencies(
    template_manifest: Any,
    allowed_relationships: Any = None,
    **kwargs: Any,
) -> TemplateAuditReport:
    return audit_template_dependencies(template_manifest, allowed_relationships, **kwargs)


def analyze_template_dependencies(
    template_manifest: Any,
    allowed_relationships: Any = None,
    **kwargs: Any,
) -> TemplateAuditReport:
    return audit_template_dependencies(template_manifest, allowed_relationships, **kwargs)


def audit_templates(
    template_manifest: Any,
    allowed_relationships: Any = None,
    **kwargs: Any,
) -> TemplateAuditReport:
    return audit_template_dependencies(template_manifest, allowed_relationships, **kwargs)


def review_templates(
    template_manifest: Any,
    allowed_relationships: Any = None,
    **kwargs: Any,
) -> TemplateAuditReport:
    return audit_template_dependencies(template_manifest, allowed_relationships, **kwargs)


def analyze_templates(
    template_manifest: Any,
    allowed_relationships: Any = None,
    **kwargs: Any,
) -> TemplateAuditReport:
    return audit_template_dependencies(template_manifest, allowed_relationships, **kwargs)
