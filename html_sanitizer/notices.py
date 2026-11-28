"""Trusted notices for external links.

The notice layer deliberately runs *after* the regular sanitizer.  The
template is supplied by the application (or a plugin), never by the HTML
which is being sanitized.  This is the trust boundary which prevents
operator supplied prose from looking like a platform notice: prose is
ordinary HTML, notices are rendered from the configured template.

Links and notices are bound per node using a pair of marker attributes.
Using the URL as the key would be wrong because the same URL may occur
multiple times, and editing or reordering links would silently move the
notice to another link.
"""

from __future__ import annotations

import copy
import inspect
import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from html import escape
from typing import Any
from urllib.parse import urlsplit

import lxml.html


DEFAULT_NOTICE_TEMPLATE = '<span class="external-link-notice">External link</span>'

#: Attribute which stores the per-node binding on the link itself.
LINK_MARKER_ATTRIBUTE = "data-external-link"
#: Attribute which stores the same binding on the trusted notice.
NOTICE_MARKER_ATTRIBUTE = "data-external-link-notice"
#: Older installations used this attribute.  It is still read when
#: migrating existing content.
LEGACY_BINDING_ATTRIBUTE = "data-link-id"

#: Internal attributes used while the sanitizer walks the tree.  They are
#: always removed before the result is serialized.
PRIVATE_LINK_BINDING_ATTRIBUTE = "data-hs-external-link-binding"

_BINDING_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_KNOWN_PLACEHOLDERS = frozenset(
    {
        "href",
        "url",
        "text",
        "title",
        "host",
        "scheme",
        "id",
        "link_id",
        "index",
    }
)
_PLACEHOLDER_RE = re.compile(
    r"\{(" + "|".join(sorted(_KNOWN_PLACEHOLDERS, key=len, reverse=True)) + r")\}"
)


def _as_frozenset(value: Any, *, name: str) -> frozenset[str]:
    if value is None:
        return frozenset()
    if isinstance(value, str):
        return frozenset({value})
    if isinstance(value, Iterable):
        return frozenset(str(item) for item in value)
    raise TypeError(f"Expected an iterable for {name}, got {value!r}")


def normalize_host(host: str) -> str:
    """Return a lower-case host without port or trailing dot."""

    host = (host or "").strip().lower().rstrip(".")
    if host.startswith("[") and "]" in host:
        # IPv6 literal.  Split off a potential port after the bracket.
        return host[: host.index("]") + 1]
    if ":" in host and host.count(":") == 1:
        host = host.split(":", 1)[0]
    return host


def host_matches(host: str, patterns: Iterable[str]) -> bool:
    """Match a host against exact hosts and ``*.example.com`` patterns."""

    host = normalize_host(host)
    if not host:
        return False
    for pattern in patterns:
        normalized = normalize_host(pattern)
        if not normalized:
            continue
        if normalized.startswith("*."):
            if host.endswith(normalized[1:]):
                return True
        elif normalized.startswith("."):
            if host == normalized[1:] or host.endswith(normalized):
                return True
        elif host == normalized or host.endswith("." + normalized):
            return True
    return False


def _host_and_scheme(href: str) -> tuple[str, str]:
    try:
        parsed = urlsplit(href)
    except ValueError:
        return "", ""
    return normalize_host(parsed.hostname or parsed.netloc), parsed.scheme.lower()


@dataclass(frozen=True)
class LinkNoticeContext:
    """Information passed to notice renderers and plugins."""

    href: str
    text: str
    host: str
    scheme: str
    link_id: str
    index: int
    element: Any = field(default=None, repr=False, compare=False)
    policy: ExternalLinkNoticePolicy | None = field(
        default=None, repr=False, compare=False
    )

    def as_mapping(self) -> dict[str, str]:
        return {
            "href": self.href,
            "url": self.href,
            "text": self.text,
            "title": self.text,
            "host": self.host,
            "scheme": self.scheme,
            "id": self.link_id,
            "link_id": self.link_id,
            "index": str(self.index),
        }


@dataclass(frozen=True)
class ExternalLinkNoticePolicy:
    """Configuration for inserting trusted external-link notices.

    ``template`` is trusted HTML.  It may be a string, an lxml element or
    a callable receiving :class:`LinkNoticeContext`.  Strings support the
    placeholders ``{href}``/``{url}``, ``{text}``, ``{host}``, ``{scheme}``,
    ``{id}``/``{link_id}`` and ``{index}``; values taken from the document
    are HTML escaped.

    The policy deliberately decides externalness from the URL and an
    optional host allowlist.  It never decides that a link is "covered"
    because some text in the document resembles the template.
    """

    template: Any = DEFAULT_NOTICE_TEMPLATE
    internal_hosts: frozenset[str] = frozenset()
    external_hosts: frozenset[str] | None = None
    is_external: Callable[..., bool] | None = None
    placement: str = "after"
    link_attribute: str = LINK_MARKER_ATTRIBUTE
    notice_attribute: str = NOTICE_MARKER_ATTRIBUTE
    binding_attribute: str = LEGACY_BINDING_ATTRIBUTE
    legacy_classes: frozenset[str] = frozenset({"external-link-notice"})
    legacy_ids: frozenset[str] = frozenset()
    legacy_attributes: tuple[str, ...] = ()
    legacy_url_attributes: tuple[str, ...] = ()
    legacy_selectors: tuple[str, ...] = ()
    migrate_legacy: bool = True
    wrapper_tag: str = "span"
    plugin: Any = None
    enabled: bool = True

    def __post_init__(self):
        object.__setattr__(self, "internal_hosts", frozenset(self.internal_hosts))
        if self.external_hosts is not None:
            object.__setattr__(self, "external_hosts", frozenset(self.external_hosts))
        object.__setattr__(self, "legacy_classes", frozenset(self.legacy_classes))
        object.__setattr__(self, "legacy_ids", frozenset(self.legacy_ids))
        object.__setattr__(self, "legacy_attributes", tuple(self.legacy_attributes))
        object.__setattr__(
            self, "legacy_url_attributes", tuple(self.legacy_url_attributes)
        )
        object.__setattr__(self, "legacy_selectors", tuple(self.legacy_selectors))
        if self.placement not in {"after", "before", "append", "prepend"}:
            raise TypeError(
                'Notice placement must be one of "after", "before", "append" or'
                f' "prepend", got {self.placement!r}'
            )

    @classmethod
    def from_config(cls, value: Any) -> ExternalLinkNoticePolicy | None:  # noqa: C901
        """Coerce a friendly setting value into a policy.

        Accepted values are ``None``/``False`` (feature disabled), ``True``
        (defaults), a template string, a callable, another policy, or a
        mapping with the fields of this dataclass.  A few historical keys
        are accepted as aliases for compatibility with older configs.
        """

        if value is None or value is False:
            return None
        if value is True:
            return cls()
        if isinstance(value, cls):
            return value if value.enabled else None
        if isinstance(value, str) or callable(value):
            return cls(template=value)
        if not isinstance(value, Mapping):
            raise TypeError(
                "External link notice configuration must be a mapping, string,"
                f" callable or boolean, got {type(value)!r}"
            )

        config = dict(value)
        if config.get("enabled") is False:
            return None

        # Historical spellings.  Keep accepting them so existing cleaning
        # configs can be upgraded without a flag day.
        aliases = {
            "html": "template",
            "content": "template",
            "notice_template": "template",
            "site_hosts": "internal_hosts",
            "internal": "internal_hosts",
            "hosts": "internal_hosts",
            "allowed_hosts": "external_hosts",
            "external": "external_hosts",
            "predicate": "is_external",
            "should_notify": "is_external",
            "insert": "placement",
            "wrapper": "wrapper_tag",
            "url_attributes": "legacy_url_attributes",
            "legacy_urls": "legacy_url_attributes",
            "selector": "legacy_selectors",
        }
        for old, new in aliases.items():
            if old in config and new not in config:
                config[new] = config.pop(old)

        legacy = config.pop("legacy", None)
        if isinstance(legacy, Mapping):
            for key in (
                "legacy_classes",
                "legacy_ids",
                "legacy_attributes",
                "legacy_url_attributes",
                "legacy_selectors",
                "migrate_legacy",
            ):
                short = key.removeprefix("legacy_")
                if short in legacy and key not in config:
                    config[key] = legacy[short]
            if "enabled" in legacy and "migrate_legacy" not in config:
                config["migrate_legacy"] = legacy["enabled"]
        elif isinstance(legacy, str):
            config.setdefault("legacy_selectors", (legacy,))
        elif isinstance(legacy, Iterable):
            config.setdefault("legacy_selectors", tuple(legacy))
        elif legacy is not None:
            config.setdefault("migrate_legacy", bool(legacy))

        if "classes" in config:
            config["legacy_classes"] = config.pop("classes")
        if "selectors" in config:
            config["legacy_selectors"] = config.pop("selectors")
        if "attributes" in config and "legacy_attributes" not in config:
            config["legacy_attributes"] = config.pop("attributes")
        if "urls" in config and "legacy_url_attributes" not in config:
            config["legacy_url_attributes"] = config.pop("urls")

        allowed = {
            dataclass_field.name
            for dataclass_field in cls.__dataclass_fields__.values()
        }
        unknown = set(config) - allowed
        if unknown:
            raise TypeError(
                f"Unknown external link notice settings: {sorted(unknown)!r}"
            )

        for key in (
            "internal_hosts",
            "external_hosts",
            "legacy_classes",
            "legacy_ids",
        ):
            if key in config and config[key] is not None:
                config[key] = _as_frozenset(config[key], name=key)
        for key in ("legacy_attributes", "legacy_url_attributes", "legacy_selectors"):
            if key in config:
                value = config[key]
                if isinstance(value, str):
                    value = (value,)
                config[key] = tuple(value)

        return cls(**config)

    def is_external_href(self, href: str, element: Any = None) -> bool:
        """Return whether ``href`` points outside the configured site."""

        host, scheme = _host_and_scheme(href)
        context = LinkNoticeContext(
            href=href,
            text=element.text_content() if element is not None else "",
            host=host,
            scheme=scheme,
            link_id="",
            index=0,
            element=element,
            policy=self,
        )

        plugin_result = _call_optional(self.plugin, "should_notify", context)
        if plugin_result is not None:
            return bool(plugin_result)

        is_absolute = scheme in {"http", "https"} and bool(host)
        is_protocol_relative = not scheme and href.startswith("//") and bool(host)
        if not (is_absolute or is_protocol_relative):
            return False

        if host_matches(host, self.internal_hosts):
            return False
        return self.external_hosts is None or host_matches(host, self.external_hosts)

    def notice_id(self, notice: Any) -> str:
        """Extract the binding id from a notice element."""

        for attribute in (
            self.notice_attribute,
            self.binding_attribute,
            "data-link-notice",
        ):
            value = notice.get(attribute)
            if value:
                return value
        return ""

    def link_id(self, link: Any) -> str:
        """Extract the binding id from a link element."""

        for attribute in (self.link_attribute, self.binding_attribute):
            value = link.get(attribute)
            if value:
                return value
        return ""

    def notice_url(self, notice: Any) -> str:
        """Return a legacy URL binding, if any.

        Older notice implementations keyed notices by URL.  The value is
        only used to recognise an existing notice during diagnostics and
        migration; new output always uses per-node ids.
        """

        raw_binding = self.notice_id(notice)
        if raw_binding and not normalize_binding(raw_binding):
            return raw_binding
        for attribute in (
            *self.legacy_url_attributes,
            "data-url",
            "data-href",
            "data-target",
        ):
            value = notice.get(attribute)
            if value:
                return value
        return ""

    def is_notice(self, element: Any) -> bool:
        """Return whether an input element is an existing notice.

        The element is treated as a *candidate* only.  Its contents are
        never trusted: migration re-renders the configured template.
        """

        if not self.migrate_legacy:
            return self.notice_attribute in element.attrib
        if self.notice_attribute in element.attrib:
            return True
        for attribute in self.legacy_attributes:
            if attribute in element.attrib:
                return True
        for attribute in self.legacy_url_attributes:
            if attribute in element.attrib:
                return True
        classes = set((element.get("class") or "").split())
        if self.legacy_classes and classes.intersection(self.legacy_classes):
            return True
        if self.legacy_ids and element.get("id") in self.legacy_ids:
            return True
        return any(
            _matches_simple_selector(element, selector)
            for selector in self.legacy_selectors
        )

    def render(self, context: LinkNoticeContext) -> str | Any | None:
        """Render a trusted notice for ``context``.

        Returning ``None``/``False`` means that the policy has exempted
        this link.
        """

        plugin_result = _call_optional(self.plugin, "render", context)
        if plugin_result is not None:
            return None if plugin_result is False else plugin_result

        template = self.template
        if callable(template):
            result = _call_with_supported_arguments(template, context, context.href)
            if result is True:
                return DEFAULT_NOTICE_TEMPLATE
            return None if result is False else result
        if hasattr(template, "tag"):
            return copy.deepcopy(template)
        return _format_template(str(template), context)


@dataclass(frozen=True)
class LinkNoticeIssue:
    """A link which still needs a trusted notice."""

    href: str
    text: str
    index: int
    reason: str = "missing_notice"


@dataclass(frozen=True)
class LinkNoticeReport:
    """Result of a publish-time notice diagnostic."""

    issues: tuple[LinkNoticeIssue, ...] = ()
    checked: int = 0

    @property
    def missing(self) -> tuple[LinkNoticeIssue, ...]:
        return self.issues

    @property
    def missing_sources(self) -> tuple[str, ...]:
        return tuple(issue.href for issue in self.issues)

    @property
    def sources(self) -> tuple[str, ...]:
        return self.missing_sources

    def __bool__(self) -> bool:
        return bool(self.issues)

    def __iter__(self):
        return iter(self.issues)


def _format_template(template: str, context: LinkNoticeContext) -> str:
    mapping = {key: escape(value) for key, value in context.as_mapping().items()}
    return _PLACEHOLDER_RE.sub(lambda match: mapping[match.group(1)], template)


def _call_optional(target: Any, method: str, *args: Any) -> Any:
    if target is None:
        return None
    function = getattr(target, method, None)
    if function is None:
        return None
    return function(*args)


def _call_with_supported_arguments(
    function: Callable[..., Any], context: LinkNoticeContext, href: str
) -> Any:
    """Call a user callback with a useful subset of arguments.

    Supporting a single-argument callback makes the API pleasant to use
    (``lambda href: ...``) while still passing the richer context to
    callbacks which want it.
    """

    try:
        signature = inspect.signature(function)
    except (TypeError, ValueError):
        return function(context)
    positional = [
        parameter
        for parameter in signature.parameters.values()
        if parameter.kind
        in (parameter.POSITIONAL_ONLY, parameter.POSITIONAL_OR_KEYWORD)
    ]
    if any(
        parameter.kind == parameter.VAR_POSITIONAL
        for parameter in signature.parameters.values()
    ):
        return function(context, href)
    if len(positional) >= 2:
        return function(context, href)
    if len(positional) == 1:
        name = positional[0].name.lower()
        if name in {"href", "url", "link", "url_string"}:
            return function(href)
        return function(context)
    return function()


def _matches_simple_selector(element: Any, selector: str) -> bool:
    """Match the small selector subset accepted by legacy configs.

    Supported forms are ``tag``, ``.class``, ``#id``, ``tag.class``,
    ``tag#id`` and ``[attribute]``/``[attribute=value]``.  This avoids a
    hard dependency on cssselect just for migration.
    """

    selector = selector.strip()
    if not selector:
        return False

    attribute_match = re.fullmatch(
        r"\[([\w:-]+)(?:=([\w:-]+|\"[^\"]*\"|'[^']*'))?\]", selector
    )
    if attribute_match:
        attribute, expected = attribute_match.groups()
        if attribute not in element.attrib:
            return False
        if expected is None:
            return True
        expected = expected.strip("\"'")
        return element.get(attribute) == expected

    match = re.fullmatch(r"([A-Za-z][\w-]*)?(?:([.#])([\w-]+))?", selector)
    if not match:
        return False
    tag, kind, value = match.groups()
    if tag and (element.tag or "").lower() != tag.lower():
        return False
    if kind == "." and value not in set((element.get("class") or "").split()):
        return False
    return not (kind == "#" and element.get("id") != value)


def _remove_preserving_tail(element: Any) -> None:
    parent = element.getparent()
    if parent is None:
        return
    tail = element.tail
    if tail:
        previous = element.getprevious()
        if previous is not None:
            previous.tail = (previous.tail or "") + tail
        else:
            parent.text = (parent.text or "") + tail
    parent.remove(element)


def _adjacent_link(notice: Any) -> Any:
    previous = notice.getprevious()
    link = _last_link(previous)
    if link is not None:
        return link
    parent = notice.getparent()
    if parent is not None:
        link = _last_link(parent.getprevious())
        if link is not None:
            return link

    next_element = notice.getnext()
    link = _first_link(next_element)
    if link is not None:
        return link
    if parent is not None:
        return _first_link(parent.getnext())
    return None


def _first_link(element: Any) -> Any:
    if element is None:
        return None
    return next(element.iter("a"), None)


def _last_link(element: Any) -> Any:
    if element is None:
        return None
    links = list(element.iter("a"))
    return links[-1] if links else None


def _parse_fragment(markup: str, wrapper_tag: str) -> Any:
    fragments = lxml.html.fragments_fromstring(markup)
    if not fragments:
        wrapper = lxml.html.Element(wrapper_tag)
        wrapper.text = markup
        return wrapper
    if len(fragments) == 1 and hasattr(fragments[0], "tag"):
        return fragments[0]

    wrapper = lxml.html.Element(wrapper_tag)
    for fragment in fragments:
        if isinstance(fragment, str):
            if len(wrapper):
                wrapper[-1].tail = (wrapper[-1].tail or "") + fragment
            else:
                wrapper.text = (wrapper.text or "") + fragment
        else:
            wrapper.append(fragment)
    return wrapper


def render_notice_element(
    policy: ExternalLinkNoticePolicy, context: LinkNoticeContext
) -> Any | None:
    rendered = policy.render(context)
    if rendered is None:
        return None
    if hasattr(rendered, "tag"):
        element = copy.deepcopy(rendered)
    else:
        element = _parse_fragment(str(rendered), policy.wrapper_tag)
    element.set(policy.notice_attribute, context.link_id)
    if policy.binding_attribute and policy.binding_attribute not in element.attrib:
        element.set(policy.binding_attribute, context.link_id)
    return element


def normalize_binding(value: str | None) -> str:
    """Return a safe binding id or an empty string."""

    if not value:
        return ""
    value = value.strip()
    if _BINDING_RE.match(value):
        return value
    return ""


def next_binding(used: set[str]) -> str:
    index = 1
    while f"ext-{index}" in used:
        index += 1
    return f"ext-{index}"


__all__ = (
    "DEFAULT_NOTICE_TEMPLATE",
    "LEGACY_BINDING_ATTRIBUTE",
    "LINK_MARKER_ATTRIBUTE",
    "NOTICE_MARKER_ATTRIBUTE",
    "ExternalLinkNoticePolicy",
    "LinkNoticeContext",
    "LinkNoticeIssue",
    "LinkNoticeReport",
    "host_matches",
    "next_binding",
    "normalize_binding",
    "render_notice_element",
)
