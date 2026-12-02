"""
Parsing, serializing, and relocating RFC 8288 ``Link`` header values.

When an API moves from one entry point to another (for example from a
single-site deployment to a regional entry point), the ``Link`` headers
carried by a response need to be rewritten so that each link still
identifies the same resource through the new entry point.

Every link-value is resolved against its *own* effective context: the
``anchor`` parameter when present, and the response's base URL otherwise.
Only links whose relation matches the requested ``rels`` are rewritten;
all other link-values are preserved as-is.
"""

import posixpath
from urllib.parse import urljoin, urlsplit

__all__ = [
    "Link",
    "parse_link_header",
    "serialize_link_header",
    "relocate_link_header",
    "relocate_response_links",
]

_TOKEN_CHARS = frozenset(
    "!#$%&'*+-.^_`|~"
    "abcdefghijklmnopqrstuvwxyz"
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    "0123456789"
)

_DEFAULT_PORTS = {"http": 80, "https": 443}


class Link:
    """A single parsed link-value from a ``Link`` header.

    ``target`` is the URI-Reference between the angle brackets and
    ``params`` is an ordered list of ``(name, value)`` tuples.  Parameters
    without a value are stored with a value of ``None``.
    """

    __slots__ = ("target", "params")

    def __init__(self, target, params=()):
        self.target = target
        self.params = list(params)

    def get(self, name, default=None):
        """Return the value of the first parameter named ``name``."""
        name = name.lower()

        for param_name, value in self.params:
            if param_name.lower() == name:
                return value

        return default

    def set(self, name, value):
        """Set the parameter ``name``, replacing any existing value."""
        lowered = name.lower()

        for index, (param_name, _) in enumerate(self.params):
            if param_name.lower() == lowered:
                self.params[index] = (param_name, value)
                break
        else:
            self.params.append((name, value))

    @property
    def relations(self):
        """The relation types carried by this link's ``rel`` parameter."""
        rel = self.get("rel")

        if not rel:
            return []

        return rel.split()

    @property
    def anchor(self):
        """The ``anchor`` parameter, i.e. this link's own context IRI."""
        return self.get("anchor")

    def __eq__(self, other):
        if not isinstance(other, Link):
            return NotImplemented

        return self.target == other.target and self.params == other.params

    def __repr__(self):
        return "Link(%r, %r)" % (self.target, self.params)


def _split_outside_quotes(value, delimiter):
    parts = []
    buf = []
    in_quote = False
    escaped = False

    for char in value:
        if escaped:
            buf.append(char)
            escaped = False
        elif char == "\\" and in_quote:
            buf.append(char)
            escaped = True
        elif char == '"':
            buf.append(char)
            in_quote = not in_quote
        elif char == delimiter and not in_quote:
            parts.append("".join(buf))
            buf = []
        else:
            buf.append(char)

    parts.append("".join(buf))

    return parts


def _unquote(value):
    if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
        value = value[1:-1]
        out = []
        escaped = False

        for char in value:
            if escaped:
                out.append(char)
                escaped = False
            elif char == "\\":
                escaped = True
            else:
                out.append(char)

        return "".join(out)

    return value


def _quote(value):
    if value and all(char in _TOKEN_CHARS for char in value):
        return value

    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _parse_link_value(text):
    text = text.strip()

    if not text.startswith("<"):
        raise ValueError("link-value does not start with '<': %r" % text)

    end = text.find(">")

    if end == -1:
        raise ValueError("link-value is missing '>': %r" % text)

    target = text[1:end]
    params = []

    for segment in _split_outside_quotes(text[end + 1:], ";"):
        segment = segment.strip()

        if not segment:
            continue

        name, separator, value = segment.partition("=")

        if separator:
            params.append((name.strip(), _unquote(value.strip())))
        else:
            params.append((name.strip(), None))

    return Link(target, params)


def parse_link_header(value):
    """Parse a ``Link`` header value into a list of :class:`Link`.

    Commas and semicolons inside quoted parameter values are honored, so
    parameter values such as ``title="a, b"`` are kept intact.
    """
    links = []

    for segment in _split_outside_quotes(value, ","):
        if segment.strip():
            links.append(_parse_link_value(segment))

    return links


def serialize_link_header(links):
    """Serialize an iterable of :class:`Link` back into a header value.

    Parameter values that are not valid tokens (for example values
    containing commas) are emitted as quoted strings.
    """
    parts = []

    for link in links:
        segments = ["<%s>" % link.target]

        for name, value in link.params:
            if value is None:
                segments.append(name)
            else:
                segments.append("%s=%s" % (name, _quote(value)))

        parts.append("; ".join(segments))

    return ", ".join(parts)


def _same_origin(first, second):
    return (
        first.scheme.lower(),
        (first.hostname or "").lower(),
        first.port or _DEFAULT_PORTS.get(first.scheme.lower()),
    ) == (
        second.scheme.lower(),
        (second.hostname or "").lower(),
        second.port or _DEFAULT_PORTS.get(second.scheme.lower()),
    )


def _map_to_new_entry(url, old_base, new_base):
    """Map an absolute URL from the old entry point onto the new one.

    URLs outside the old entry point (for example resources identified
    through a cross-site ``anchor``) are returned unchanged.
    """
    if url == old_base:
        return new_base

    prefix = old_base.rstrip("/") + "/"

    if url.startswith(prefix):
        return new_base.rstrip("/") + "/" + url[len(prefix):]

    return url


def _relative_reference(context, url):
    """Express ``url`` relative to ``context`` when they share an origin."""
    context_parts = urlsplit(context)
    url_parts = urlsplit(url)

    if not _same_origin(context_parts, url_parts):
        return url

    if context_parts.path.endswith("/"):
        base_dir = context_parts.path
    else:
        base_dir = context_parts.path.rsplit("/", 1)[0] + "/"

    url_path = url_parts.path or "/"

    if url_path == context_parts.path:
        reference = context_parts.path.rsplit("/", 1)[-1]

        if context_parts.path.endswith("/"):
            reference = ""
    else:
        reference = posixpath.relpath(url_path, base_dir)

    if url_parts.query:
        reference += "?" + url_parts.query

    if url_parts.fragment:
        reference += "#" + url_parts.fragment

    return reference or "./"


def _relocate_link(link, old_base, new_base):
    anchor = link.anchor

    if anchor is not None:
        old_context = urljoin(old_base, anchor)
        new_context = _map_to_new_entry(old_context, old_base, new_base)
    else:
        old_context = old_base
        new_context = new_base

    absolute_target = urljoin(old_context, link.target)
    new_target = _map_to_new_entry(absolute_target, old_base, new_base)

    relocated = Link(
        _relative_reference(new_context, new_target), list(link.params)
    )

    if anchor is not None:
        relocated.set("anchor", _relative_reference(new_base, new_context))

    return relocated


def relocate_link_header(value, old_base, new_base, rels=None):
    """Relocate the matching link-values in a ``Link`` header value.

    Each matched link is resolved against its own effective context (its
    ``anchor`` parameter when present, ``old_base`` otherwise) and
    re-emitted so that it identifies the same resource through
    ``new_base``.  When ``rels`` is given, only link-values carrying one
    of those relations are rewritten; every other link-value is preserved
    unchanged.
    """
    rel_filter = None

    if rels is not None:
        if isinstance(rels, str):
            rels = [rels]

        rel_filter = {rel.lower() for rel in rels}

    segments = []

    for segment in _split_outside_quotes(value, ","):
        stripped = segment.strip()

        if not stripped:
            continue

        link = _parse_link_value(stripped)

        if rel_filter is not None:
            matched = {rel.lower() for rel in link.relations} & rel_filter

            if not matched:
                segments.append(stripped)
                continue

        segments.append(
            serialize_link_header([_relocate_link(link, old_base, new_base)])
        )

    return ", ".join(segments)


def relocate_response_links(response, old_base, new_base, rels=None):
    """Relocate the ``Link`` headers of a WebOb response in place.

    Every ``Link`` header (there may be several, and relations may be
    repeated across them) is rewritten with :func:`relocate_link_header`;
    non-matching link-values are preserved.  Returns the response so the
    call can be chained.
    """
    headers = response.headers
    values = headers.getall("Link")

    if not values:
        return response

    del headers["Link"]

    for value in values:
        headers.add(
            "Link", relocate_link_header(value, old_base, new_base, rels)
        )

    return response
