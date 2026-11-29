"""Controlled, in-memory XInclude expansion.

The entry point in this module never opens a URI. Every inclusion must be
available in a caller-provided :class:`InMemoryMaterialTable`.
"""

from __future__ import absolute_import

import copy
import posixpath
from urllib.parse import urlparse

from xml.etree.ElementTree import iselement

from .common import DefusedXmlException, ExternalReferenceForbidden
from .ElementTree import fromstring as _defused_fromstring

XINCLUDE_NAMESPACE = "http://www.w3.org/2001/XInclude"
INCLUDE_TAG = "{%s}include" % XINCLUDE_NAMESPACE
FALLBACK_TAG = "{%s}fallback" % XINCLUDE_NAMESPACE
XML_BASE_ATTRIBUTE = "{http://www.w3.org/XML/1998/namespace}base"
MATERIAL_IDENTITY_ATTRIBUTE = "{https://github.com/tiran/defusedxml/xinclude}material"

XML_PARSE = "xml"
TEXT_PARSE = "text"
SUPPORTED_PARSE_MODES = (XML_PARSE, TEXT_PARSE)

_FORBIDDEN_SCHEMES = frozenset(("file", "ftp", "ftps", "http", "https"))


class XIncludeError(DefusedXmlException):
    """Base class for controlled XInclude errors."""


class MaterialNotFound(XIncludeError):
    """No registered material matches the URI, base URI and parse mode."""

    def __init__(self, uri, base_uri, parse_mode):
        self.uri = uri
        self.base_uri = base_uri
        self.parse_mode = parse_mode

    def __str__(self):
        return "MaterialNotFound(uri={!r}, base_uri={!r}, parse_mode={!r})".format(
            self.uri, self.base_uri, self.parse_mode
        )


class XIncludeCycle(XIncludeError):
    """A material includes itself through an active inclusion chain."""

    def __init__(self, material_id, chain):
        self.material_id = material_id
        self.chain = tuple(chain)

    def __str__(self):
        return "XIncludeCycle(material_id={!r}, chain={!r})".format(self.material_id, self.chain)


class XIncludeBudgetExceeded(XIncludeError):
    """The caller-supplied inclusion budget has been exhausted."""


class MalformedXInclude(XIncludeError):
    """An XInclude element or its fallback content is invalid."""


class UnsupportedXIncludeFeature(MalformedXInclude):
    """An XInclude feature is not supported by the controlled expander."""


# Fallback is intentionally limited to this explicit failure category.
FALLBACK_FAILURES = (MaterialNotFound,)


class XIncludeBudget(object):
    """Shared application budget for recursive inclusions."""

    def __init__(self, max_expansions):
        if not isinstance(max_expansions, int) or isinstance(max_expansions, bool):
            raise TypeError("max_expansions must be an integer")
        if max_expansions < 0:
            raise ValueError("max_expansions must not be negative")
        self.max_expansions = max_expansions
        self.remaining = max_expansions

    def consume(self):
        if self.remaining <= 0:
            raise XIncludeBudgetExceeded(
                "XInclude expansion budget of {} exhausted".format(self.max_expansions)
            )
        self.remaining -= 1


class InMemoryMaterial(object):
    """An inclusion resource registered entirely in memory."""

    def __init__(self, uri, content, parse_mode=XML_PARSE, base_uri=None, material_id=None):
        if not isinstance(uri, str) or not uri:
            raise ValueError("uri must be a non-empty string")
        if base_uri is not None and not isinstance(base_uri, str):
            raise ValueError("base_uri must be a string or None")
        if parse_mode not in SUPPORTED_PARSE_MODES:
            raise ValueError("unsupported parse mode {!r}".format(parse_mode))
        if parse_mode == TEXT_PARSE and not isinstance(content, str):
            raise TypeError("text material content must be a string")
        if parse_mode == XML_PARSE and not isinstance(content, (str, bytes)):
            raise TypeError("XML material content must be bytes or text")

        _reject_external_scheme(uri, "uri")
        if base_uri is not None:
            _reject_external_scheme(base_uri, "base_uri")

        self.uri = uri
        self.base_uri = base_uri or ""
        self.content = content
        self.parse_mode = parse_mode
        self.material_id = material_id or "{}|{}|{}".format(self.base_uri, uri, parse_mode)

    @property
    def key(self):
        return (self.base_uri, self.uri, self.parse_mode)

    @property
    def canonical_uri(self):
        return _resolve_uri(self.base_uri, self.uri)


class InMemoryMaterialTable(object):
    """Lookup table bound by URI, base URI and parse mode."""

    def __init__(self):
        self._materials = {}
        self._canonical_materials = {}

    def register(self, uri, content, parse_mode=XML_PARSE, base_uri=None, material_id=None):
        material = InMemoryMaterial(
            uri,
            content,
            parse_mode=parse_mode,
            base_uri=base_uri,
            material_id=material_id,
        )
        if material.key in self._materials:
            raise ValueError("duplicate material registration {!r}".format(material.key))
        canonical_key = (material.canonical_uri, material.parse_mode)
        if canonical_key in self._canonical_materials:
            raise ValueError(
                "duplicate canonical material registration {!r}".format(canonical_key)
            )
        self._materials[material.key] = material
        self._canonical_materials[canonical_key] = material
        return material

    def lookup(self, base_uri, uri, parse_mode):
        key = (base_uri or "", uri, parse_mode)
        if key in self._materials:
            return self._materials[key]
        canonical_uri = _resolve_uri(base_uri or "", uri)
        canonical_key = (canonical_uri, parse_mode)
        if canonical_key in self._canonical_materials:
            return self._canonical_materials[canonical_key]
        raise MaterialNotFound(uri, base_uri, parse_mode)

    def __len__(self):
        return len(self._materials)


def _reject_external_scheme(value, description):
    scheme = urlparse(value).scheme.lower()
    if scheme in _FORBIDDEN_SCHEMES:
        raise ExternalReferenceForbidden(None, description, value, None)


def _resolve_base(current_base, element):
    xml_base = element.get(XML_BASE_ATTRIBUTE)
    if xml_base is None:
        return current_base or ""
    _reject_external_scheme(xml_base, "xml:base")
    return _resolve_uri(current_base or "", xml_base)


def _resolve_uri(base_uri, uri):
    parsed_uri = urlparse(uri)
    if parsed_uri.scheme:
        return uri
    if not base_uri:
        return uri
    parsed_base = urlparse(base_uri)
    if not parsed_base.scheme:
        return posixpath.normpath(posixpath.join(posixpath.dirname(base_uri), uri))
    base_path = parsed_base.path or "/"
    if uri.startswith("/"):
        resolved_path = uri
    else:
        resolved_path = posixpath.normpath(posixpath.join(posixpath.dirname(base_path), uri))
    return "{}://{}{}".format(parsed_base.scheme, parsed_base.netloc, resolved_path)


def _include_directive(include):
    href = include.get("href")
    if href is None or not href:
        raise MalformedXInclude("xi:include requires a non-empty href")
    _reject_external_scheme(href, "href")
    parse_mode = include.get("parse", XML_PARSE)
    if parse_mode not in SUPPORTED_PARSE_MODES:
        raise UnsupportedXIncludeFeature(
            "unsupported xi:include parse mode {!r}".format(parse_mode)
        )
    if include.get("xpointer") is not None:
        raise UnsupportedXIncludeFeature("xpointer is not supported")
    return href, parse_mode


def _fallback_element(include):
    fallback = None
    if include.text and include.text.strip():
        raise MalformedXInclude("xi:include cannot contain text")
    for child in include:
        if child.tag == FALLBACK_TAG:
            if fallback is not None:
                raise MalformedXInclude("xi:include has multiple fallback elements")
            fallback = child
        else:
            raise MalformedXInclude("xi:include contains a non-fallback child")
    if fallback is not None and fallback.tail and fallback.tail.strip():
        raise MalformedXInclude("xi:include cannot contain text after fallback")
    return fallback


def _fallback_replacements(fallback, current_base, active, budget, table):
    cloned_fallback = copy.deepcopy(fallback)
    _expand(cloned_fallback, current_base, active, budget, table)
    replacements = []
    if cloned_fallback.text:
        replacements.append(cloned_fallback.text)
    for child in list(cloned_fallback):
        replacements.append(child)
        if child.tail:
            replacements.append(child.tail)
    return replacements


def _resolve_include(include, current_base, active, budget, table):
    budget.consume()
    fallback = _fallback_element(include)
    href, parse_mode = _include_directive(include)
    include_base = _resolve_base(current_base, include)

    try:
        material = table.lookup(include_base, href, parse_mode)
    except FALLBACK_FAILURES:
        if fallback is None:
            raise
        return _fallback_replacements(fallback, include_base, active, budget, table)

    if material.material_id in active:
        raise XIncludeCycle(material.material_id, active + (material.material_id,))

    if parse_mode == TEXT_PARSE:
        return [material.content]

    included_root = _defused_fromstring(
        material.content,
        forbid_dtd=True,
        forbid_entities=True,
        forbid_external=True,
    )
    included_root.set(MATERIAL_IDENTITY_ATTRIBUTE, material.material_id)
    _annotate_material(included_root, material.material_id)
    included_base = _resolve_uri(material.base_uri, material.uri)
    next_active = active + (material.material_id,)
    _expand(included_root, included_base, next_active, budget, table)
    return [included_root]


def _annotate_material(element, material_id):
    element.set(MATERIAL_IDENTITY_ATTRIBUTE, material_id)
    for child in element:
        if isinstance(child.tag, str):
            _annotate_material(child, material_id)


def _replace_include(parent, index, include, replacements):
    include_tail = include.tail
    parent.remove(include)
    insert_index = index

    for replacement in replacements:
        if isinstance(replacement, str):
            if insert_index == 0:
                parent.text = (parent.text or "") + replacement
            else:
                previous = parent[insert_index - 1]
                previous.tail = (previous.tail or "") + replacement
        else:
            parent.insert(insert_index, replacement)
            insert_index += 1

    if include_tail:
        if insert_index == 0:
            parent.text = (parent.text or "") + include_tail
        else:
            previous = parent[insert_index - 1]
            previous.tail = (previous.tail or "") + include_tail


def _expand(element, current_base, active, budget, table):
    for child in list(element):
        if not isinstance(child.tag, str):
            continue
        child_base = _resolve_base(current_base, child)
        if child.tag == INCLUDE_TAG:
            index = list(element).index(child)
            replacements = _resolve_include(child, child_base, active, budget, table)
            _replace_include(element, index, child, replacements)
        else:
            _expand(child, child_base, active, budget, table)


def controlled_xinclude(root, material_table, base_uri=None, budget=None):
    """Expand XInclude directives using only registered memory materials.

    A deep copy of ``root`` is expanded. The input tree is not modified, and
    an error discards the working copy so no partially replaced tree escapes.
    """
    if not iselement(root):
        raise TypeError("root must be an ElementTree Element")
    if not isinstance(material_table, InMemoryMaterialTable):
        raise TypeError("material_table must be an InMemoryMaterialTable")
    if base_uri is not None and not isinstance(base_uri, str):
        raise TypeError("base_uri must be a string or None")
    if base_uri is not None:
        _reject_external_scheme(base_uri, "base_uri")
    if isinstance(budget, int) and not isinstance(budget, bool):
        budget = XIncludeBudget(budget)
    if not isinstance(budget, XIncludeBudget):
        raise TypeError("budget must be an XIncludeBudget or non-negative integer")

    working_tree = copy.deepcopy(root)
    initial_base = _resolve_base(base_uri or "", working_tree)
    try:
        if working_tree.tag == INCLUDE_TAG:
            replacements = _resolve_include(
                working_tree, initial_base, (), budget, material_table
            )
            if len(replacements) != 1 or not iselement(replacements[0]):
                raise MalformedXInclude("a root xi:include must produce a single element")
            return replacements[0]
        _expand(working_tree, initial_base, (), budget, material_table)
        return working_tree
    except Exception:
        del working_tree
        raise


__all__ = [
    "FALLBACK_FAILURES",
    "INCLUDE_TAG",
    "InMemoryMaterial",
    "InMemoryMaterialTable",
    "MATERIAL_IDENTITY_ATTRIBUTE",
    "MaterialNotFound",
    "MalformedXInclude",
    "SUPPORTED_PARSE_MODES",
    "TEXT_PARSE",
    "UnsupportedXIncludeFeature",
    "XML_PARSE",
    "XIncludeBudget",
    "XIncludeBudgetExceeded",
    "XIncludeCycle",
    "XIncludeError",
    "controlled_xinclude",
]
