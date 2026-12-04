"""Optional deployment-review checks for the Jinja i18n extension.

The :class:`~jinja2.ext.InternationalizationExtension` turns
``{% trans %}`` blocks and ``gettext``/``ngettext`` calls into printf-style
format strings that use named placeholders such as ``%(name)s``.  Message
catalogs (``.po`` files or catalog records stored in a database) carry their
own copy of those placeholders for every language and every plural form.

When a placeholder is renamed, dropped or added on one side, rendering only
fails or silently leaves a name unreplaced for the affected language or
plural branch -- the plural branch is only selected for particular counts,
so the problem can hide in deployment until a specific billing period hits
it.

This module provides an opt-in, read-only review that correlates the named
placeholders found at template call sites with the placeholders declared by
catalog messages for the requested languages.  It parses templates through
the configured :class:`~jinja2.Environment` (so the i18n extension and its
delimiter/policy settings are honored) and reports every mismatch with the
template file and line of the call.  It never renders a template and does
not alter the runtime translation or escaping behavior of
:mod:`jinja2.ext`.

The primary entry points are :func:`check_source`, :func:`check_sources`,
:func:`check_files` and the command line ``python -m jinja2.i18n_check``.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import re
import sys
import typing as t
from pathlib import Path

from . import nodes
from .environment import Environment
from .exceptions import TemplateSyntaxError

if t.TYPE_CHECKING:
    from .nodes import Node

#: Placeholder is used by the template call but missing from the catalog
#: message (the catalog translation omitted it).
KIND_MISSING = "missing"

#: Placeholder is used by the catalog message but not declared by the
#: template call (the catalog contains an extra/renamed placeholder).
KIND_EXTRA = "extra"

#: Function names recognized by the i18n extension and
#: :func:`jinja2.ext.extract_from_ast`.
I18N_FUNCTIONS: frozenset[str] = frozenset(
    {"_", "gettext", "ngettext", "pgettext", "npgettext"}
)

#: File suffixes considered when a template path is a directory.
TEMPLATE_SUFFIXES: frozenset[str] = frozenset(
    {".html", ".htm", ".jinja", ".jinja2", ".j2", ".txt", ".subject"}
)

_LANGUAGE_PART_RE = re.compile(r"^[a-z]{2,3}(?:[_-][A-Za-z]{2,4})?$")
_NPLURALS_RE = re.compile(r"nplurals\s*=\s*(\d+)")
_TRANS_TAG_RE = re.compile(r"\{%-?\s*(trans)\b")

#: Positions of the singular/plural message string arguments for each
#: supported translation function.  ``context`` occupies argument 0 for
#: the ``p`` variants.
_MESSAGE_ARG_POSITIONS: dict[str, tuple[int, int | None]] = {
    "_": (0, None),
    "gettext": (0, None),
    "pgettext": (1, None),
    "ngettext": (0, 1),
    "npgettext": (1, 2),
}

_PO_TOKEN_RE = re.compile(
    r"""
    (?P<comment>\#[^\n]*)
  | (?P<keyword>msgctxt|msgid_plural|msgid|msgstr)
    (?:\[(?P<plural_index>[0-9]+)\])?
  | (?P<string>"(?:\\.|[^"\\])*")
    """,
    re.VERBOSE,
)

_PO_ESCAPES = {
    "a": "\a",
    "b": "\b",
    "f": "\f",
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "v": "\v",
    '"': '"',
    "\\": "\\",
}


def placeholder_names(text: str) -> tuple[str, ...]:
    """Return the named ``%(name)s`` placeholders used in a format string.

    The scan understands ``%%`` as an escaped literal percent sign so that a
    doubled percent emitted by the i18n parser for literal ``%`` text is not
    mistaken for a mapping placeholder.  Names are returned in first-use
    order with duplicates removed.
    """
    names: list[str] = []
    seen: set[str] = set()
    index = 0
    length = len(text)

    while index < length:
        if text[index] != "%":
            index += 1
            continue

        if index + 1 >= length:
            break

        following = text[index + 1]
        if following == "%":
            # Escaped percent (``%%``); skip both characters.
            index += 2
            continue

        if following == "(":
            close = text.find(")", index + 2)
            if close == -1:
                index += 2
                continue
            name = text[index + 2 : close]
            if name and name not in seen:
                seen.add(name)
                names.append(name)
            index = close + 1
            continue

        # Positional or unnamed conversion (``%s``, ``%d`` ...); it is not a
        # named message contract and is left for the runtime formatter.
        index += 1

    return tuple(names)


def diff_placeholders(
    template_names: t.Iterable[str], catalog_names: t.Iterable[str]
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Compare template and catalog placeholder names.

    Returns ``(missing, extra)`` where *missing* contains names used by the
    template but absent from the catalog message and *extra* contains names
    used by the catalog but absent from the template.  Order is preserved
    from the template/catalog scans with duplicates removed.
    """
    template = tuple(dict.fromkeys(template_names))
    catalog = tuple(dict.fromkeys(catalog_names))
    catalog_set = set(catalog)
    template_set = set(template)
    missing = tuple(name for name in template if name not in catalog_set)
    extra = tuple(name for name in catalog if name not in template_set)
    return missing, extra


@dataclasses.dataclass(frozen=True)
class TemplateMessage:
    """One translatable template call site and its placeholder contract."""

    #: Template file path or the name passed to the parser.
    template: str | None
    #: 1-based line of the ``{% trans %}`` tag or translation call.
    lineno: int
    #: 1-based column of the tag/function name when it can be determined.
    column: int | None
    #: Normalized translation function (``gettext``, ``ngettext``, ...).
    function: str
    #: Optional gettext context (``msgctxt``).
    context: str | None
    #: Singular message key (the compiled ``msgid`` string).
    msgid: str
    #: Plural message key (``msgid_plural``), or ``None`` for singular calls.
    msgid_plural: str | None
    #: All named placeholders across the singular and plural source strings.
    placeholders: tuple[str, ...]
    #: Placeholders found in the singular source string only.
    singular_placeholders: tuple[str, ...]
    #: Placeholders found in the plural source string only.
    plural_placeholders: tuple[str, ...]
    #: Parameter names the call makes available to the runtime formatter.
    parameters: tuple[str, ...]
    #: ``True`` for a ``{% trans %}`` block, ``False`` for an inline call.
    trans_block: bool


@dataclasses.dataclass(frozen=True)
class CatalogMessage:
    """One message contract in a language catalog."""

    language: str
    context: str | None
    msgid: str
    msgid_plural: str | None
    #: Translated forms; one item for singular messages, one per plural
    #: form (``msgstr[0]``, ``msgstr[1]``, ...) for plural messages.
    translations: tuple[str, ...]
    path: str | None = None
    #: 1-based line of the entry's ``msgid``/``msgctxt`` in the catalog file.
    lineno: int | None = None
    #: Declared number of plural forms from ``Plural-Forms`` when known.
    plural_forms: int | None = None

    def forms(self) -> t.Iterator[tuple[int | None, str]]:
        """Yield ``(form_index, translated_text)`` for every message form."""
        if self.msgid_plural is None:
            yield None, self.translations[0]
        else:
            yield from enumerate(self.translations)


@dataclasses.dataclass
class MessageCatalog:
    """A language-specific collection of :class:`CatalogMessage` entries."""

    language: str
    entries: list[CatalogMessage]
    path: str | None = None
    plural_forms: int | None = None

    @classmethod
    def from_po(
        cls,
        path: str | Path,
        language: str | None = None,
        encoding: str = "utf-8",
    ) -> MessageCatalog:
        """Load a gettext ``.po`` catalog from *path*."""
        catalog_path = Path(path)
        raw_entries, headers = parse_po(
            catalog_path.read_text(encoding=encoding), path=str(catalog_path)
        )
        resolved_language = (
            language
            or headers.get("language")
            or _language_from_path(catalog_path)
            or "unknown"
        )
        nplurals = _parse_nplurals(headers.get("plural-forms", ""))
        entries = [
            CatalogMessage(
                language=resolved_language,
                context=entry.context,
                msgid=entry.msgid,
                msgid_plural=entry.msgid_plural,
                translations=entry.translations,
                path=str(catalog_path),
                lineno=entry.lineno,
                plural_forms=nplurals,
            )
            for entry in raw_entries
        ]
        return cls(
            language=resolved_language,
            entries=entries,
            path=str(catalog_path),
            plural_forms=nplurals,
        )

    def get(self, context: str | None, msgid: str) -> CatalogMessage | None:
        """Return the entry matching ``(context, msgid)``."""
        for entry in self.entries:
            if entry.context == context and entry.msgid == msgid:
                return entry
        return None


@dataclasses.dataclass(frozen=True)
class PlaceholderIssue:
    """A single missing/extra placeholder mismatch at a template call site."""

    kind: str
    language: str
    template: str | None
    lineno: int
    column: int | None
    function: str
    context: str | None
    msgid: str
    msgid_plural: str | None
    plural_form: int | None
    placeholder: str
    template_placeholders: tuple[str, ...]
    catalog_placeholders: tuple[str, ...]
    call_parameters: tuple[str, ...]
    provided_by_call: bool
    catalog_path: str | None = None
    catalog_lineno: int | None = None

    @property
    def location(self) -> str:
        """Jump-back location in ``path:line`` or ``path:line:column`` form."""
        if self.template:
            location = f"{self.template}:{self.lineno}"
        else:
            location = f"<template>:{self.lineno}"
        if self.column is not None:
            location = f"{location}:{self.column}"
        return location

    @property
    def branch_label(self) -> str:
        if self.plural_form is None:
            return "singular"
        return f"plural[{self.plural_form}]"

    @property
    def severity(self) -> str:
        # A catalog placeholder the call does not supply makes the runtime
        # ``%`` formatting fail. A missing catalog placeholder drops a name
        # from the rendered message. An extra placeholder that the call does
        # supply is an unused parameter and only a contract warning.
        if self.kind == KIND_EXTRA and self.provided_by_call:
            return "warning"
        return "error"

    def to_dict(self) -> dict[str, t.Any]:
        data = dataclasses.asdict(self)
        data["location"] = self.location
        data["branch"] = self.branch_label
        data["severity"] = self.severity
        return data


@dataclasses.dataclass
class CheckReport:
    """Result of correlating template call sites with language catalogs."""

    issues: list[PlaceholderIssue] = dataclasses.field(default_factory=list)
    messages_checked: int = 0
    calls_with_issues: int = 0
    sites: list[TemplateMessage] = dataclasses.field(default_factory=list)
    #: Sites compared against a matching catalog entry with no mismatches.
    verified_sites: list[TemplateMessage] = dataclasses.field(default_factory=list)
    catalogs: list[MessageCatalog] = dataclasses.field(default_factory=list)
    languages: tuple[str, ...] = ()
    warnings: list[str] = dataclasses.field(default_factory=list)
    errors: list[str] = dataclasses.field(default_factory=list)

    @property
    def ok(self) -> bool:
        """True when no placeholder mismatches were found."""
        return not self.issues

    def of_kind(self, kind: str) -> list[PlaceholderIssue]:
        return [issue for issue in self.issues if issue.kind == kind]

    @property
    def missing(self) -> list[PlaceholderIssue]:
        return self.of_kind(KIND_MISSING)

    @property
    def extra(self) -> list[PlaceholderIssue]:
        return self.of_kind(KIND_EXTRA)

    def to_dict(self) -> dict[str, t.Any]:
        return {
            "ok": self.ok and not self.errors,
            "summary": {
                "call_sites_checked": self.messages_checked,
                "call_sites_with_issues": self.calls_with_issues,
                "missing": len(self.missing),
                "extra": len(self.extra),
                "issues": len(self.issues),
                "warnings": len(self.warnings),
                "errors": len(self.errors),
            },
            "languages": list(self.languages),
            "catalogs": [
                {
                    "language": catalog.language,
                    "path": catalog.path,
                    "entries": len(catalog.entries),
                    "plural_forms": catalog.plural_forms,
                }
                for catalog in self.catalogs
            ],
            "issues": [issue.to_dict() for issue in self.issues],
            "warnings": list(self.warnings),
            "errors": list(self.errors),
        }

    def render_text(self, verbose: bool = False) -> str:
        return render_text_report(self, verbose=verbose)


@dataclasses.dataclass(frozen=True)
class _RawPoEntry:
    context: str | None
    msgid: str
    msgid_plural: str | None
    translations: tuple[str, ...]
    lineno: int


@dataclasses.dataclass(frozen=True)
class _PoToken:
    kind: str
    value: str
    lineno: int
    index: int | None = None


def _decode_po_string(raw: str) -> str:
    body = raw[1:-1]
    result: list[str] = []
    index = 0
    while index < len(body):
        char = body[index]
        if char == "\\" and index + 1 < len(body):
            escaped = body[index + 1]
            result.append(_PO_ESCAPES.get(escaped, escaped))
            index += 2
        else:
            result.append(char)
            index += 1
    return "".join(result)


def _read_po_string(tokens: list[_PoToken], index: int) -> tuple[str, int]:
    while index < len(tokens) and tokens[index].kind == "comment":
        index += 1
    if index >= len(tokens) or tokens[index].kind != "string":
        raise ValueError("expected a quoted PO string")
    parts: list[str] = []
    # PO allows a value to be split into adjacent quoted strings, for
    # example the multi-line header after ``msgstr ""``.
    while index < len(tokens) and tokens[index].kind == "string":
        parts.append(tokens[index].value)
        index += 1
    if not parts:
        raise ValueError("expected a quoted PO string")
    return "".join(parts), index


def parse_po(
    source: str, *, path: str | None = None
) -> tuple[list[_RawPoEntry], dict[str, str]]:
    """Parse a subset of the gettext ``.po`` format.

    Supports ``msgctxt``, ``msgid``, ``msgid_plural``, singular
    ``msgstr`` and indexed ``msgstr[n]`` values with adjacent quoted
    strings and C-style escapes.  Returns the entries (excluding the empty
    header entry) and the decoded header fields.
    """
    tokens: list[_PoToken] = []
    for match in _PO_TOKEN_RE.finditer(source):
        lineno = source.count("\n", 0, match.start()) + 1
        if match.group("comment") is not None:
            tokens.append(_PoToken("comment", match.group("comment"), lineno))
        elif match.group("keyword") is not None:
            raw_index = match.group("plural_index")
            tokens.append(
                _PoToken(
                    "keyword",
                    match.group("keyword"),
                    lineno,
                    int(raw_index) if raw_index is not None else None,
                )
            )
        else:
            tokens.append(
                _PoToken("string", _decode_po_string(match.group("string")), lineno)
            )

    entries: list[_RawPoEntry] = []
    headers: dict[str, str] = {}
    index = 0
    while index < len(tokens):
        token = tokens[index]
        if token.kind == "comment":
            index += 1
            continue

        context: str | None = None
        entry_lineno = token.lineno

        if token.kind == "keyword" and token.value == "msgctxt":
            entry_lineno = token.lineno
            try:
                context, index = _read_po_string(tokens, index + 1)
            except ValueError as exc:
                raise ValueError(
                    f"{path or '<catalog>'}: invalid msgctxt: {exc}"
                ) from exc
            if index >= len(tokens) or tokens[index].value != "msgid":
                continue
            token = tokens[index]

        if not (token.kind == "keyword" and token.value == "msgid"):
            index += 1
            continue

        msgid_lineno = token.lineno
        try:
            msgid, index = _read_po_string(tokens, index + 1)
        except ValueError as exc:
            raise ValueError(f"{path or '<catalog>'}: invalid msgid: {exc}") from exc

        msgid_plural: str | None = None
        translations: list[tuple[int, str]] = []

        if (
            index < len(tokens)
            and tokens[index].kind == "keyword"
            and tokens[index].value == "msgid_plural"
        ):
            try:
                msgid_plural, index = _read_po_string(tokens, index + 1)
            except ValueError as exc:
                raise ValueError(
                    f"{path or '<catalog>'}: invalid msgid_plural: {exc}"
                ) from exc
            while index < len(tokens):
                form_token = tokens[index]
                if not (form_token.kind == "keyword" and form_token.value == "msgstr"):
                    break
                form_index = form_token.index if form_token.index is not None else 0
                try:
                    text, index = _read_po_string(tokens, index + 1)
                except ValueError as exc:
                    raise ValueError(
                        f"{path or '<catalog>'}: invalid msgstr[{form_index}]: {exc}"
                    ) from exc
                translations.append((form_index, text))

        elif (
            index < len(tokens)
            and tokens[index].kind == "keyword"
            and tokens[index].value == "msgstr"
        ):
            try:
                text, index = _read_po_string(tokens, index + 1)
            except ValueError as exc:
                raise ValueError(
                    f"{path or '<catalog>'}: invalid msgstr: {exc}"
                ) from exc
            translations.append((0, text))

        else:
            continue

        if msgid == "" and msgid_plural is None and translations:
            headers = _parse_po_headers(translations[0][1])
            continue

        ordered = tuple(
            text for _, text in sorted(translations, key=lambda item: item[0])
        )
        entries.append(
            _RawPoEntry(
                context=context,
                msgid=msgid,
                msgid_plural=msgid_plural,
                translations=ordered,
                lineno=msgid_lineno or entry_lineno,
            )
        )

    return entries, headers


def _parse_po_headers(header_text: str) -> dict[str, str]:
    headers: dict[str, str] = {}
    for line in header_text.splitlines():
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        headers[key.strip().lower()] = value.strip()
    return headers


def _parse_nplurals(plural_forms: str) -> int | None:
    match = _NPLURALS_RE.search(plural_forms)
    return int(match.group(1)) if match else None


def _language_from_path(path: Path) -> str | None:
    parts = path.parts
    for index, part in enumerate(parts):
        if part == "LC_MESSAGES" and index > 0:
            candidate = parts[index - 1]
            if _LANGUAGE_PART_RE.match(candidate):
                return candidate.replace("-", "_")
    for part in reversed(parts):
        if _LANGUAGE_PART_RE.match(part) and part not in {"locales", "locale", "i18n"}:
            return part.replace("-", "_")
    return None


def coerce_catalog(catalog: MessageCatalog | str | Path) -> MessageCatalog:
    """Normalize a catalog argument to a :class:`MessageCatalog`."""
    if isinstance(catalog, MessageCatalog):
        return catalog
    if isinstance(catalog, (str, Path)):
        return MessageCatalog.from_po(catalog)
    raise TypeError(
        "catalog must be a MessageCatalog or a path to a .po file,"
        f" got {type(catalog).__name__}"
    )


def _review_environment(environment: Environment | None) -> Environment:
    if environment is not None:
        return environment
    return Environment(extensions=["jinja2.ext.i18n"])


def _parent_map(root: Node) -> dict[int, Node]:
    parents: dict[int, Node] = {}
    todo: list[Node] = [root]
    while todo:
        parent = todo.pop()
        for child in parent.iter_child_nodes():
            parents[id(child)] = parent
            todo.append(child)
    return parents


def _column_for(
    source: str, lineno: int, function: str, trans_block: bool
) -> int | None:
    lines = source.splitlines()
    if not 1 <= lineno <= len(lines):
        return None
    line = lines[lineno - 1]
    if trans_block:
        match = _TRANS_TAG_RE.search(line)
        if match is not None:
            return match.start(1) + 1
    pattern = re.compile(r"\b" + re.escape(function) + r"\s*\(")
    match = pattern.search(line)
    if match is not None:
        return match.start() + 1
    return None


def _call_parameter_names(
    call: nodes.Call,
    parents: dict[int, Node],
    *,
    newstyle: bool,
    function: str,
) -> tuple[str, ...]:
    """Collect the parameter names the call makes available at runtime."""
    names: list[str] = [keyword.key for keyword in call.kwargs]

    # Old-style ``{% trans %}`` blocks pass the variables as a ``%`` dict
    # built by the extension: ``gettext(...) % {...}`` (optionally wrapped
    # in MarkSafeIfAutoescape).
    if not names:
        parent = parents.get(id(call))
        mod_node: nodes.Mod | None = None
        if isinstance(parent, nodes.MarkSafeIfAutoescape):
            grandparent = parents.get(id(parent))
            if isinstance(grandparent, nodes.Mod):
                mod_node = grandparent
        elif isinstance(parent, nodes.Mod):
            mod_node = parent

        if mod_node is not None and isinstance(mod_node.right, nodes.Dict):
            for pair in mod_node.right.items:
                if isinstance(pair.key, nodes.Const) and isinstance(
                    pair.key.value, str
                ):
                    names.append(pair.key.value)

    # Inline ``_('...', name=value)`` calls may be followed by
    # ``|format(name=value)``; the format filter supplies the names.
    if not names:
        parent = parents.get(id(call))
        if isinstance(parent, nodes.Filter) and parent.name == "format":
            for pair in parent.kwargs:
                key = getattr(pair, "key", None)
                if isinstance(key, str):
                    names.append(key)
                elif isinstance(key, nodes.Const) and isinstance(key.value, str):
                    names.append(key.value)

    # The new-style wrappers inject ``num`` (plural count) and ``context``
    # themselves before applying ``%`` formatting.
    if newstyle:
        if function in {"ngettext", "npgettext"} and "num" not in names:
            names.append("num")
        if function in {"pgettext", "npgettext"} and "context" not in names:
            names.append("context")

    return tuple(dict.fromkeys(names))


def _string_arg(call: nodes.Call, position: int) -> str | None:
    if position >= len(call.args):
        return None
    arg = call.args[position]
    if isinstance(arg, nodes.Const) and isinstance(arg.value, str):
        return arg.value
    return None


def extract_template_messages(
    source: str,
    *,
    name: str | None = None,
    environment: Environment | None = None,
) -> list[TemplateMessage]:
    """Extract every i18n call site (``{% trans %}`` and inline calls).

    The template is parsed with the i18n extension loaded; pass an
    :class:`~jinja2.Environment` that already configures the extension to
    honor custom delimiters, policies or ``newstyle_gettext``.
    """
    env = _review_environment(environment)
    ast = env.parse(source, name=name)
    parents = _parent_map(ast)
    newstyle = bool(getattr(env, "newstyle_gettext", False))

    messages: list[TemplateMessage] = []
    for call in ast.find_all(nodes.Call):
        if not isinstance(call.node, nodes.Name):
            continue
        function = call.node.name
        if function not in I18N_FUNCTIONS:
            continue

        singular_pos, plural_pos = _MESSAGE_ARG_POSITIONS[function]
        singular = _string_arg(call, singular_pos)
        if singular is None:
            continue
        plural = _string_arg(call, plural_pos) if plural_pos is not None else None

        context: str | None = None
        if function in {"pgettext", "npgettext"}:
            context = _string_arg(call, 0)

        singular_names = placeholder_names(singular)
        plural_names = placeholder_names(plural) if plural is not None else ()
        all_names = tuple(dict.fromkeys((*singular_names, *plural_names)))
        parameters = _call_parameter_names(
            call, parents, newstyle=newstyle, function=function
        )
        lineno = call.lineno or 1
        trans_block = function in {"gettext", "ngettext", "pgettext", "npgettext"}
        # The extension always emits the normalized function names for
        # trans blocks; an inline ``gettext(...)`` call is indistinguishable
        # structurally, so confirm against the source line.
        column = _column_for(source, lineno, function, trans_block)
        if column is None:
            column = _column_for(source, lineno, function, False)

        messages.append(
            TemplateMessage(
                template=name,
                lineno=lineno,
                column=column,
                function=function,
                context=context,
                msgid=singular,
                msgid_plural=plural,
                placeholders=all_names,
                singular_placeholders=singular_names,
                plural_placeholders=plural_names,
                parameters=parameters,
                trans_block=trans_block and _source_has_trans_tag(source, lineno),
            )
        )

    return messages


def _source_has_trans_tag(source: str, lineno: int) -> bool:
    lines = source.splitlines()
    if not 1 <= lineno <= len(lines):
        return False
    return _TRANS_TAG_RE.search(lines[lineno - 1]) is not None


def check_messages(
    messages: t.Iterable[TemplateMessage],
    catalogs: t.Iterable[MessageCatalog],
    *,
    languages: t.Sequence[str] | None = None,
) -> CheckReport:
    """Correlate extracted template call sites with loaded catalogs."""
    catalog_list = list(catalogs)
    language_filter = set(languages) if languages else None
    report = CheckReport(
        catalogs=catalog_list,
        languages=tuple(
            dict.fromkeys(
                catalog.language
                for catalog in catalog_list
                if language_filter is None or catalog.language in language_filter
            )
        ),
    )

    for template_message in messages:
        report.sites.append(template_message)
        report.messages_checked += 1
        site_issue_count = 0
        site_contract_matched = False

        for catalog in catalog_list:
            if language_filter is not None and catalog.language not in language_filter:
                continue

            entry = catalog.get(template_message.context, template_message.msgid)
            if entry is None:
                report.warnings.append(
                    f"{_site_label(template_message)}: no {catalog.language} "
                    f"catalog entry for {template_message.function} key "
                    f"{template_message.msgid!r}"
                )
                continue
            site_contract_matched = True

            if template_message.msgid_plural is not None and entry.msgid_plural is None:
                report.warnings.append(
                    f"{_site_label(template_message)}: {catalog.language} "
                    "catalog entry has no plural forms for a plural trans call"
                )

            for form_index, translated in entry.forms():
                catalog_names = placeholder_names(translated)
                missing, extra = diff_placeholders(
                    template_message.placeholders, catalog_names
                )

                for name in missing:
                    site_issue_count += 1
                    report.issues.append(
                        PlaceholderIssue(
                            kind=KIND_MISSING,
                            language=catalog.language,
                            template=template_message.template,
                            lineno=template_message.lineno,
                            column=template_message.column,
                            function=template_message.function,
                            context=template_message.context,
                            msgid=template_message.msgid,
                            msgid_plural=template_message.msgid_plural,
                            plural_form=form_index,
                            placeholder=name,
                            template_placeholders=template_message.placeholders,
                            catalog_placeholders=catalog_names,
                            call_parameters=template_message.parameters,
                            provided_by_call=name in template_message.parameters,
                            catalog_path=entry.path or catalog.path,
                            catalog_lineno=entry.lineno,
                        )
                    )

                for name in extra:
                    site_issue_count += 1
                    report.issues.append(
                        PlaceholderIssue(
                            kind=KIND_EXTRA,
                            language=catalog.language,
                            template=template_message.template,
                            lineno=template_message.lineno,
                            column=template_message.column,
                            function=template_message.function,
                            context=template_message.context,
                            msgid=template_message.msgid,
                            msgid_plural=template_message.msgid_plural,
                            plural_form=form_index,
                            placeholder=name,
                            template_placeholders=template_message.placeholders,
                            catalog_placeholders=catalog_names,
                            call_parameters=template_message.parameters,
                            provided_by_call=name in template_message.parameters,
                            catalog_path=entry.path or catalog.path,
                            catalog_lineno=entry.lineno,
                        )
                    )

        if site_issue_count:
            report.calls_with_issues += 1
        elif site_contract_matched:
            report.verified_sites.append(template_message)

    return report


def check_source(
    source: str,
    catalogs: t.Iterable[MessageCatalog | str | Path],
    *,
    name: str | None = None,
    languages: t.Sequence[str] | None = None,
    environment: Environment | None = None,
) -> CheckReport:
    """Check one template source string against the given catalogs."""
    messages = extract_template_messages(source, name=name, environment=environment)
    loaded = [coerce_catalog(catalog) for catalog in catalogs]
    return check_messages(messages, loaded, languages=languages)


def check_sources(
    sources: t.Mapping[str, str],
    catalogs: t.Iterable[MessageCatalog | str | Path],
    *,
    languages: t.Sequence[str] | None = None,
    environment: Environment | None = None,
) -> CheckReport:
    """Check ``{template name: source}`` mappings against the catalogs."""
    env = _review_environment(environment)
    messages: list[TemplateMessage] = []
    for name, source in sources.items():
        messages.extend(extract_template_messages(source, name=name, environment=env))
    loaded = [coerce_catalog(catalog) for catalog in catalogs]
    return check_messages(messages, loaded, languages=languages)


def _discover_template_files(paths: t.Sequence[str | Path]) -> list[Path]:
    files: list[Path] = []
    for raw_path in paths:
        path = Path(raw_path)
        if path.is_dir():
            files.extend(
                sorted(
                    candidate
                    for candidate in path.rglob("*")
                    if candidate.is_file()
                    and candidate.suffix.lower() in TEMPLATE_SUFFIXES
                )
            )
        elif path.is_file():
            files.append(path)
        else:
            raise FileNotFoundError(f"template path not found: {path}")
    return files


def _discover_catalog_files(paths: t.Sequence[str | Path]) -> list[Path]:
    files: list[Path] = []
    for raw_path in paths:
        path = Path(raw_path)
        if path.is_dir():
            files.extend(
                sorted(
                    candidate for candidate in path.rglob("*.po") if candidate.is_file()
                )
            )
        elif path.is_file():
            files.append(path)
        else:
            raise FileNotFoundError(f"catalog path not found: {path}")
    return files


def check_files(
    template_paths: t.Sequence[str | Path],
    catalog_paths: t.Sequence[str | Path],
    *,
    languages: t.Sequence[str] | None = None,
    environment: Environment | None = None,
    encoding: str = "utf-8",
) -> CheckReport:
    """Check template files/directories against ``.po`` catalog files."""
    report = CheckReport()
    env = _review_environment(environment)

    catalogs: list[MessageCatalog] = []
    try:
        catalog_files = _discover_catalog_files(catalog_paths)
        for catalog_file in catalog_files:
            try:
                catalogs.append(MessageCatalog.from_po(catalog_file, encoding=encoding))
            except (OSError, ValueError) as exc:
                report.errors.append(f"cannot load catalog {catalog_file}: {exc}")
    except OSError as exc:
        report.errors.append(str(exc))

    report.catalogs = catalogs
    report.languages = tuple(dict.fromkeys(catalog.language for catalog in catalogs))

    try:
        template_files = _discover_template_files(template_paths)
    except OSError as exc:
        report.errors.append(str(exc))
        return report

    messages: list[TemplateMessage] = []
    for template_file in template_files:
        try:
            source = template_file.read_text(encoding=encoding)
        except OSError as exc:
            report.errors.append(f"cannot read template {template_file}: {exc}")
            continue
        try:
            messages.extend(
                extract_template_messages(
                    source, name=str(template_file), environment=env
                )
            )
        except TemplateSyntaxError as exc:
            report.errors.append(
                f"{template_file}:{exc.lineno}: template syntax error: {exc.message}"
            )
        except ValueError as exc:
            report.errors.append(f"{template_file}: {exc}")

    checked = check_messages(messages, catalogs, languages=languages)
    report.issues = checked.issues
    report.messages_checked = checked.messages_checked
    report.calls_with_issues = checked.calls_with_issues
    report.sites = checked.sites
    report.verified_sites = checked.verified_sites
    report.warnings.extend(checked.warnings)
    if languages:
        wanted = set(languages)
        report.languages = tuple(
            language for language in report.languages if language in wanted
        )
        available = {catalog.language for catalog in catalogs}
        for language in dict.fromkeys(languages):
            if language not in available:
                report.warnings.append(
                    f"no catalog loaded for requested language {language!r}"
                )

    return report


def _site_label(message: TemplateMessage) -> str:
    if message.template:
        location = f"{message.template}:{message.lineno}"
    else:
        location = f"<template>:{message.lineno}"
    if message.column is not None:
        location = f"{location}:{message.column}"
    return location


def _issue_explanation(issue: PlaceholderIssue) -> str:
    placeholder = f"%({issue.placeholder})s"
    target = f"{issue.language} {issue.branch_label} message"
    if issue.kind == KIND_MISSING:
        return (
            f"The template call uses {placeholder} but the {target} does not "
            "contain it; the catalog omitted this name, so it cannot be "
            "replaced on this branch."
        )
    if issue.provided_by_call:
        return (
            f"The {target} uses {placeholder}, which the call passes as an "
            "extra parameter not present in the template source contract."
        )
    return (
        f"The {target} uses {placeholder} but the template call does not "
        "provide it; runtime %-formatting would raise KeyError or leave "
        "the placeholder unreplaced."
    )


def render_text_report(report: CheckReport, *, verbose: bool = False) -> str:
    lines: list[str] = []
    lines.append("Jinja i18n placeholder review")
    catalog_description = (
        ", ".join(
            f"{catalog.language} ({catalog.path or '<in-memory>'}, "
            f"{len(catalog.entries)} entries)"
            for catalog in report.catalogs
        )
        or "no catalogs"
    )
    lines.append(f"  catalogs: {catalog_description}")
    lines.append(
        f"  call sites checked: {report.messages_checked}; "
        f"languages: {', '.join(report.languages) or '-'}"
    )

    for issue in report.issues:
        lines.append("")
        lines.append(
            f"{issue.location}: {issue.kind.upper()} "
            f"{issue.language} {issue.branch_label} "
            f"placeholder '{issue.placeholder}'"
        )
        lines.append(
            "    template placeholders: "
            + (", ".join(issue.template_placeholders) or "-")
        )
        lines.append(
            "    catalog placeholders:  "
            + (", ".join(issue.catalog_placeholders) or "-")
        )
        lines.append(f"    {_issue_explanation(issue)}")
        if issue.catalog_path:
            catalog_location = issue.catalog_path
            if issue.catalog_lineno is not None:
                catalog_location = f"{catalog_location}:{issue.catalog_lineno}"
            lines.append(f"    catalog entry: {catalog_location}")

    if verbose:
        for site in report.verified_sites:
            placeholders = ", ".join(site.placeholders) or "-"
            lines.append("")
            lines.append(
                f"{_site_label(site)}: OK {site.function} "
                f"placeholders [{placeholders}] matched the catalog contract(s)"
            )

    for warning in report.warnings:
        lines.append(f"warning: {warning}")

    for error in report.errors:
        lines.append(f"error: {error}")

    lines.append("")
    lines.append(
        "Summary: "
        f"{len(report.issues)} mismatch(es) "
        f"({len(report.missing)} missing, {len(report.extra)} extra); "
        f"{report.calls_with_issues}/{report.messages_checked} call site(s) "
        "affected."
    )
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m jinja2.i18n_check",
        description=(
            "Review named placeholders in Jinja i18n template call sites "
            "against gettext catalog message contracts."
        ),
    )
    parser.add_argument(
        "templates",
        nargs="+",
        help="Template files or directories (directories are scanned "
        "recursively for common template suffixes).",
    )
    parser.add_argument(
        "-c",
        "--catalog",
        action="append",
        default=[],
        required=True,
        metavar="PATH",
        help=".po catalog file or directory containing .po files; "
        "may be repeated for multiple languages.",
    )
    parser.add_argument(
        "-l",
        "--language",
        action="append",
        default=[],
        metavar="LANG",
        help="Only check catalogs for this language code; may be repeated.",
    )
    parser.add_argument(
        "--encoding",
        default="utf-8",
        help="Encoding used to read templates and catalogs (default: utf-8).",
    )
    parser.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        help="Write the machine-readable report as JSON.",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Also list call sites that matched all catalog contracts.",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit with status 1 when warnings are present as well.",
    )
    return parser


def main(argv: t.Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    report = check_files(
        args.templates,
        args.catalog,
        languages=args.language or None,
        encoding=args.encoding,
    )

    if args.as_json:
        sys.stdout.write(
            json.dumps(report.to_dict(), ensure_ascii=False, indent=2) + "\n"
        )
    else:
        sys.stdout.write(render_text_report(report, verbose=args.verbose) + "\n")

    for error in report.errors:
        print(f"error: {error}", file=sys.stderr)

    if report.errors:
        return 2
    if report.issues or (args.strict and report.warnings):
        return 1
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
