import re
import unicodedata
from collections import deque

import lxml.html
import lxml.html.clean

from .notices import (
    PRIVATE_LINK_BINDING_ATTRIBUTE,
    ExternalLinkNoticePolicy,
    LinkNoticeContext,
    LinkNoticeIssue,
    LinkNoticeReport,
    _adjacent_link,
    _host_and_scheme,
    _remove_preserving_tail,
    next_binding,
    normalize_binding,
    render_notice_element,
)


__all__ = ("Sanitizer",)


def sanitize_href(href):
    """
    Verify that a given href is benign and allowed.

    This is a stupid check, which probably should be much more elaborate
    to be safe.
    """
    if href.startswith(("/", "mailto:", "http:", "https:", "#", "tel:")):
        return href
    return "#"


typographic_whitespace_names = [
    "NO-BREAK SPACE",
    "EN QUAD",
    "EM QUAD",
    "EN SPACE",
    "EM SPACE",
    "THREE-PER-EM SPACE",
    "FOUR-PER-EM SPACE",
    "SIX-PER-EM SPACE",
    "FIGURE SPACE",
    "PUNCTUATION SPACE",
    "THIN SPACE",
    "HAIR SPACE",
    "NARROW NO-BREAK SPACE",
    "MEDIUM MATHEMATICAL SPACE",
    "IDEOGRAPHIC SPACE",
]

typographic_whitespace = "".join(
    {unicodedata.lookup(n) for n in typographic_whitespace_names}
)


def bold_span_to_strong(element):
    if element.tag == "span" and "bold" in element.get("style", ""):
        element.tag = "strong"
    return element


def italic_span_to_em(element):
    if element.tag == "span" and "italic" in element.get("style", ""):
        element.tag = "em"
    return element


def tag_replacer(from_, to_):
    def replacer(element):
        if element.tag == from_:
            element.tag = to_
        return element

    return replacer


def target_blank_noopener(element):
    if (
        element.tag == "a"
        and element.attrib.get("target") == "_blank"
        and "noopener" not in element.attrib.get("rel", "")
    ):
        element.attrib["rel"] = " ".join(
            part for part in (element.attrib.get("rel", ""), "noopener") if part
        )
    return element


def anchor_id_to_name(element):
    if (
        element.tag == "a"
        and element.attrib.get("id")
        and not element.attrib.get("name")
    ):
        element.attrib["name"] = element.attrib["id"]
    return element


def filter_control_characters(text):
    """Filter out control characters that lxml cannot handle."""
    if not text:
        return text
    return re.sub(r"[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]", "", text)


def normalize_whitespace_in_text_or_tail(
    element,
    *,
    whitespace_re=None,
    keep_typographic_whitespace=False,
    normalize_text=True,
    normalize_tail=True,
):
    # Always filter control characters regardless of whitespace settings
    if element.text:
        element.text = filter_control_characters(element.text)
    if element.tail:
        element.tail = filter_control_characters(element.tail)

    if keep_typographic_whitespace:
        return element

    if whitespace_re is None:
        whitespace_re = re.compile(r"\s+")
    if element.text and normalize_text:
        while True:
            text = whitespace_re.sub(" ", element.text)
            if element.text == text:
                break
            element.text = text

    if element.tail and normalize_tail:
        while True:
            text = whitespace_re.sub(" ", element.tail)
            if element.tail == text:
                break
            element.tail = text

    return element


DEFAULT_SETTINGS = {
    "tags": {
        "a",
        "h1",
        "h2",
        "h3",
        "strong",
        "em",
        "p",
        "ul",
        "ol",
        "li",
        "br",
        "sub",
        "sup",
        "hr",
    },
    "attributes": {"a": ("href", "name", "target", "title", "rel")},
    "empty": {"hr", "a", "br"},
    "separate": {"a", "p", "li"},
    "whitespace": {"br"},
    "preserve_whitespace": {"pre"},
    "keep_typographic_whitespace": False,
    "drop_disallowed_contents": False,
    "add_nofollow": False,
    "autolink": False,
    "embedded_hosts": set(),
    "external_link_notice": None,
    "sanitize_href": sanitize_href,
    "element_preprocessors": [
        # convert span elements into em/strong if a matching style rule
        # has been found. strong has precedence, strong & em at the same
        # time is not supported
        bold_span_to_strong,
        italic_span_to_em,
        tag_replacer("b", "strong"),
        tag_replacer("i", "em"),
        tag_replacer("form", "p"),
        target_blank_noopener,
        anchor_id_to_name,
    ],
    "element_postprocessors": [],
}


def _external_link_notice_setting(settings):
    """Extract the notice setting, including historical spellings."""

    settings = settings or {}
    keys = (
        "external_link_notice",
        "external_link_notices",
        "link_notice",
        "link_notices",
        "outbound_link_notice",
        "outbound_notice",
    )
    value = None
    found = False
    for key in keys:
        if key in settings:
            value = settings[key]
            found = True
            break

    top_level = {}
    if not found:
        for old, new in (
            ("external_link_notice_template", "template"),
            ("link_notice_template", "template"),
            ("external_link_notice_internal_hosts", "internal_hosts"),
            ("external_link_notice_external_hosts", "external_hosts"),
            ("external_link_notice_placement", "placement"),
            ("external_link_notice_plugin", "plugin"),
            ("link_notice_plugin", "plugin"),
            ("external_link_notice_migrate_legacy", "migrate_legacy"),
            ("external_link_notice_legacy_classes", "legacy_classes"),
            ("external_link_notice_legacy_ids", "legacy_ids"),
            ("external_link_notice_legacy_attributes", "legacy_attributes"),
            ("external_link_notice_legacy_url_attributes", "legacy_url_attributes"),
            ("external_link_notice_legacy_selectors", "legacy_selectors"),
        ):
            if old in settings:
                top_level[new] = settings[old]

    legacy = settings.get(
        "legacy_external_link_notice", settings.get("external_link_notice_legacy")
    )
    if legacy is not None:
        if isinstance(value, dict):
            value = {**value, "legacy": legacy}
        elif value is None:
            if isinstance(legacy, dict):
                value = {**legacy, "enabled": legacy.get("enabled", True)}
            else:
                value = True

    if value is None:
        if top_level:
            value = top_level
        elif found:
            return value
        else:
            return None
    elif isinstance(value, dict) and top_level:
        value = {**top_level, **value}
    return value


def coerce_to_set(value):
    if isinstance(value, set):
        return value
    elif isinstance(value, tuple | list):
        return set(value)
    raise TypeError(f"Expected a set but got value {value!r} of type {type(value)}")


class Sanitizer:
    def __init__(self, settings=None):
        self.__dict__.update(DEFAULT_SETTINGS)
        self.__dict__.update(settings or {})

        notice_policy = ExternalLinkNoticePolicy.from_config(
            _external_link_notice_setting(settings)
        )
        self.external_link_notice = notice_policy
        # Friendly aliases for integrations which used another spelling
        # before this setting became part of the public configuration.
        self.external_link_notices = notice_policy
        self.link_notice = notice_policy
        self.notice_policy = notice_policy

        # Allow iterables of any kind, not just sets.
        self.tags = coerce_to_set(self.tags)
        self.empty = coerce_to_set(self.empty)
        self.separate = coerce_to_set(self.separate)
        self.whitespace = coerce_to_set(self.whitespace)
        self.embedded_hosts = coerce_to_set(self.embedded_hosts)
        # Preserving whitespace inside tags which are removed later would
        # leak unnormalized whitespace into the output.
        self.preserve_whitespace = coerce_to_set(self.preserve_whitespace) & self.tags
        self.attributes = {
            tag: coerce_to_set(attributes)
            for tag, attributes in self.attributes.items()
        }

        if self.keep_typographic_whitespace:
            re_whitespace = r"[^\S%s]" % typographic_whitespace
        else:
            re_whitespace = r"\s"

        self.only_whitespace_re = re.compile(rf"^{re_whitespace}*$")
        self.whitespace_re = re.compile(rf"{re_whitespace}+")

        # Validate the settings.
        if not self.tags:
            raise TypeError(
                "Empty list of allowed tags is not supported by the underlying"
                " lxml cleaner. If you really do not want to pass any tags"
                " pass a made-up tag name which will never exist in your"
                " document."
            )
        if not self.tags.issuperset(self.empty):
            raise TypeError(
                f'Tags in "empty", but not allowed: {self.empty - self.tags!r}'
            )
        if not self.tags.issuperset(self.separate):
            raise TypeError(
                f'Tags in "separate", but not allowed: {self.separate - self.tags!r}'
            )
        if not self.tags.issuperset(self.attributes.keys()):
            raise TypeError(
                f'Tags in "attributes", but not allowed: {set(self.attributes.keys()) - self.tags!r}'
            )

        anchor_attributes = self.attributes.get("a", ())
        if "target" in anchor_attributes and "rel" not in anchor_attributes:
            raise TypeError(
                'Always allow "rel" when allowing "target" as anchor attribute'
            )

    @staticmethod
    def is_mergeable(e1, e2):
        """
        Decide if the adjacent elements of the same type e1 and e2 can be
        merged. This can be overriden to honouring distinct classes etc.
        """
        return True

    def normalize_whitespace(self, element):
        inside = any(e.tag in self.preserve_whitespace for e in element.iterancestors())
        return normalize_whitespace_in_text_or_tail(
            element,
            whitespace_re=self.whitespace_re,
            keep_typographic_whitespace=self.keep_typographic_whitespace,
            normalize_text=not inside and element.tag not in self.preserve_whitespace,
            normalize_tail=not inside,
        )

    def _get_notice_policy(self):
        """Return the notice policy, coercing late assignments."""

        raw = getattr(self, "external_link_notice", None)
        if raw is None:
            for alias in ("external_link_notices", "link_notice", "notice_policy"):
                candidate = getattr(self, alias, None)
                if candidate is not None:
                    raw = candidate
                    break
        if raw is None:
            return raw
        if isinstance(raw, ExternalLinkNoticePolicy):
            self.external_link_notice = raw
            return raw
        policy = ExternalLinkNoticePolicy.from_config(raw)
        self.external_link_notice = policy
        self.external_link_notices = policy
        self.link_notice = policy
        self.notice_policy = policy
        return policy

    def _prepare_external_link_notices(self, doc):
        """Read old bindings and remove old notices before cleaning.

        Removing notices here means the rest of the sanitizer never has to
        trust their tag names, classes or text.  The configured template is
        rendered from scratch later.
        """

        policy = self._get_notice_policy()
        if policy is None:
            return

        links_by_binding = {}
        for element in doc.iter():
            element.attrib.pop(PRIVATE_LINK_BINDING_ATTRIBUTE, None)

        for link in doc.iter("a"):
            if policy.is_notice(link):
                continue
            binding = normalize_binding(policy.link_id(link))
            if binding:
                link.set(PRIVATE_LINK_BINDING_ATTRIBUTE, binding)
                links_by_binding.setdefault(binding, []).append(link)
            # These attributes are reserved for the notice layer.  Never
            # carry values supplied by the input into the output.
            link.attrib.pop(policy.link_attribute, None)
            link.attrib.pop(policy.binding_attribute, None)

        notices = [
            element for element in doc.iterdescendants() if policy.is_notice(element)
        ]
        for notice in notices:
            if notice.getparent() is None:
                continue
            binding = normalize_binding(policy.notice_id(notice))
            target = None
            if binding:
                candidates = links_by_binding.get(binding)
                if candidates:
                    target = candidates[0]
            if target is None and binding:
                target = _adjacent_link(notice)
                if target is not None and not target.get(
                    PRIVATE_LINK_BINDING_ATTRIBUTE
                ):
                    target.set(PRIVATE_LINK_BINDING_ATTRIBUTE, binding)
            _remove_preserving_tail(notice)

    def _insert_external_link_notices(self, doc):
        """Insert trusted notices after the regular cleaning pipeline."""

        policy = self._get_notice_policy()
        if policy is None:
            return

        records = []
        used_bindings = set()
        index = 0
        for link in doc.iter("a"):
            href = link.get("href")
            if href is None or not policy.is_external_href(href, link):
                link.attrib.pop(PRIVATE_LINK_BINDING_ATTRIBUTE, None)
                continue
            index += 1
            raw_binding = normalize_binding(
                link.attrib.pop(PRIVATE_LINK_BINDING_ATTRIBUTE, "")
            )
            records.append([link, href, raw_binding, index, ""])

        for record in records:
            binding = record[2]
            if not binding or binding in used_bindings:
                binding = next_binding(used_bindings)
            used_bindings.add(binding)
            record[4] = binding

        for link, href, _raw_binding, position, binding in records:
            host, scheme = _host_and_scheme(href)
            context = LinkNoticeContext(
                href=href,
                text=link.text_content(),
                host=host,
                scheme=scheme,
                link_id=binding,
                index=position,
                element=link,
                policy=policy,
            )
            notice = render_notice_element(policy, context)
            if notice is None:
                continue
            link.set(policy.link_attribute, binding)
            if policy.placement == "before":
                link.addprevious(notice)
            elif policy.placement == "append":
                link.append(notice)
            elif policy.placement == "prepend":
                link.insert(0, notice)
            else:
                tail = link.tail
                link.tail = None
                link.addnext(notice)
                if tail:
                    notice.tail = (notice.tail or "") + tail

        for element in doc.iter():
            element.attrib.pop(PRIVATE_LINK_BINDING_ATTRIBUTE, None)

    def _discard_external_link_notices(self, doc):
        """Remove notices produced by an old pre/postprocessor.

        Legacy cleaning configs sometimes inserted a notice through an
        element processor.  Those notices are replaced by the configured
        trusted template, never kept alongside it.
        """

        policy = self._get_notice_policy()
        if policy is None:
            return
        notices = [
            element for element in doc.iterdescendants() if policy.is_notice(element)
        ]
        for notice in notices:
            if notice.getparent() is not None:
                _remove_preserving_tail(notice)

    def _parse_for_diagnostics(self, html):
        if self.keep_typographic_whitespace:
            html = unicodedata.normalize("NFC", html)
        else:
            html = unicodedata.normalize("NFKC", html)
        wrapped = "<div>%s</div>" % html
        try:
            return lxml.html.fromstring(wrapped)
        except Exception:
            from lxml.html import soupparser  # noqa: PLC0415

            return soupparser.fromstring(wrapped)

    def _link_notice_issues(self, html):
        policy = self._get_notice_policy()
        if policy is None:
            return (), 0
        doc = self._parse_for_diagnostics(html)

        link_binding_counts = {}
        link_href_counts = {}
        for link in doc.iter("a"):
            binding = normalize_binding(policy.link_id(link))
            if binding:
                link_binding_counts[binding] = link_binding_counts.get(binding, 0) + 1
            href = link.get("href")
            if href:
                link_href_counts[href] = link_href_counts.get(href, 0) + 1

        notice_bindings = set()
        notice_urls = set()
        adjacent_links = set()
        for element in doc.iterdescendants():
            if not policy.is_notice(element):
                continue
            binding = normalize_binding(policy.notice_id(element))
            if binding:
                notice_bindings.add(binding)
            else:
                url = policy.notice_url(element)
                if url:
                    notice_urls.add(url)
                else:
                    link = _adjacent_link(element)
                    if link is not None:
                        adjacent_links.add(link)

        issues = []
        checked = 0
        index = 0
        for link in doc.iter("a"):
            href = link.get("href")
            if href is None or not policy.is_external_href(
                self.sanitize_href(href), link
            ):
                continue
            checked += 1
            index += 1
            binding = normalize_binding(policy.link_id(link))
            covered = bool(
                binding
                and binding in notice_bindings
                and link_binding_counts.get(binding) == 1
            )
            if not covered:
                covered = href in notice_urls and link_href_counts.get(href) == 1
            if not covered:
                covered = link in adjacent_links
            if not covered:
                issues.append(
                    LinkNoticeIssue(
                        href=href,
                        text=link.text_content(),
                        index=index,
                    )
                )
        return tuple(issues), checked

    def diagnose_link_notices(self, html, *, unique=False):
        """Return only the external link sources which still need a notice.

        A notice only counts when it is a structured notice with a binding
        (or, for migration, a legacy notice adjacent to the link).  Text
        which merely resembles the configured template never counts.
        """

        issues, _checked = self._link_notice_issues(html)
        sources = [issue.href for issue in issues]
        if unique:
            sources = list(dict.fromkeys(sources))
        return sources

    def link_notice_report(self, html):
        """Return a structured publish-time notice report."""

        issues, checked = self._link_notice_issues(html)
        return LinkNoticeReport(issues=issues, checked=checked)

    # Compatibility entry points used by publishing plugins.  They all
    # answer the same question: which link sources still need a notice?
    external_link_notice_diagnostics = diagnose_link_notices
    link_notice_diagnostics = diagnose_link_notices
    publish_diagnostics = diagnose_link_notices
    find_links_without_notice = diagnose_link_notices
    links_needing_notice = diagnose_link_notices
    diagnose = diagnose_link_notices

    def sanitize(self, html):  # noqa: C901 -- I know.
        """
        Clean HTML code from ugly copy-pasted CSS and empty elements

        Removes everything not explicitly allowed in ``self.allowed_tags``.

        Requires ``lxml`` and, for especially broken HTML, ``beautifulsoup4``.
        """

        # normalize unicode
        if self.keep_typographic_whitespace:
            html = unicodedata.normalize("NFC", html)
        else:
            html = unicodedata.normalize("NFKC", html)

        html = "<div>%s</div>" % html
        try:
            doc = lxml.html.fromstring(html)
            lxml.html.tostring(doc, encoding="utf-8")
        except Exception:
            from lxml.html import soupparser  # noqa: PLC0415

            doc = soupparser.fromstring(html)

        lxml.html.clean.Cleaner(
            remove_unknown_tags=False,
            # Remove style *tags* if not explicitly allowed
            style="style" not in self.tags,
            # Do not strip out style attributes; we still need the style
            # information to convert spans into em/strong tags
            safe_attrs_only=False,
            inline_style=False,
            # Do not strip all form tags; we will filter them below
            forms=False,
            host_whitelist=self.embedded_hosts,
        )(doc)

        if self._get_notice_policy() is not None:
            self._prepare_external_link_notices(doc)

        # walk the tree recursively, because we want to be able to remove
        # previously emptied elements completely
        backlog = deque(doc.iterdescendants())

        doc = self.normalize_whitespace(doc)

        while True:
            try:
                element = backlog.pop()
            except IndexError:
                break

            for processor in self.element_preprocessors:
                element = processor(element)

            if self.drop_disallowed_contents and element.tag not in self.tags:
                element.drop_tree()
                continue

            element = self.normalize_whitespace(element)

            # remove empty tags if they are not explicitly allowed
            if (
                (not element.text or self.only_whitespace_re.match(element.text))
                and element.tag not in self.empty
                and not len(element)
            ):
                element.drop_tag()
                continue

            # remove tags which only contain whitespace and/or <br>s
            if (
                element.tag not in self.empty
                and self.only_whitespace_re.match(element.text or "")
                and {e.tag for e in element} <= self.whitespace
                and all(self.only_whitespace_re.match(e.tail or "") for e in element)
            ):
                element.drop_tree()
                continue

            if element.tag in {"li", "p"}:
                # remove p-in-li and p-in-p tags
                for p in element.findall("p"):
                    if getattr(p, "text", None):
                        p.text = " " + p.text + " "
                    p.drop_tag()

                # remove list markers, maybe copy-pasted from word or whatever
                if element.text:
                    element.text = filter_control_characters(
                        re.sub(r"^\s*(-|\*|&#183;)\s+", "", element.text)
                    )

            elif element.tag in self.whitespace:
                # Drop the next element if
                # 1. it is a <br> too and 2. there is no content in-between
                nx = element.getnext()
                if (
                    nx is not None
                    and nx.tag == element.tag
                    and (
                        not element.tail or self.only_whitespace_re.match(element.tail)
                    )
                ):
                    nx.drop_tag()

            if not element.text:
                # No text before first child and first child is a <br>: Drop it
                first = next(iter(element), None)
                if first is not None and first.tag in self.whitespace:
                    first.drop_tag()
                    # Maybe we have more than one <br>
                    backlog.append(element)
                    continue

            if element.tag in (self.tags - self.separate):
                # Check whether we should merge adjacent elements of the same
                # tag type
                nx = element.getnext()
                if (
                    self.only_whitespace_re.match(element.tail or "")
                    and nx is not None
                    and nx.tag == element.tag
                    and self.is_mergeable(element, nx)
                ):
                    # Yes, we should. Tail is empty, that is, no text between
                    # tags of a mergeable type.
                    if nx.text:
                        if len(element):
                            list(element)[-1].tail = "{}{}".format(
                                list(element)[-1].tail or "",
                                nx.text,
                            )
                        else:
                            element.text = "{}{}{}".format(
                                element.text or "", element.tail or "", nx.text
                            )

                    for child in nx:
                        element.append(child)

                    # tail is merged with previous element.
                    element.tail = nx.tail
                    nx.getparent().remove(nx)

                    # Process element again
                    backlog.append(element)
                    continue

            for processor in self.element_postprocessors:
                element = processor(element)

            # remove all attributes which are not explicitly allowed
            allowed = self.attributes.get(element.tag, [])
            for key in element.keys():  # noqa: SIM118 (do not remove .keys())
                if key == PRIVATE_LINK_BINDING_ATTRIBUTE:
                    # Internal state used to migrate a pre-existing binding.
                    continue
                if key not in allowed:
                    del element.attrib[key]
                elif not self.keep_typographic_whitespace:
                    element.set(key, self.whitespace_re.sub(" ", element.get(key)))

            # Clean hrefs so that they are benign
            href = element.get("href")
            if href is not None:
                element.set("href", self.sanitize_href(href))

            element = self.normalize_whitespace(element)

        if self._get_notice_policy() is not None:
            self._discard_external_link_notices(doc)

        if self.autolink is True:
            lxml.html.clean.autolink(doc)
        elif isinstance(self.autolink, dict):
            lxml.html.clean.autolink(doc, **self.autolink)

        # Run cleaner again, but this time with even more strict settings
        lxml.html.clean.Cleaner(
            allow_tags=self.tags,
            remove_unknown_tags=False,
            safe_attrs_only=False,  # Our attributes allowlist is sufficient.
            add_nofollow=self.add_nofollow,
            forms=False,
            host_whitelist=self.embedded_hosts,
        )(doc)

        if self._get_notice_policy() is not None:
            self._insert_external_link_notices(doc)

        html = lxml.html.tostring(doc, encoding="unicode")

        # add a space before the closing slash in empty tags
        html = re.sub(r"<([^/>]+)/>", r"<\1 />", html)

        # remove wrapping tag needed by XML parser
        html = re.sub(r"^<div>|</div>$", "", html)

        return html
