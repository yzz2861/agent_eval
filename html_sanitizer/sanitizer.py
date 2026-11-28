import re
import unicodedata
from collections import deque

import lxml.html
import lxml.html.clean

from .manifest import (
    TRACKING_ATTRIBUTE,
    RetainedElement,
    SanitizationManifest,
    SanitizationResult,
    SourceElement,
    content_digest,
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


def coerce_to_set(value):
    if isinstance(value, set):
        return value
    elif isinstance(value, tuple | list):
        return set(value)
    raise TypeError(f"Expected a set but got value {value!r} of type {type(value)}")


class _SourceTracker:
    def __init__(self, doc):
        self.doc = doc
        self.elements = {}
        self.sources = {}
        self.safe_consumed = set()
        self.known_removed = set()
        self.pre_removed = set()
        self.removed = set()
        for index, element in enumerate(doc.iterdescendants()):
            element_id = f"source-{index + 1}"
            element.set(TRACKING_ATTRIBUTE, element_id)
            parent = element.getparent()
            parent_id = (
                parent.get(TRACKING_ATTRIBUTE)
                if parent is not None and parent is not doc
                else None
            )
            self.elements[element_id] = element
            self.sources[element_id] = SourceElement(
                element_id=element_id,
                tag=element.tag,
                attributes={
                    key: value
                    for key, value in element.attrib.items()
                    if key != TRACKING_ATTRIBUTE
                },
                parent_id=parent_id,
            )

    def id_of(self, element):
        return element.get(TRACKING_ATTRIBUTE)

    def consume(self, element):
        element_id = self.id_of(element)
        if element_id:
            self.safe_consumed.add(element_id)

    def remove(self, element):
        element_id = self.id_of(element)
        if not element_id:
            return
        self.known_removed.add(element_id)
        self.removed.add(element_id)
        for descendant in element.iterdescendants():
            descendant_id = self.id_of(descendant)
            if descendant_id:
                self.known_removed.add(descendant_id)
                self.removed.add(descendant_id)

    def mark_pre_removed(self, element_ids):
        self.pre_removed.update(element_ids)

    def finish(self, *, settings, sanitized_html):
        sources = []
        for element_id, _element in sorted(
            self.elements.items(), key=lambda item: int(item[0].split("-", 1)[1])
        ):
            sources.append(self.sources[element_id])

        retained_elements = {
            element_id: element
            for element in self.doc.iterdescendants()
            if (element_id := self.id_of(element))
        }
        retained = []
        for element_id, element in retained_elements.items():
            source = self.sources[element_id]
            retained.append(
                RetainedElement(
                    element_id=element_id,
                    tag=element.tag,
                    attributes={
                        key: value
                        for key, value in element.attrib.items()
                        if key != TRACKING_ATTRIBUTE
                    },
                    parent_id=source.parent_id,
                    is_empty=not bool(element.text_content().strip()),
                )
            )
            self.safe_consumed.add(element_id)

        for element_id, element in self.elements.items():
            if element_id not in retained_elements:
                self.removed.add(element_id)
                if (
                    element_id not in self.known_removed
                    and element_id not in self.pre_removed
                    and element.text_content().strip()
                ):
                    self.safe_consumed.add(element_id)

        retained.sort(key=lambda item: int(item.element_id.split("-", 1)[1]))
        sources.sort(key=lambda item: int(item.element_id.split("-", 1)[1]))
        return SanitizationManifest(
            sources=tuple(sources),
            retained=tuple(retained),
            consumed=tuple(
                sorted(
                    self.safe_consumed,
                    key=lambda value: int(value.split("-", 1)[1]),
                )
            ),
            removed=tuple(sorted(self.removed, key=lambda value: int(value.split("-", 1)[1]))),
            allowed_tags=frozenset(settings.tags),
            allowed_empty=frozenset(settings.empty),
            allowed_attributes={
                tag: frozenset(attributes)
                for tag, attributes in settings.attributes.items()
            },
            embedded_hosts=frozenset(settings.embedded_hosts),
            drop_disallowed_contents=settings.drop_disallowed_contents,
            content_sha256=sanitized_html,
        )


class Sanitizer:
    def __init__(self, settings=None):
        self.__dict__.update(DEFAULT_SETTINGS)
        self.__dict__.update(settings or {})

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

    def sanitize_with_manifest(self, html):
        sanitized_html, tracker = self._sanitize(html, track_sources=True)
        manifest = tracker.finish(
            settings=self,
            sanitized_html=content_digest(sanitized_html),
        )
        sanitized_html = self._remove_tracking_attributes(tracker.doc)
        return SanitizationResult(
            html=sanitized_html,
            manifest=manifest,
        )

    def sanitize(self, html):
        """
        Clean HTML code from ugly copy-pasted CSS and empty elements

        Removes everything not explicitly allowed in ``self.allowed_tags``.

        Requires ``lxml`` and, for especially broken HTML, ``beautifulsoup4``.
        """
        return self._sanitize(html, track_sources=False)[0]

    def _sanitize(self, html, *, track_sources):  # noqa: C901 -- I know.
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

        tracker = _SourceTracker(doc) if track_sources else None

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

        if tracker is not None:
            tracked_ids = {tracker.id_of(element) for element in doc.iterdescendants()}
            tracker.mark_pre_removed(
                element_id
                for element_id in tracker.elements
                if element_id not in tracked_ids
            )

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
                if tracker is not None:
                    tracker.remove(element)
                element.drop_tree()
                continue

            element = self.normalize_whitespace(element)

            # remove empty tags if they are not explicitly allowed
            if (
                (not element.text or self.only_whitespace_re.match(element.text))
                and element.tag not in self.empty
                and not len(element)
            ):
                if tracker is not None:
                    tracker.remove(element)
                element.drop_tag()
                continue

            # remove tags which only contain whitespace and/or <br>s
            if (
                element.tag not in self.empty
                and self.only_whitespace_re.match(element.text or "")
                and {e.tag for e in element} <= self.whitespace
                and all(self.only_whitespace_re.match(e.tail or "") for e in element)
            ):
                if tracker is not None:
                    tracker.remove(element)
                element.drop_tree()
                continue

            if element.tag in {"li", "p"}:
                # remove p-in-li and p-in-p tags
                for p in element.findall("p"):
                    if p.text:
                        p.text = " " + p.text + " "
                        if tracker is not None:
                            tracker.consume(p)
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
                    if tracker is not None:
                        tracker.consume(nx)
                    nx.drop_tag()

            if not element.text:
                # No text before first child and first child is a <br>: Drop it
                first = next(iter(element), None)
                if first is not None and first.tag in self.whitespace:
                    if tracker is not None:
                        tracker.consume(first)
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
                    if tracker is not None:
                        tracker.consume(nx)
                    nx.getparent().remove(nx)

                    # Process element again
                    backlog.append(element)
                    continue

            for processor in self.element_postprocessors:
                element = processor(element)

            # remove all attributes which are not explicitly allowed
            allowed = self.attributes.get(element.tag, [])
            if tracker is not None:
                allowed = {*allowed, TRACKING_ATTRIBUTE}
            for key in element.keys():  # noqa: SIM118 (do not remove .keys())
                if key not in allowed:
                    del element.attrib[key]
                elif not self.keep_typographic_whitespace:
                    element.set(key, self.whitespace_re.sub(" ", element.get(key)))

            # Clean hrefs so that they are benign
            href = element.get("href")
            if href is not None:
                element.set("href", self.sanitize_href(href))

            element = self.normalize_whitespace(element)
            if tracker is not None:
                tracker.consume(element)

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

        if tracker is not None:
            tracked_ids = {tracker.id_of(element) for element in doc.iterdescendants()}
            for element_id, element in tracker.elements.items():
                if element_id not in tracked_ids:
                    tracker.remove(element)

        html = lxml.html.tostring(doc, encoding="unicode")

        # add a space before the closing slash in empty tags
        html = re.sub(r"<([^/>]+)/>", r"<\1 />", html)

        # remove wrapping tag needed by XML parser
        html = re.sub(r"^<div>|</div>$", "", html)

        return html, tracker

    @staticmethod
    def _remove_tracking_attributes(doc):
        for element in doc.iterdescendants():
            element.attrib.pop(TRACKING_ATTRIBUTE, None)
        html = lxml.html.tostring(doc, encoding="unicode")
        html = re.sub(r"<([^/>]+)/>", r"<\1 />", html)
        return re.sub(r"^<div>|</div>$", "", html)
