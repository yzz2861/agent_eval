from dataclasses import dataclass
from hashlib import sha256


TRACKING_ATTRIBUTE = "data-html-sanitizer-source-id"


@dataclass(frozen=True)
class SourceElement:
    element_id: str
    tag: str
    attributes: dict[str, str]
    parent_id: str | None


@dataclass(frozen=True)
class RetainedElement:
    element_id: str
    tag: str
    attributes: dict[str, str]
    parent_id: str | None
    is_empty: bool


@dataclass(frozen=True)
class SanitizationManifest:
    sources: tuple[SourceElement, ...]
    retained: tuple[RetainedElement, ...]
    consumed: tuple[str, ...]
    removed: tuple[str, ...]
    allowed_tags: frozenset[str]
    allowed_empty: frozenset[str]
    allowed_attributes: dict[str, frozenset[str]]
    embedded_hosts: frozenset[str]
    drop_disallowed_contents: bool
    content_sha256: str

    def source_by_id(self, element_id: str) -> SourceElement:
        for source in self.sources:
            if source.element_id == element_id:
                return source
        raise KeyError(element_id)

    def retained_by_id(self, element_id: str) -> RetainedElement:
        for retained in self.retained:
            if retained.element_id == element_id:
                return retained
        raise KeyError(element_id)


@dataclass(frozen=True)
class SanitizationResult:
    html: str
    manifest: SanitizationManifest


def content_digest(html: str) -> str:
    return sha256(html.encode("utf-8")).hexdigest()
