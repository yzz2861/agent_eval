from __future__ import annotations

from collections.abc import Awaitable
from collections.abc import Callable
from collections.abc import Iterable
from collections.abc import Mapping
from copy import deepcopy
import hashlib
from typing import Any

from falcon import errors
from falcon._typing import _UNSET
from falcon._typing import UnsetOr
from falcon.constants import DEFAULT_MEDIA_TYPE
from falcon.media.base import BaseHandler
from falcon.util.structures import ETag

__all__ = ('MediaEntity', 'MediaRepresentation')

MediaSelector = Callable[[Any], Any]


class MediaRepresentation:
    """An independently selectable representation of response media."""

    __slots__ = ('close', 'etag', 'media', 'name', 'rendered', 'weak')

    def __init__(
        self,
        media: Any,
        *,
        name: str = 'default',
        etag: str | None = None,
        weak: bool = False,
        close: Callable[[], Any | Awaitable[Any]] | None = None,
    ) -> None:
        self.media = media
        self.name = name
        self.etag = etag
        self.weak = weak
        self.close = close
        self.rendered: UnsetOr[bytes] = _UNSET

    def get_etag(self, handler: BaseHandler, content_type: str) -> str:
        """Return the representation ETag, rendering it when necessary."""
        if self.etag is None:
            rendered = self.render(handler, content_type)
            digest = hashlib.sha256(rendered).hexdigest()
            self.etag = f'{digest[:16]}-{len(rendered):x}'

        return self.etag

    def render(self, handler: BaseHandler, content_type: str) -> bytes:
        """Serialize and cache the representation using a media handler."""
        if self.rendered is _UNSET:
            self.rendered = handler.serialize(self.media, content_type)

        return self.rendered

    async def render_async(self, handler: BaseHandler, content_type: str) -> bytes:
        """Asynchronously serialize and cache the representation."""
        if self.rendered is _UNSET:
            self.rendered = await handler.serialize_async(self.media, content_type)

        return self.rendered

    async def get_etag_async(self, handler: BaseHandler, content_type: str) -> str:
        """Asynchronously return the representation ETag."""
        if self.etag is None:
            rendered = await self.render_async(handler, content_type)
            digest = hashlib.sha256(rendered).hexdigest()
            self.etag = f'{digest[:16]}-{len(rendered):x}'

        return self.etag


class MediaEntity:
    """Manage snapshots and derived representations of response media."""

    __slots__ = ('_closed', '_representations', '_value')

    def __init__(self, value: Any) -> None:
        self._value = value
        self._representations: dict[str, MediaRepresentation] = {}
        self._closed = False

    def capture(
        self,
        name: str,
        *,
        fields: Iterable[str] | None = None,
        selector: MediaSelector | None = None,
        deep: bool = True,
        etag: str | None = None,
        weak: bool = False,
        close: Callable[[], Any | Awaitable[Any]] | None = None,
    ) -> MediaRepresentation:
        """Capture a media representation from the current value."""
        if selector is not None:
            media = selector(self._value)
        elif fields is not None:
            if not isinstance(self._value, Mapping):
                raise TypeError('field selection requires a mapping media value')

            media = {field: self._value[field] for field in fields}
        else:
            media = self._value

        if deep:
            media = deepcopy(media)

        representation = MediaRepresentation(
            media,
            name=name,
            etag=etag,
            weak=weak,
            close=close,
        )
        self._representations[name] = representation
        return representation

    def close(self) -> None:
        """Close all representation resources exactly once."""
        if self._closed:
            return

        self._closed = True
        for representation in self._representations.values():
            if representation.close is not None:
                representation.close()

    async def close_async(self) -> None:
        """Asynchronously close all representation resources once."""
        if self._closed:
            return

        self._closed = True
        for representation in self._representations.values():
            if representation.close is not None:
                result = representation.close()
                if result is not None:
                    await result

    def get(self, name: str = 'default') -> MediaRepresentation:
        """Get a captured representation by name."""
        try:
            return self._representations[name]
        except KeyError:
            raise KeyError(f'unknown media representation: {name}')

    def render(self, handler: BaseHandler, content_type: str) -> bytes:
        """Render the currently selected representation."""
        return self._ensure_default().render(handler, content_type)

    async def render_async(self, handler: BaseHandler, content_type: str) -> bytes:
        """Asynchronously render the currently selected representation."""
        return await self._ensure_default().render_async(handler, content_type)

    def select(self, name: str = 'default') -> MediaRepresentation:
        """Select the representation that should be rendered."""
        representation = self.get(name)
        self._representations.pop(name)
        ordered = {name: representation}
        ordered.update(self._representations)
        self._representations = ordered
        return representation

    def _ensure_default(self) -> MediaRepresentation:
        if not self._representations:
            representation = MediaRepresentation(self._value, name='default')
            self._representations['default'] = representation
            return representation

        return next(iter(self._representations.values()))

    def apply_conditional(
        self,
        request: Any,
        response: Any,
        *,
        name: str = 'default',
        handler: BaseHandler | None = None,
        content_type: str | None = None,
    ) -> bool:
        """Apply request preconditions and return whether a body is sent."""
        representation = self.select(name)
        content_type = response.content_type or DEFAULT_MEDIA_TYPE
        if handler is None:
            handler, _, _ = response.options.media_handlers._resolve(
                content_type, response.options.default_media_type
            )

        etag = representation.get_etag(handler, content_type)
        response.etag = _format_etag(etag, representation.weak)

        if_match = getattr(request, 'if_match', None)
        if if_match and not _matches(if_match, etag, representation.weak):
            self.close()
            raise errors.HTTPPreconditionFailed()

        if_none_match = getattr(request, 'if_none_match', None)
        if if_none_match and _matches(if_none_match, etag, representation.weak):
            response.status = '304 Not Modified'
            response.delete_header('Content-Type')
            return False

        response.content_type = content_type
        return True

    async def apply_conditional_async(
        self,
        request: Any,
        response: Any,
        *,
        name: str = 'default',
        handler: BaseHandler | None = None,
        content_type: str | None = None,
    ) -> bool:
        """Asynchronously apply request preconditions to a representation."""
        representation = self.select(name)
        content_type = response.content_type or DEFAULT_MEDIA_TYPE
        if handler is None:
            handler, _, _ = response.options.media_handlers._resolve(
                content_type, response.options.default_media_type
            )

        etag = await representation.get_etag_async(handler, content_type)
        response.etag = _format_etag(etag, representation.weak)

        if_match = getattr(request, 'if_match', None)
        if if_match and not _matches(if_match, etag, representation.weak):
            await self.close_async()
            raise errors.HTTPPreconditionFailed()

        if_none_match = getattr(request, 'if_none_match', None)
        if if_none_match and _matches(if_none_match, etag, representation.weak):
            response.status = '304 Not Modified'
            response.delete_header('Content-Type')
            return False

        response.content_type = content_type
        return True

    @property
    def selected(self) -> MediaRepresentation:
        """The representation currently selected for response rendering."""
        return self._ensure_default()

    @property
    def value(self) -> Any:
        """The mutable media value owned by this entity."""
        return self._value


def _matches(
    preconditions: Iterable[Any], etag: str, representation_weak: bool
) -> bool:
    for precondition in preconditions:
        if precondition == '*':
            return True

        if precondition == etag and not (
            representation_weak and getattr(precondition, 'is_weak', False)
        ):
            return True

    return False


def _format_etag(etag: str, weak: bool) -> str:
    parsed = ETag.loads(etag)
    parsed.is_weak = weak
    return parsed.dumps()
