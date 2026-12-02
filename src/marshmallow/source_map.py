"""Utilities for tracking the provenance of data transformed by ``pre_load`` hooks.

A `SourceMap` lets ``pre_load`` hooks describe where each value in the
processed ("cleaned") data originally came from in the input payload, so that
validation errors can be reported against the original locations.
"""

from __future__ import annotations

import typing

from marshmallow.error_store import copy_containers, merge_errors

#: A single component of a path into a (possibly nested) payload:
#: either a mapping key or a list index.
PathComponent = str | int
#: A path into a (possibly nested) payload.
Path = tuple[PathComponent, ...]
#: Anything that can be interpreted as a path: a single key or index or a
#: sequence of keys/indices.
PathLike = PathComponent | typing.Sequence[PathComponent]


def _normalize_path(path: PathLike) -> Path:
    if isinstance(path, (str, int)):
        return (path,)
    return tuple(path)


def _walk_errors(
    errors: typing.Any, path: Path = ()
) -> typing.Iterator[tuple[Path, typing.Any]]:
    """Yield ``(path, messages)`` pairs for every leaf in an errors structure."""
    if isinstance(errors, dict):
        for key, value in errors.items():
            yield from _walk_errors(value, (*path, key))
    else:
        yield path, errors


def _nest(path: Path, messages: typing.Any) -> dict:
    """Build a nested errors structure from a path and leaf messages."""
    result = messages
    for component in reversed(path):
        result = {component: result}
    return result


class SourceMap:
    """Records where values in ``pre_load``-processed data came from in the
    original input payload.

    Locations are expressed as paths: a single key or index, or a sequence of
    keys and list indices for nested locations.

    A ``SourceMap`` is passed to ``pre_load`` hooks declared with
    ``pass_sources=True`` as the ``sources`` keyword argument. When loading a
    collection, per-item hooks receive a scoped view that transparently
    prefixes recorded paths with the item's index, so hooks can record
    item-relative locations.

    Recording multiple sources for the same cleaned location keeps all of
    them: conflicting sources are stored side by side, and errors for that
    location are reported against every recorded source.
    """

    def __init__(self) -> None:
        self._sources: dict[Path, list[Path]] = {}

    def record(self, cleaned: PathLike, original: PathLike) -> None:
        """Record that the value at ``cleaned`` in the processed data
        originates from ``original`` in the input payload.

        :param cleaned: Location in the processed (cleaned) data.
        :param original: Location in the original input payload.
        """
        cleaned_path = _normalize_path(cleaned)
        original_path = _normalize_path(original)
        sources = self._sources.setdefault(cleaned_path, [])
        if original_path not in sources:
            sources.append(original_path)

    def sources_for(self, cleaned: PathLike) -> list[Path]:
        """Return the original locations recorded for a cleaned location."""
        return list(self._sources.get(_normalize_path(cleaned), ()))

    def at(self, prefix: PathLike) -> SourceMap:
        """Return a scoped view that prefixes recorded paths with ``prefix``.

        Used internally to give per-item hooks an item-relative view when
        loading collections.
        """
        return _ScopedSourceMap(self, _normalize_path(prefix))

    def remap_errors(self, errors: dict) -> dict:
        """Return an errors structure with cleaned locations replaced by their
        recorded original locations.

        Locations without a recorded source are kept as-is. Locations with
        multiple recorded sources are reported against every source.
        """
        if not self._sources or not errors:
            return errors
        remapped: dict = {}
        for path, messages in _walk_errors(errors):
            sources = self._sources.get(path)
            if sources:
                for source in sources:
                    remapped = merge_errors(
                        remapped, _nest(source, copy_containers(messages))
                    )
            else:
                remapped = merge_errors(
                    remapped, _nest(path, copy_containers(messages))
                )
        return remapped


class _ScopedSourceMap(SourceMap):
    """A view of a `SourceMap` that prefixes all recorded paths."""

    def __init__(self, source_map: SourceMap, prefix: Path) -> None:
        self._source_map = source_map
        self._prefix = prefix

    def record(self, cleaned: PathLike, original: PathLike) -> None:
        self._source_map.record(
            (*self._prefix, *_normalize_path(cleaned)),
            (*self._prefix, *_normalize_path(original)),
        )

    def sources_for(self, cleaned: PathLike) -> list[Path]:
        return self._source_map.sources_for((*self._prefix, *_normalize_path(cleaned)))

    def at(self, prefix: PathLike) -> SourceMap:
        return _ScopedSourceMap(
            self._source_map, (*self._prefix, *_normalize_path(prefix))
        )
