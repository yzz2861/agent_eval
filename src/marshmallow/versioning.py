"""Helpers for versioned schema wire formats.

Versioning is opt-in. A schema becomes version-aware by declaring
``class Meta: version = ...`` (or a ``VERSION`` class attribute) and by
implementing :meth:`~marshmallow.Schema.upgrade` and
:meth:`~marshmallow.Schema.downgrade` hooks. Fields owned by older peers can
be declared with :class:`~marshmallow.fields.Historical`.
"""

from marshmallow.fields import Historical, Legacy, Preserve
from marshmallow.schema import Schema, VersionedSchema

__all__ = [
    "Historical",
    "Legacy",
    "Preserve",
    "Schema",
    "VersionedSchema",
]
