# -*- coding: utf-8 -*-

from __future__ import absolute_import

from .utils import get_bytes

# Per-plugin check outcomes.
NO_MATCH = 'no_match'
MATCHED = 'matched'
UNCHECKED = 'unchecked'

# Report-level outcome used when at least one responsibility is unchecked.
INCONCLUSIVE = 'inconclusive'

# Maximum characters kept from a plugin error message so evidence stays
# small and deterministic even with pathological plugins.
MAX_ERROR_CHARS = 128


class PluginCheck(object):
    """
    Immutable evidence produced by a single format matcher plugin.

    Attributes:
        plugin: frozen matcher instance that owns this format responsibility.
        mime: MIME identifier of the plugin at check time.
        extension: file extension identifier of the plugin at check time.
        status: one of NO_MATCH, MATCHED or UNCHECKED.
        error: error message captured from a failing plugin, otherwise None.
    """

    __slots__ = ('plugin', 'mime', 'extension', 'status', 'error')

    def __init__(self, plugin, mime, extension, status, error=None):
        self.plugin = plugin
        self.mime = mime
        self.extension = extension
        self.status = status
        self.error = error

    @property
    def checked(self):
        return self.status != UNCHECKED

    @property
    def failure(self):
        return self.status == UNCHECKED

    def as_dict(self):
        return {
            'mime': self.mime,
            'extension': self.extension,
            'status': self.status,
            'error': self.error,
        }

    def __repr__(self):
        return 'PluginCheck(mime=%r, extension=%r, status=%r, error=%r)' % (
            self.mime, self.extension, self.status, self.error
        )


class MatchReport(object):
    """
    Completeness result of running a frozen plugin manifest against one input.

    The report never treats an unchecked format responsibility as a negative:
    a release decision is only possible when every plugin was actually checked.

    Attributes:
        match: matched Type instance. Otherwise None.
        status: MATCHED, NO_MATCH when every plugin was checked, or
            INCONCLUSIVE when at least one plugin could not be checked.
        checks: tuple of PluginCheck entries, one per frozen plugin.
    """

    __slots__ = ('match', 'status', 'checks')

    def __init__(self, match, status, checks):
        self.match = match
        self.status = status
        self.checks = tuple(checks)

    @property
    def complete(self):
        return all(check.checked for check in self.checks)

    @property
    def has_match(self):
        return self.status == MATCHED and self.match is not None

    @property
    def definite_no_match(self):
        return self.status == NO_MATCH and self.complete

    @property
    def unchecked(self):
        return tuple(check for check in self.checks if check.failure)

    @property
    def failures(self):
        return self.unchecked

    @property
    def checked(self):
        return tuple(check for check in self.checks if check.checked)

    def can_release(self):
        """
        Release policy: only a fully checked, definite match may be released.
        A missing format responsibility is an unknown, never a negative.
        """
        return self.has_match and self.complete

    def as_dict(self):
        return {
            'status': self.status,
            'match': None if self.match is None else {
                'mime': self.match.mime,
                'extension': self.match.extension,
            },
            'complete': self.complete,
            'checks': [check.as_dict() for check in self.checks],
        }

    def __repr__(self):
        return 'MatchReport(status=%r, match=%r, checks=%d)' % (
            self.status,
            None if self.match is None else self.match.mime,
            len(self.checks),
        )


def _short_error(error):
    message = '%s: %s' % (type(error).__name__, error)
    if len(message) > MAX_ERROR_CHARS:
        message = message[:MAX_ERROR_CHARS]
    return message


def safe_match(obj, matchers=None):
    """
    Explicit safe entry point.

    Freezes the plugin manifest for the call, then runs every plugin and
    records per-plugin evidence instead of aborting at the first failure.
    Normal plugins keep producing evidence; a plugin that raises is recorded
    as UNCHECKED and never contaminates later plugins or later requests.

    Args:
        obj: path to file, bytes or bytearray.
        matchers: iterable of Type instances. Defaults to the full manifest.

    Returns:
        MatchReport with MATCHED, NO_MATCH or INCONCLUSIVE status.

    Raises:
        TypeError: if obj is not a supported type.
    """
    from .types import TYPES

    if matchers is None:
        matchers = TYPES
    # Freeze the manifest and its format responsibilities for this call.
    frozen_matchers = tuple(matchers)

    buf = get_bytes(obj)

    checks = []
    matched = None
    for plugin in frozen_matchers:
        mime = plugin.mime
        extension = plugin.extension
        try:
            hit = plugin.match(buf)
        except Exception as error:  # noqa: BLE001 - evidence, not a crash
            checks.append(PluginCheck(
                plugin, mime, extension, UNCHECKED, _short_error(error)
            ))
            continue

        if hit:
            checks.append(PluginCheck(plugin, mime, extension, MATCHED))
            if matched is None:
                matched = plugin
        else:
            checks.append(PluginCheck(plugin, mime, extension, NO_MATCH))

    if matched is not None:
        status = MATCHED
    elif any(check.failure for check in checks):
        status = INCONCLUSIVE
    else:
        status = NO_MATCH

    return MatchReport(matched, status, checks)


def safe_guess(obj, matchers=None):
    """
    Safe counterpart of filetype.guess().

    Returns:
        MatchReport for supported inputs, otherwise a complete empty report
        mirroring the legacy falsy-input behavior of guess().
    """
    if not obj:
        return MatchReport(None, NO_MATCH, ())
    return safe_match(obj, matchers)


def plugin_manifest(matchers=None):
    """
    Returns a frozen snapshot of the plugin manifest and the format
    responsibility (mime, extension) owned by each plugin.
    """
    from .types import TYPES

    if matchers is None:
        matchers = TYPES
    return tuple(
        (plugin, plugin.mime, plugin.extension)
        for plugin in tuple(matchers)
    )

