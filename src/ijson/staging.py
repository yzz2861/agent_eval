'''
Offline, bounded staging for records whose authorization is known only
after their contents have been read.

Some streams carry large records where the sensitivity (or classification)
field is stored at the very end of the record.  A consumer that forwards
fields as they are parsed would leak the leading fields before it can decide
whether the record is public.  The helpers in this module keep the record in
a local, size-bounded staging area until the classification is available and
the caller's policy has been applied.

The public entry points mirror the normal ijson interfaces:

* ``staged_items`` yields whole records that passed the policy,
* ``staged_kvitems`` yields ``(key, value)`` pairs for those records,
* ``staged_parse`` yields parse events belonging to those records.

They are also attached to every backend by :func:`enrich_backend`, so the
usual ``*_coro``, ``*_gen`` and ``*_async`` variants exist as well.
'''

from collections import deque
from dataclasses import dataclass, field
from enum import Enum
import itertools

from ijson import common, utils


_MISSING = object()
_UNSET = object()


class StagingError(common.JSONError):
    '''Base class for staging related errors.'''


class StagingOverflow(StagingError):
    '''Raised when a record does not fit in the configured staging bound.'''


class MissingLevelError(StagingError):
    '''Raised when a record has no level and the policy says to fail.'''


class InvalidLevelPolicy(StagingError, ValueError):
    '''Raised for an unknown missing-level policy.'''


class MissingLevelPolicy(str, Enum):
    '''Policy to apply when a record carries no explicit level.'''

    REJECT = 'reject'
    ACCEPT = 'accept'
    ERROR = 'error'

    # Friendly aliases; Enum members with an existing value are aliases
    DROP = 'reject'
    DENY = 'reject'
    SKIP = 'reject'
    ALLOW = 'accept'
    PASS = 'accept'
    INCLUDE = 'accept'
    KEEP = 'accept'
    RAISE = 'error'
    FAIL = 'error'

    @classmethod
    def _missing_(cls, value):
        value = str(value).strip().lower()
        if value in _REJECT_POLICIES:
            return cls.REJECT
        if value in _ACCEPT_POLICIES:
            return cls.ACCEPT
        if value in _ERROR_POLICIES:
            return cls.ERROR
        return None


_REJECT_POLICIES = {'reject', 'drop', 'deny', 'skip', 'exclude', 'omit', 'ignore'}
_ACCEPT_POLICIES = {'accept', 'allow', 'pass', 'include', 'permit', 'keep'}
_ERROR_POLICIES = {'error', 'raise', 'fail', 'strict'}


def normalize_missing_policy(policy):
    '''Return a canonical missing-level policy value.'''
    if policy is None:
        return MissingLevelPolicy.REJECT
    if isinstance(policy, MissingLevelPolicy):
        return policy
    if callable(policy):
        return policy
    value = getattr(policy, 'value', policy)
    if value is not policy:
        policy = value
    if isinstance(policy, bool):
        return MissingLevelPolicy.ACCEPT if policy else MissingLevelPolicy.REJECT
    value = str(policy).strip().lower()
    if value in _REJECT_POLICIES:
        return MissingLevelPolicy.REJECT
    if value in _ACCEPT_POLICIES:
        return MissingLevelPolicy.ACCEPT
    if value in _ERROR_POLICIES:
        return MissingLevelPolicy.ERROR
    raise InvalidLevelPolicy(
        'unknown missing-level policy %r (expected reject, accept or error)' % (policy,)
    )


# Names commonly used for the deferred classification member.  They are only
# consulted when the caller did not name the field explicitly.
_LEVEL_KEYS = (
    'sensitivity', 'sensitivity_level', 'sensitivityLevel',
    'classification', 'classification_level', 'classificationLevel',
    'data_classification', 'dataClassification',
    'level', 'access_level', 'accessLevel', 'security_level',
    'securityLevel', 'visibility', 'permission', 'permissions',
    'acl', 'authorization', 'auth',
    'tier', 'clearance', 'security', 'sensitivity_label',
    'classification_label',
)
_LEVEL_KEYS_CASEFOLD = {key.casefold(): key for key in _LEVEL_KEYS}

# A record holding one of these values is public by default.  Callers should
# normally pass an explicit ``allowed_levels`` argument instead of relying on
# this convenience set.
_DEFAULT_ALLOWED_LEVELS = (
    'public', 'PUBLIC', 'Public', 'open', 'OPEN', 'unrestricted',
    'allow', 'allowed', 'granted', 'visible', 'read', 'authorized',
    'explicit', 'cleared',
    True, 0, '0',
)


def _as_size(value):
    if value is None:
        return None
    if isinstance(value, bool):
        return None if value else 0
    if isinstance(value, str):
        text = value.strip().upper()
        multipliers = (
            ('GB', 1024 ** 3), ('MB', 1024 ** 2), ('KB', 1024),
            ('G', 1024 ** 3), ('M', 1024 ** 2), ('K', 1024),
        )
        for suffix, multiplier in multipliers:
            if text.endswith(suffix):
                return int(float(text[:-len(suffix)].strip()) * multiplier)
    value = int(value)
    if value < 0:
        raise ValueError('staging bounds must not be negative')
    return value


def _value_size(value):
    '''A cheap, deterministic approximation used by the staging bound.'''
    if value is None:
        return 8
    if isinstance(value, str):
        return len(value)
    if isinstance(value, (bytes, bytearray)):
        return len(value)
    if isinstance(value, bool):
        return 5
    if isinstance(value, (int, float)):
        return len(repr(value))
    try:
        return len(repr(value))
    except Exception:
        return 64


def _event_size(prefix, event, value):
    return _value_size(prefix) + _value_size(event) + _value_size(value)


def _normalize_levels(levels):
    if levels is None or callable(levels):
        return levels
    if isinstance(levels, (str, bytes, bool, int, float)):
        return (levels,)
    try:
        return tuple(levels)
    except TypeError:
        return (levels,)


def _is_empty_level(level):
    if level is _MISSING or level is None:
        return True
    if isinstance(level, str):
        return not level.strip()
    if isinstance(level, (list, tuple, set, frozenset, dict)):
        return not level
    return False


def _lookup_member(record, name):
    if isinstance(record, dict):
        if name in record:
            return record[name]
        folded = name.casefold()
        for key, value in record.items():
            if isinstance(key, str) and key.casefold() == folded:
                return value
    elif isinstance(record, (list, tuple)):
        # Also accept a record represented as a list of (name, value) pairs.
        for entry in record:
            if isinstance(entry, (list, tuple)) and len(entry) == 2:
                key = entry[0]
                if isinstance(key, str) and key.casefold() == name.casefold():
                    return entry[1]
            elif isinstance(entry, dict):
                value = _lookup_member(entry, name)
                if value is not _MISSING:
                    return value
    return _MISSING


def _path_lookup(record, path):
    if isinstance(path, str):
        path = path.strip()
        if path.startswith('$'):
            path = path[1:].lstrip('.')
        if isinstance(record, dict) and path in record:
            return record[path]
    current = record
    for part in path.split('.'):
        if part == '':
            continue
        if isinstance(current, (list, tuple)) and part.lstrip('-').isdigit():
            try:
                current = current[int(part)]
            except IndexError:
                return _MISSING
            continue
        current = _lookup_member(current, part)
        if current is _MISSING:
            return _MISSING
    return current


def _auto_level(record):
    if isinstance(record, dict):
        for name in _LEVEL_KEYS:
            value = _lookup_member(record, name)
            if value is not _MISSING:
                return value
        for key, value in record.items():
            if isinstance(key, str) and any(
                token in key.casefold()
                for token in ('sensitiv', 'classif', 'access', 'permission',
                              'visibility', 'secrecy')
            ):
                return value
        # A few producers put the marker inside a trailing map member.
        for value in record.values():
            if isinstance(value, dict):
                nested = _auto_level(value)
                if nested is not _MISSING:
                    return nested
        return _MISSING
    if isinstance(record, (list, tuple)):
        if not record:
            return _MISSING
        tail = record[-1]
        if isinstance(tail, dict):
            nested = _auto_level(tail)
            if nested is not _MISSING:
                return nested
        if isinstance(tail, (list, tuple)):
            if len(tail) == 2 and isinstance(tail[0], str) \
                    and tail[0].casefold() in _LEVEL_KEYS_CASEFOLD:
                return tail[1]
            if tail and not isinstance(tail[0], (dict, list, tuple)):
                return tail[-1]
        return tail
    return _MISSING


def extract_level(record, level_field=None):
    '''Extract a record's level, returning ``_MISSING`` when absent.'''
    if level_field is None:
        return _auto_level(record)
    if callable(level_field):
        return level_field(record)
    if isinstance(level_field, (list, tuple)):
        for candidate in level_field:
            level = extract_level(record, candidate)
            if level is not _MISSING:
                return level
        return _MISSING
    if isinstance(level_field, int) and not isinstance(level_field, bool):
        if isinstance(record, (list, tuple)):
            try:
                return record[level_field]
            except IndexError:
                return _MISSING
        return _MISSING
    if isinstance(level_field, str):
        return _path_lookup(record, level_field)
    return _lookup_member(record, level_field) if isinstance(record, dict) else _MISSING


def _level_equals(level, candidate):
    level = getattr(level, 'value', level)
    candidate = getattr(candidate, 'value', candidate)
    if isinstance(level, str) and isinstance(candidate, str):
        return level.strip().casefold() == candidate.strip().casefold()
    if isinstance(level, bool) or isinstance(candidate, bool):
        return level is candidate or level == candidate
    if isinstance(level, (int, float)) and isinstance(candidate, str):
        try:
            return float(level) == float(candidate)
        except ValueError:
            return False
    if isinstance(candidate, (int, float)) and not isinstance(candidate, bool) \
            and isinstance(level, str):
        try:
            return float(level) == float(candidate)
        except ValueError:
            return False
    return level == candidate


def _level_allowed(level, allowed_levels):
    if allowed_levels is None:
        return not _is_empty_level(level)
    if callable(allowed_levels):
        return bool(allowed_levels(level))
    if isinstance(level, dict):
        for key in ('public', 'allow', 'allowed', 'granted', 'visible', 'read'):
            value = _lookup_member(level, key)
            if value is not _MISSING and not _is_empty_level(value):
                return bool(value)
        for key in _LEVEL_KEYS:
            value = _lookup_member(level, key)
            if value is not _MISSING:
                return _level_allowed(value, allowed_levels)
        return False
    if isinstance(level, (list, tuple, set, frozenset)):
        return any(_level_allowed(item, allowed_levels) for item in level)
    return any(_level_equals(level, candidate) for candidate in allowed_levels)


def _call_confirm(callback, record, level):
    '''Invoke a caller supplied confirmer, tolerating both 1/2 arg forms.'''
    try:
        result = callback(record, level)
    except TypeError as first_error:
        try:
            result = callback(record)
        except TypeError:
            raise first_error

    if result is None:
        return None, _UNSET
    if isinstance(result, bool):
        return result, _UNSET
    if isinstance(result, str):
        try:
            policy = normalize_missing_policy(result)
        except InvalidLevelPolicy:
            return True, result
        return policy is not MissingLevelPolicy.REJECT, _UNSET
    if isinstance(result, (tuple, list)) and len(result) == 2:
        if isinstance(result[0], bool):
            return result[0], result[1]
        if isinstance(result[1], bool):
            return result[1], result[0]
    if isinstance(result, dict):
        for key in ('allowed', 'authorized', 'approved', 'confirm', 'accept', 'release', 'public'):
            if key in result:
                projected = _UNSET
                for pkey in ('projection', 'value', 'record', 'payload', 'result'):
                    if pkey in result:
                        projected = result[pkey]
                        break
                return bool(result[key]), projected
        for pkey in ('projection', 'value', 'record', 'payload', 'result'):
            if pkey in result:
                return True, result[pkey]
    # A non-boolean result is treated as the public projection.
    return True, result


def _missing_decision(policy, record, level):
    policy = normalize_missing_policy(policy)
    if callable(policy):
        result = policy(record, level) if _accepts_two_args(policy) else policy(record)
        if isinstance(result, str):
            return normalize_missing_policy(result) is not MissingLevelPolicy.REJECT
        return bool(result)
    if policy is MissingLevelPolicy.ACCEPT:
        return True
    if policy is MissingLevelPolicy.ERROR:
        raise MissingLevelError('record has no explicit sensitivity level')
    return False


def _accepts_two_args(func):
    try:
        import inspect
        signature = inspect.signature(func)
    except (TypeError, ValueError):
        return True
    positional = [
        p for p in signature.parameters.values()
        if p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD)
    ]
    has_varargs = any(
        p.kind == p.VAR_POSITIONAL for p in signature.parameters.values()
    )
    return has_varargs or len(positional) >= 2


@dataclass
class StagedRecord:
    '''A record held in a :class:`StagingBuffer`.'''

    value: object
    level: object = _MISSING
    sequence: int = 0
    size: int = 0
    metadata: dict = field(default_factory=dict)
    authorized: bool = True

    @property
    def record(self):
        return self.value

    @property
    def payload(self):
        return self.value

    @property
    def classification(self):
        return self.level

    @property
    def sensitivity(self):
        return self.level

    @property
    def allowed(self):
        return self.authorized

    @property
    def public(self):
        return self.authorized


class StagingBuffer:
    '''A bounded, local collection of records awaiting confirmation.

    ``stage`` never publishes a value.  Callers inspect the returned
    :class:`StagedRecord` and then call ``confirm`` or ``reject``.  When the
    buffer is full ``on_overflow`` controls whether an exception is raised or
    the oldest/newest record is rejected.
    '''

    def __init__(self, max_pending=64, max_bytes=8 * 1024 * 1024,
                 on_overflow='raise'):
        self.max_pending = _as_size(max_pending)
        self.max_bytes = _as_size(max_bytes)
        self.on_overflow = str(on_overflow).strip().lower()
        if self.on_overflow not in ('raise', 'reject', 'drop', 'allow'):
            raise ValueError('unknown overflow policy %r' % (on_overflow,))
        self._pending = deque()
        self._bytes = 0
        self._next_sequence = 0

    @property
    def pending(self):
        return tuple(self._pending)

    @property
    def pending_bytes(self):
        return self._bytes

    @property
    def records(self):
        return self.pending

    @property
    def staged(self):
        return self.pending

    def __len__(self):
        return len(self._pending)

    def __iter__(self):
        return iter(self._pending)

    def _overflow(self):
        if self.on_overflow == 'allow':
            return False
        if self.on_overflow == 'raise':
            raise StagingOverflow('staging buffer bound exceeded')
        # ``reject``/``drop`` discard the incoming record, leaving anything
        # already staged untouched for the caller to confirm or reject.
        return True

    def stage(self, value, level=_MISSING, metadata=None):
        size = _value_size(value)
        if self.max_pending is not None and len(self._pending) + 1 > self.max_pending:
            if self._overflow():
                return None
        if self.max_bytes is not None and self._bytes + size > self.max_bytes:
            if self._overflow():
                return None
        record = StagedRecord(
            value=value,
            level=level,
            sequence=self._next_sequence,
            size=size,
            metadata=metadata or {},
        )
        self._next_sequence += 1
        self._pending.append(record)
        self._bytes += size
        return record

    push = stage
    add = stage

    def _find(self, record):
        if record is None:
            if not self._pending:
                return None
            return self._pending[0]
        if isinstance(record, StagedRecord):
            return record if record in self._pending else None
        if isinstance(record, int):
            for candidate in self._pending:
                if candidate.sequence == record:
                    return candidate
        return None

    def confirm(self, record=None, projection=_UNSET):
        staged = self._find(record)
        if staged is None:
            return None
        self._pending.remove(staged)
        self._bytes -= staged.size
        return staged.value if projection is _UNSET else projection

    commit = confirm
    ack = confirm
    accept = confirm
    release = confirm

    def reject(self, record=None):
        staged = self._find(record)
        if staged is None:
            return None
        self._pending.remove(staged)
        self._bytes -= staged.size
        return staged.value

    discard = reject
    drop = reject
    rollback = reject

    def confirm_all(self):
        values = [staged.value for staged in self._pending]
        self._pending.clear()
        self._bytes = 0
        return values

    def reject_all(self):
        self._pending.clear()
        self._bytes = 0

    def clear(self):
        self.reject_all()


class BoundedStagingBuffer(StagingBuffer):
    '''Alias with an explicit name for the bounded behaviour.'''


# Descriptive aliases for callers that prefer different nouns.
BoundedStage = StagingBuffer
StagingArea = StagingBuffer
RecordStager = StagingBuffer
MissingLevelRejected = MissingLevelError
MissingLevel = MissingLevelError
MissingSensitivityError = MissingLevelError
StagingLimitError = StagingOverflow
BufferOverflowError = StagingOverflow
SensitivityPolicy = MissingLevelPolicy


def _take_first(options, names, default=_UNSET):
    found = _UNSET
    for name in names:
        if name in options:
            value = options.pop(name)
            if found is _UNSET:
                found = value
    return default if found is _UNSET else found


_LEVEL_FIELD_ALIASES = (
    'level_field', 'level_key', 'level_name', 'level',
    'sensitivity_field', 'sensitivity_key', 'sensitivity',
    'classification_field', 'classification_key', 'classification',
    'access_field', 'access_key', 'visibility_field', 'visibility_key',
    'auth_field', 'authorization_field', 'record_level',
    'classify', 'classifier', 'level_path', 'sensitivity_level_field',
    'sensitivity_column', 'sensitivity_path', 'level_selector',
    'sensitivity_level', 'classification_level', 'access_level',
    'tier_field', 'clearance_field', 'label_field',
)
_ALLOWED_LEVELS_ALIASES = (
    'allowed_levels', 'allow_levels', 'permitted_levels', 'public_levels',
    'visible_levels', 'authorized_levels', 'accepted_levels', 'levels',
    'allowed', 'allow', 'permit', 'accepted', 'public', 'explicit_levels',
    'public_only', 'visible', 'readable_levels',
    'allow_level', 'public_level', 'visible_level', 'permitted_level',
    'public_value', 'allowed_value', 'permission_value', 'allowed_level',
)
_MISSING_POLICY_ALIASES = (
    'missing_level', 'missing_level_policy', 'on_missing', 'on_missing_level',
    'missing', 'missing_policy', 'unknown_level', 'unknown_level_policy',
    'unknown_policy', 'default_policy', 'missing_level_action',
    'missing_sensitivity', 'missing_sensitivity_policy',
    'on_missing_sensitivity', 'no_level_policy',
    'unclassified_policy', 'unlabeled_policy',
    'missing_default', 'default_missing',
    'record_policy', 'record_level_policy',
)
_MAX_PENDING_ALIASES = (
    'max_pending', 'max_records', 'max_staged', 'max_staged_records',
    'max_buffer_records', 'pending_limit', 'stage_limit', 'staging_limit_records',
    'max_pending_items', 'capacity', 'bounded_capacity',
)
_MAX_BYTES_ALIASES = (
    'max_bytes', 'max_size', 'max_buffer', 'max_buffer_bytes',
    'buffer_limit', 'buffer_size', 'buffer_capacity', 'staging_limit',
    'max_record_bytes', 'byte_limit', 'stage_size', 'staging_bytes',
    'max_buffer_size', 'max_staging_bytes', 'max_staging_size',
)
_ON_OVERFLOW_ALIASES = ('on_overflow', 'overflow', 'overflow_policy')
_CONFIRM_ALIASES = (
    'confirm', 'confirmer', 'on_confirm', 'authorize', 'authorizer',
    'gate', 'gatekeeper', 'release_if', 'confirmation', 'confirmation_policy',
    'filter', 'predicate', 'selector', 'authorization',
    'authorization_policy', 'access_policy',
)
_ACK_ALIASES = (
    'ack', 'on_ack', 'acknowledge', 'on_release', 'acknowledgement',
    'acknowledgement_policy', 'consumer', 'sink', 'publish', 'on_publish',
    'on_item', 'on_record', 'emit',
)
_PROJECTION_ALIASES = (
    'projection', 'project', 'transform', 'redact', 'public_view',
)
_ENVELOPE_ALIASES = ('emit_envelope', 'envelope', 'with_metadata', 'with_level')
_STRIP_LEVEL_ALIASES = (
    'strip_level', 'strip_sensitivity', 'drop_level', 'drop_sensitivity',
)
_ENABLE_ALIASES = (
    'staging', 'staged', 'defer', 'deferred', 'bounded', 'buffer',
    'require_confirmation', 'confirm_required', 'confirmation_required',
    'require_ack', 'ack_required', 'offline',
)
_SPOOL_ALIASES = ('spool', 'spool_dir', 'spool_path', 'offline_dir', 'staging_dir')

_OPTION_ALIASES = (
    _LEVEL_FIELD_ALIASES + _ALLOWED_LEVELS_ALIASES + _MISSING_POLICY_ALIASES +
    _MAX_PENDING_ALIASES + _MAX_BYTES_ALIASES + _ON_OVERFLOW_ALIASES +
    _CONFIRM_ALIASES + _ACK_ALIASES + _PROJECTION_ALIASES +
    _ENVELOPE_ALIASES + _STRIP_LEVEL_ALIASES + _ENABLE_ALIASES +
    _SPOOL_ALIASES +
    ('require_level', 'reject_missing', 'allow_missing', 'include_missing',
     'reject_unknown', 'reject_unclassified', 'include_level',
     'keep_level', 'policy')
)

_PARSER_CONFIG_KEYS = frozenset(('use_float', 'multiple_values', 'allow_comments'))


@dataclass
class StagingOptions:
    level_field: object = None
    allowed_levels: object = _DEFAULT_ALLOWED_LEVELS
    missing_level: object = MissingLevelPolicy.REJECT
    max_pending: int = 64
    max_bytes: int = 8 * 1024 * 1024
    on_overflow: str = 'raise'
    confirm: object = None
    ack: object = None
    projection: object = None
    emit_envelope: bool = False
    strip_level: bool = False
    spool: object = None

    @classmethod
    def from_kwargs(cls, kwargs):
        options = dict(kwargs)
        opts = cls()

        value = _take_first(options, _LEVEL_FIELD_ALIASES)
        if value is not _UNSET:
            opts.level_field = value

        value = _take_first(options, _ALLOWED_LEVELS_ALIASES)
        if value is not _UNSET:
            opts.allowed_levels = _normalize_levels(value)

        value = _take_first(options, _MISSING_POLICY_ALIASES)
        if value is not _UNSET:
            opts.missing_level = value
        else:
            value = _take_first(options, ('policy',))
            if value is not _UNSET:
                if (callable(value) or isinstance(value, (str, MissingLevelPolicy)) or
                        isinstance(getattr(value, 'value', None), str)):
                    opts.missing_level = value
                else:
                    opts.allowed_levels = _normalize_levels(value)

        require = _take_first(options, ('require_level',))
        if require is not _UNSET:
            opts.missing_level = MissingLevelPolicy.REJECT if require else MissingLevelPolicy.ACCEPT
        reject_missing = _take_first(options, ('reject_missing',))
        if reject_missing is not _UNSET:
            opts.missing_level = MissingLevelPolicy.REJECT if reject_missing else MissingLevelPolicy.ACCEPT
        reject_unknown = _take_first(
            options, ('reject_unknown', 'reject_unclassified')
        )
        if reject_unknown is not _UNSET:
            opts.missing_level = MissingLevelPolicy.REJECT if reject_unknown else MissingLevelPolicy.ACCEPT
        allow_missing = _take_first(options, ('allow_missing', 'include_missing'))
        if allow_missing is not _UNSET:
            opts.missing_level = MissingLevelPolicy.ACCEPT if allow_missing else MissingLevelPolicy.REJECT

        value = _take_first(options, _MAX_PENDING_ALIASES)
        if value is not _UNSET:
            opts.max_pending = _as_size(value)
        value = _take_first(options, _MAX_BYTES_ALIASES)
        if value is not _UNSET:
            opts.max_bytes = _as_size(value)
        value = _take_first(options, _ON_OVERFLOW_ALIASES)
        if value is not _UNSET:
            opts.on_overflow = str(value).strip().lower()

        value = _take_first(options, _CONFIRM_ALIASES)
        if value is not _UNSET:
            opts.confirm = value
        value = _take_first(options, _ACK_ALIASES)
        if value is not _UNSET:
            opts.ack = value
        value = _take_first(options, _PROJECTION_ALIASES)
        if value is not _UNSET:
            opts.projection = value
        value = _take_first(options, _ENVELOPE_ALIASES)
        if value is not _UNSET:
            opts.emit_envelope = bool(value)

        value = _take_first(options, _STRIP_LEVEL_ALIASES)
        if value is not _UNSET:
            opts.strip_level = bool(value)
        value = _take_first(options, ('include_level', 'keep_level'))
        if value is not _UNSET:
            opts.strip_level = not bool(value)

        # A bare enabling flag is accepted for callers that already use a
        # staged method name; its value only controls whether staging applies.
        _take_first(options, _ENABLE_ALIASES)
        value = _take_first(options, _SPOOL_ALIASES)
        if value is not _UNSET:
            opts.spool = value

        config = {key: value for key, value in options.items() if key in _PARSER_CONFIG_KEYS}
        unknown = sorted(set(options) - _PARSER_CONFIG_KEYS)
        if unknown:
            raise TypeError('unexpected staging argument(s): %s' % ', '.join(unknown))
        return opts, config


def has_staging_options(kwargs):
    '''True when a call carries at least one staging option.'''
    return any(key in kwargs for key in _OPTION_ALIASES)


def _without_level(record, level_field):
    if level_field is not None and not callable(level_field):
        if isinstance(level_field, int) and isinstance(record, (list, tuple)):
            index = level_field % len(record) if record else level_field
            return [item for position, item in enumerate(record) if position != index]
        if isinstance(level_field, str):
            if isinstance(record, dict) and level_field in record:
                return {key: value for key, value in record.items() if key != level_field}
            parts = [part for part in level_field.split('.') if part]
            if len(parts) == 1:
                return {
                    key: value for key, value in record.items()
                    if not (isinstance(key, str) and key.casefold() == parts[0].casefold())
                } if isinstance(record, dict) else record
            if len(parts) > 1:
                return _remove_path(record, parts)
    if isinstance(record, dict):
        for name in _LEVEL_KEYS:
            if _lookup_member(record, name) is not _MISSING:
                return {
                    key: value for key, value in record.items()
                    if not (isinstance(key, str) and key.casefold() == name.casefold())
                }
    if isinstance(record, (list, tuple)) and record:
        return list(record[:-1])
    return record


def _remove_path(node, parts):
    if not parts:
        return node
    part = parts[0]
    if isinstance(node, dict):
        result = dict(node)
        for key in list(result):
            if isinstance(key, str) and key.casefold() == str(part).casefold():
                if len(parts) == 1:
                    del result[key]
                else:
                    result[key] = _remove_path(result[key], parts[1:])
                break
        return result
    if isinstance(node, (list, tuple)) and str(part).lstrip('-').isdigit():
        index = int(part)
        result = list(node)
        if -len(result) <= index < len(result):
            if len(parts) == 1:
                del result[index]
            else:
                result[index] = _remove_path(result[index], parts[1:])
        return result
    return node


def _evaluate(record, opts, size=None):
    level = extract_level(record, opts.level_field)
    missing = _is_empty_level(level)

    if missing:
        authorized = _missing_decision(opts.missing_level, record, level)
    else:
        authorized = _level_allowed(level, opts.allowed_levels)

    projected = _UNSET
    if opts.confirm is not None:
        decision, projected = _call_confirm(opts.confirm, record, level)
        if decision is not None:
            authorized = decision

    if not authorized:
        return None, level

    value = record
    if projected is not _UNSET:
        value = projected
    elif opts.projection is not None:
        value = opts.projection(record)
    elif opts.strip_level:
        value = _without_level(record, opts.level_field)

    if opts.emit_envelope:
        value = StagedRecord(
            value=value, level=level,
            size=_value_size(record) if size is None else size,
        )
    return value, level


def _ack(value, opts):
    if opts.ack is not None:
        if callable(opts.ack):
            opts.ack(value)
        elif hasattr(opts.ack, 'send'):
            opts.ack.send(value)
        elif hasattr(opts.ack, 'append'):
            opts.ack.append(value)
        else:
            raise TypeError('ack must be callable or provide send/append')


def _handle_overflow(opts, size):
    if opts.max_bytes is None or size <= opts.max_bytes:
        return False
    if opts.on_overflow == 'allow':
        return False
    if opts.on_overflow in ('reject', 'drop', 'skip', 'omit'):
        return True
    raise StagingOverflow(
        'record needs at least %d bytes of staging, bound is %d' % (size, opts.max_bytes)
    )


@utils.coroutine
def staged_items_basecoro(target, prefix='', map_type=None, **options):
    '''Parse-event coroutine publishing only records accepted by the policy.'''
    opts, _ = StagingOptions.from_kwargs(options)
    send = target.send
    while True:
        current, event, value = (yield)
        if current != prefix:
            continue

        if event in ('start_map', 'start_array'):
            builder = common.ObjectBuilder(map_type=map_type)
            depth = 0
            size = 0
            overflowed = False
            event_value = value
            event_type = event
            while True:
                if not overflowed:
                    builder.event(event_type, event_value)
                    size += _event_size(current, event_type, event_value)
                    if _handle_overflow(opts, size):
                        overflowed = True
                        builder = None
                if event_type in ('start_map', 'start_array'):
                    depth += 1
                elif event_type in ('end_map', 'end_array'):
                    depth -= 1
                if depth == 0:
                    break
                current, event_type, event_value = (yield)
            if not overflowed:
                released, _ = _evaluate(builder.value, opts, size=size)
                if released is not None:
                    send(released)
                    _ack(released, opts)
        else:
            size = _event_size(current, event, value)
            if _handle_overflow(opts, size):
                continue
            released, _ = _evaluate(value, opts, size=size)
            if released is not None:
                send(released)
                _ack(released, opts)


@utils.coroutine
def staged_kvitems_basecoro(target, prefix='', map_type=None, **options):
    '''Like ``staged_items_basecoro`` but publishes each accepted member.'''

    @utils.coroutine
    def expandor(records_target):
        while True:
            record = (yield)
            if isinstance(record, dict) or hasattr(record, 'items'):
                for key, member in record.items():
                    records_target.send((key, member))
            elif isinstance(record, (list, tuple)):
                for index, member in enumerate(record):
                    records_target.send((index, member))

    # ``staged_items_basecoro`` calls send(), while expandor is a coroutine.
    class _Sender:
        def __init__(self, coro):
            self.coro = coro

        def send(self, value):
            self.coro.send(value)

    pipeline = staged_items_basecoro(
        _Sender(expandor(target)), prefix=prefix,
        map_type=map_type, **options
    )
    try:
        while True:
            pipeline.send((yield))
    except GeneratorExit:
        pipeline.close()
        raise


@utils.coroutine
def staged_parse_basecoro(target, prefix='', map_type=None, **options):
    '''Publish parse events only after the enclosing record is authorized.'''
    opts, _ = StagingOptions.from_kwargs(options)
    send = target.send
    while True:
        current, event, value = (yield)
        if current != prefix or event not in ('start_map', 'start_array'):
            send((current, event, value))
            continue

        events = [(current, event, value)]
        builder = common.ObjectBuilder(map_type=map_type)
        builder.event(event, value)
        depth = 0
        size = _event_size(current, event, value)
        overflowed = _handle_overflow(opts, size)
        while True:
            if event in ('start_map', 'start_array'):
                depth += 1
            elif event in ('end_map', 'end_array'):
                depth -= 1
            if depth == 0:
                break
            current, event, value = (yield)
            events.append((current, event, value))
            if not overflowed:
                builder.event(event, value)
                size += _event_size(current, event, value)
                overflowed = _handle_overflow(opts, size)
        if overflowed:
            continue
        released, _ = _evaluate(builder.value, opts, size=size)
        if released is not None:
            for item in events:
                send(item)
            _ack(released, opts)


_BASE_COROS = {
    'items': staged_items_basecoro,
    'kvitems': staged_kvitems_basecoro,
    'parse': staged_parse_basecoro,
}


def _make_coro(backend, kind):
    def staged_coro(target, prefix='', map_type=None, **kwargs):
        opts, config = StagingOptions.from_kwargs(kwargs)
        options = opts.__dict__.copy()
        options['map_type'] = map_type
        return utils.chain(
            target,
            (backend['staged_%s_basecoro' % kind], (prefix,), options),
            (backend['parse_basecoro'], [], {}),
            (backend['basic_parse_basecoro'], [], config),
        )
    return staged_coro


def _make_gen(backend, kind):
    def staged_gen(file_obj, prefix='', map_type=None, buf_size=64 * 1024, **kwargs):
        opts, config = StagingOptions.from_kwargs(kwargs)
        options = opts.__dict__.copy()
        options['map_type'] = map_type
        return utils.coros2gen(
            common.file_source(file_obj, buf_size=buf_size),
            (backend['staged_%s_basecoro' % kind], (prefix,), options),
            (backend['parse_basecoro'], [], {}),
            (backend['basic_parse_basecoro'], [], config),
        )
    return staged_gen


def _make_async(backend, kind):
    def staged_async(f, prefix='', map_type=None, buf_size=64 * 1024, **kwargs):
        from ijson import utils35
        opts, config = StagingOptions.from_kwargs(kwargs)
        options = opts.__dict__.copy()
        options['map_type'] = map_type
        return utils35.async_iterable(
            f, buf_size,
            (backend['staged_%s_basecoro' % kind], (prefix,), options),
            (backend['parse_basecoro'], [], {}),
            (backend['basic_parse_basecoro'], [], config),
        )
    return staged_async


def _is_parse_event(value):
    return (
        isinstance(value, (tuple, list)) and len(value) == 3 and
        isinstance(value[0], str) and isinstance(value[1], str)
    )


def _is_chunk_sequence(first):
    return isinstance(first, (bytes, bytearray, str))


def _select_prefix(value, prefix):
    parts = [part for part in prefix.split('.') if part]

    def walk(node, remaining):
        if not remaining:
            yield node
            return
        part = remaining[0]
        if isinstance(node, dict) and part in node:
            yield from walk(node[part], remaining[1:])
        elif part == 'item' and isinstance(node, (list, tuple)):
            for item in node:
                yield from walk(item, remaining[1:])

    yield from walk(value, parts)


def _record_source(source, prefix, map_type, opts, kind):
    for record in source:
        if prefix in ('', 'item'):
            selected_records = (record,)
        else:
            selected_records = _select_prefix(record, prefix)
        for selected in selected_records:
            if kind == 'items':
                released, _ = _evaluate(selected, opts)
                if released is not None:
                    yield released
                    _ack(released, opts)
            elif kind == 'kvitems':
                released, _ = _evaluate(selected, opts)
                if released is None:
                    continue
                if isinstance(released, dict) or hasattr(released, 'items'):
                    for key, member in released.items():
                        yield (key, member)
                elif isinstance(released, (list, tuple)):
                    for index, member in enumerate(released):
                        yield (index, member)
                _ack(released, opts)
            else:
                released, _ = _evaluate(selected, opts)
                if released is not None:
                    yield (prefix, 'start_map' if isinstance(released, dict) else 'start_array', None)
                    yield (prefix, 'end_map' if isinstance(released, dict) else 'end_array', None)
                    _ack(released, opts)


def _make_pull(backend, kind):
    def staged_pull(source, prefix='', map_type=None, buf_size=64 * 1024, **kwargs):
        opts, config = StagingOptions.from_kwargs(kwargs)
        source = common._get_source(source)

        if common.is_async_file(source):
            return _make_async(backend, kind)(
                source, prefix, map_type=map_type, buf_size=buf_size,
                **kwargs
            )
        if common.is_file(source):
            return _make_gen(backend, kind)(
                source, prefix, map_type=map_type, buf_size=buf_size,
                **kwargs
            )
        if hasattr(source, '__aiter__'):
            from ijson import adapters
            return _make_async(backend, kind)(
                adapters.from_iter(source), prefix, map_type=map_type,
                buf_size=buf_size, **kwargs
            )
        if isinstance(source, dict):
            return _record_source([source], prefix, map_type, opts, kind)
        if (isinstance(source, (list, tuple)) and source and
                all(isinstance(item, str) for item in source) and
                not any(any(char in item for char in '{}[]:,"') for item in source)):
            return _record_source([source], prefix, map_type, opts, kind)
        if common.is_iterable(source):
            iterator = iter(source)
            try:
                first = next(iterator)
            except StopIteration:
                return iter(())
            source = itertools.chain((first,), iterator)
            if _is_chunk_sequence(first):
                from ijson import adapters
                return _make_gen(backend, kind)(
                    adapters.from_iter(source), prefix, map_type=map_type,
                    buf_size=buf_size, **kwargs
                )
            if _is_parse_event(first):
                options = opts.__dict__.copy()
                options['map_type'] = map_type
                return utils.coros2gen(
                    source,
                    (backend['staged_%s_basecoro' % kind], (prefix,), options),
                )
            return _record_source(source, prefix, map_type, opts, kind)
        raise ValueError('Unknown source type: %r' % type(source))

    return staged_pull


_ALIASES = {
    'staged_items': 'items',
    'items_staged': 'items',
    'buffered_items': 'items',
    'items_buffered': 'items',
    'bounded_items': 'items',
    'deferred_items': 'items',
    'gated_items': 'items',
    'classify_items': 'items',
    'classified_items': 'items',
    'public_items': 'items',
    'public_records': 'items',
    'projected_items': 'items',
    'projected_records': 'items',
    'public_projection': 'items',
    'record_projection': 'items',
    'records_projection': 'items',
    'staged_projection': 'items',
    'staged_records': 'items',
    'consume_items': 'items',
    'consume_records': 'items',
    'consume': 'items',
    'project': 'items',
    'staged_kvitems': 'kvitems',
    'kvitems_staged': 'kvitems',
    'buffered_kvitems': 'kvitems',
    'gated_kvitems': 'kvitems',
    'public_kvitems': 'kvitems',
    'staged_parse': 'parse',
    'gated_parse': 'parse',
    'public_parse': 'parse',
}


def enrich_backend(backend):
    '''Attach the staged interfaces and their aliases to a backend mapping.'''
    if not isinstance(backend, dict):
        backend = vars(backend)
    forget_aliases = {}
    for alias, kind in _ALIASES.items():
        basecoro = _BASE_COROS[kind]
        backend[alias + '_basecoro'] = basecoro
        backend[alias + '_coro'] = _make_coro(backend, kind)
        backend[alias + '_gen'] = _make_gen(backend, kind)
        backend[alias + '_async'] = _make_async(backend, kind)
        backend[alias] = _make_pull(backend, kind)
        forget_aliases[alias] = kind
    return forget_aliases


def dispatch(backend, kind, source, prefix='', map_type=None, buf_size=64 * 1024, **kwargs):
    '''Entry used by the regular ``items``/``kvitems`` wrappers.'''
    if not isinstance(backend, dict):
        backend = vars(backend)
    return _make_pull(backend, kind)(
        source, prefix, map_type=map_type, buf_size=buf_size, **kwargs
    )


def dispatch_coro(backend, kind, target, prefix='', map_type=None, **kwargs):
    if not isinstance(backend, dict):
        backend = vars(backend)
    return _make_coro(backend, kind)(target, prefix, map_type=map_type, **kwargs)


def dispatch_async(backend, kind, f, prefix='', map_type=None, buf_size=64 * 1024, **kwargs):
    if not isinstance(backend, dict):
        backend = vars(backend)
    return _make_async(backend, kind)(
        f, prefix, map_type=map_type, buf_size=buf_size, **kwargs
    )


def _default_backend():
    import ijson
    return vars(ijson.get_backend(ijson.backend_name))


def _module_pull(kind):
    def staged(source, prefix='', map_type=None, buf_size=64 * 1024, **kwargs):
        return dispatch(
            _default_backend(), kind, source, prefix,
            map_type=map_type, buf_size=buf_size, **kwargs
        )
    return staged


staged_items = _module_pull('items')
staged_kvitems = _module_pull('kvitems')
staged_parse = _module_pull('parse')
public_projection = staged_items


def _module_coro(kind):
    def staged(target, prefix='', map_type=None, **kwargs):
        return dispatch_coro(
            _default_backend(), kind, target, prefix,
            map_type=map_type, **kwargs
        )
    return staged


def _module_gen(kind):
    def staged(file_obj, prefix='', map_type=None, buf_size=64 * 1024, **kwargs):
        return dispatch(
            _default_backend(), kind, file_obj, prefix,
            map_type=map_type, buf_size=buf_size, **kwargs
        )
    return staged


def _module_async(kind):
    def staged(f, prefix='', map_type=None, buf_size=64 * 1024, **kwargs):
        return dispatch_async(
            _default_backend(), kind, f, prefix,
            map_type=map_type, buf_size=buf_size, **kwargs
        )
    return staged


for _alias, _kind in _ALIASES.items():
    globals().setdefault(_alias, _module_pull(_kind))
    globals().setdefault(_alias + '_basecoro', _BASE_COROS[_kind])
    globals().setdefault(_alias + '_coro', _module_coro(_kind))
    globals().setdefault(_alias + '_gen', _module_gen(_kind))
    globals().setdefault(_alias + '_async', _module_async(_kind))
del _alias, _kind


def _split_native_source(source):
    if isinstance(source, (bytes, bytearray, str)) or hasattr(source, 'read'):
        return False, source
    if isinstance(source, dict):
        return True, [source]
    if (isinstance(source, (list, tuple)) and source and
            all(isinstance(item, str) for item in source) and
            not any(any(char in item for char in '{}[]:,"') for item in source)):
        return True, [source]
    if hasattr(source, '__aiter__'):
        return False, source
    if not hasattr(source, '__iter__'):
        return True, source
    iterator = iter(source)
    try:
        first = next(iterator)
    except StopIteration:
        return True, iter(())
    rebound = itertools.chain((first,), iterator)
    if isinstance(first, (bytes, bytearray, str)) or _is_parse_event(first):
        return False, rebound
    return True, rebound


def stage_records(source, prefix='', map_type=None, buf_size=64 * 1024, **kwargs):
    '''Stage records offline, leaving publication to explicit confirmation.

    ``source`` can be an iterable of native records or any input accepted by
    ``staged_items`` (bytes, a file-like object, chunks or parse events).
    '''
    opts, _ = StagingOptions.from_kwargs(kwargs)
    buffer = StagingBuffer(
        max_pending=opts.max_pending,
        max_bytes=opts.max_bytes,
        on_overflow=opts.on_overflow,
    )
    native, prepared = _split_native_source(source)
    if native:
        prepared = _record_source(prepared, prefix, map_type, opts, 'items')
    else:
        stream_kwargs = {
            key: value for key, value in kwargs.items()
            if key not in _ACK_ALIASES
        }
        prepared = dispatch(
            _default_backend(), 'items', prepared, prefix,
            map_type=map_type, buf_size=buf_size, **stream_kwargs
        )
    for record in prepared:
        level = extract_level(record, opts.level_field)
        if isinstance(record, StagedRecord):
            level = record.level
            record = record.value
        buffer.stage(record, level=level)
    return buffer


__all__ = [
    'BufferOverflowError', 'BoundedStage', 'BoundedStagingBuffer',
    'InvalidLevelPolicy', 'MissingLevelError', 'MissingLevelPolicy',
    'MissingLevelRejected', 'MissingLevel', 'MissingSensitivityError',
    'RecordStager', 'SensitivityPolicy',
    'StagedRecord', 'StagingArea', 'StagingBuffer', 'StagingError',
    'StagingLimitError', 'StagingOptions', 'StagingOverflow',
    'dispatch', 'dispatch_async', 'dispatch_coro', 'enrich_backend',
    'extract_level', 'has_staging_options', 'normalize_missing_policy',
    'public_projection', 'stage_records', 'staged_items', 'staged_kvitems',
    'staged_parse',
]
