"""Three-way reconciliation for OLE directory receipts.

The original OLE directory, an approved label index and a merged receipt
manifest are deliberately independent inputs.  The original directory is the
only source of stable identities (SIDs); labels and manifests are normally
keyed by names.  This makes it possible to detect a manifest that collapses
two streams under one name instead of silently accepting the first stream.
"""

from __future__ import unicode_literals

import json

from .olefile import OleFileIO, STGTY_STREAM, STGTY_STORAGE


__all__ = [
    'SignoffResult', 'directory_manifest', 'three_way_compare',
    'reconcile_signoff', 'compare_receipts', 'compare_signoff',
    'three_way_signoff', 'reconcile_three_way',
    'build_signoff_comparison'
]


try:
    string_types = (basestring,)  # noqa: F821 - Python 2
except NameError:
    string_types = (str, bytes)


def _text_key(value, case_sensitive):
    if isinstance(value, bytes) and not isinstance(value, str):
        value = value.decode('utf-8', 'replace')
    value = value if isinstance(value, string_types) else str(value)
    return value if case_sensitive else value.lower()


def _path_parts(path):
    """Convert a path string or sequence to a tuple of path components."""
    if path is None:
        return None
    if isinstance(path, bytes) and not isinstance(path, str):
        path = path.decode('utf-8', 'replace')
    if isinstance(path, string_types):
        return tuple(path.split('/')) if path else ()
    if isinstance(path, (tuple, list)):
        return tuple(path)
    return (path,)


def _path_key(path, case_sensitive):
    return tuple(_text_key(part, case_sensitive) for part in path)


def _relation(left, right, case_sensitive):
    """Describe how a reference path differs from the actual source path."""
    if left is None or right is None:
        return 'unknown'
    if left == right:
        return 'exact'
    if _path_key(left, case_sensitive) == _path_key(right, case_sensitive):
        return 'exact'
    left_key = _path_key(left, case_sensitive)
    right_key = _path_key(right, case_sensitive)
    if left_key and right_key and left_key[-1] == right_key[-1]:
        return 'source_storage_renamed'
    if left_key[:-1] == right_key[:-1]:
        return 'source_leaf_renamed'
    return 'source_path_mismatch'


def _as_entry_dict(record):
    if isinstance(record, dict):
        return dict(record)
    result = {}
    for name in ('sid', 'sid_path', 'parent_sid', 'path', 'path_parts',
                 'path_string', 'name', 'display_name', 'name_raw',
                 'entry_type', 'type', 'source_path'):
        if hasattr(record, name):
            result[name] = getattr(record, name)
    if not result:
        raise TypeError('directory entry must be a mapping or an entry object')
    return result


def _normalize_source_entry(record):
    entry = _as_entry_dict(record)
    path = entry.get('path_parts')
    if path is None:
        path = entry.get('path')
    if path is None:
        path = entry.get('source_path')
    path = _path_parts(path)
    if path is None:
        path = _path_parts(entry.get('name'))
    if path is None:
        raise ValueError('directory entry has no path or name')

    sid = entry.get('sid', entry.get('source_sid'))
    entry['sid'] = sid
    entry['path'] = path
    entry['path_string'] = entry.get('path_string', '/'.join(path))
    entry['name'] = entry.get('name', path[-1] if path else None)

    entry_type = entry.get('entry_type')
    type_name = entry.get('type')
    if entry_type is None:
        if type_name == 'storage':
            entry_type = STGTY_STORAGE
        elif type_name == 'stream':
            entry_type = STGTY_STREAM
    if type_name is None:
        if entry_type == STGTY_STORAGE:
            type_name = 'storage'
        elif entry_type == STGTY_STREAM:
            type_name = 'stream'
        else:
            type_name = 'other'
    entry['entry_type'] = entry_type
    entry['type'] = type_name
    entry['sid_path'] = tuple(entry.get('sid_path') or ())
    entry['parent_sid'] = entry.get('parent_sid')
    if sid is None:
        entry['stable_key'] = 'path:' + entry['path_string']
    else:
        entry['stable_key'] = 'sid:%d' % sid
    return entry


def directory_manifest(original, streams=True, storages=True):
    """Build a collision-safe manifest from an OLE file or entry list.

    ``original`` may be an :class:`OleFileIO` instance, a filename, a file-like
    object, or an iterable of directory-entry dictionaries.  When a file is
    opened here it is closed before return.
    """
    opened = False
    if isinstance(original, OleFileIO):
        ole = original
    elif hasattr(original, 'listdir_entries'):
        ole = original
    elif hasattr(original, 'directory_manifest'):
        ole = original
    elif isinstance(original, (list, tuple)):
        return [_normalize_source_entry(record) for record in original]
    elif isinstance(original, dict):
        if isinstance(original.get('entries'), (list, tuple)):
            return [_normalize_source_entry(record)
                    for record in original['entries']]
        return [_normalize_source_entry(original)]
    else:
        ole = OleFileIO(original)
        opened = True

    try:
        if hasattr(ole, 'listdir_entries'):
            entries = ole.listdir_entries(streams=streams, storages=storages)
        else:  # tolerate a small mock object in tests
            entries = ole.directory_manifest(streams=streams, storages=storages)
        return [_normalize_source_entry(record) for record in entries]
    finally:
        if opened:
            ole.close()


def _ref_from_value(value):
    """Return (sid, path) from a scalar, path, or record-like source value."""
    if isinstance(value, bool):
        return None, None
    if isinstance(value, int):
        return value, None
    if isinstance(value, (tuple, list)):
        return None, _path_parts(value)
    if isinstance(value, dict):
        sid = value.get('source_sid')
        if sid is None:
            sid = value.get('sid')
        path = value.get('source_path')
        if path is None and 'source' in value and not isinstance(
                value.get('source'), dict):
            return _ref_from_value(value.get('source'))
        if path is None:
            path = value.get('path_parts')
        if path is None:
            path = value.get('path')
        return sid, _path_parts(path)
    if isinstance(value, string_types):
        text = value
        if text.lower().startswith('sid:'):
            try:
                return int(text[4:]), None
            except ValueError:
                return None, None
        return None, _path_parts(text)
    return None, None


def _label_from_record(record, fallback=None):
    if isinstance(record, dict):
        for name in ('label', 'approved_label', 'merged_label',
                     'display_name', 'name'):
            if name in record and record[name] is not None:
                return record[name]
    if fallback is not None:
        return fallback
    return None


_APPROVAL_RECORD_KEYS = ('source', 'source_sid', 'source_path', 'sid',
                         'path', 'path_parts', 'label', 'approved_label')
_MERGED_RECORD_KEYS = ('source', 'source_sid', 'source_path', 'sid',
                       'path', 'path_parts', 'label', 'approved_label',
                       'merged_label', 'display_name', 'name')


def _is_record(record, keys):
    return isinstance(record, dict) and any(key in record for key in keys)


def _normalize_approved(approved_labels):
    """Normalize approved labels to explicit source/label records.

    The preferred mapping form is ``{source: label}`` where ``source`` may be
    a SID, a path tuple, or a slash-separated path.  Explicit records of the
    form ``{'source': ..., 'label': ...}`` avoid any ambiguity.
    """
    if approved_labels is None:
        return []
    if _is_record(approved_labels, _APPROVAL_RECORD_KEYS):
        records = [approved_labels]
    elif isinstance(approved_labels, dict):
        records = []
        for key, value in approved_labels.items():
            if isinstance(value, dict) and _is_record(value,
                                                       _APPROVAL_RECORD_KEYS):
                record = dict(value)
                label = _label_from_record(record, key)
                if 'source' not in record and 'source_sid' not in record \
                        and 'source_path' not in record and 'sid' not in record \
                        and 'path' not in record and 'path_parts' not in record:
                    record['source'] = key
                record['label'] = label
                records.append(record)
            elif isinstance(value, (tuple, list, int)):
                records.append({'source': value, 'label': key})
            else:
                records.append({'source': key, 'label': value})
    elif isinstance(approved_labels, (list, tuple)):
        records = list(approved_labels)
    else:
        raise TypeError('approved labels must be a mapping or a sequence')

    result = []
    for record in records:
        if isinstance(record, (tuple, list)) and len(record) == 2:
            record = {'source': record[0], 'label': record[1]}
        if not isinstance(record, dict):
            raise TypeError('approved label records must be dictionaries')
        label = _label_from_record(record)
        if label is None:
            raise ValueError('approved label record is missing a label')
        sid, path = _ref_from_value(record)
        result.append({
            'source_sid': sid,
            'source_path': path,
            'label': label,
            'record': dict(record),
        })
    return result


def _normalize_merged(merged_manifest):
    if merged_manifest is None:
        return []
    if _is_record(merged_manifest, _MERGED_RECORD_KEYS):
        records = [merged_manifest]
    elif isinstance(merged_manifest, dict):
        records = []
        for key, value in merged_manifest.items():
            if isinstance(value, dict):
                record = dict(value)
                explicit_label = None
                for name in ('label', 'approved_label', 'merged_label',
                             'display_name'):
                    if record.get(name) is not None:
                        explicit_label = record[name]
                        break
                if explicit_label is None:
                    record.setdefault('label', key)
                    if 'name' in record and 'display_name' not in record:
                        record['display_name'] = record['name']
                else:
                    record.setdefault('label', explicit_label)
                records.append(record)
            elif isinstance(value, (tuple, list, int)) and not isinstance(value, bool):
                records.append({'label': key, 'source': value,
                                'item': value})
            else:
                records.append({'label': key, 'item': value})
    elif isinstance(merged_manifest, (list, tuple)):
        records = list(merged_manifest)
    else:
        raise TypeError('merged manifest must be a mapping or a sequence')

    result = []
    for record in records:
        if isinstance(record, string_types):
            record = {'label': record}
        if isinstance(record, (tuple, list)) and len(record) == 2:
            record = {'label': record[0], 'item': record[1]}
        if not isinstance(record, dict):
            raise TypeError('merged manifest records must be dictionaries')
        label = _label_from_record(record)
        if label is None:
            raise ValueError('merged manifest record is missing a label')
        sid, path = _ref_from_value(record)
        result.append({
            'source_sid': sid,
            'source_path': path,
            'label': label,
            'record': dict(record),
            'item': record.get('item'),
        })
    return result


def _resolve_source(reference, by_sid, by_path, by_leaf, case_sensitive):
    sid = reference.get('source_sid')
    path = reference.get('source_path')
    if sid is not None and sid in by_sid:
        entry = by_sid[sid]
        relation = _relation(entry['path'], path, case_sensitive) \
            if path is not None else 'unknown'
        return [entry], None, relation

    if path:
        candidates = by_path.get(_path_key(path, case_sensitive), [])
        if len(candidates) == 1:
            return candidates, None, 'exact'
        if len(candidates) > 1:
            return candidates, 'ambiguous_source', 'ambiguous_source'
        leaf = _text_key(path[-1], case_sensitive)
        candidates = by_leaf.get(leaf, [])
        if len(candidates) == 1:
            relation = _relation(candidates[0]['path'], path, case_sensitive)
            reason = relation if relation in (
                'source_storage_renamed', 'source_leaf_renamed',
                'source_path_mismatch') else 'source_not_found'
            return candidates, reason, relation
        if len(candidates) > 1:
            return candidates, 'ambiguous_source', 'ambiguous_source'

    elif path is not None:
        return [], 'source_not_found', 'unknown'

    if sid is not None and path is None:
        return [], 'source_not_found', 'unknown'
    return [], 'source_not_found', 'unknown'


def _record_copy(record):
    result = dict(record)
    result.pop('_index', None)
    return result


def _json_safe(value):
    if isinstance(value, bytes):
        try:
            return value.hex()
        except AttributeError:  # pragma: no cover - Python 2
            return value.encode('hex')
    if isinstance(value, (tuple, list)):
        return [_json_safe(item) for item in value]
    if isinstance(value, dict):
        return {key: _json_safe(item) for key, item in value.items()}
    return value


def _issue(status, reason, originals=None, approved=None, merged=None,
           detail=None):
    originals = originals or []
    return {
        'status': status,
        'reason': reason,
        'original': _record_copy(originals[0]) if originals else None,
        'originals': [_record_copy(item) for item in originals],
        'approved': _record_copy(approved) if approved else None,
        'merged': _record_copy(merged) if merged else None,
        'detail': detail,
    }


class SignoffResult(object):
    """Result of :func:`three_way_compare`, with mapping-style access."""

    def __init__(self, matched, quarantined, unmatched_original,
                 unmatched_approved, unmatched_merged, collisions,
                 source_name_collisions):
        self.matched = matched
        self.quarantined = quarantined
        self.unmatched_original = unmatched_original
        self.unmatched_approved = unmatched_approved
        self.unmatched_merged = unmatched_merged
        self.collisions = collisions
        self.source_name_collisions = source_name_collisions
        self.signed_off = not quarantined and not source_name_collisions
        self.ok = self.signed_off
        self.status = 'signed_off' if self.signed_off else 'review_required'
        self.summary = {
            'matched': len(matched),
            'quarantined': len(quarantined),
            'unmatched_original': len(unmatched_original),
            'unmatched_approved': len(unmatched_approved),
            'unmatched_merged': len(unmatched_merged),
            'collisions': len(collisions),
            'source_name_collisions': len(source_name_collisions),
        }

    def to_dict(self, json_safe=False):
        result = {
            'signed_off': self.signed_off,
            'ok': self.ok,
            'status': self.status,
            'matched': self.matched,
            'quarantined': self.quarantined,
            'unmatched_original': self.unmatched_original,
            'unmatched_approved': self.unmatched_approved,
            'unmatched_merged': self.unmatched_merged,
            'collisions': self.collisions,
            'source_name_collisions': self.source_name_collisions,
            'summary': self.summary,
        }
        return _json_safe(result) if json_safe else result

    def to_json(self, **kwargs):
        """Serialize the result for offline review."""
        return json.dumps(self.to_dict(json_safe=True), **kwargs)

    def __getitem__(self, key):
        return self.to_dict()[key]

    def keys(self):
        return self.to_dict().keys()

    def items(self):
        return self.to_dict().items()

    def get(self, key, default=None):
        return self.to_dict().get(key, default)

    def __contains__(self, key):
        return key in self.to_dict()

    def __repr__(self):
        return '<SignoffResult status=%s matched=%d quarantined=%d>' % (
            self.status, len(self.matched), len(self.quarantined))


def three_way_compare(original, approved_labels=None, merged_manifest=None,
                      case_sensitive=False, include_storages=True,
                      include_streams=True, streams=None, **kwargs):
    """Compare an OLE directory with approved labels and a merged manifest.

    The comparison is intentionally three-sided and stable-ID based:

    * ``original`` is read into a collision-safe directory manifest.
    * ``approved_labels`` maps source SIDs or source paths to approved labels.
    * ``merged_manifest`` maps approved labels to merged receipt records.

    Any item that cannot be tied to exactly one source entry is retained in
    ``quarantined``.  In particular, two source streams sharing one label (or
    one displayed path) are reported as a collision, never folded into one
    matched receipt.  Source storage renames are reported as
    ``source_storage_renamed`` when no stable SID resolves the item.

    :returns: :class:`SignoffResult`
    """
    approved_labels = kwargs.pop('approved', approved_labels)
    approved_labels = kwargs.pop('labels', approved_labels)
    merged_manifest = kwargs.pop('merged', merged_manifest)
    approved_labels = kwargs.pop('approved_index', approved_labels)
    merged_manifest = kwargs.pop('merged_index', merged_manifest)
    merged_manifest = kwargs.pop('merged_draft', merged_manifest)
    merged_manifest = kwargs.pop('manifest', merged_manifest)
    if kwargs:
        raise TypeError('unexpected keyword argument(s): %s' %
                        ', '.join(sorted(kwargs)))
    if streams is not None:
        include_streams = streams

    originals = directory_manifest(original, streams=True, storages=True)
    for index, entry in enumerate(originals):
        entry['_index'] = index

    expected_types = []
    if include_streams:
        expected_types.append(STGTY_STREAM)
    if include_storages:
        expected_types.append(STGTY_STORAGE)
    expected = [entry for entry in originals
                if entry['entry_type'] in expected_types]

    by_sid = {}
    by_path = {}
    by_leaf = {}
    for entry in originals:
        if entry['sid'] is not None:
            by_sid[entry['sid']] = entry
        by_path.setdefault(_path_key(entry['path'], case_sensitive), []).append(entry)
        by_leaf.setdefault(_text_key(entry['name'], case_sensitive), []).append(entry)

    path_groups = {}
    for entry in expected:
        path_groups.setdefault(
            _path_key(entry['path'], case_sensitive), []).append(entry)
    source_name_collisions = []
    for group in path_groups.values():
        if len(group) > 1:
            first = group[0]
            source_name_collisions.append({
                'reason': 'duplicate_source_name',
                'path': first['path'],
                'path_string': first['path_string'],
                'originals': [_record_copy(item) for item in group],
            })

    approvals = _normalize_approved(approved_labels)
    merged_items = _normalize_merged(merged_manifest)

    resolved_approvals = {}
    blocked_originals = set()
    quarantine = []
    for ai, approval in enumerate(approvals):
        candidates, reason, relation = _resolve_source(
            approval, by_sid, by_path, by_leaf, case_sensitive)
        if reason is None:
            resolved_approvals.setdefault(candidates[0]['_index'], []).append(ai)
            approval['relation'] = relation
        elif reason == 'source_not_found':
            quarantine.append(_issue(
                'orphan_label', reason, approved=approval,
                detail='approved label does not identify an original entry'))
        elif reason == 'ambiguous_source':
            candidates = candidates or []
            for candidate in candidates:
                blocked_originals.add(candidate['_index'])
            quarantine.append(_issue(
                'ambiguous_source', reason, originals=candidates,
                approved=approval,
                detail='source reference matches more than one directory entry'))
        else:
            for candidate in candidates:
                blocked_originals.add(candidate['_index'])
            quarantine.append(_issue(
                reason, reason, originals=candidates, approved=approval,
                detail='source path cannot be reconciled without a stable SID'))

    # Resolve labels per original entry. Conflicting labels are retained for
    # offline review rather than selecting one arbitrarily.
    labels_by_original = {}
    for index, approval_indexes in resolved_approvals.items():
        labels = []
        kept = []
        for ai in approval_indexes:
            label_key = _text_key(approvals[ai]['label'], case_sensitive)
            if label_key not in labels:
                labels.append(label_key)
            kept.append(ai)
        if len(labels) > 1:
            entry = originals[index]
            blocked_originals.add(index)
            approval_records = [approvals[ai] for ai in kept]
            quarantine.append(_issue(
                'approval_conflict', 'approval_conflict', originals=[entry],
                approved=approval_records[0],
                detail='source entry has multiple approved labels: %s' %
                ', '.join(str(labels))))
            quarantine[-1]['approved_records'] = [
                _record_copy(record) for record in approval_records]
        else:
            labels_by_original[index] = approvals[kept[0]]

    original_label_groups = {}
    for index, approval in labels_by_original.items():
        original_label_groups.setdefault(
            _text_key(approval['label'], case_sensitive), []).append(index)

    merged_by_label = {}
    for mi, merged in enumerate(merged_items):
        merged_by_label.setdefault(
            _text_key(merged['label'], case_sensitive), []).append(mi)

    matched = []
    matched_originals = set()
    matched_approvals = set()
    collisions = list(source_name_collisions)
    used_merged = set()
    handled_originals = set(blocked_originals)

    for label_key, original_indexes in original_label_groups.items():
        if len(original_indexes) > 1:
            originals_group = [originals[index] for index in original_indexes]
            approvals_group = [labels_by_original[index]
                               for index in original_indexes]
            merged_group = [merged_items[mi]
                            for mi in merged_by_label.get(label_key, [])]
            for index in original_indexes:
                handled_originals.add(index)
            for mi in merged_by_label.get(label_key, []):
                used_merged.add(mi)
            collisions.append({
                'reason': 'approval_label_collision',
                'label': approvals_group[0]['label'],
                'originals': [_record_copy(item) for item in originals_group],
                'approved': [_record_copy(item) for item in approvals_group],
                'merged': [_record_copy(item) for item in merged_group],
            })
            quarantine.append(_issue(
                'approval_label_collision', 'approval_label_collision',
                originals=originals_group, approved=approvals_group[0],
                merged=merged_group[0] if merged_group else None,
                detail='one approved label identifies multiple source streams'))
            quarantine[-1]['approved_records'] = [
                _record_copy(item) for item in approvals_group]
            quarantine[-1]['merged_records'] = [
                _record_copy(item) for item in merged_group]

    for index, entry in enumerate(originals):
        if entry['entry_type'] not in expected_types:
            continue
        if index in handled_originals:
            continue

        approval = labels_by_original.get(index)
        if approval is None:
            handled_originals.add(index)
            quarantine.append(_issue(
                'missing_label', 'missing_label', originals=[entry],
                detail='no approved label maps to this source entry'))
            continue

        label_key = _text_key(approval['label'], case_sensitive)
        merged_indexes = merged_by_label.get(label_key, [])
        if not merged_indexes:
            handled_originals.add(index)
            quarantine.append(_issue(
                'missing_merged', 'missing_merged', originals=[entry],
                approved=approval,
                detail='approved label is absent from the merged manifest'))
            continue
        if len(merged_indexes) > 1:
            for mi in merged_indexes:
                used_merged.add(mi)
            handled_originals.add(index)
            merged_group = [merged_items[mi] for mi in merged_indexes]
            collisions.append({
                'reason': 'merged_label_collision',
                'label': approval['label'],
                'originals': [_record_copy(entry)],
                'approved': [_record_copy(approval)],
                'merged': [_record_copy(item) for item in merged_group],
            })
            quarantine.append(_issue(
                'merged_label_collision', 'merged_label_collision',
                originals=[entry], approved=approval,
                merged=merged_group[0],
                detail='merged manifest contains the approved label more than once'))
            quarantine[-1]['merged_records'] = [
                _record_copy(item) for item in merged_group]
            continue

        mi = merged_indexes[0]
        merged = merged_items[mi]
        merged_record = merged['record']
        explicit_name = merged_record.get('display_name')
        if explicit_name is None and 'name' in merged_record:
            explicit_name = merged_record.get('name')
        if explicit_name is not None and _text_key(
                explicit_name, case_sensitive) != label_key:
            used_merged.add(mi)
            handled_originals.add(index)
            quarantine.append(_issue(
                'label_mismatch', 'label_mismatch', originals=[entry],
                approved=approval, merged=merged,
                detail='merged display name does not match the approved label'))
            continue

        if merged['source_sid'] is not None or merged['source_path'] is not None:
            candidates, reason, relation = _resolve_source(
                merged, by_sid, by_path, by_leaf, case_sensitive)
            if reason is None:
                if candidates[0]['_index'] != index:
                    used_merged.add(mi)
                    handled_originals.add(index)
                    quarantine.append(_issue(
                        'source_mismatch', 'source_mismatch', originals=[entry],
                        approved=approval, merged=merged,
                        detail='merged source reference points to another entry'))
                    continue
                if relation in ('source_storage_renamed', 'source_leaf_renamed',
                                'source_path_mismatch'):
                    used_merged.add(mi)
                    handled_originals.add(index)
                    quarantine.append(_issue(
                        relation, relation, originals=[entry],
                        approved=approval, merged=merged,
                        detail='stable SID identifies the entry but the source path changed'))
                    continue
            else:
                used_merged.add(mi)
                handled_originals.add(index)
                affected = candidates or [entry]
                quarantine.append(_issue(
                    reason, reason, originals=affected, approved=approval,
                    merged=merged,
                    detail='merged source reference cannot be reconciled'))
                continue

        used_merged.add(mi)
        handled_originals.add(index)
        matched_originals.add(index)
        matched_approvals.update(resolved_approvals.get(index, []))
        matched.append({
            'status': 'matched',
            'source_sid': entry['sid'],
            'source_path': entry['path'],
            'label': approval['label'],
            'original': _record_copy(entry),
            'approved': _record_copy(approval),
            'merged': _record_copy(merged),
        })

    unmatched_original = [_record_copy(entry) for entry in expected
                          if entry['_index'] not in matched_originals]
    unmatched_approved = [_record_copy(approval) for ai, approval in
                          enumerate(approvals) if ai not in matched_approvals]
    unmatched_merged = [_record_copy(merged) for mi, merged in enumerate(
        merged_items) if mi not in used_merged]

    # Drop short-lived internal fields from the public unmatched lists.
    unmatched_original = [entry for entry in unmatched_original
                          if entry.get('stable_key')]
    return SignoffResult(matched, quarantine, unmatched_original,
                         unmatched_approved, unmatched_merged,
                         collisions, source_name_collisions)


# Descriptive aliases for callers that name the workflow differently.
reconcile_signoff = three_way_compare
compare_receipts = three_way_compare
compare_signoff = three_way_compare
three_way_signoff = three_way_compare
reconcile_three_way = three_way_compare
build_signoff_comparison = three_way_compare
