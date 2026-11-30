from __future__ import print_function
from __future__ import unicode_literals

import json
import struct

from . import Registry
from . import RegistryParse


SCHEMA_VERSION = "1.0"
BOUND_ROOT = "root"
BOUND_DEPTH = "max_depth"

STATUS_COMPLETE = "complete"
STATUS_EMPTY = "empty"
STATUS_INCOMPLETE = "incomplete"
STATUS_BOUNDED = "bounded"
STATUS_BOUNDED_INCOMPLETE = "bounded_incomplete"


def _exception_message(exception):
    message = str(exception)
    if not message:
        message = exception.__class__.__name__
    return {
        "type": exception.__class__.__name__,
        "message": message,
    }


def _parent_path(key):
    try:
        return key.parent().path()
    except (Registry.RegistryKeyHasNoParentException,
            RegistryParse.RegistryException,
            struct.error):
        return None


def _reference(parent_path, index, exception, effect):
    reference = {
        "parent_path": parent_path,
        "index": index,
        "effect": effect,
        "error": _exception_message(exception),
    }
    return reference


def _safe_name(item, path, index, effect):
    try:
        return item.name(), None
    except (RegistryParse.RegistryException, struct.error,
            IndexError, KeyError, ValueError) as exception:
        return None, _reference(path, index, exception, effect)


def _safe_path(key, fallback_path):
    try:
        return key.path(), None
    except (RegistryParse.RegistryException, struct.error,
            IndexError, KeyError, ValueError) as exception:
        return fallback_path, _reference(fallback_path, None, exception, "key_path_not_read")


def _safe_declared_count(key, fallback_path, method, effect):
    try:
        return method(), None
    except (RegistryParse.RegistryException, struct.error,
            IndexError, KeyError, ValueError) as exception:
        return None, _reference(fallback_path, None, exception, effect)


def _safe_subkeys(key, fallback_path):
    path = fallback_path
    declared, count_error = _safe_declared_count(
        key, path, key.subkeys_number, "subkey_count_not_read")
    if count_error is not None:
        return [], declared, count_error, []
    if declared == 0:
        return [], declared, None, []

    try:
        subkey_list = key._nkrecord.subkey_list()
    except (RegistryParse.RegistryException, struct.error,
            IndexError, KeyError, ValueError) as exception:
        return [], declared, _reference(path, None, exception, "subkey_list_not_read"), []

    subkeys = []
    references = []
    index = 0
    try:
        for nkrecord in subkey_list.keys():
            try:
                subkeys.append(Registry.RegistryKey(nkrecord))
            except (RegistryParse.RegistryException, struct.error,
                    IndexError, KeyError, ValueError) as exception:
                references.append(_reference(path, index, exception, "subkey_not_read"))
            index += 1
    except (RegistryParse.RegistryException, struct.error,
            IndexError, KeyError, ValueError) as exception:
        references.append(_reference(path, index, exception, "subkey_list_interrupted"))

    return subkeys, declared, None, references


def _safe_value_types(key, fallback_path):
    path = fallback_path
    declared, count_error = _safe_declared_count(
        key, path, key.values_number, "value_count_not_read")
    if count_error is not None:
        return [], declared, count_error, []
    if declared == 0:
        return [], declared, None, []

    try:
        values_list = key._nkrecord.values_list()
    except (RegistryParse.RegistryException, struct.error,
            IndexError, KeyError, ValueError) as exception:
        return [], declared, _reference(path, None, exception, "value_list_not_read"), []

    values = []
    references = []
    index = 0
    try:
        for vkrecord in values_list.values():
            try:
                value = Registry.RegistryValue(vkrecord)
                type_id = value.value_type()
                type_name = value.value_type_str()
                values.append({
                    "index": index,
                    "type_id": type_id,
                    "type": type_name,
                })
            except (RegistryParse.RegistryException, struct.error,
                    IndexError, KeyError, ValueError) as exception:
                references.append(_reference(path, index, exception, "value_not_read"))
            index += 1
    except (RegistryParse.RegistryException, struct.error,
            IndexError, KeyError, ValueError) as exception:
        references.append(_reference(path, index, exception, "value_list_interrupted"))

    return values, declared, None, references


def _enumeration_status(declared, observed, read_failures, bounded=False):
    if read_failures or declared != observed:
        return STATUS_BOUNDED_INCOMPLETE if bounded else STATUS_INCOMPLETE
    if bounded:
        return STATUS_BOUNDED
    if declared == 0:
        return STATUS_EMPTY
    return STATUS_COMPLETE


def _key_evidence(key, depth, max_depth, fallback_path, fallback_parent_path=None):
    key_path, path_error = _safe_path(key, fallback_path)
    key_name, key_name_error = _safe_name(key, key_path, None, "key_name_not_read")
    parent_path = None
    if depth > 0:
        parent_path = _parent_path(key) or fallback_parent_path
    value_types, values_declared, values_error, value_references = _safe_value_types(key, key_path)
    subkeys, subkeys_declared, subkeys_error, subkey_references = _safe_subkeys(key, key_path)
    references = list(value_references)
    references.extend(subkey_references)
    if path_error is not None:
        references.append(path_error)
    if values_error is not None:
        references.append(values_error)
    if subkeys_error is not None:
        references.append(subkeys_error)
    if key_name_error is not None:
        references.append(key_name_error)

    bounded = max_depth is not None and depth >= max_depth
    subkey_names = []
    subkey_name_references = []
    for index, subkey in enumerate(subkeys):
        name, reference = _safe_name(
            subkey, key_path, index, "subkey_name_not_read")
        if reference is None:
            subkey_names.append(name)
        else:
            subkey_name_references.append(reference)

    references.extend(subkey_name_references)

    subkey_status = _enumeration_status(
        subkeys_declared, len(subkeys),
        bool(subkeys_error or subkey_references or subkey_name_references), bounded)
    value_status = _enumeration_status(
        values_declared, len(value_types), bool(values_error or value_references), False)

    evidence = {
        "path": key_path,
        "name": key_name,
        "depth": depth,
        "parent_path": parent_path,
        "values": {
            "declared": values_declared,
            "observed": len(value_types),
            "status": value_status,
            "items": value_types,
        },
        "subkeys": {
            "declared": subkeys_declared,
            "observed": len(subkeys),
            "status": subkey_status,
            "names": subkey_names,
        },
        "unreadable_references": references,
    }
    return evidence, subkeys, subkey_status, bounded


def export_partial_evidence(registry, root_path=None, max_depth=None):
    if max_depth is not None and max_depth < 0:
        raise ValueError("max_depth must be greater than or equal to zero")

    requested_path = root_path or ""
    if requested_path.startswith(registry.root().name()):
        requested_path = requested_path.partition("\\")[2]

    scope_root = registry.open(requested_path) if requested_path else registry.root()
    scope_path, _ = _safe_path(scope_root, requested_path or "<root>")
    root_depth = 0
    boundary_reasons = [BOUND_ROOT]
    if max_depth is not None:
        boundary_reasons.append(BOUND_DEPTH)

    keys = []
    unreadable_references = []
    hidden_subtrees = []
    stack = [(scope_root, root_depth, "<root>")]

    while stack:
        key, depth, fallback_path = stack.pop()
        evidence, subkeys, subkey_status, bounded = _key_evidence(
            key, depth, max_depth, fallback_path, scope_path if depth else None)
        keys.append(evidence)
        unreadable_references.extend(evidence["unreadable_references"])

        if subkey_status in (STATUS_INCOMPLETE, STATUS_BOUNDED_INCOMPLETE):
            hidden_subtrees.append({
                "parent_path": evidence["path"],
                "reason": "subkey_enumeration_incomplete",
            })

        if bounded:
            if subkeys:
                hidden_subtrees.append({
                    "parent_path": evidence["path"],
                    "reason": "max_depth",
                    "declared": key.subkeys_number(),
                })
            continue

        for index, child in reversed(list(enumerate(subkeys))):
            child_fallback = "%s\\<subkey:%d>" % (evidence["path"], index)
            stack.append((child, depth + 1, child_fallback))

    return {
        "schema_version": SCHEMA_VERSION,
        "access_mode": "read_only",
        "disclosure": {
            "key_names": True,
            "value_names": False,
            "value_data": False,
            "value_types": True,
        },
        "hive": {
            "name": registry.hive_name(),
            "type": registry.hive_type().value,
        },
        "scope": {
            "requested_path": root_path,
            "root_path": scope_path,
            "root_name": _safe_name(scope_root, scope_path, None, "root_name_not_read")[0],
            "common_parent_path": _parent_path(scope_root),
            "depth_start": root_depth,
            "max_depth": max_depth,
            "boundary_reasons": boundary_reasons,
        },
        "coverage": {
            "keys_observed": len(keys),
            "hidden_subtrees": hidden_subtrees,
            "unreadable_references": unreadable_references,
        },
        "keys": keys,
    }


def dumps(evidence, **kwargs):
    options = dict(indent=2, sort_keys=True)
    options.update(kwargs)
    return json.dumps(evidence, ensure_ascii=False, **options)
