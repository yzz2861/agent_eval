"""
Pending File Rename plugin - parses pending file rename declarations.

The registry values parsed here are requests, not a record that Windows has
already carried the request out.  The plugin therefore keeps the declaration,
the registry key timestamp that witnessed it, and any later observations as
separate pieces of evidence.  A declaration is never labelled ``executed``
unless a later observation confirms the resulting source/destination state.
"""

import copy
import logging
import ntpath
from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from datetime import date, datetime
from typing import Any, Optional

from regipy.exceptions import RegistryKeyNotFoundException
from regipy.hive_types import SYSTEM_HIVE_TYPE
from regipy.plugins.plugin import Plugin
from regipy.utils import convert_wintime

logger = logging.getLogger(__name__)

SESSION_MANAGER_PATH = r"Control\Session Manager"
PENDING_FILE_RENAME_VALUES = ("PendingFileRenameOperations", "PendingFileRenameOperations2")

STATUS_DECLARED = "declared"
STATUS_EXECUTED = "executed"
STATUS_INVALID = "invalid"
STATUS_SOURCE_PRESENT = "source_present"
STATUS_DESTINATION_MISSING = "destination_missing"
STATUS_TARGET_OCCUPIED = "target_occupied"
STATUS_TARGET_REOCCUPIED = "target_reoccupied"
STATUS_UNORDERED_OBSERVATION = "unordered_observation"

TIMESTAMP_SOURCE = "registry_key_header.last_modified"

_PATH_PREFIXES = ("\\??\\", "\\\\?\\", "\\DosDevices\\")


def _as_text(value: Any) -> Optional[str]:
    if value is None:
        return None
    if isinstance(value, bytes):
        try:
            return value.decode("utf-16-le").rstrip("\x00")
        except UnicodeDecodeError:
            return value.decode("utf-8", errors="replace").rstrip("\x00")
    return str(value).rstrip("\x00")


def _coerce_multi_sz(data: Any) -> list[str]:
    """Return REG_MULTI_SZ data as a list without discarding pairing holes."""
    if data is None:
        return []
    if isinstance(data, bytes):
        text = data.decode("utf-16-le", errors="replace")
        items = text.split("\x00")
        if items and items[-1] == "":
            items.pop()
        return items
    if isinstance(data, str):
        items = data.split("\x00")
        if items and items[-1] == "":
            items.pop()
        return items
    if isinstance(data, (list, tuple)):
        items = [_as_text(item) or "" for item in data]
        # A registry parser may leave a single MULTI_SZ terminator in the list.
        # An empty item in an even-length list is a meaningful delete target.
        if len(items) % 2 == 1 and items and items[-1] == "":
            items.pop()
        return items
    return []


def _split_source_prefix(raw: Optional[str]) -> tuple[Optional[str], bool]:
    """Normalise an NT path and return (path, replace_existing flag)."""
    if raw is None:
        return None, False

    path = raw
    replace_existing = False
    if path.startswith("!"):
        replace_existing = True
        path = path[1:]

    for prefix in _PATH_PREFIXES:
        if path.startswith(prefix):
            path = path[len(prefix) :]
            break

    # The replace marker can occur after the NT namespace prefix in malformed
    # or hand-built hives.  Preserve the semantic rather than leaving it in the
    # path used for correlation.
    if path.startswith("!"):
        replace_existing = True
        path = path[1:]

    return path, replace_existing


def normalize_pending_rename_path(path: Optional[str]) -> Optional[str]:
    """Return a display path with the NT namespace/replace markers removed."""
    normalised, _ = _split_source_prefix(path)
    return normalised


def _path_key(path: Optional[str]) -> Optional[str]:
    if not path:
        return None
    value = str(path).replace("/", "\\")
    value = ntpath.normpath(value)
    return ntpath.normcase(value).rstrip("\\") or None


def _to_iso(value: Any) -> Any:
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    return value


def _parse_time(value: Any) -> Optional[datetime]:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value
    if isinstance(value, date):
        return datetime(value.year, value.month, value.day)
    if isinstance(value, str):
        text = value.strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            return None
        return parsed
    return None


def _observation_is_later(observation: Mapping[str, Any], declaration: Mapping[str, Any]) -> bool:
    if observation.get("observed_after") is True or observation.get("after") is True:
        return True

    observed_at = _parse_time(observation.get("observed_at"))
    declared_at = _parse_time(declaration.get("declared_at") or declaration.get("source_timestamp"))
    if observed_at is None or declared_at is None:
        return False

    # Be conservative for mixed aware/naive timestamps.  The observation is
    # only subsequent when both timestamps can be compared unambiguously.
    try:
        return observed_at > declared_at
    except TypeError:
        return False


def parse_pending_file_rename_declarations(
    data: Any,
    *,
    value_name: str,
    key_path: Optional[str] = None,
    declared_at: Any = None,
    start_index: int = 0,
) -> list[dict[str, Any]]:
    """Parse PFRO pairs into declarations without asserting execution.

    Each pair in the MULTI_SZ value is one declaration.  The registry key's
    last-write time is copied to every declaration as ``declared_at`` and
    ``source_timestamp`` so callers can keep the original observation time even
    after a later filesystem observation is added.
    """
    items = _coerce_multi_sz(data)
    declarations: list[dict[str, Any]] = []

    for pair_index, item_index in enumerate(range(0, len(items), 2)):
        source_raw = items[item_index]
        destination_raw = items[item_index + 1] if item_index + 1 < len(items) else None

        # An empty source cannot identify a file operation.  Keep a malformed
        # marker rather than silently changing the pairing of later entries.
        if not source_raw:
            continue

        source, source_replace = _split_source_prefix(source_raw)
        destination = None
        destination_replace = False
        if destination_raw is not None:
            destination, destination_replace = _split_source_prefix(destination_raw)

        if destination_raw is None:
            # regipy's REG_MULTI_SZ decoder drops empty strings, so an odd
            # number of items is also what a trailing delete looks like after
            # decoding.  Keep the historical delete interpretation, but expose
            # the incomplete pair so an analyst can tell it apart.
            operation = "delete"
            malformed_reason = "missing destination item; treated as delete"
        elif destination == "":
            operation = "delete"
            destination = None
            malformed_reason = None
        else:
            operation = "rename"
            malformed_reason = None

        declaration_id = f"{key_path or ''}|{value_name}|{start_index + pair_index}"
        declaration = {
            "declaration_id": declaration_id,
            "pair_index": pair_index,
            "value_index": start_index + pair_index,
            "source": source,
            "source_raw": source_raw,
            "destination": destination,
            "destination_raw": destination_raw,
            "operation": operation,
            "replace_existing": source_replace or destination_replace,
            "value_name": value_name,
            "key_path": key_path,
            "declared_at": _to_iso(declared_at),
            "source_timestamp": _to_iso(declared_at),
            "timestamp": _to_iso(declared_at),
            "timestamp_source": TIMESTAMP_SOURCE,
            "execution_status": STATUS_INVALID if operation == "malformed" else STATUS_DECLARED,
            "status": STATUS_INVALID if operation == "malformed" else STATUS_DECLARED,
            "executed": False,
            "evidence": [],
        }
        if malformed_reason:
            declaration["malformed"] = True
            declaration["malformed_reason"] = malformed_reason
        declarations.append(declaration)

    return declarations


def _normalise_state(observation: Mapping[str, Any]) -> Optional[str]:
    if observation.get("reoccupied") is True:
        return "reoccupied"

    state = observation.get("state") or observation.get("status") or observation.get("result")
    if state is not None:
        state = str(state).strip().lower()
        if state in {"present", "exists", "exist", "seen", "available"}:
            return "present"
        if state in {"absent", "missing", "deleted", "not_found", "not found", "none"}:
            return "absent"
        if state in {"reoccupied", "replaced", "target_reoccupied", "target reoccupied"}:
            return "reoccupied"
        if state in {"occupied", "target_occupied", "target occupied"}:
            return "occupied"
        return state

    if "present" in observation:
        return "present" if observation["present"] else "absent"
    if "exists" in observation:
        return "present" if observation["exists"] else "absent"
    return None


def _normalise_observation(observation: Any) -> Optional[dict[str, Any]]:
    if not isinstance(observation, Mapping):
        return None

    result = dict(observation)
    path = (
        observation.get("path")
        or observation.get("file_path")
        or observation.get("source_path")
        or observation.get("file")
        or observation.get("name")
    )
    if path is None and all(observation.get(key) is None for key in ("declaration_id", "declaration", "action_id")):
        return None

    result["path"] = str(path) if path is not None else None
    if result.get("declaration_id") is None:
        result["declaration_id"] = observation.get("declaration") or observation.get("action_id")
    result["state"] = _normalise_state(observation)
    if result.get("observed_at") is None:
        result["observed_at"] = observation.get("timestamp") or observation.get("time") or observation.get("source_timestamp")
    result["observed_at"] = _to_iso(result.get("observed_at"))
    return result


def _normalise_observations(observations: Optional[Iterable[Any]]) -> list[dict[str, Any]]:
    if isinstance(observations, Mapping):
        observations = [observations]
    normalised: list[dict[str, Any]] = []
    for observation in observations or []:
        item = _normalise_observation(observation)
        if item is not None:
            normalised.append(item)
    return normalised


def _latest(observations: Sequence[Mapping[str, Any]]) -> Optional[Mapping[str, Any]]:
    if not observations:
        return None
    with_times = [(item, _parse_time(item.get("observed_at"))) for item in observations]
    if all(timestamp is not None for _, timestamp in with_times):
        return max(with_times, key=lambda pair: pair[1])[0]
    return observations[-1]


def _observation_origin_matches_source(observation: Mapping[str, Any], source: Optional[str]) -> bool:
    origin = observation.get("origin") or observation.get("renamed_from") or observation.get("source_path")
    if origin is None:
        return True
    return _path_key(origin) == _path_key(source)


def _classify_declaration(
    declaration: Mapping[str, Any],
    obs_by_path: Mapping[str, list[dict[str, Any]]],
    declaration_observations: Sequence[Mapping[str, Any]],
) -> tuple[str, Optional[str], list[dict[str, Any]]]:
    """Return (status, confirmed_at, evidence) for one declaration."""
    if declaration.get("operation") == "malformed":
        return STATUS_INVALID, None, []

    source_key = _path_key(declaration.get("source"))
    destination_key = _path_key(declaration.get("destination"))

    source_obs = list(obs_by_path.get(source_key, [])) if source_key else []
    destination_obs = list(obs_by_path.get(destination_key, [])) if destination_key else []
    source_obs.extend(item for item in declaration_observations if _path_key(item.get("path")) == source_key)
    destination_obs.extend(item for item in declaration_observations if _path_key(item.get("path")) == destination_key)

    later_source = [item for item in source_obs if _observation_is_later(item, declaration)]
    later_destination = [item for item in destination_obs if _observation_is_later(item, declaration)]

    latest_destination = _latest(later_destination)
    latest_source = _latest(later_source)

    if latest_destination is not None and latest_destination.get("state") == "reoccupied":
        return STATUS_TARGET_REOCCUPIED, _to_iso(latest_destination.get("observed_at")), [dict(latest_destination)]

    if latest_source is not None and latest_source.get("state") == "absent":
        if declaration.get("operation") == "delete":
            return STATUS_EXECUTED, _to_iso(latest_source.get("observed_at")), [dict(latest_source)]

        if latest_destination is not None and latest_destination.get("state") in {"present", "occupied"}:
            if not _observation_origin_matches_source(latest_destination, declaration.get("source")):
                return (
                    STATUS_TARGET_REOCCUPIED,
                    _to_iso(latest_destination.get("observed_at")),
                    [dict(latest_source), dict(latest_destination)],
                )
            return (
                STATUS_EXECUTED,
                _to_iso(latest_destination.get("observed_at")),
                [dict(latest_source), dict(latest_destination)],
            )

        if latest_destination is not None and latest_destination.get("state") == "absent":
            return (
                STATUS_DESTINATION_MISSING,
                _to_iso(latest_destination.get("observed_at")),
                [dict(latest_source), dict(latest_destination)],
            )

        return STATUS_DECLARED, None, [dict(latest_source)]

    if latest_source is not None and latest_source.get("state") in {"present", "occupied"}:
        evidence = [dict(latest_source)]
        if latest_destination is not None and latest_destination.get("state") in {"present", "occupied"}:
            evidence.append(dict(latest_destination))
            if not declaration.get("replace_existing") and declaration.get("operation") == "rename":
                return STATUS_TARGET_OCCUPIED, _to_iso(latest_source.get("observed_at")), evidence
        return STATUS_SOURCE_PRESENT, _to_iso(latest_source.get("observed_at")), evidence

    if later_source or later_destination:
        return STATUS_UNORDERED_OBSERVATION, None, [dict(item) for item in later_source + later_destination]

    return STATUS_DECLARED, None, []


def _declaration_paths(declaration: Mapping[str, Any]) -> tuple[Optional[str], Optional[str]]:
    return _path_key(declaration.get("source")), _path_key(declaration.get("destination"))


def _find_conflicts(declarations: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    conflicts: list[dict[str, Any]] = []
    by_source: dict[str, list[dict[str, Any]]] = defaultdict(list)
    by_destination: dict[str, list[dict[str, Any]]] = defaultdict(list)
    edges: dict[str, list[dict[str, Any]]] = defaultdict(list)

    for declaration in declarations:
        source, destination = _declaration_paths(declaration)
        if source is None:
            continue
        if destination is not None:
            by_source[source].append(declaration)
            by_destination[destination].append(declaration)
            edges[source].append(declaration)

    for source, source_declarations in by_source.items():
        destinations = {_path_key(item.get("destination")) for item in source_declarations}
        if len(destinations) > 1:
            conflicts.append(
                {
                    "kind": "conflicting_destinations",
                    "path": source_declarations[0].get("source"),
                    "declaration_ids": [item["declaration_id"] for item in source_declarations],
                }
            )

        for declaration in source_declarations:
            destination = _path_key(declaration.get("destination"))
            if destination is None:
                continue
            reverse = [item for item in edges.get(destination, []) if _path_key(item.get("destination")) == source]
            if reverse:
                ids = sorted({declaration["declaration_id"], *(item["declaration_id"] for item in reverse)})
                if not any(
                    conflict["kind"] == "opposing_declarations" and conflict["declaration_ids"] == ids for conflict in conflicts
                ):
                    conflicts.append(
                        {
                            "kind": "opposing_declarations",
                            "path": declaration.get("source"),
                            "destination": declaration.get("destination"),
                            "declaration_ids": ids,
                        }
                    )

    for destination_declarations in by_destination.values():
        sources = {_path_key(item.get("source")) for item in destination_declarations}
        if len(sources) > 1:
            conflicts.append(
                {
                    "kind": "target_reused_by_declarations",
                    "path": destination_declarations[0].get("destination"),
                    "declaration_ids": [item["declaration_id"] for item in destination_declarations],
                }
            )

    return conflicts


def _find_chains(declarations: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    by_source: dict[str, list[dict[str, Any]]] = defaultdict(list)
    destinations: set[str] = set()
    for declaration in declarations:
        source, destination = _declaration_paths(declaration)
        if source is None or destination is None:
            continue
        by_source[source].append(declaration)
        destinations.add(destination)

    chains: list[dict[str, Any]] = []
    seen: set[tuple[str, ...]] = set()
    for declaration in declarations:
        source, destination = _declaration_paths(declaration)
        if source is None or destination is None or source in destinations:
            continue
        if len(by_source.get(source, [])) != 1:
            continue

        path_ids = [declaration["declaration_id"]]
        path_keys = [source, destination]
        current = declaration
        visited = {source}
        while True:
            _, current_destination = _declaration_paths(current)
            if current_destination is None or current_destination in visited:
                break
            visited.add(current_destination)
            next_declarations = by_source.get(current_destination, [])
            if len(next_declarations) != 1:
                break
            current = next_declarations[0]
            path_ids.append(current["declaration_id"])
            path_keys.append(_path_key(current.get("destination")))

        if len(path_ids) < 2:
            continue
        marker = tuple(path_ids)
        if marker in seen:
            continue
        seen.add(marker)

        chain_declarations = [item for item in declarations if item["declaration_id"] in path_ids]
        statuses = {item.get("execution_status") for item in chain_declarations}
        if statuses == {STATUS_EXECUTED}:
            chain_status = STATUS_EXECUTED
        elif STATUS_EXECUTED in statuses:
            chain_status = "partially_executed"
        else:
            chain_status = STATUS_DECLARED

        chains.append(
            {
                "declaration_ids": path_ids,
                "paths": [item.get("source") for item in chain_declarations] + [chain_declarations[-1].get("destination")],
                "execution_status": chain_status,
                "status": chain_status,
                "executed": chain_status == STATUS_EXECUTED,
                "evidence": [],
            }
        )

    return chains


def _confirm_acyclic_chains(
    declarations: Sequence[dict[str, Any]],
    chains: Sequence[dict[str, Any]],
    observations: Sequence[dict[str, Any]],
    conflicts: Sequence[dict[str, Any]],
) -> None:
    """Confirm an unambiguous chain from a later terminal-state observation.

    For ``A -> B, B -> C`` a later snapshot showing A and B absent and C
    present is enough to confirm the chain, while leaving both declarations
    visible.  Cycles and chains whose targets are declared more than once are
    deliberately excluded: those states are ambiguous without intermediate
    observations.
    """
    conflicted_ids: set[str] = set()
    for conflict in conflicts:
        conflicted_ids.update(conflict.get("declaration_ids", []))

    by_id = {item["declaration_id"]: item for item in declarations}
    for chain in chains:
        ids = chain.get("declaration_ids", [])
        if any(item in conflicted_ids for item in ids):
            continue
        chain_declarations = [by_id[item] for item in ids if item in by_id]
        if len(chain_declarations) != len(ids) or len(chain_declarations) < 2:
            continue
        if any(item.get("operation") != "rename" for item in chain_declarations):
            continue

        latest_declared = max(
            (_parse_time(item.get("declared_at")) for item in chain_declarations),
            key=lambda item: item or datetime.min,
        )
        if latest_declared is None:
            continue

        later_observations = [item for item in observations if _parse_time(item.get("observed_at")) is not None]
        later_observations = [item for item in later_observations if _parse_time(item.get("observed_at")) > latest_declared]
        if not later_observations:
            continue

        path_keys = [_path_key(item.get("source")) for item in chain_declarations]
        path_keys.append(_path_key(chain_declarations[-1].get("destination")))
        if any(item is None for item in path_keys):
            continue

        latest_by_path: dict[str, tuple[Mapping[str, Any], datetime]] = {}
        for observation in later_observations:
            key = _path_key(observation.get("path"))
            timestamp = _parse_time(observation.get("observed_at"))
            if key is None or timestamp is None:
                continue
            if key not in latest_by_path or timestamp > latest_by_path[key][1]:
                latest_by_path[key] = (observation, timestamp)

        # All intermediate paths must be gone, and the final target must be
        # present.  Each observation must be after the latest declaration.
        terminal = latest_by_path.get(path_keys[-1])
        if terminal is None or terminal[0].get("state") != "present":
            continue
        if any(latest_by_path.get(item, (None, None))[0] is None for item in path_keys[:-1]):
            continue
        if any(latest_by_path[item][0].get("state") != "absent" for item in path_keys[:-1]):
            continue

        evidence = [dict(latest_by_path[item][0]) for item in path_keys]
        for declaration in chain_declarations:
            declaration["execution_status"] = STATUS_EXECUTED
            declaration["status"] = STATUS_EXECUTED
            declaration["executed"] = True
            declaration["confirmed_at"] = _to_iso(terminal[1])
            declaration["confirmed_by"] = "chain_terminal_observation"
            declaration["evidence"] = evidence
        chain["execution_status"] = STATUS_EXECUTED
        chain["status"] = STATUS_EXECUTED
        chain["executed"] = True
        chain["confirmed_at"] = _to_iso(terminal[1])
        chain["evidence"] = evidence


def reconcile_pending_file_renames(
    declarations: Sequence[Mapping[str, Any]],
    observations: Optional[Iterable[Any]] = None,
) -> dict[str, Any]:
    """Correlate declarations with later observations without renaming files.

    ``observations`` are explicit post-declaration snapshots, for example::

        [
            {"path": r"C:\\Temp\\a.tmp", "state": "absent", "observed_at": "2024-01-02T00:00:00+00:00"},
            {"path": r"C:\\Windows\\a.dll", "state": "present", "observed_at": "2024-01-02T00:00:00+00:00"},
        ]

    A rename is ``executed`` only when the source is observed absent and the
    destination observed present at a time later than the declaration.  A
    destination explicitly marked ``reoccupied`` (or observed occupied while
    the source remains present without a replace flag) is kept distinct.
    """
    work = [copy.deepcopy(dict(item)) for item in declarations]
    normalised_observations = _normalise_observations(observations)

    obs_by_path: dict[str, list[dict[str, Any]]] = defaultdict(list)
    obs_by_declaration: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for observation in normalised_observations:
        path_key = _path_key(observation.get("path"))
        if path_key is not None:
            obs_by_path[path_key].append(observation)
        declaration_id = observation.get("declaration_id")
        if declaration_id:
            obs_by_declaration[declaration_id].append(observation)

    for declaration in work:
        declaration_id = declaration.get("declaration_id")
        specific = obs_by_declaration.get(declaration_id, [])
        status, confirmed_at, evidence = _classify_declaration(declaration, obs_by_path, specific)

        # An observation can be attached explicitly to a declaration.  Honour
        # an explicit terminal state only when it is ordered after the source
        # timestamp; otherwise retain the declaration as pending.
        specific_later = [item for item in specific if _observation_is_later(item, declaration)]
        explicit_executed = _latest(
            [item for item in specific_later if item.get("state") in {"executed", "renamed", "complete", "completed"}]
        )
        explicit_not_executed = _latest(
            [item for item in specific_later if item.get("state") in {"not_executed", "failed", "pending"}]
        )
        if explicit_executed is not None:
            status = STATUS_EXECUTED
            confirmed_at = _to_iso(explicit_executed.get("observed_at"))
            evidence = [dict(explicit_executed)]
            declaration["confirmed_by"] = "explicit_observation"
        elif explicit_not_executed is not None and status != STATUS_EXECUTED:
            status = str(explicit_not_executed.get("state"))
            confirmed_at = _to_iso(explicit_not_executed.get("observed_at"))
            evidence = [dict(explicit_not_executed)]

        declaration["execution_status"] = status
        declaration["status"] = status
        declaration["executed"] = status == STATUS_EXECUTED
        declaration["confirmed_at"] = confirmed_at
        declaration["evidence"] = evidence

    conflicts = _find_conflicts(work)

    # Attach conflict metadata to each affected declaration without changing
    # the observed execution state.  The declaration remains visible as one of
    # two opposing claims.
    for conflict in conflicts:
        affected = set(conflict.get("declaration_ids", []))
        for declaration in work:
            if declaration.get("declaration_id") in affected:
                declaration.setdefault("conflicts", []).append(conflict)

    # Opposing declarations form a cycle.  A final snapshot may be consistent
    # with either order (or with both actions having run), so source-absent /
    # destination-present alone is not enough to call a particular leg
    # executed.  Only an observation explicitly attached to one declaration
    # can break that tie.
    for conflict in conflicts:
        if conflict.get("kind") != "opposing_declarations":
            continue
        affected = set(conflict.get("declaration_ids", []))
        for declaration in work:
            if declaration.get("declaration_id") not in affected:
                continue
            if declaration.get("execution_status") != STATUS_EXECUTED:
                continue
            if declaration.get("confirmed_by") == "explicit_observation":
                continue
            declaration["execution_status"] = "ambiguous_cycle"
            declaration["status"] = "ambiguous_cycle"
            declaration["executed"] = False
            declaration["ambiguity_reason"] = "opposing declarations require an intermediate observation"

    chains = _find_chains(work)
    _confirm_acyclic_chains(work, chains, normalised_observations, conflicts)

    reoccupied_targets: list[dict[str, Any]] = []
    for conflict in conflicts:
        if conflict.get("kind") == "target_reused_by_declarations":
            reoccupied_targets.append(
                {
                    "path": conflict.get("path"),
                    "reason": "multiple_declarations_target_same_path",
                    "declaration_ids": conflict.get("declaration_ids", []),
                }
            )
    for observation in normalised_observations:
        if observation.get("state") == "reoccupied":
            reoccupied_targets.append(
                {
                    "path": observation.get("path"),
                    "reason": "observation_reports_reoccupied",
                    "observed_at": observation.get("observed_at"),
                    "declaration_id": observation.get("declaration_id"),
                }
            )

    source_timestamps = []
    seen_timestamps: set[tuple[Any, Any, Any]] = set()
    for declaration in work:
        marker = (
            declaration.get("key_path"),
            declaration.get("value_name"),
            declaration.get("source_timestamp"),
        )
        if marker in seen_timestamps:
            continue
        seen_timestamps.add(marker)
        source_timestamps.append(
            {
                "key_path": declaration.get("key_path"),
                "value_name": declaration.get("value_name"),
                "timestamp": declaration.get("source_timestamp"),
                "timestamp_source": declaration.get("timestamp_source"),
                "declaration_ids": [
                    item["declaration_id"]
                    for item in work
                    if item.get("key_path") == declaration.get("key_path")
                    and item.get("value_name") == declaration.get("value_name")
                ],
            }
        )

    executed = [item for item in work if item.get("executed")]
    status_counts: dict[str, int] = defaultdict(int)
    for declaration in work:
        status_counts[str(declaration.get("execution_status"))] += 1

    return {
        "action_declarations": work,
        "declarations": work,
        "subsequent_observations": normalised_observations,
        "observations": normalised_observations,
        "source_timestamps": source_timestamps,
        "rename_chains": chains,
        "conflicts": conflicts,
        "reoccupied_targets": reoccupied_targets,
        "executed_operations": [item["declaration_id"] for item in executed],
        "summary": {
            "declarations": len(work),
            "observations": len(normalised_observations),
            "executed": len(executed),
            "status_counts": dict(sorted(status_counts.items())),
        },
    }


class PendingFileRenamePlugin(Plugin):
    """
    Parses Pending File Rename Operations from a SYSTEM hive.

    The registry values are action declarations.  They do not prove that a
    rename/delete happened.  ``observations`` may be supplied by a caller to
    reconcile the declarations against later evidence; without observations no
    entry is marked executed.

    Registry Key: Control\\Session Manager
    Values:
    - PendingFileRenameOperations
    - PendingFileRenameOperations2

    Format: Source path, destination path (or empty for delete), repeating
    """

    NAME = "pending_file_rename"
    DESCRIPTION = "Parses pending file rename operations"
    COMPATIBLE_HIVE = SYSTEM_HIVE_TYPE

    def __init__(
        self,
        registry_hive,
        as_json: bool = False,
        trim_values: bool = False,
        observations: Optional[Iterable[Any]] = None,
    ) -> None:
        super().__init__(registry_hive, as_json=as_json, trim_values=trim_values)
        self.observations = list(observations or [])

    def set_observations(self, observations: Optional[Iterable[Any]]) -> None:
        """Set later evidence before calling ``run``."""
        self.observations = list(observations or [])

    def run(self) -> None:
        logger.debug("Started Pending File Rename Plugin...")

        for controlset_path in self.registry_hive.get_control_sets(SESSION_MANAGER_PATH):
            try:
                sm_key = self.registry_hive.get_key(controlset_path)
            except RegistryKeyNotFoundException:
                logger.debug(f"Could not find Session Manager at: {controlset_path}")
                continue

            last_write = convert_wintime(sm_key.header.last_modified, as_json=self.as_json)
            declarations: list[dict[str, Any]] = []
            for value in sm_key.iter_values():
                if value.name in PENDING_FILE_RENAME_VALUES:
                    declarations.extend(
                        parse_pending_file_rename_declarations(
                            value.value,
                            value_name=value.name,
                            key_path=controlset_path,
                            declared_at=last_write,
                            start_index=len(declarations),
                        )
                    )

            if not declarations:
                continue

            analysis = reconcile_pending_file_renames(declarations, self.observations)
            entry = {
                "key_path": controlset_path,
                "last_write": last_write,
                # ``operations`` is retained for compatibility with existing
                # callers.  It now exposes the declaration-level evidence model
                # rather than an assertion that the operations were executed.
                "operations": analysis["action_declarations"],
                "action_declarations": analysis["action_declarations"],
                "declarations": analysis["action_declarations"],
                "subsequent_observations": analysis["subsequent_observations"],
                "observations": analysis["subsequent_observations"],
                "source_timestamps": analysis["source_timestamps"],
                "rename_chains": analysis["rename_chains"],
                "conflicts": analysis["conflicts"],
                "reoccupied_targets": analysis["reoccupied_targets"],
                "executed_operations": analysis["executed_operations"],
                "summary": analysis["summary"],
            }
            self.entries.append(entry)  # type: ignore[union-attr]

    def _parse_operations(self, data: Any, value_name: str) -> list:
        """Backward-compatible flat parser used by older callers/tests."""
        operations: list[dict[str, Any]] = []
        for declaration in parse_pending_file_rename_declarations(data, value_name=value_name):
            operation = {
                "source": declaration["source"],
                "source_raw": declaration["source_raw"],
                "value_name": value_name,
            }
            if declaration.get("destination") is not None:
                operation["destination"] = declaration["destination"]
                operation["destination_raw"] = declaration["destination_raw"]
            operation["operation"] = declaration["operation"]
            operation["replace_existing"] = declaration["replace_existing"]
            operation["execution_status"] = declaration["execution_status"]
            operation["status"] = declaration["status"]
            operations.append(operation)
        return operations
