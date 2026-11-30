import datetime as dt
import json
import logging
import re
from dataclasses import asdict, is_dataclass
from typing import Any, Optional, Union

from regipy.exceptions import RegistryKeyNotFoundException, RegistryParsingException
from regipy.utils import convert_wintime

logger = logging.getLogger(__name__)

CONTROL_SET_KEY = re.compile(r"^ControlSet(\d+)$", re.IGNORECASE)
SELECT_PATH = r"\Select"


def parse_investigation_time(value: Optional[Union[dt.datetime, str, int, float]]) -> Optional[dt.datetime]:
    """Normalize an explicit investigation timestamp to an aware UTC datetime."""
    if value is None:
        return None
    if isinstance(value, dt.datetime):
        result = value
    elif isinstance(value, (int, float)):
        # Registry FILETIMEs are far outside the Unix timestamp range.
        if value > 10_000_000_000:
            return convert_wintime(int(value), as_json=False)  # type: ignore[return-value]
        result = dt.datetime.fromtimestamp(value, tz=dt.timezone.utc)
    else:
        text = str(value).strip()
        if text.endswith("Z"):
            text = f"{text[:-1]}+00:00"
        try:
            result = dt.datetime.fromisoformat(text)
        except ValueError as ex:
            raise ValueError(f"Invalid investigation time {value!r}; expected ISO-8601 or FILETIME") from ex

    if result.tzinfo is None:
        result = result.replace(tzinfo=dt.timezone.utc)
    return result.astimezone(dt.timezone.utc)


def _format_time(value: Optional[dt.datetime], as_json: bool) -> Any:
    if value is None:
        return None
    return value.isoformat() if as_json else value


def _json_safe(value: Any) -> Any:
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, dt.datetime):
        return value.isoformat()
    if is_dataclass(value):
        return _json_safe(asdict(value))
    if isinstance(value, dict):
        return {str(k): _json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(v) for v in value]
    return value


def _value_to_dict(value: Any, as_json: bool) -> dict[str, Any]:
    if isinstance(value, dict):
        result = dict(value)
    else:
        result = {
            "name": getattr(value, "name", None),
            "value": getattr(value, "value", None),
            "value_type": getattr(value, "value_type", None),
            "is_corrupted": getattr(value, "is_corrupted", False),
        }
    if as_json:
        result = _json_safe(result)
    return result


def _iter_values(key: Any, as_json: bool) -> list[dict[str, Any]]:
    result = []
    try:
        values = key.iter_values(as_json=as_json) or []
        result = [_value_to_dict(value, as_json) for value in values]
    except RegistryParsingException as ex:
        logger.warning(f"Could not read values for control-set key: {ex}")
    return result


def _value_as_int(values: list[dict[str, Any]], name: str) -> Optional[int]:
    for value in values:
        if str(value.get("name", "")).lower() != name.lower():
            continue
        raw = value.get("value")
        if isinstance(raw, bytes):
            try:
                text = raw.decode("ascii").strip().strip("\x00")
                if text.isdigit():
                    return int(text)
            except (UnicodeDecodeError, ValueError):
                pass
            try:
                return int.from_bytes(raw, byteorder="little")
            except ValueError:
                return None
        try:
            return int(raw)
        except (TypeError, ValueError):
            return None
    return None


def _control_set_number(name: str) -> Optional[int]:
    match = CONTROL_SET_KEY.match(name)
    return int(match.group(1)) if match else None


def discover_control_sets(registry_hive: Any) -> list[str]:
    """Return all ``ControlSetNNN`` names in a hive, sorted by number."""
    names = []
    try:
        for subkey in registry_hive.root.iter_subkeys() or []:
            name = getattr(subkey, "name", None) or getattr(subkey, "subkey_name", None)
            if name and CONTROL_SET_KEY.match(name):
                names.append(name)
    except RegistryParsingException as ex:
        logger.warning(f"Could not enumerate control sets: {ex}")
    return sorted(set(names), key=lambda item: (_control_set_number(item) or 0, item.lower()))


def _read_select(registry_hive: Any, as_json: bool) -> dict[str, Any]:
    try:
        select_key = registry_hive.get_key(SELECT_PATH)
    except RegistryKeyNotFoundException:
        return {
            "present": False,
            "path": SELECT_PATH,
            "values": [],
            "mapping": {},
            "last_modified": None,
        }

    values = _iter_values(select_key, as_json=as_json)
    mapping = {str(value.get("name")): value.get("value") for value in values if value.get("name") is not None}
    last_modified = convert_wintime(select_key.header.last_modified, as_json=False)
    return {
        "present": True,
        "path": SELECT_PATH,
        "values": values,
        "mapping": _json_safe(mapping) if as_json else mapping,
        "last_modified": _format_time(last_modified, as_json),  # type: ignore[arg-type]
    }


def _format_control_set_name(number: Optional[int]) -> Optional[str]:
    if number is None:
        return None
    return f"ControlSet{number:03d}"


def resolve_control_sets(
    registry_hive: Any,
    investigation_time: Optional[Union[dt.datetime, str, int, float]] = None,
    as_json: bool = True,
    as_of: Optional[Union[dt.datetime, str, int, float]] = None,
    reference_time: Optional[Union[dt.datetime, str, int, float]] = None,
) -> dict[str, Any]:
    """Resolve current and fallback control sets using ``SYSTEM\\Select``.

    The selector is authoritative when available.  When ``Current`` is absent,
    invalid, or points at a control set that is not present, documented selector
    fallbacks (``Default`` then ``LastKnownGood``) are used.  If no usable
    selector exists and an investigation time was supplied, the newest control
    set not written after that point is reported as an inferred selection.
    Missing selectors never raise and every available control set remains
    represented as a fallback source.
    """
    effective_time = investigation_time if investigation_time is not None else as_of if as_of is not None else reference_time
    investigation_dt = parse_investigation_time(effective_time)
    select = _read_select(registry_hive, as_json=as_json)
    select_values = select["values"]
    available_names = discover_control_sets(registry_hive)
    available = set(available_names)

    selector_numbers = {
        "Current": _value_as_int(select_values, "Current"),
        "Default": _value_as_int(select_values, "Default"),
        "LastKnownGood": _value_as_int(select_values, "LastKnownGood"),
        "Failed": _value_as_int(select_values, "Failed"),
    }
    selector_names = {key: _format_control_set_name(value) for key, value in selector_numbers.items()}

    select_modified = None
    if select.get("last_modified") is not None:
        select_modified = parse_investigation_time(select["last_modified"])
    select_is_visible = investigation_dt is None or select_modified is None or select_modified <= investigation_dt

    selected_name: Optional[str] = None
    selection = "unresolved"
    trusted = False
    trusted_switch = False
    reason = "selector_missing" if not select["present"] else "selector_has_no_usable_current"

    if select_is_visible:
        for selector_name, source in (
            ("Current", "select_current"),
            ("Default", "select_default"),
            ("LastKnownGood", "select_last_known_good"),
        ):
            candidate = selector_names[selector_name]
            if candidate and candidate in available:
                selected_name = candidate
                selection = source
                trusted = True
                trusted_switch = selector_name != "Current"
                reason = source
                break
            if candidate and candidate not in available:
                reason = f"{selector_name.lower()}_control_set_missing"

    if selected_name is None and investigation_dt is not None:
        candidates = []
        for name in available_names:
            try:
                key = registry_hive.get_key(f"\\{name}")
                timestamp = convert_wintime(key.header.last_modified, as_json=False)
            except RegistryKeyNotFoundException:
                continue
            if timestamp is not None and timestamp <= investigation_dt:  # type: ignore[operator]
                candidates.append((timestamp, name))
        if candidates:
            selected_name = max(candidates)[1]
            selection = "inferred_from_investigation_time"
            reason = "no_usable_selector"

    if selected_name is None and len(available_names) == 1:
        selected_name = available_names[0]
        selection = "only_control_set"
        reason = "no_usable_selector"

    selected_by = {
        "select_current": "current",
        "select_default": "default",
        "select_last_known_good": "last_known_good",
        "inferred_from_investigation_time": "investigation_time",
        "only_control_set": "only_control_set",
    }.get(selection)

    control_sets = []
    fallback_control_sets = []
    for name in available_names:
        try:
            key = registry_hive.get_key(f"\\{name}")
            last_modified = convert_wintime(key.header.last_modified, as_json=False)
        except RegistryKeyNotFoundException:
            last_modified = None
        role = "current" if name == selected_name else "fallback"
        if name != selected_name:
            fallback_control_sets.append(name)
        try:
            services_key = registry_hive.get_key(f"\\{name}\\Services")
            services_last_modified = convert_wintime(services_key.header.last_modified, as_json=False)
            service_count = services_key.subkey_count
        except RegistryKeyNotFoundException:
            services_last_modified = None
            service_count = 0
        control_sets.append(
            {
                "name": name,
                "path": f"\\{name}",
                "number": _control_set_number(name),
                "role": role,
                "selected": name == selected_name,
                "trusted": trusted and name == selected_name,
                "selection": selection if name == selected_name else None,
                "last_modified": _format_time(last_modified, as_json),  # type: ignore[arg-type]
                "services_last_modified": _format_time(services_last_modified, as_json),  # type: ignore[arg-type]
                "service_count": service_count,
            }
        )

    return {
        "investigation_time": _format_time(investigation_dt, as_json),
        "as_of": _format_time(investigation_dt, as_json),
        "selector": select,
        "selector_present": select["present"],
        "selector_missing": not select["present"],
        "selector_values": selector_numbers,
        "selector_control_sets": selector_names,
        "selected_control_set": selected_name,
        "current_control_set": selected_name,
        "trusted_control_set": selected_name if trusted else None,
        "selection": selection,
        "selected_by": selected_by,
        "selection_reason": reason,
        "trusted": trusted,
        "trusted_switch": trusted_switch,
        "fallback_control_sets": fallback_control_sets,
        "control_set_names": available_names,
        "control_sets": control_sets,
    }


def _read_service_record(
    registry_hive: Any,
    control_set: str,
    service: Any,
    as_json: bool,
    investigation_dt: Optional[dt.datetime],
) -> dict[str, Any]:
    source = f"\\{control_set}\\Services\\{service.name}"
    values = _iter_values(service, as_json=as_json)
    last_modified = convert_wintime(service.header.last_modified, as_json=False)
    parameters = []
    if getattr(service, "subkey_count", 0):
        try:
            for parameter in registry_hive.recurse_subkeys(nk_record=service, path_root=source, as_json=True):
                if hasattr(parameter, "to_dict"):
                    parameters.append(_json_safe(parameter.to_dict()))
                else:
                    parameters.append(_json_safe(asdict(parameter) if is_dataclass(parameter) else parameter))
        except RegistryParsingException as ex:
            logger.warning(f"Could not read parameters for {source}: {ex}")

    state = "unknown"
    start_type = "unknown"
    start = _value_as_int(values, "Start")
    start_types = {
        0: "boot",
        1: "system",
        2: "automatic",
        3: "manual",
        4: "disabled",
    }
    if start in start_types:
        start_type = start_types[start]
        state = "disabled" if start == 4 else "enabled"

    return {
        "name": service.name,
        "service_name": service.name,
        "control_set": control_set,
        "source_control_set": control_set,
        "control_set_path": f"\\{control_set}",
        "source": source,
        "source_path": source,
        "last_modified": _format_time(last_modified, as_json),  # type: ignore[arg-type]
        "visible_as_of": investigation_dt is None or last_modified <= investigation_dt,  # type: ignore[operator]
        "start": start,
        "start_type": start_type,
        "start_mode": start_type,
        "state": state,
        "status": state,
        "values": values,
        "parameters": parameters,
    }


def _comparison_signature(record: dict[str, Any]) -> str:
    values = record.get("values") or []
    normalized = sorted(json.dumps(_json_safe(value), sort_keys=True, default=str) for value in values)
    return json.dumps(normalized, sort_keys=True)


def build_control_set_service_report(
    registry_hive: Any,
    investigation_time: Optional[Union[dt.datetime, str, int, float]] = None,
    as_json: bool = True,
    registry_path: str = "Services",
    as_of: Optional[Union[dt.datetime, str, int, float]] = None,
    reference_time: Optional[Union[dt.datetime, str, int, float]] = None,
) -> dict[str, Any]:
    """Build a source-preserving service report across all control sets."""
    investigation_time = (
        investigation_time if investigation_time is not None else as_of if as_of is not None else reference_time
    )
    investigation_dt = parse_investigation_time(investigation_time)
    resolution = resolve_control_sets(registry_hive, investigation_dt, as_json=as_json)
    selected = resolution["selected_control_set"]
    roles = {item["name"]: item for item in resolution["control_sets"]}

    services = []
    for control_set in [item["name"] for item in resolution["control_sets"]]:
        services_path = f"\\{control_set}\\{registry_path}"
        try:
            key = registry_hive.get_key(services_path)
        except RegistryKeyNotFoundException:
            logger.debug(f"No {registry_path} key in {control_set}")
            continue
        for service in key.iter_subkeys() or []:
            services.append(
                _read_service_record(
                    registry_hive,
                    control_set,
                    service,
                    as_json=as_json,
                    investigation_dt=investigation_dt,
                )
            )

    groups: dict[str, list[dict[str, Any]]] = {}
    for record in services:
        groups.setdefault(record["name"], []).append(record)

    comparisons = []
    conflicts = []
    for name in sorted(groups):
        records = groups[name]
        comparable = [record for record in records if record.get("visible_as_of")]
        signatures = {_comparison_signature(record) for record in comparable}
        source_names = {record["control_set"] for record in comparable}
        all_source_names = {record["control_set"] for record in records}

        if investigation_dt is not None and not comparable:
            conclusion = "insufficient_evidence"
            identical = False
        elif len(comparable) == 1:
            conclusion = "single_source"
            identical = False
        elif len(signatures) == 1 and source_names == all_source_names:
            conclusion = "consistent"
            identical = True
        elif len(signatures) == 1:
            conclusion = "partial"
            identical = False
        else:
            conclusion = "different"
            identical = False

        if conclusion == "different":
            conflicts.append(name)
        sources = []
        for record in records:
            sources.append(
                {
                    "control_set": record["control_set"],
                    "source": record["source"],
                    "source_path": record["source_path"],
                    "role": roles.get(record["control_set"], {}).get("role", "fallback"),
                    "trusted": record["control_set"] == selected,
                    "last_modified": record["last_modified"],
                    "visible_as_of": record["visible_as_of"],
                    "state": record["state"],
                    "status": record["state"],
                    "start_type": record["start_type"],
                    "start_mode": record["start_type"],
                    "values": record["values"],
                }
            )
        comparisons.append(
            {
                "name": name,
                "service_name": name,
                "conclusion": conclusion,
                "status": conclusion,
                "consistent": conclusion == "consistent",
                "identical": identical,
                "source_count": len(records),
                "control_sets": sorted(all_source_names),
                "sources": sources,
            }
        )

    if not comparisons:
        overall = "no_services"
    elif conflicts:
        overall = "different"
    elif any(item["conclusion"] == "consistent" for item in comparisons):
        overall = "consistent"
    elif any(item["conclusion"] in ("partial", "single_source") for item in comparisons):
        overall = "partial"
    else:
        overall = "insufficient_evidence"

    identical_control_sets = bool(comparisons) and all(item["conclusion"] == "consistent" for item in comparisons)
    services_by_source = {record["source"]: record for record in services}
    services_by_control_set: dict[str, list[dict[str, Any]]] = {}
    for record in services:
        services_by_control_set.setdefault(record["control_set"], []).append(record)
    return {
        **resolution,
        "registry_path": registry_path,
        "conclusion": overall,
        "identical_control_sets": identical_control_sets,
        "services": services,
        "services_by_source": services_by_source,
        "services_by_control_set": services_by_control_set,
        "comparisons": comparisons,
        "summary": {
            "source_count": len(services),
            "service_count": len(groups),
            "selector_present": resolution["selector_present"],
            "selected_control_set": selected,
            "trusted_control_set": selected if resolution["trusted"] else None,
            "trusted_switch": resolution["trusted_switch"],
            "identical_control_sets": identical_control_sets,
            "conflicting_services": conflicts,
            "conclusion": overall,
        },
    }
