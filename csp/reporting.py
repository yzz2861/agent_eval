from __future__ import annotations

import json
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import date, datetime, time, timedelta, tzinfo
from datetime import timezone as dt_timezone
from typing import Any

from django.conf import settings
from django.utils import timezone
from django.utils.encoding import force_str

from csp.constants import HEADER_REPORT_TO, HEADER_REPORTING_ENDPOINTS

# The two endpoint registration generations.  ``report-to`` is the older
# JSON header; ``reporting-endpoints`` is the current structured header.  They
# can be deployed independently and may overlap during a browser migration.
GENERATION_REPORT_TO = "report-to"
GENERATION_REPORTING_ENDPOINTS = "reporting-endpoints"

GENERATIONS = (GENERATION_REPORT_TO, GENERATION_REPORTING_ENDPOINTS)

_REPORT_TO_GENERATION_NAMES = {
    "report-to",
    "report_to",
    "reportto",
    "report-to-header",
    "legacy-report-to",
    "legacy",
    "v1",
}
_REPORTING_ENDPOINTS_GENERATION_NAMES = {
    "reporting-endpoints",
    "reporting_endpoints",
    "reportingendpoints",
    "reporting-endpoints-header",
    "modern",
    "v2",
}

_POLICY_SETTINGS = (
    ("enforced", "CONTENT_SECURITY_POLICY"),
    ("report-only", "CONTENT_SECURITY_POLICY_REPORT_ONLY"),
)

_FROM_KEYS = ("approved_at", "deployed_at", "effective_from", "valid_from", "starts_at")
_UNTIL_KEYS = ("effective_until", "valid_until", "expires_at", "ends_at")
_MAX_AGE_KEYS = ("max_age", "max-age", "ttl")
_URL_KEYS = ("url", "urls", "endpoints", "endpoint")


def _as_mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _as_sequence(value: Any) -> tuple[Any, ...]:
    if value is None:
        return ()
    if isinstance(value, (str, bytes, Mapping)):
        return (value,)
    if isinstance(value, Sequence):
        return tuple(value)
    return (value,)


def _canonical_generation(value: Any) -> str | None:
    if value is None:
        return None
    name = force_str(value).strip().lower()
    if name in _REPORT_TO_GENERATION_NAMES:
        return GENERATION_REPORT_TO
    if name in _REPORTING_ENDPOINTS_GENERATION_NAMES:
        return GENERATION_REPORTING_ENDPOINTS
    return None


def parse_datetime(value: Any, *, tz: tzinfo | None = None) -> datetime | None:
    """Parse the deliberately small set of date formats accepted in settings."""
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        result = value
    elif isinstance(value, date):
        result = datetime.combine(value, time.min)
    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        result = datetime.fromtimestamp(value, tz=dt_timezone.utc)
    else:
        text = force_str(value).strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            result = datetime.fromisoformat(text)
        except ValueError:
            try:
                result = datetime.combine(date.fromisoformat(text), time.min)
            except ValueError:
                return None
    if timezone.is_naive(result):
        result = timezone.make_aware(result, tz or timezone.get_current_timezone())
    return result


def _first_value(mapping: Mapping[str, Any], keys: Iterable[str]) -> Any:
    for key in keys:
        if key in mapping:
            return mapping[key]
    return None


def _normalise_urls(value: Any) -> tuple[str, ...]:
    urls: list[str] = []
    for item in _as_sequence(value):
        if isinstance(item, Mapping):
            item = _first_value(item, _URL_KEYS)
        if item is None:
            continue
        text = force_str(item).strip()
        if text:
            urls.append(text)
    return tuple(dict.fromkeys(urls))


@dataclass(frozen=True)
class EndpointRegistration:
    """One authorization entry in an endpoint registration table."""

    generation: str
    group: str
    urls: tuple[str, ...]
    effective_from: datetime | None = None
    effective_until: datetime | None = None
    max_age: int | None = None
    source: str = ""

    @property
    def url(self) -> str | None:
        return self.urls[0] if self.urls else None

    @property
    def authorization_period(self) -> tuple[datetime | None, datetime | None]:
        return (self.effective_from, self.effective_until)

    def active_at(self, moment: datetime) -> bool:
        if self.effective_from is not None and moment < self.effective_from:
            return False
        return self.effective_until is None or moment < self.effective_until

    def remaining_max_age(self, moment: datetime) -> int:
        if self.effective_until is not None:
            return max(0, int((self.effective_until - moment).total_seconds()))
        return self.max_age if self.max_age is not None else 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "generation": self.generation,
            "group": self.group,
            "urls": list(self.urls),
            "effective_from": _iso(self.effective_from),
            "effective_until": _iso(self.effective_until),
            "max_age": self.max_age,
            "source": self.source,
        }


@dataclass(frozen=True)
class PolicyReporting:
    """The reporting-facing view of one configured CSP policy."""

    name: str
    setting: str
    report_uri: tuple[str, ...]
    report_to_groups: tuple[str, ...]
    report_percentage: float | None
    compatibility_until: datetime | None

    @property
    def has_reporting(self) -> bool:
        return bool(self.report_uri or self.report_to_groups)

    @property
    def report_to(self) -> tuple[str, ...]:
        return self.report_to_groups

    def references(self) -> list[dict[str, Any]]:
        result: list[dict[str, Any]] = [
            {
                "policy": self.name,
                "directive": "report-uri",
                "generation": "legacy-client",
                "destination": uri,
            }
            for uri in self.report_uri
        ]
        for group in self.report_to_groups:
            for generation in GENERATIONS:
                result.append(
                    {
                        "policy": self.name,
                        "directive": "report-to",
                        "generation": generation,
                        "destination": group,
                    }
                )
        return result

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "setting": self.setting,
            "report_uri": list(self.report_uri),
            "report_to": list(self.report_to_groups),
            "report_to_groups": list(self.report_to_groups),
            "report_percentage": self.report_percentage,
            "compatibility_until": _iso(self.compatibility_until),
            "references": self.references(),
        }


@dataclass(frozen=True)
class ReportLoss:
    at: datetime | None
    release: str | None
    release_at: datetime | None
    policy: str
    client_generation: str
    destination: str
    reason: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "at": _iso(self.at),
            "release": self.release,
            "release_at": _iso(self.release_at),
            "policy": self.policy,
            "client_generation": self.client_generation,
            "destination": self.destination,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class Release:
    label: str
    at: datetime


@dataclass
class ReportingPlan:
    now: datetime
    policies: list[PolicyReporting]
    registrations: list[EndpointRegistration]
    releases: list[Release]
    current_losses: list[ReportLoss] = field(default_factory=list)
    first_loss_at: datetime | None = None
    first_loss_release: ReportLoss | None = None
    issues: list[str] = field(default_factory=list)

    @property
    def legacy_fallbacks(self) -> list[dict[str, Any]]:
        return [
            {
                "policy": policy.name,
                "report_uri": list(policy.report_uri),
                "compatibility_until": _iso(policy.compatibility_until),
            }
            for policy in self.policies
            if policy.has_reporting
        ]

    @property
    def registrations_by_generation(self) -> dict[str, list[dict[str, Any]]]:
        return {
            generation: [registration.as_dict() for registration in self.registrations if registration.generation == generation]
            for generation in GENERATIONS
        }

    def header_values(self, at: datetime | None = None) -> dict[str, str]:
        at = at or self.now
        return build_reporting_headers(self.registrations, at=at)

    def as_dict(self) -> dict[str, Any]:
        return {
            "now": _iso(self.now),
            "policies": [policy.as_dict() for policy in self.policies],
            "legacy_fallbacks": self.legacy_fallbacks,
            "registrations": [registration.as_dict() for registration in self.registrations],
            "registrations_by_generation": self.registrations_by_generation,
            "releases": [{"label": release.label, "at": _iso(release.at)} for release in self.releases],
            "current_losses": [loss.as_dict() for loss in self.current_losses],
            "first_loss_at": _iso(self.first_loss_at),
            "first_loss_release": self.first_loss_release.as_dict() if self.first_loss_release else None,
            "header_values": self.header_values(),
            "issues": list(self.issues),
        }


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None


def _setting(name: str, default: Any = None) -> Any:
    return getattr(settings, name, default)


def _reporting_container() -> Mapping[str, Any]:
    for name in ("CSP_REPORTING_CONFIG", "CSP_REPORTING_PLAN"):
        value = _setting(name)
        if isinstance(value, Mapping):
            return value
    return {}


def _endpoint_sources() -> list[tuple[str, Any, tuple[str, ...]]]:
    sources: list[tuple[str, Any, tuple[str, ...]]] = []
    container = _reporting_container()
    for key in ("ENDPOINTS", "REGISTRIES", "REPORTING_ENDPOINTS"):
        if key in container:
            sources.append((f"CSP_REPORTING_CONFIG[{key!r}]", container[key], GENERATIONS))
    if not any(key in container for key in ("ENDPOINTS", "REGISTRIES", "REPORTING_ENDPOINTS")):
        if any(_canonical_generation(key) is not None for key in container):
            sources.append(("CSP_REPORTING_CONFIG", container, GENERATIONS))
    for name, generations in (
        ("CSP_REPORTING_ENDPOINTS", (GENERATION_REPORTING_ENDPOINTS,)),
        ("CSP_REPORT_TO_ENDPOINTS", (GENERATION_REPORT_TO,)),
        ("CSP_LEGACY_REPORTING_ENDPOINTS", (GENERATION_REPORT_TO,)),
        ("CSP_REPORTING_ENDPOINTS_V1", (GENERATION_REPORT_TO,)),
        ("CSP_REPORTING_ENDPOINTS_V2", (GENERATION_REPORTING_ENDPOINTS,)),
        ("CSP_REPORT_ENDPOINTS_V1", (GENERATION_REPORT_TO,)),
        ("CSP_REPORT_ENDPOINTS_V2", (GENERATION_REPORTING_ENDPOINTS,)),
        ("CSP_REPORT_ENDPOINTS", GENERATIONS),
    ):
        value = _setting(name)
        if value:
            sources.append((name, value, generations))
    return sources


def _policy_compatibility_until(config: Mapping[str, Any]) -> datetime | None:
    value = _first_value(
        config,
        ("REPORTING_COMPATIBILITY_UNTIL", "REPORT_COMPATIBILITY_UNTIL", "COMPATIBILITY_UNTIL"),
    )
    return parse_datetime(value)


def _global_compatibility_until() -> datetime | None:
    for name in (
        "CSP_REPORTING_COMPATIBILITY_UNTIL",
        "CSP_REPORT_COMPATIBILITY_UNTIL",
        "CSP_LEGACY_REPORTING_UNTIL",
        "CSP_REPORT_URI_COMPATIBILITY_UNTIL",
    ):
        value = _setting(name)
        parsed = parse_datetime(value)
        if parsed is not None:
            return parsed
    container = _reporting_container()
    return parse_datetime(_first_value(container, ("COMPATIBILITY_UNTIL", "LEGACY_UNTIL", "LEGACY_REPORTING_UNTIL")))


def _policy_controls(config: Mapping[str, Any]) -> Mapping[str, Any]:
    controls = config.get("REPORTING_CONTROLS")
    return controls if isinstance(controls, Mapping) else config


def _parse_registration_value(
    value: Any,
    *,
    generation: str,
    group: str,
    source: str,
    now: datetime,
) -> list[EndpointRegistration]:
    registrations: list[EndpointRegistration] = []

    if isinstance(value, (list, tuple)) and not any(isinstance(item, Mapping) for item in value):
        values: tuple[Any, ...] = tuple(value)
    else:
        values = (value,)

    for item in values:
        if isinstance(item, Mapping):
            item_generation = _canonical_generation(item.get("generation") or item.get("header")) or generation
            item_group = force_str(item.get("group") or group).strip()
            urls = _normalise_urls(_first_value(item, _URL_KEYS))
            max_age_value = _first_value(item, _MAX_AGE_KEYS)
            max_age = _coerce_max_age(max_age_value)
            effective_from = parse_datetime(_first_value(item, _FROM_KEYS))
            effective_until = parse_datetime(_first_value(item, _UNTIL_KEYS))
        else:
            item_generation = generation
            item_group = group
            urls = _normalise_urls(item)
            max_age = None
            effective_from = None
            effective_until = None

        if not item_group:
            raise ValueError(f"{source} contains a registration without a group name")
        if not urls:
            raise ValueError(f"{source} registration {item_group!r} has no URL")
        if max_age is not None and max_age < 0:
            raise ValueError(f"{source} registration {item_group!r} has a negative max_age")

        if max_age is not None and effective_until is None:
            start = effective_from or now
            effective_until = start + timedelta(seconds=max_age)
            effective_from = start

        registrations.append(
            EndpointRegistration(
                generation=item_generation,
                group=item_group,
                urls=urls,
                effective_from=effective_from,
                effective_until=effective_until,
                max_age=max_age,
                source=source,
            )
        )
    return registrations


def _coerce_max_age(value: Any) -> int | None:
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        raise ValueError("max_age must be an integer number of seconds")
    try:
        number = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError("max_age must be an integer number of seconds") from exc
    return number


def _flatten_endpoint_table(
    raw: Any,
    *,
    source: str,
    now: datetime,
    default_generations: tuple[str, ...] = GENERATIONS,
) -> list[EndpointRegistration]:
    """Accept nested generation tables, flat group tables, and registration lists."""
    registrations: list[EndpointRegistration] = []
    if isinstance(raw, (list, tuple)):
        for item in raw:
            if not isinstance(item, Mapping):
                raise ValueError(f"{source} must contain registration dictionaries")
            generation = _canonical_generation(item.get("generation") or item.get("header"))
            if generation is None and len(default_generations) == 1:
                generation = default_generations[0]
            if generation is None:
                raise ValueError(f"{source} registration is missing a recognised generation")
            group = force_str(item.get("group") or "").strip()
            registrations.extend(_parse_registration_value(item, generation=generation, group=group, source=source, now=now))
        return registrations

    if not isinstance(raw, Mapping):
        raise ValueError(f"{source} must be a mapping or list")

    nested_generations: list[tuple[str, Any]] = []
    flat_groups: list[tuple[str, Any]] = []
    for key, value in raw.items():
        generation = _canonical_generation(key)
        looks_like_endpoint = isinstance(value, Mapping) and any(url_key in value for url_key in _URL_KEYS)
        if generation is not None and isinstance(value, (Mapping, list, tuple)) and not looks_like_endpoint:
            nested_generations.append((generation, value))
        else:
            flat_groups.append((force_str(key), value))

    for generation, groups in nested_generations:
        if isinstance(groups, Mapping):
            for group, spec in groups.items():
                registrations.extend(_parse_registration_value(spec, generation=generation, group=force_str(group), source=source, now=now))
        else:
            for item in _as_sequence(groups):
                registrations.extend(_parse_registration_value(item, generation=generation, group="", source=source, now=now))

    for group, spec in flat_groups:
        explicit_generations: tuple[str, ...] = default_generations
        if isinstance(spec, Mapping):
            selected = _canonical_generation(spec.get("generation") or spec.get("header"))
            if selected is not None:
                explicit_generations = (selected,)
        for generation in explicit_generations:
            registrations.extend(_parse_registration_value(spec, generation=generation, group=group, source=source, now=now))
    return registrations


def _collect_registrations(now: datetime) -> tuple[list[EndpointRegistration], list[str]]:
    registrations: list[EndpointRegistration] = []
    issues: list[str] = []
    for source, raw, generations in _endpoint_sources():
        try:
            registrations.extend(_flatten_endpoint_table(raw, source=source, now=now, default_generations=generations))
        except ValueError as exc:
            issues.append(str(exc))

    for policy_name, setting_name in _POLICY_SETTINGS:
        config = _as_mapping(_setting(setting_name))
        for key in ("REPORTING_ENDPOINTS", "REPORT_ENDPOINTS", "ENDPOINT_REGISTRIES"):
            if key in config:
                source = f"{setting_name}[{key!r}]"
                try:
                    registrations.extend(_flatten_endpoint_table(config[key], source=source, now=now))
                except ValueError as exc:
                    issues.append(str(exc))
    return registrations, issues


def _collect_policies(now: datetime) -> list[PolicyReporting]:
    policies: list[PolicyReporting] = []
    global_compatibility = _global_compatibility_until()
    for policy_name, setting_name in _POLICY_SETTINGS:
        config = _as_mapping(_setting(setting_name))
        directives = _as_mapping(config.get("DIRECTIVES"))
        controls = _policy_controls(config)

        report_uri = tuple(force_str(uri) for uri in _as_sequence(directives.get("report-uri")) if uri)
        report_to = tuple(force_str(group) for group in _as_sequence(directives.get("report-to")) if group)

        percentage_value = controls.get("REPORT_PERCENTAGE", config.get("REPORT_PERCENTAGE"))
        try:
            report_percentage = float(percentage_value) if percentage_value is not None else None
        except (TypeError, ValueError):
            report_percentage = None

        compatibility = _policy_compatibility_until(controls) or _policy_compatibility_until(config) or global_compatibility
        policies.append(
            PolicyReporting(
                name=policy_name,
                setting=setting_name,
                report_uri=report_uri,
                report_to_groups=report_to,
                report_percentage=report_percentage,
                compatibility_until=compatibility,
            )
        )
    return policies


def _collect_releases() -> list[Release]:
    container = _reporting_container()
    value: Any = None
    for key in ("RELEASES", "REPORT_RELEASES", "REPORTING_RELEASES"):
        if key in container:
            value = container[key]
            break
    if value is None:
        for name in ("CSP_REPORTING_RELEASES", "CSP_REPORT_RELEASES"):
            value = _setting(name)
            if value:
                break
    if value is None:
        return []

    rows: list[tuple[Any, Any]] = []
    if isinstance(value, Mapping):
        rows = list(value.items())
    else:
        for index, item in enumerate(_as_sequence(value), start=1):
            if isinstance(item, Mapping):
                label = item.get("version") or item.get("name") or item.get("label") or item.get("id") or str(index)
                moment = _first_value(item, ("at", "time", "timestamp", "date", "published_at", "release_at"))
                rows.append((label, moment))
            else:
                rows.append((str(item), item))

    releases: list[Release] = []
    for label, moment in rows:
        parsed = parse_datetime(moment)
        if parsed is not None:
            releases.append(Release(label=force_str(label), at=parsed))
    return sorted(releases, key=lambda release: release.at)


def _registration_gap(registrations: Sequence[EndpointRegistration], start: datetime) -> datetime | None:
    intervals: list[tuple[datetime | None, datetime | None]] = [
        (registration.effective_from, registration.effective_until) for registration in registrations
    ]
    if not intervals:
        return start

    # Normalise the open-ended start/end values, then merge overlapping windows.
    low = datetime.min.replace(tzinfo=dt_timezone.utc)
    high = datetime.max.replace(tzinfo=dt_timezone.utc)
    normalised = [(interval_from or low, interval_until or high) for interval_from, interval_until in intervals]
    normalised.sort(key=lambda interval: interval[0])
    merged: list[tuple[datetime, datetime]] = []
    for interval_from, interval_until in normalised:
        if merged and interval_from <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], interval_until))
        else:
            merged.append((interval_from, interval_until))

    if not merged:
        return start
    if start < merged[0][0]:
        return start
    for index, (interval_from, interval_until) in enumerate(merged):
        if interval_from <= start < interval_until:
            return interval_until if interval_until != high else None
        if start == interval_until and index + 1 == len(merged):
            return start
    return start


def _losses_at(
    policies: Sequence[PolicyReporting],
    registrations: Sequence[EndpointRegistration],
    at: datetime,
    *,
    release: Release | None = None,
) -> list[ReportLoss]:
    losses: list[ReportLoss] = []
    for policy in policies:
        if not policy.has_reporting:
            continue
        if not policy.report_uri and policy.compatibility_until is not None and at < policy.compatibility_until:
            losses.append(
                ReportLoss(
                    at=at,
                    release=release.label if release else None,
                    release_at=release.at if release else None,
                    policy=policy.name,
                    client_generation="legacy-client",
                    destination="report-uri",
                    reason="legacy clients are still in the compatibility period but report-uri is not configured",
                )
            )

        for group in policy.report_to_groups:
            for generation in GENERATIONS:
                candidates = [registration for registration in registrations if registration.generation == generation and registration.group == group]
                if not candidates:
                    losses.append(
                        ReportLoss(
                            at=at,
                            release=release.label if release else None,
                            release_at=release.at if release else None,
                            policy=policy.name,
                            client_generation=generation,
                            destination=group,
                            reason=f"no endpoint is registered in the {generation} generation",
                        )
                    )
                elif not any(registration.active_at(at) for registration in candidates):
                    losses.append(
                        ReportLoss(
                            at=at,
                            release=release.label if release else None,
                            release_at=release.at if release else None,
                            policy=policy.name,
                            client_generation=generation,
                            destination=group,
                            reason=f"the {generation} registration for this group is not active at the release time",
                        )
                    )
    return losses


def _first_future_loss(
    policies: Sequence[PolicyReporting],
    registrations: Sequence[EndpointRegistration],
    now: datetime,
) -> datetime | None:
    candidates: list[datetime] = []
    current = _losses_at(policies, registrations, now)
    if current:
        candidates.append(now)
    for policy in policies:
        if not policy.has_reporting:
            continue
        for group in policy.report_to_groups:
            for generation in GENERATIONS:
                matching = [registration for registration in registrations if registration.generation == generation and registration.group == group]
                gap = _registration_gap(matching, now)
                if gap is not None:
                    candidates.append(gap)
    return min(candidates) if candidates else None


def audit_reporting(*, now: datetime | None = None) -> ReportingPlan:
    """Build a read-only audit of the configured CSP reporting endpoints."""
    now = now or parse_datetime(_setting("CSP_REPORTING_NOW")) or timezone.now()
    policies = _collect_policies(now)
    registrations, issues = _collect_registrations(now)
    releases = _collect_releases()

    current_losses = _losses_at(policies, registrations, now)
    first_loss_at = _first_future_loss(policies, registrations, now)

    first_loss_release: ReportLoss | None = None
    for release in releases:
        release_losses = _losses_at(policies, registrations, release.at, release=release)
        if release_losses:
            first_loss_release = release_losses[0]
            break

    return ReportingPlan(
        now=now,
        policies=policies,
        registrations=registrations,
        releases=releases,
        current_losses=current_losses,
        first_loss_at=first_loss_at,
        first_loss_release=first_loss_release,
        issues=issues,
    )


audit_settings = audit_reporting
build_reporting_audit = audit_reporting
build_reporting_plan = audit_reporting
get_reporting_plan = audit_reporting
reporting_plan = audit_reporting
preview_reporting_plan = audit_reporting


def preview_first_report_loss(*, now: datetime | None = None) -> ReportLoss | None:
    return audit_reporting(now=now).first_loss_release


preview_report_loss = preview_first_report_loss
preview_reporting_loss = preview_first_report_loss
first_possible_report_loss = preview_first_report_loss
first_report_loss = preview_first_report_loss


def reporting_audit_dict(*, now: datetime | None = None) -> dict[str, Any]:
    return audit_reporting(now=now).as_dict()


ReportingEndpoint = EndpointRegistration
PolicyReportReferences = PolicyReporting


def _active_group_registrations(registrations: Sequence[EndpointRegistration], generation: str, at: datetime) -> dict[str, EndpointRegistration]:
    selected: dict[str, EndpointRegistration] = {}
    for registration in registrations:
        if registration.generation != generation or not registration.active_at(at):
            continue
        current = selected.get(registration.group)
        if current is None or registration.remaining_max_age(at) > current.remaining_max_age(at):
            selected[registration.group] = registration
    return selected


def _quote_header_value(value: str) -> str:
    # Settings are trusted, but a copied URL must never split the response header.
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\r", "").replace("\n", "")


def build_reporting_headers(registrations: Sequence[EndpointRegistration], *, at: datetime | None = None) -> dict[str, str]:
    """Render both endpoint-registration generations for a response."""
    at = at or timezone.now()
    headers: dict[str, str] = {}

    modern = _active_group_registrations(registrations, GENERATION_REPORTING_ENDPOINTS, at)
    if modern:
        headers[HEADER_REPORTING_ENDPOINTS] = ", ".join(
            f'{group}="{_quote_header_value(registration.urls[0])}"' for group, registration in sorted(modern.items())
        )

    legacy = _active_group_registrations(registrations, GENERATION_REPORT_TO, at)
    if legacy:
        values: list[str] = []
        for group, registration in sorted(legacy.items()):
            values.append(
                json.dumps(
                    {
                        "group": group,
                        "max_age": registration.remaining_max_age(at),
                        "endpoints": [{"url": url} for url in registration.urls],
                    },
                    separators=(",", ":"),
                )
            )
        headers[HEADER_REPORT_TO] = ", ".join(values)

    return headers


def apply_reporting_headers(response: Any, *, registrations: Sequence[EndpointRegistration] | None = None, at: datetime | None = None) -> None:
    """Add missing reporting headers to a Django response without clobbering upstream values."""
    if registrations is None:
        now = at or parse_datetime(_setting("CSP_REPORTING_NOW")) or timezone.now()
        registrations, _ = _collect_registrations(now)
        at = now
    for name, value in build_reporting_headers(registrations, at=at).items():
        if name not in response.headers:
            response[name] = value


def reporting_check_messages(*, now: datetime | None = None) -> dict[str, Any]:
    """Return the audit in a form suitable for system checks and management commands."""
    plan = audit_reporting(now=now)
    return plan.as_dict()
