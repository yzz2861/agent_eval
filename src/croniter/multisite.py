"""
Multi-site cron occurrence confluence into ordered UTC batches.

Cross-region billing runs every site with its own cron expression and its own
local timezone.  This module drives one independent :class:`croniter.croniter.croniter`
per site (all croniter options stay per-site configurable) and merges the
resulting absolute occurrences into UTC-ordered batches:

* A :class:`UtcBatch` is keyed by one exact UTC instant and lists **every**
  site that fires at that instant together with that site's
  :class:`SiteOccurrence` and its stable local occurrence identifier.
* Forward (``next_*``) and reverse (``prev_*``) cursors mirror croniter's
  ``get_next`` / ``get_prev`` semantics.
* ``locate`` resolves a local occurrence identifier back to the occurrence and
  to the full UTC batch it belongs to.
* DST fall-back is handled on absolute instants: the two wall-clock records
  (for example ``01:30-04:00`` and ``01:30-05:00``) get distinct identifiers
  and land in distinct UTC batches, while a record from another city at the
  same UTC instant joins exactly that batch.

The merger is stateless with respect to schedules: a late site is simply
registered with its original cron/timezone configuration and its historical
occurrences are recomputed with that site's own rules via :meth:`backfill`.
"""

from __future__ import annotations

import heapq
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone, tzinfo
from typing import Any, Callable, Iterable, Iterator, Mapping, Optional, Sequence, Union

try:  # pragma: no cover - zoneinfo is stdlib on supported Pythons
    from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
except ImportError:  # pragma: no cover
    ZoneInfo = None  # type: ignore[assignment]

    class ZoneInfoNotFoundError(Exception):
        pass


from .croniter import CroniterBadDateError, CroniterError, croniter

UTC = timezone.utc
EPOCH_UTC = datetime(1970, 1, 1, tzinfo=UTC)

TimeLike = Union[datetime, int, float, str, None]
SiteSpec = Union["SiteConfig", Mapping[str, Any], Sequence[Any], str, croniter, Callable[..., Any]]

ID_SEPARATOR = "|"
_ISO_DATETIME_RE = re.compile(
    r"(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"
)
_FOLD_RE = re.compile(r"fold[^01]{0,3}([01])")
_CRON_TOKEN_RE = re.compile(r"^\s*(?:\S+\s+){4,6}\S+\s*$")

#: Window (seconds) used to prove an exact-instant collision when locating a
#: batch.  Cron granularity is one second at the finest, so five seconds is
#: comfortably larger than any boundary rounding while staying cheap.
_EXACT_LOOKUP_WINDOW = timedelta(seconds=5)


class MultiSiteCronError(CroniterError):
    """Base class for multi-site confluence errors."""


class UnknownSiteError(MultiSiteCronError):
    """A referenced site id is not registered on the merger."""


class OccurrenceNotFoundError(MultiSiteCronError):
    """A local occurrence identifier cannot be resolved to a fire time."""


def resolve_timezone(tz: Any) -> tzinfo:
    """Resolve an IANA name, ``tzinfo`` instance or ``None`` to a ``tzinfo``."""
    if tz is None or tz == "UTC" or tz in ("Etc/UTC", "Z", "UTC+0"):
        return UTC
    if isinstance(tz, tzinfo):
        return tz
    if isinstance(tz, str):
        if ZoneInfo is not None:
            try:
                return ZoneInfo(tz)
            except ZoneInfoNotFoundError:
                pass
        try:
            import pytz

            return pytz.timezone(tz)
        except Exception as exc:  # pragma: no cover - depends on environment
            raise ValueError(f"unknown timezone {tz!r}") from exc
    raise TypeError(f"unsupported timezone specification: {tz!r}")


def coerce_utc(value: TimeLike) -> Optional[datetime]:
    """Normalize a time value to an aware UTC ``datetime``.

    Naive datetimes are interpreted as UTC (the billing batch clock).  Epoch
    numbers are interpreted as seconds.  ISO-8601 strings are parsed.
    """
    if value is None:
        return None
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=UTC)
        return value.astimezone(UTC)
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return datetime.fromtimestamp(float(value), UTC)
    if isinstance(value, str):
        text = value.strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError as exc:
            raise ValueError(f"unparseable time value {value!r}") from exc
        return coerce_utc(parsed)
    raise TypeError(f"unsupported time value: {value!r}")


def epoch_microseconds(value: datetime) -> int:
    """Exact microsecond epoch key for an aware datetime."""
    return (value.astimezone(UTC) - EPOCH_UTC) // timedelta(microseconds=1)


def build_occurrence_id(site_id: str, local_dt: datetime) -> str:
    """Build the stable local occurrence identifier.

    The identifier is ``<site_id>|<local ISO-8601 with offset>``.  Keeping the
    UTC offset in the wall-clock rendering is what makes the two sides of a
    DST fall-back (``01:30-04:00`` vs ``01:30-05:00``) distinguishable.
    """
    return f"{site_id}{ID_SEPARATOR}{local_dt.isoformat()}"


@dataclass(frozen=True)
class OccurrenceRef:
    """Parsed local occurrence identifier."""

    site_id: str
    local_dt: datetime
    fold: Optional[int] = None
    raw: str = ""

    def target_utc(self, tz: Optional[tzinfo] = None) -> datetime:
        """Return the absolute UTC instant described by the reference."""
        local_dt = self.local_dt
        if local_dt.tzinfo is None:
            if tz is None:
                raise OccurrenceNotFoundError(
                    f"identifier {self.raw!r} has no offset and no site timezone"
                )
            local_dt = attach_timezone(local_dt, tz, self.fold)
        return local_dt.astimezone(UTC)


def attach_timezone(local_dt: datetime, tz: tzinfo, fold: Optional[int] = None) -> datetime:
    """Attach ``tz`` to a naive wall clock, honoring an explicit DST fold."""
    localize = getattr(tz, "localize", None)
    if localize is not None:
        import pytz

        if fold is not None:
            return localize(local_dt, is_dst=bool(fold))
        try:
            return localize(local_dt, is_dst=None)
        except pytz.AmbiguousTimeError:
            # Ambiguous without a fold hint: the earlier offset is the first
            # occurrence.  Callers with an identifier always carry an offset.
            return localize(local_dt, is_dst=False)
        except pytz.NonExistentTimeError:
            return localize(local_dt, is_dst=False)
    return local_dt.replace(tzinfo=tz, fold=int(fold or 0))


def parse_occurrence_id(identifier: Any) -> OccurrenceRef:
    """Parse an identifier produced by :func:`build_occurrence_id`.

    Also accepts ``(site_id, datetime)`` tuples, :class:`SiteOccurrence`
    objects and tolerant ``site-<iso>`` / ``site:<iso>#fold=1`` renderings.
    """
    if isinstance(identifier, OccurrenceRef):
        return identifier
    if isinstance(identifier, SiteOccurrence):
        return OccurrenceRef(
            site_id=identifier.site_id,
            local_dt=identifier.local_dt,
            fold=identifier.local_dt.fold,
            raw=identifier.occurrence_id,
        )
    if isinstance(identifier, tuple) and len(identifier) == 2:
        site_id, when = identifier
        if isinstance(when, datetime):
            return OccurrenceRef(
                str(site_id), when, when.fold if when.tzinfo else None, str(identifier)
            )
    if isinstance(identifier, Mapping):
        site_id = identifier.get("site_id") or identifier.get("site") or identifier.get("id")
        when = (
            identifier.get("local_dt") or identifier.get("local") or identifier.get("local_time")
        )
        if site_id and when is not None:
            if isinstance(when, str):
                when = datetime.fromisoformat(when.replace("Z", "+00:00"))
            return OccurrenceRef(str(site_id), when, identifier.get("fold"), str(identifier))

    text = str(identifier)
    match = _ISO_DATETIME_RE.search(text)
    if match is None:
        raise OccurrenceNotFoundError(f"could not find a local datetime in identifier {text!r}")
    iso_text = match.group(1).replace(" ", "T")
    if iso_text.endswith("Z"):
        iso_text = iso_text[:-1] + "+00:00"
    try:
        local_dt = datetime.fromisoformat(iso_text)
    except ValueError as exc:
        raise OccurrenceNotFoundError(f"invalid local datetime in identifier {text!r}") from exc
    site_part = text[: match.start()].rstrip("|: #@=-\t")
    fold_match = _FOLD_RE.search(text)
    fold = int(fold_match.group(1)) if fold_match else None
    if not site_part:
        raise OccurrenceNotFoundError(
            f"identifier {text!r} is missing a site id prefix; pass a registered site id"
        )
    return OccurrenceRef(site_part, local_dt, fold, text)


@dataclass
class SiteConfig:
    """One billing site: its own cron expression, zone and croniter options.

    Every site owns an independent iteration configuration; nothing is shared
    between sites except the UTC batch clock used for merging.
    """

    site_id: str
    cron: str
    timezone: Any = "UTC"
    name: Optional[str] = None
    day_or: bool = True
    max_years_between_matches: Optional[int] = None
    hash_id: Optional[Union[str, bytes]] = None
    implement_cron_bug: bool = False
    second_at_beginning: bool = False
    expand_from_start_time: bool = False
    factory: Optional[Callable[[datetime], Any]] = None
    metadata: Mapping[str, Any] = field(default_factory=dict)
    tz: tzinfo = field(init=False, repr=False)

    def __post_init__(self) -> None:
        if not isinstance(self.site_id, str) or not self.site_id:
            raise ValueError("SiteConfig.site_id must be a non-empty string")
        if not isinstance(self.cron, str) or not self.cron.strip():
            raise ValueError(f"site {self.site_id!r}: cron expression must be a non-empty string")
        self.tz = resolve_timezone(self.timezone)
        if self.name is None:
            self.name = self.site_id

    @property
    def tzinfo(self) -> tzinfo:
        return self.tz

    @property
    def timezone_name(self) -> str:
        key = getattr(self.tz, "key", None)
        return key if isinstance(key, str) else str(self.timezone)

    def croniter_options(self) -> dict[str, Any]:
        """Return the per-site ``croniter`` keyword configuration."""
        options: dict[str, Any] = {
            "day_or": self.day_or,
            "hash_id": self.hash_id,
            "implement_cron_bug": self.implement_cron_bug,
            "second_at_beginning": self.second_at_beginning,
            "expand_from_start_time": self.expand_from_start_time,
        }
        if self.max_years_between_matches is not None:
            options["max_years_between_matches"] = self.max_years_between_matches
        return options

    def build_iterator(self, anchor_local: datetime) -> Any:
        """Build a fresh single-site iterator anchored at a local datetime."""
        if self.factory is not None:
            iterator = self.factory(anchor_local)
            if not hasattr(iterator, "get_next") or not hasattr(iterator, "get_prev"):
                raise TypeError(
                    f"site {self.site_id!r} factory must return a croniter-like object"
                    " with get_next/get_prev"
                )
            return iterator
        return croniter(self.cron, anchor_local, ret_type=datetime, **self.croniter_options())

    @classmethod
    def from_spec(cls, spec: SiteSpec, index: int = 0) -> "SiteConfig":
        """Normalize the many accepted site declarations into a ``SiteConfig``."""
        if isinstance(spec, SiteConfig):
            return spec
        if callable(spec) and not isinstance(spec, croniter):
            return cls(site_id=f"site-{index + 1}", cron="* * * * *", factory=spec)
        if isinstance(spec, croniter):
            raise TypeError(
                "a croniter instance is stateful and cannot be shared; pass a "
                "SiteConfig with cron/timezone or an iterator factory instead"
            )
        if isinstance(spec, Mapping):
            data = dict(spec)
            site_id = (
                data.get("site_id")
                or data.get("id")
                or data.get("key")
                or data.get("name")
                or f"site-{index + 1}"
            )
            cron_expr = (
                data.get("cron")
                or data.get("cron_expr")
                or data.get("expression")
                or data.get("expr")
                or data.get("schedule")
            )
            if cron_expr is None:
                raise ValueError(f"site {site_id!r} mapping needs a 'cron' expression")
            timezone = data.get("timezone") or data.get("tz") or data.get("zone")
            tzinfo_value = data.get("tzinfo")
            factory = data.get("factory") or data.get("iterator_factory")
            return cls(
                site_id=str(site_id),
                cron=str(cron_expr),
                timezone=tzinfo_value if tzinfo_value is not None else (timezone or "UTC"),
                name=data.get("display_name") or data.get("label"),
                day_or=bool(data.get("day_or", True)),
                max_years_between_matches=data.get("max_years_between_matches"),
                hash_id=data.get("hash_id"),
                implement_cron_bug=bool(data.get("implement_cron_bug", False)),
                second_at_beginning=bool(data.get("second_at_beginning", False)),
                expand_from_start_time=bool(data.get("expand_from_start_time", False)),
                factory=factory,
                metadata={k: v for k, v in data.items() if k not in _KNOWN_SITE_KEYS},
            )
        if isinstance(spec, (tuple, list)):
            return cls._from_sequence(spec, index)
        if isinstance(spec, str):
            return cls(site_id=f"site-{index + 1}", cron=spec)
        raise TypeError(f"unsupported site specification: {spec!r}")

    @staticmethod
    def _from_sequence(spec: Sequence[Any], index: int) -> "SiteConfig":
        if len(spec) == 3:
            site_id, cron_expr, timezone = spec
        elif len(spec) == 2:
            first, second = spec
            if isinstance(first, str) and _CRON_TOKEN_RE.match(first):
                site_id, cron_expr, timezone = f"site-{index + 1}", first, second
            else:
                site_id, cron_expr, timezone = first, second, "UTC"
        elif len(spec) == 1:
            site_id, cron_expr, timezone = f"site-{index + 1}", spec[0], "UTC"
        else:
            raise ValueError(f"site sequence must have 1-3 elements, got {len(spec)}")
        return SiteConfig(site_id=str(site_id), cron=str(cron_expr), timezone=timezone)

    def occurrences_between(
        self,
        start: TimeLike,
        end: TimeLike,
        *,
        include_start: bool = True,
        include_end: bool = True,
    ) -> list["SiteOccurrence"]:
        """All of this site's occurrences whose UTC instant lies in ``[start, end]``."""
        start_utc = coerce_utc(start)
        end_utc = coerce_utc(end)
        assert start_utc is not None and end_utc is not None
        if end_utc < start_utc:
            raise ValueError("occurrences_between expects start <= end")
        # Anchor one microsecond before the lower bound so a fire exactly on
        # the boundary is still reached by croniter's minute/second truncation.
        anchor = (start_utc - timedelta(microseconds=1)).astimezone(self.tz)
        iterator = self.build_iterator(anchor)
        results: list[SiteOccurrence] = []
        while True:
            try:
                local_dt = iterator.get_next(datetime)
            except CroniterBadDateError:
                break
            occurrence = make_occurrence(self, local_dt)
            if occurrence.utc_dt > end_utc:
                break
            if occurrence.utc_dt < start_utc:
                continue
            if not include_start and occurrence.utc_dt == start_utc:
                continue
            if not include_end and occurrence.utc_dt == end_utc:
                continue
            results.append(occurrence)
        return results

    def iter_forward(self, anchor: TimeLike = None) -> Iterator["SiteOccurrence"]:
        """Yield this site's occurrences strictly after ``anchor`` (UTC)."""
        anchor_utc = coerce_utc(anchor) or EPOCH_UTC
        yield from _site_stream(self, anchor_utc, +1)

    def iter_backward(self, before: TimeLike = None) -> Iterator["SiteOccurrence"]:
        """Yield this site's occurrences strictly before ``before`` (UTC)."""
        anchor_utc = coerce_utc(before) or datetime.now(UTC)
        yield from _site_stream(self, anchor_utc, -1)


_KNOWN_SITE_KEYS = {
    "site_id",
    "id",
    "key",
    "name",
    "cron",
    "cron_expr",
    "expression",
    "expr",
    "schedule",
    "timezone",
    "tz",
    "zone",
    "tzinfo",
    "factory",
    "iterator_factory",
    "display_name",
    "label",
    "day_or",
    "max_years_between_matches",
    "hash_id",
    "implement_cron_bug",
    "second_at_beginning",
    "expand_from_start_time",
}


@dataclass(frozen=True)
class SiteOccurrence:
    """One fire of one site, carrying both local and UTC identity."""

    site: SiteConfig
    local_dt: datetime
    utc_dt: datetime
    ordinal: int = 0

    @property
    def site_id(self) -> str:
        return self.site.site_id

    @property
    def cron(self) -> str:
        return self.site.cron

    @property
    def timezone(self) -> str:
        return self.site.timezone_name

    @property
    def fold(self) -> int:
        return int(self.local_dt.fold)

    @property
    def utc_offset(self) -> Optional[timedelta]:
        return self.local_dt.utcoffset()

    @property
    def occurrence_id(self) -> str:
        """Stable local occurrence identifier, DST-fold aware via offset."""
        return build_occurrence_id(self.site_id, self.local_dt)

    # Descriptive aliases used by callers/tests with different vocabulary.
    local_id = occurrence_id
    identifier = occurrence_id
    local_occurrence_id = occurrence_id

    @property
    def timestamp(self) -> int:
        return int(self.utc_dt.timestamp())

    @property
    def epoch_us(self) -> int:
        return epoch_microseconds(self.utc_dt)

    def to_dict(self) -> dict[str, Any]:
        offset = self.utc_offset
        offset_text = ""
        if offset is not None:
            total = int(offset.total_seconds())
            sign = "+" if total >= 0 else "-"
            total = abs(total)
            offset_text = f"{sign}{total // 3600:02d}:{total % 3600 // 60:02d}"
        return {
            "site_id": self.site_id,
            "cron": self.cron,
            "timezone": self.timezone,
            "occurrence_id": self.occurrence_id,
            "local": self.local_dt.isoformat(),
            "local_wall": self.local_dt.replace(tzinfo=None).isoformat(),
            "utc_offset": offset_text,
            "fold": self.fold,
            "utc": self.utc_dt.isoformat(),
            "timestamp": self.timestamp,
        }

    def __str__(self) -> str:
        return f"{self.occurrence_id} -> {self.utc_dt.isoformat()}"


def make_occurrence(site: SiteConfig, local_dt: datetime, ordinal: int = 0) -> SiteOccurrence:
    """Build a :class:`SiteOccurrence` from a croniter local datetime."""
    if local_dt.tzinfo is None:
        local_dt = local_dt.replace(tzinfo=site.tz)
    return SiteOccurrence(
        site=site,
        local_dt=local_dt,
        utc_dt=local_dt.astimezone(UTC),
        ordinal=ordinal,
    )


def _site_stream(
    site: SiteConfig, anchor_utc: datetime, direction: int
) -> Iterator[SiteOccurrence]:
    """Strict per-site cursor stream (``direction=+1`` forward, ``-1`` backward)."""
    anchor_local = anchor_utc.astimezone(site.tz)
    iterator = site.build_iterator(anchor_local)
    while True:
        try:
            if direction > 0:
                local_dt = iterator.get_next(datetime)
            else:
                local_dt = iterator.get_prev(datetime)
        except CroniterBadDateError:
            return
        occurrence = make_occurrence(site, local_dt)
        # Defensive strict-cursor guarantee; croniter already advances past
        # the anchor, this only guards custom factories / edge fold swaps.
        if direction > 0 and occurrence.utc_dt <= anchor_utc:
            continue
        if direction < 0 and occurrence.utc_dt >= anchor_utc:
            continue
        yield occurrence


@dataclass
class UtcBatch:
    """One ordered UTC batch: every site firing at the same UTC instant."""

    utc_dt: datetime
    occurrences: list[SiteOccurrence]

    @property
    def key(self) -> datetime:
        return self.utc_dt

    @property
    def timestamp(self) -> int:
        return int(self.utc_dt.timestamp())

    @property
    def epoch_us(self) -> int:
        return epoch_microseconds(self.utc_dt)

    @property
    def site_ids(self) -> list[str]:
        return [occurrence.site_id for occurrence in self.occurrences]

    sites = site_ids

    @property
    def is_collision(self) -> bool:
        """True when two or more distinct sites fire at this UTC instant."""
        return len({occurrence.site_id for occurrence in self.occurrences}) > 1

    @property
    def collision_site_ids(self) -> list[str]:
        return self.site_ids if self.is_collision else []

    def by_site(self) -> dict[str, SiteOccurrence]:
        return {occurrence.site_id: occurrence for occurrence in self.occurrences}

    def get(self, site_id: str) -> Optional[SiteOccurrence]:
        return self.by_site().get(site_id)

    def __len__(self) -> int:
        return len(self.occurrences)

    def __iter__(self) -> Iterator[SiteOccurrence]:
        return iter(self.occurrences)

    def __contains__(self, site_id: object) -> bool:
        return any(occurrence.site_id == site_id for occurrence in self.occurrences)

    def to_dict(self) -> dict[str, Any]:
        return {
            "utc": self.utc_dt.isoformat(),
            "timestamp": self.timestamp,
            "site_ids": self.site_ids,
            "collision": self.is_collision,
            "occurrences": [occurrence.to_dict() for occurrence in self.occurrences],
        }

    def __str__(self) -> str:
        return f"UtcBatch({self.utc_dt.isoformat()}, sites={self.site_ids})"


@dataclass(frozen=True)
class LocatedOccurrence:
    """Result of resolving a local occurrence identifier."""

    occurrence: SiteOccurrence
    batch: UtcBatch

    @property
    def site_id(self) -> str:
        return self.occurrence.site_id

    @property
    def occurrence_id(self) -> str:
        return self.occurrence.occurrence_id

    @property
    def utc_dt(self) -> datetime:
        return self.occurrence.utc_dt

    def to_dict(self) -> dict[str, Any]:
        return {"occurrence": self.occurrence.to_dict(), "batch": self.batch.to_dict()}


def sort_occurrences(
    occurrences: Iterable[SiteOccurrence], site_order: Optional[Sequence[str]] = None
) -> list[SiteOccurrence]:
    order = {site_id: index for index, site_id in enumerate(site_order or [])}
    return sorted(
        occurrences,
        key=lambda occ: (order.get(occ.site_id, 1 << 30), occ.occurrence_id, occ.epoch_us),
    )


def group_into_batches(
    occurrences: Iterable[SiteOccurrence], site_order: Optional[Sequence[str]] = None
) -> list[UtcBatch]:
    """Group site occurrences by exact UTC instant and order batches ascending."""
    groups: dict[int, list[SiteOccurrence]] = {}
    for occurrence in occurrences:
        groups.setdefault(occurrence.epoch_us, []).append(occurrence)
    batches: list[UtcBatch] = []
    for batch_us, grouped in groups.items():
        ordered = sort_occurrences(grouped, site_order)
        batches.append(UtcBatch(utc_dt=ordered[0].utc_dt, occurrences=ordered))
    batches.sort(key=lambda batch: batch.epoch_us)
    return batches


class MultiSiteMerger:
    """Merge independently configured site crons into ordered UTC batches.

    Parameters
    ----------
    sites:
        Site declarations.  Each item may be a :class:`SiteConfig`, a mapping
        (``site_id``/``cron``/``timezone`` plus any croniter option), a
        ``(site_id, cron[, tz])`` sequence, a bare cron string or an iterator
        factory callable.  Registration order defines the within-batch order.
    name:
        Optional label for the merger (used in reports/errors).
    """

    def __init__(self, sites: Optional[Iterable[SiteSpec]] = None, *, name: Optional[str] = None):
        self.name = name or "multi-site-cron-merger"
        self._sites: list[SiteConfig] = []
        self._by_id: dict[str, SiteConfig] = {}
        if sites:
            for index, spec in enumerate(sites):
                self.add_site(spec, index=index)

    # ------------------------------------------------------------------ sites

    def add_site(self, spec: SiteSpec, *, index: Optional[int] = None) -> SiteConfig:
        """Register a site (a late party may be added after earlier queries)."""
        site_index = len(self._sites) if index is None else index
        config = SiteConfig.from_spec(spec, index=site_index)
        if config.site_id in self._by_id:
            raise ValueError(f"duplicate site_id {config.site_id!r} in merger {self.name!r}")
        self._sites.append(config)
        self._by_id[config.site_id] = config
        return config

    register_site = add_site

    @property
    def sites(self) -> list[SiteConfig]:
        return list(self._sites)

    @property
    def site_ids(self) -> list[str]:
        return [site.site_id for site in self._sites]

    def site(self, site_id: str) -> SiteConfig:
        try:
            return self._by_id[site_id]
        except KeyError as exc:
            raise UnknownSiteError(
                f"unknown site {site_id!r}; registered sites: {self.site_ids}"
            ) from exc

    def validate(self) -> None:
        """Build one iterator per site to fail fast on invalid cron syntax."""
        for site in self._sites:
            site.build_iterator(EPOCH_UTC.astimezone(site.tz))

    # ------------------------------------------------------------- window query

    def batches_between(
        self,
        start: TimeLike,
        end: TimeLike,
        *,
        include_start: bool = True,
        include_end: bool = True,
    ) -> list[UtcBatch]:
        """Return all UTC batches with instants in the closed-ish ``[start, end]`` window."""
        start_utc = coerce_utc(start)
        end_utc = coerce_utc(end)
        assert start_utc is not None and end_utc is not None
        occurrences: list[SiteOccurrence] = []
        for site in self._sites:
            occurrences.extend(
                site.occurrences_between(
                    start_utc,
                    end_utc,
                    include_start=include_start,
                    include_end=include_end,
                )
            )
        return group_into_batches(occurrences, self.site_ids)

    # Common vocabulary aliases for window/report queries.
    query = batches_between
    merge = batches_between
    batches = batches_between
    range_batches = batches_between
    collect = batches_between

    def collisions_between(self, start: TimeLike, end: TimeLike) -> list[UtcBatch]:
        """Only batches where at least two registered sites collide."""
        return [batch for batch in self.batches_between(start, end) if batch.is_collision]

    collisions = collisions_between

    # ------------------------------------------------------------- exact instant

    def batch_at(self, when: TimeLike) -> Optional[UtcBatch]:
        """Return the UTC batch exactly at ``when`` (any site firing there)."""
        target = coerce_utc(when)
        assert target is not None
        occurrences: list[SiteOccurrence] = []
        for site in self._sites:
            for occurrence in site.occurrences_between(
                target - _EXACT_LOOKUP_WINDOW,
                target + _EXACT_LOOKUP_WINDOW,
            ):
                if occurrence.utc_dt == target:
                    occurrences.append(occurrence)
        if not occurrences:
            return None
        return UtcBatch(utc_dt=target, occurrences=sort_occurrences(occurrences, self.site_ids))

    at = batch_at
    get_batch = batch_at
    batch_at_instant = batch_at
    collision_batch_at = batch_at

    # ------------------------------------------------------------- forward cursor

    def iter_next_batches(
        self,
        after: TimeLike = None,
        *,
        count: Optional[int] = None,
        until: TimeLike = None,
    ) -> Iterator[UtcBatch]:
        """Yield merged batches strictly after ``after`` in ascending UTC order."""
        anchor = coerce_utc(after) or EPOCH_UTC
        stop = coerce_utc(until)
        streams = [_site_stream(site, anchor, +1) for site in self._sites]
        heap: list[tuple[int, int, SiteOccurrence]] = []
        for index, stream in enumerate(streams):
            try:
                occurrence = next(stream)
            except StopIteration:
                continue
            heapq.heappush(heap, (occurrence.epoch_us, index, occurrence))
        produced = 0
        while heap:
            batch_us = heap[0][0]
            grouped: list[SiteOccurrence] = []
            while heap and heap[0][0] == batch_us:
                _, index, occurrence = heapq.heappop(heap)
                grouped.append(occurrence)
                try:
                    following = next(streams[index])
                except StopIteration:
                    continue
                heapq.heappush(heap, (following.epoch_us, index, following))
            batch = UtcBatch(
                utc_dt=grouped[0].utc_dt,
                occurrences=sort_occurrences(grouped, self.site_ids),
            )
            if stop is not None and batch.utc_dt > stop:
                return
            yield batch
            produced += 1
            if count is not None and produced >= count:
                return

    def next_batches(
        self,
        after: TimeLike = None,
        count: int = 10,
        until: TimeLike = None,
    ) -> list[UtcBatch]:
        """Return up to ``count`` ascending batches strictly after ``after``."""
        return list(self.iter_next_batches(after, count=count, until=until))

    def next_batch(self, after: TimeLike = None, until: TimeLike = None) -> Optional[UtcBatch]:
        return next(self.iter_next_batches(after, count=1, until=until), None)

    forward = next_batches
    next = next_batches

    # ------------------------------------------------------------- reverse cursor

    def iter_prev_batches(
        self,
        before: TimeLike = None,
        *,
        count: Optional[int] = None,
        since: TimeLike = None,
    ) -> Iterator[UtcBatch]:
        """Yield merged batches strictly before ``before`` in descending UTC order."""
        anchor = coerce_utc(before) or datetime.now(UTC)
        stop = coerce_utc(since)
        streams = [_site_stream(site, anchor, -1) for site in self._sites]
        heap: list[tuple[int, int, SiteOccurrence]] = []
        for index, stream in enumerate(streams):
            try:
                occurrence = next(stream)
            except StopIteration:
                continue
            heapq.heappush(heap, (-occurrence.epoch_us, index, occurrence))
        produced = 0
        while heap:
            batch_us = -heap[0][0]
            grouped: list[SiteOccurrence] = []
            while heap and -heap[0][0] == batch_us:
                _, index, occurrence = heapq.heappop(heap)
                grouped.append(occurrence)
                try:
                    previous = next(streams[index])
                except StopIteration:
                    continue
                heapq.heappush(heap, (-previous.epoch_us, index, previous))
            batch = UtcBatch(
                utc_dt=grouped[0].utc_dt,
                occurrences=sort_occurrences(grouped, self.site_ids),
            )
            if stop is not None and batch.utc_dt < stop:
                return
            yield batch
            produced += 1
            if count is not None and produced >= count:
                return

    def prev_batches(
        self,
        before: TimeLike = None,
        count: int = 10,
        since: TimeLike = None,
    ) -> list[UtcBatch]:
        """Return up to ``count`` descending batches strictly before ``before``."""
        return list(self.iter_prev_batches(before, count=count, since=since))

    def prev_batch(self, before: TimeLike = None, since: TimeLike = None) -> Optional[UtcBatch]:
        return next(self.iter_prev_batches(before, count=1, since=since), None)

    backward = prev_batches
    prev = prev_batches

    # ------------------------------------------------------------- identifier lookup

    def locate(self, identifier: Any) -> LocatedOccurrence:
        """Resolve a local occurrence identifier to its occurrence and UTC batch."""
        ref = parse_occurrence_id(identifier)
        site = self._by_id.get(ref.site_id)
        if site is None:
            raise UnknownSiteError(
                f"identifier {identifier!r} names unknown site {ref.site_id!r}; "
                f"registered sites: {self.site_ids}"
            )
        target = ref.target_utc(site.tz)
        batch = self.batch_at(target)
        if batch is None:
            raise OccurrenceNotFoundError(
                f"no UTC batch at {target.isoformat()} for identifier {identifier!r}"
            )
        occurrence = batch.get(site.site_id)
        if occurrence is None:
            raise OccurrenceNotFoundError(
                f"site {site.site_id!r} has no occurrence at {target.isoformat()} "
                f"(identifier {identifier!r})"
            )
        return LocatedOccurrence(occurrence=occurrence, batch=batch)

    locate_occurrence = locate
    find_by_id = locate
    resolve_occurrence = locate

    def locate_batch(self, identifier: Any) -> UtcBatch:
        return self.locate(identifier).batch

    # ------------------------------------------------------------- per-site / backfill

    def site_occurrences(
        self, site_id: str, start: TimeLike, end: TimeLike
    ) -> list[SiteOccurrence]:
        """Iterate one registered site with its own configured cron."""
        return self.site(site_id).occurrences_between(start, end)

    def backfill(
        self,
        start: TimeLike,
        end: TimeLike,
        *,
        site: SiteSpec = None,
        site_id: Optional[str] = None,
    ) -> list[UtcBatch]:
        """Recompute a late party's historical occurrences under its own rules.

        The late site is registered (when ``site`` is given) or looked up by
        ``site_id``; its cron/timezone/options are untouched, so the original
        station rules — including DST fold handling — are used.  The recomputed
        occurrences are then merged with every registered site into UTC batches.
        """
        if site is not None and site_id is not None:
            raise ValueError("pass either site=... or site_id=..., not both")
        if site is not None:
            self.add_site(site)
        elif site_id is not None:
            self.site(site_id)
        return self.batches_between(start, end)

    backfill_window = backfill

    def report(self, start: TimeLike, end: TimeLike) -> list[dict[str, Any]]:
        """JSON-serializable collision report for the window."""
        return [batch.to_dict() for batch in self.batches_between(start, end)]


# Descriptive aliases for callers that prefer the feature vocabulary.
MultiSiteCronMerger = MultiSiteMerger
CronBatchMerger = MultiSiteMerger
MultiSiteConfluence = MultiSiteMerger
CronConfluenceMerger = MultiSiteMerger
CronMerger = MultiSiteMerger
MultiSiteCronMerge = MultiSiteMerger
MultiSiteScheduler = MultiSiteMerger
BatchScheduler = MultiSiteMerger
SiteSchedule = SiteConfig
Occurrence = SiteOccurrence
Batch = UtcBatch


def merge_sites(
    sites: Iterable[SiteSpec],
    start: TimeLike = None,
    end: TimeLike = None,
    *,
    count: int = 10,
) -> list[UtcBatch]:
    """Functional shortcut: merge ``sites`` over ``[start, end]`` or forward.

    With both bounds the window is merged inclusively; otherwise up to
    ``count`` forward batches after ``start`` are returned.
    """
    merger = MultiSiteMerger(sites)
    if start is not None and end is not None:
        return merger.batches_between(start, end)
    return merger.next_batches(start, count=count, until=end)


merge_crons = merge_sites
converge_sites = merge_sites
merge_multi_site = merge_sites
merge_multi_site_crons = merge_sites


def collision_map(
    sites: Iterable[SiteSpec], start: TimeLike, end: TimeLike
) -> dict[str, list[str]]:
    """Return ``{UTC instant ISO: [site ids ...]}`` for collision batches only."""
    merger = MultiSiteMerger(sites)
    return {
        batch.utc_dt.isoformat(): batch.site_ids for batch in merger.collisions_between(start, end)
    }


__all__ = [
    "UTC",
    "EPOCH_UTC",
    "TimeLike",
    "SiteSpec",
    "MultiSiteCronError",
    "UnknownSiteError",
    "OccurrenceNotFoundError",
    "resolve_timezone",
    "coerce_utc",
    "epoch_microseconds",
    "build_occurrence_id",
    "parse_occurrence_id",
    "OccurrenceRef",
    "attach_timezone",
    "SiteConfig",
    "SiteSchedule",
    "SiteOccurrence",
    "Occurrence",
    "UtcBatch",
    "Batch",
    "LocatedOccurrence",
    "sort_occurrences",
    "group_into_batches",
    "MultiSiteMerger",
    "MultiSiteCronMerger",
    "CronBatchMerger",
    "MultiSiteConfluence",
    "CronConfluenceMerger",
    "CronMerger",
    "MultiSiteCronMerge",
    "MultiSiteScheduler",
    "BatchScheduler",
    "merge_sites",
    "merge_crons",
    "converge_sites",
    "merge_multi_site",
    "merge_multi_site_crons",
    "collision_map",
]
