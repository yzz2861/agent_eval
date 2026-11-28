"""Page sealing helpers for preserving object ordering evidence."""
from datetime import datetime
from email.utils import parsedate_to_datetime
import re

import pytz

try:
    from collections.abc import Mapping as _Mapping
except ImportError:
    from collections import Mapping as _Mapping

Mapping = _Mapping


def _parse_timestamp(value):
    if value is None:
        return None
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return pytz.utc.localize(value)
        return value.astimezone(pytz.utc)

    text = str(value)
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        if hasattr(datetime, "fromisoformat"):
            parsed = datetime.fromisoformat(text)
        else:
            parsed = _parse_isoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return pytz.utc.localize(parsed)
    return parsed.astimezone(pytz.utc)


def _parse_isoformat(text):
    match = re.match(
        r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})"
        r"(?:\.(\d+))?(?:([+-]\d{2}:\d{2})?)$",
        text
    )
    if not match:
        raise ValueError("invalid timestamp: {}".format(text))
    year, month, day, hour, minute, second, fraction, offset = match.groups()
    microsecond = int((fraction or "").ljust(6, "0")[:6])
    parsed = datetime(
        int(year), int(month), int(day), int(hour), int(minute),
        int(second), microsecond
    )
    if offset:
        sign = 1 if offset[0] == "+" else -1
        offset_hour, offset_minute = offset[1:].split(":")
        offset = pytz.FixedOffset(
            sign * (int(offset_hour) * 60 + int(offset_minute))
        )
        return offset.localize(parsed)
    return parsed


def _object_identifier(obj, page_number, object_index):
    if isinstance(obj, Mapping) and obj.get("id") is not None:
        return obj["id"], obj.get("version") or obj.get("modified")
    return "page-{}-object-{}".format(page_number, object_index), None


def _source_timestamps(obj):
    if not isinstance(obj, Mapping):
        return {}

    return {
        field: obj[field]
        for field in ("created", "modified", "date_added", "version")
        if obj.get(field) is not None
    }


def _primary_source_time(obj, timestamps):
    fields = (
        ("date_added", "version")
        if isinstance(obj, Mapping) and "date_added" in obj
        else ("modified", "created", "date_added", "version")
    )
    for field in fields:
        if timestamps.get(field) is not None:
            return timestamps[field], field
    return None, None


class SourceTimeEvidence(object):
    """Timestamps supplied by the object or manifest entry itself."""

    def __init__(self, object_id, object_version, timestamps, timestamp,
                 timestamp_field, object_index):
        self.object_id = object_id
        self.object_version = object_version
        self.timestamps = dict(timestamps)
        self.timestamp = timestamp
        self.timestamp_field = timestamp_field
        self.object_index = object_index
        self.parsed_timestamp = _parse_timestamp(timestamp)
        self.source_timestamp = timestamp


class ReceiptWindowEvidence(object):
    """Pagination and transport metadata captured when a page was received."""

    def __init__(self, page_number, url=None, headers=None, pagination=None,
                 parameters=None, received_at=None):
        self.page_number = page_number
        self.url = url
        self.headers = dict(headers or {})
        self.pagination = dict(pagination or {})
        self.parameters = dict(parameters or {})
        self.query_params = self.parameters
        self.received_after = self.parameters.get("added_after")
        self.received_at = received_at or datetime.now(pytz.utc)


def receipt_time(page):
    headers = getattr(page, "headers", None) or {}
    value = headers.get("Date") or headers.get("date")
    if not value:
        return None
    try:
        received_at = parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    if received_at.tzinfo is None:
        return pytz.utc.localize(received_at)
    return received_at.astimezone(pytz.utc)


class SealOrderEvidence(object):
    """The order in which pages and objects were sealed."""

    def __init__(self, page_number, object_index, object_count):
        self.page_number = page_number
        self.object_index = object_index
        self.object_count = object_count
        self.sequence_number = None
        self.seal_sequence = None
        self.page_object_index = object_index


class SealedPage(object):
    """A page with its source, receipt and sealing evidence separated."""

    def __init__(self, page, page_number, source_time_evidence,
                 receipt_window_evidence, seal_order_evidence):
        self.page = page
        self.page_number = page_number
        self.source_time_evidence = source_time_evidence
        self.receipt_window_evidence = receipt_window_evidence
        self.seal_order_evidence = seal_order_evidence
        self.source_evidence = source_time_evidence
        self.receipt_evidence = receipt_window_evidence
        self.order_evidence = seal_order_evidence
        self.review = None


class OrderAdjustment(object):
    """An object whose source position differs from its sealed position."""

    def __init__(self, object_id, object_version, adjustment_type,
                 source_timestamp, timestamp_field, page_number,
                 object_index):
        self.object_id = object_id
        self.object_version = object_version
        self.adjustment_type = adjustment_type
        self.source_timestamp = source_timestamp
        self.timestamp_field = timestamp_field
        self.page_number = page_number
        self.object_index = object_index
        self.is_backfill = adjustment_type == "backfill"
        self.is_late_object = adjustment_type == "late_object"


class OrderReview(object):
    """Ordering adjustments discovered while sealing pages."""

    def __init__(self):
        self.backfilled = []
        self.late_objects = []

    @property
    def adjustments(self):
        return self.backfilled + self.late_objects

    @property
    def backfills(self):
        return self.backfilled

    @property
    def backfill_adjustments(self):
        return self.backfilled

    @property
    def late_arrivals(self):
        return self.late_objects

    @property
    def late_object_adjustments(self):
        return self.late_objects

    @property
    def late(self):
        return self.late_objects

    def as_dict(self):
        return {
            "backfilled": [
                _adjustment_as_dict(item) for item in self.backfilled
            ],
            "late_objects": [
                _adjustment_as_dict(item) for item in self.late_objects
            ],
        }


def _adjustment_as_dict(adjustment):
    return {
        "object_id": adjustment.object_id,
        "object_version": adjustment.object_version,
        "adjustment_type": adjustment.adjustment_type,
        "source_timestamp": adjustment.source_timestamp,
        "timestamp_field": adjustment.timestamp_field,
        "page_number": adjustment.page_number,
        "object_index": adjustment.object_index,
    }


class SealedPageAssembler(object):
    """Assemble paged resources into pages sealed with ordering evidence."""

    def __init__(self):
        self.review = OrderReview()
        self._latest_source_time = None
        self._known_object_ids = set()
        self._known_object_versions = set()
        self._page_count = 0
        self._sealed_object_count = 0

    @property
    def page_count(self):
        return self._page_count

    def seal_page(self, page, receipt_window=None):
        self._page_count += 1
        page_number = self._page_count
        objects = self.page_objects(page)
        source_evidence = []
        seal_evidence = []

        for object_index, obj in enumerate(objects):
            object_id, object_version = _object_identifier(
                obj, page_number, object_index
            )
            source_timestamps = _source_timestamps(obj)
            source_timestamp, timestamp_field = _primary_source_time(
                obj, source_timestamps
            )
            parsed_timestamp = _parse_timestamp(source_timestamp)

            source_evidence.append(SourceTimeEvidence(
                object_id, object_version, source_timestamps,
                source_timestamp, timestamp_field, object_index
            ))
            seal_evidence.append(SealOrderEvidence(
                page_number, object_index, len(objects)
            ))
            seal_evidence[-1].sequence_number = (
                self._sealed_object_count + object_index + 1
            )
            seal_evidence[-1].seal_sequence = seal_evidence[-1].sequence_number

            adjustment = self._adjustment(
                object_id, object_version, source_timestamp,
                timestamp_field, parsed_timestamp, page_number, object_index
            )
            if adjustment is not None:
                if adjustment.adjustment_type == "backfill":
                    self.review.backfilled.append(adjustment)
                else:
                    self.review.late_objects.append(adjustment)

            self._known_object_ids.add(object_id)
            self._known_object_versions.add(
                (object_id, object_version)
            )
            if parsed_timestamp is not None and (
                self._latest_source_time is None or
                parsed_timestamp > self._latest_source_time
            ):
                self._latest_source_time = parsed_timestamp

        receipt = receipt_window or ReceiptWindowEvidence(page_number)
        if not isinstance(receipt, ReceiptWindowEvidence):
            receipt = ReceiptWindowEvidence(page_number, **receipt)

        self._sealed_object_count += len(objects)
        return SealedPage(
            page, page_number, source_evidence, receipt, seal_evidence
        )

    def review_order(self):
        return self.review

    def seal_order(self):
        return self.review

    @staticmethod
    def page_objects(page):
        if isinstance(page, Mapping):
            return list(page.get("objects") or [])
        if hasattr(page, "json"):
            try:
                resource = page.json()
            except ValueError:
                return []
            if isinstance(resource, Mapping):
                return list(resource.get("objects") or [])
        return []

    def _adjustment(self, object_id, object_version, source_timestamp,
                    timestamp_field, parsed_timestamp, page_number,
                    object_index):
        adjustment_type = None
        object_identity = (object_id, object_version)
        if object_identity in self._known_object_versions:
            adjustment_type = "backfill"
        elif object_id in self._known_object_ids:
            if (self._page_count > 1 and
                parsed_timestamp is not None and
                self._latest_source_time is not None and
                parsed_timestamp < self._latest_source_time):
                adjustment_type = "backfill"
            else:
                adjustment_type = "late_object"
        elif (parsed_timestamp is not None and
              self._latest_source_time is not None and
              parsed_timestamp < self._latest_source_time):
            adjustment_type = "backfill"
        elif self._page_count > 1:
            adjustment_type = "late_object"

        if adjustment_type is None:
            return None

        return OrderAdjustment(
            object_id, object_version, adjustment_type, source_timestamp,
            timestamp_field, page_number, object_index
        )


def assemble_sealed_pages(pages, receipt_windows=None):
    """Return sealed pages and an order review for an iterable of pages."""
    assembler = SealedPageAssembler()
    sealed_pages = []
    windows = receipt_windows or []

    for page_number, page in enumerate(pages):
        receipt_window = None
        if page_number < len(windows):
            receipt_window = windows[page_number]
        sealed_pages.append(assembler.seal_page(page, receipt_window))

    return sealed_pages, assembler.review_order()
