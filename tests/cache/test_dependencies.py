"""Tests for explicit dependency-view capture.

The scenario mirrors the evaluation story: a metrics region's
``get_or_create`` creator reads a conversion table from another region.
The capture must record which borrowed revision the outer metric actually
used, track borrowed and fallback values, distinguish not-read /
fetch-failed / used states, and leave the dogpile lock behavior intact.
"""

from __future__ import annotations

import threading
import time

import pytest

from dogpile.cache import DependencyRecord
from dogpile.cache import DependencyStatus
from dogpile.cache import DependencyView
from dogpile.cache import capture_dependencies
from dogpile.cache import current_capture
from dogpile.cache import make_region
from dogpile.cache.dependencies import DependencyCapture
from dogpile.cache.dependencies import DependencyFetchError

CONVERSION_KEY = "conversion_table"
METRIC_KEY = "metric"

TABLE_V1 = {"revision": 1, "rates": {"USD": 7.0, "EUR": 7.8}}
TABLE_V2 = {"revision": 2, "rates": {"USD": 7.2, "EUR": 8.0}}
FALLBACK_TABLE = {"revision": "default-v0", "rates": {"USD": 6.9}}


def _make_regions():
    metrics = make_region(name="metrics")
    metrics.configure("dogpile.cache.memory")
    conversion = make_region(name="conversion")
    conversion.configure("dogpile.cache.memory")
    return metrics, conversion


def _compute_metric(table):
    return {
        "amount_usd": 100,
        "amount_cny": round(100 * table["rates"]["USD"], 4),
        "table_revision": table["revision"],
    }


class DependencyStatusModelTest:
    def test_status_values_and_aliases(self):
        assert DependencyStatus.NOT_READ.value == "not_read"
        assert DependencyStatus.FETCH_FAILED.value == "fetch_failed"
        assert DependencyStatus.USED.value == "used"
        assert DependencyStatus.UNREAD is DependencyStatus.NOT_READ
        assert DependencyStatus.FAILED is DependencyStatus.FETCH_FAILED
        assert DependencyStatus("used") is DependencyStatus.USED
        assert DependencyStatus.USED == "used"

    def test_view_empty_report(self):
        view = DependencyView(name="empty")
        assert len(view) == 0
        assert list(view) == []
        assert view.status_counts == {
            "not_read": 0,
            "fetch_failed": 0,
            "used": 0,
        }
        assert "no dependencies captured" in view.explain()
        assert view.to_dict()["records"] == []


class MetricsConversionScenarioTest:
    """End-to-end provenance scenario for the metrics cache."""

    def test_used_revision_is_pinned_when_inner_value_updates(self):
        metrics, conversion = _make_regions()
        conversion.set(CONVERSION_KEY, TABLE_V1)
        ct_v1 = conversion.get_value_metadata(CONVERSION_KEY).cached_time

        def load_conversion_table():
            return conversion.get_or_create(
                CONVERSION_KEY, lambda: dict(TABLE_V1)
            )

        with capture_dependencies(name="metric-run") as dependencies:

            def create_metric():
                table = dependencies.borrow(
                    conversion,
                    CONVERSION_KEY,
                    name="conversion-table",
                    creator=load_conversion_table,
                )
                # The inner conversion result is revised after the read.
                conversion.set(CONVERSION_KEY, TABLE_V2)
                return _compute_metric(table)

            metric = metrics.get_or_create(METRIC_KEY, create_metric)

        # The outer metric was computed from the actually borrowed v1 table.
        assert metric == {
            "amount_usd": 100,
            "amount_cny": 700.0,
            "table_revision": 1,
        }
        # The inner region now holds the new revision.
        assert conversion.get(CONVERSION_KEY) is TABLE_V2

        record = dependencies.get("conversion-table")
        assert isinstance(record, DependencyRecord)
        assert record.status is DependencyStatus.USED
        assert record.used_source == "borrowed"
        assert record.used_value is TABLE_V1
        assert record.borrowed is TABLE_V1
        # The pinned revision is the exact cached revision read, not the
        # newer one installed afterwards.
        assert record.borrowed_revision == ct_v1
        assert record.revision == ct_v1
        assert record.borrowed_metadata is not None
        assert record.borrowed_metadata["ct"] == ct_v1

        view = dependencies.view
        assert isinstance(view, DependencyView)
        assert len(view) == 1
        assert view[0] is record
        assert view.for_region("conversion", CONVERSION_KEY) == [record]
        assert view.status_counts == {
            "not_read": 0,
            "fetch_failed": 0,
            "used": 1,
        }

        explanation = dependencies.explain()
        assert "conversion-table" in explanation
        assert "used" in explanation
        assert repr(ct_v1) in explanation
        assert record.explain() in explanation

        serialized = view.to_dict()
        assert serialized["records"][0]["revision"] == ct_v1
        assert serialized["records"][0]["status"] == "used"

    def test_three_states_are_distinguished(self):
        _metrics, conversion = _make_regions()
        broken = make_region(name="broken")
        broken.configure("dogpile.cache.memory")

        def fail_to_load():
            raise RuntimeError("conversion backend unavailable")

        with DependencyCapture() as dependencies:
            # Declared but never read -> not_read.
            dependencies.declare(
                "optional-catalog", region=conversion, key="optional"
            )

            # Attempted read that fails with no fallback -> fetch_failed
            # and the original exception propagates (lock behavior intact).
            with pytest.raises(RuntimeError, match="unavailable"):
                dependencies.borrow(
                    broken,
                    "missing-table",
                    name="broken-table",
                    creator=fail_to_load,
                )

            # Failed borrow but a fallback is supplied and consumed -> used
            # via fallback, while the fetch failure stays recorded.
            fallback_value = dependencies.borrow(
                conversion,
                "missing-table",
                name="fallback-table",
                creator=fail_to_load,
                fallback=FALLBACK_TABLE,
                fallback_revision="default-v0",
            )
            assert fallback_value is FALLBACK_TABLE

            # Successful plain metadata read -> used via borrowed value.
            conversion.set("rates", {"revision": 7, "rates": {"USD": 7.1}})
            rates = dependencies.borrow(conversion, "rates", name="rates")
            assert rates["revision"] == 7

        unread = dependencies.unread
        failed = dependencies.failed
        used = dependencies.used
        assert [record.name for record in unread] == ["optional-catalog"]
        assert [record.name for record in failed] == ["broken-table"]
        assert {record.name for record in used} == {
            "fallback-table",
            "rates",
        }

        broken_record = dependencies.get("broken-table")
        assert broken_record.status is DependencyStatus.FETCH_FAILED
        assert broken_record.error_type == "RuntimeError"
        assert "unavailable" in str(broken_record.error)
        assert broken_record.attempts == 1

        fallback_record = dependencies.get("fallback-table")
        assert fallback_record.status is DependencyStatus.USED
        assert fallback_record.used_fallback is True
        assert fallback_record.used_source == "fallback"
        assert fallback_record.fallback is FALLBACK_TABLE
        assert fallback_record.used_value is FALLBACK_TABLE
        assert fallback_record.revision == "default-v0"
        assert fallback_record.error_type == "RuntimeError"

        rates_record = dependencies.get("rates")
        assert rates_record.status is DependencyStatus.USED
        assert rates_record.used_source == "borrowed"
        assert rates_record.revision == rates_record.borrowed_metadata["ct"]

        report = dependencies.explain()
        assert "not_read" in report
        assert "fetch_failed" in report
        assert "used" in report
        assert "default-v0" in report
        assert "optional-catalog" in report

    def test_declared_fallback_is_used_by_later_borrow(self):
        _metrics, conversion = _make_regions()

        def fail_to_load():
            raise DependencyFetchError("no table")

        with capture_dependencies() as dependencies:
            dependencies.declare(
                "table",
                region=conversion,
                key="table",
                fallback=FALLBACK_TABLE,
                fallback_revision="default-v0",
            )
            value = dependencies.borrow(
                conversion, "table", name="table", creator=fail_to_load
            )

        assert value is FALLBACK_TABLE
        record = dependencies.get("table")
        assert record.status is DependencyStatus.USED
        assert record.used_source == "fallback"
        assert record.revision == "default-v0"
        assert record.error_type == "DependencyFetchError"

    def test_track_wraps_arbitrary_read_and_pins_cached_revision(self):
        _metrics, conversion = _make_regions()
        conversion.set("table", TABLE_V1)
        cached = conversion.get_value_metadata("table")

        with capture_dependencies() as dependencies:
            value = dependencies.track(
                "wrapped", lambda: cached, region=conversion, key="table"
            )

        assert value is TABLE_V1
        record = dependencies.get("wrapped")
        assert record.status is DependencyStatus.USED
        assert record.borrowed is TABLE_V1
        assert record.revision == cached.cached_time

        def fail():
            raise ValueError("track boom")

        with capture_dependencies() as dependencies:
            value = dependencies.track(
                "tracked-fallback",
                fail,
                fallback=FALLBACK_TABLE,
                fallback_revision="fb-1",
            )
        assert value is FALLBACK_TABLE
        record = dependencies.get("tracked-fallback")
        assert record.status is DependencyStatus.USED
        assert record.used_source == "fallback"
        assert record.revision == "fb-1"


class RegionEntryPointTest:
    def test_region_capture_factory(self):
        metrics, _conversion = _make_regions()
        capture = metrics.capture_dependencies(name="from-region")
        assert isinstance(capture, DependencyCapture)
        assert capture.name == "from-region"
        assert current_capture() is None

    def test_get_or_create_with_dependencies_result_and_current_capture(self):
        metrics, conversion = _make_regions()
        conversion.set(CONVERSION_KEY, TABLE_V1)

        def create_metric():
            dependencies = current_capture()
            assert dependencies is not None
            table = dependencies.borrow(
                conversion, CONVERSION_KEY, name="table"
            )
            return _compute_metric(table)

        result = metrics.get_or_create_with_dependencies(
            METRIC_KEY, create_metric, name="outer-run"
        )

        assert result.value["table_revision"] == 1
        assert isinstance(result.view, DependencyView)
        assert len(result.view) == 1
        record = result.view[0]
        assert record.status is DependencyStatus.USED
        assert record.revision == record.borrowed_revision
        assert "used" in result.explanation
        assert repr(record.revision) in result.explanation

        value, view = result
        assert value is result.value
        assert view is result.view

    def test_supplied_capture_is_used_as_is(self):
        metrics, conversion = _make_regions()
        conversion.set(CONVERSION_KEY, TABLE_V1)
        capture = DependencyCapture(name="caller-owned")

        def create_metric():
            table = capture.borrow(conversion, CONVERSION_KEY, name="table")
            return _compute_metric(table)

        result = metrics.get_or_create_with_dependencies(
            METRIC_KEY, create_metric, capture=capture
        )
        assert result.value["amount_cny"] == 700.0
        assert result.capture is capture
        assert capture.get("table").status is DependencyStatus.USED

    def test_dogpile_lock_still_held_during_creator(self):
        metrics, _conversion = _make_regions()
        observed = {}

        def create_metric():
            observed["locked"] = metrics.key_is_locked(METRIC_KEY)
            time.sleep(0.02)
            return "metric-value"

        result = metrics.get_or_create_with_dependencies(
            METRIC_KEY, create_metric
        )
        assert result.value == "metric-value"
        assert observed["locked"] is True

    def test_concurrent_callers_create_value_once(self):
        metrics, _conversion = _make_regions()
        creation_count = {"n": 0}
        count_lock = threading.Lock()

        def create_metric():
            with count_lock:
                creation_count["n"] += 1
            time.sleep(0.1)
            return {"metric": True}

        outcomes: list[object] = []
        errors: list[BaseException] = []

        def worker():
            try:
                result = metrics.get_or_create_with_dependencies(
                    METRIC_KEY, create_metric
                )
                outcomes.append(result.value)
            except BaseException as error:  # pragma: no cover - failure path
                errors.append(error)

        threads = [threading.Thread(target=worker) for _ in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=10)

        assert errors == []
        assert creation_count["n"] == 1
        assert outcomes == [{"metric": True}] * 4
        # The cached outer value is reused on a later plain get_or_create.
        assert metrics.get_or_create(METRIC_KEY, create_metric) == {
            "metric": True
        }
        assert creation_count["n"] == 1


class CaptureContextLifecycleTest:
    def test_contextvar_reset_after_block(self):
        assert current_capture() is None
        with capture_dependencies() as dependencies:
            assert current_capture() is dependencies
        assert current_capture() is None

    def test_exception_in_block_still_resets_contextvar(self):
        with pytest.raises(ValueError):
            with capture_dependencies():
                assert current_capture() is not None
                raise ValueError("boom")
        assert current_capture() is None

    def test_records_survive_exception_in_borrow_without_fallback(self):
        _metrics, conversion = _make_regions()
        dependencies = capture_dependencies()

        def raise_runtime():
            raise RuntimeError("x")

        with dependencies:
            with pytest.raises(RuntimeError):
                dependencies.borrow(
                    conversion,
                    "missing",
                    name="missing",
                    creator=raise_runtime,
                )
        record = dependencies.get("missing")
        assert record.status is DependencyStatus.FETCH_FAILED
        assert record.error_type == "RuntimeError"
