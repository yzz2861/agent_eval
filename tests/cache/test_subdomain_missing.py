from __future__ import annotations

from dataclasses import dataclass
from types import SimpleNamespace
from typing import Any

import pytest

from dogpile.cache import CacheRegion
from dogpile.cache.api import NO_VALUE
from dogpile.cache.missing import MapMissingContract
from dogpile.cache.missing import MissingBinding
from dogpile.cache.missing import MissingReason
from dogpile.cache.missing import MissingStatus
from dogpile.cache.missing import SubdomainMissingCoordinator
from dogpile.cache.missing import SubdomainProbeReport

SITE = "site-77"
BUILDING_KEY = "product:site-77:building-survey"
LAND_KEY = "product:site-77:land-survey"
ADDRESS_KEY = "product:site-77:address"
BUILDING_DEPENDENCY = "survey:site-77:building"
LAND_DEPENDENCY = "survey:site-77:land"
ADDRESS_DEPENDENCY = "address:site-77"


@dataclass(frozen=True)
class SurveyData:
    area: str
    revision: int


class CallLog:
    """Record only calls made through the fake probe and attribute creators."""

    def __init__(self) -> None:
        self.events: list[tuple[str, str]] = []
        self.totals: dict[tuple[str, str], int] = {}

    def record(self, kind: str, target: str = "") -> None:
        event = (kind, target)
        self.events.append(event)
        self.totals[event] = self.totals.get(event, 0) + 1

    def clear_events(self) -> None:
        self.events.clear()

    def total(self, kind: str, target: str = "") -> int:
        return self.totals.get((kind, target), 0)


class FakeSubdomainProbe:
    def __init__(self, log: CallLog) -> None:
        self.log = log
        self.revision = 1
        self.failures = 0

    def __call__(self) -> SubdomainProbeReport:
        self.log.record("probe", SITE)
        if self.failures:
            self.failures -= 1
            raise RuntimeError("probe contract unavailable")
        return SubdomainProbeReport(
            subdomain=SITE,
            revision=self.revision,
            observations={
                BUILDING_DEPENDENCY: {
                    "status": MissingStatus.NOT_SURVEYED.value
                },
                LAND_DEPENDENCY: {
                    "status": MissingStatus.SURVEY_EXCLUDED.value
                },
                ADDRESS_DEPENDENCY: {"status": "available"},
            },
        )


class FakeAttributeCreator:
    """A real creator call recorded by the test, with scripted recovery."""

    def __init__(
        self,
        log: CallLog,
        key: str,
        resolver: Any,
    ) -> None:
        self.log = log
        self.key = key
        self.resolver = resolver
        self.calls = 0
        self.failures = 0
        self.override: Any = None

    def __call__(self, report: Any) -> Any:
        self.calls += 1
        self.log.record("creator", self.key)
        if self.failures:
            self.failures -= 1
            raise RuntimeError(f"source contract failed for {self.key}")
        if self.override is not None:
            return self.override
        return self.resolver(report)


@pytest.fixture
def bundle() -> SimpleNamespace:
    region = CacheRegion()
    region.configure("dogpile.cache.memory")

    log = CallLog()
    probe = FakeSubdomainProbe(log)

    building_reason = MissingReason(
        code="NO_SURVEY",
        message="暂无测绘",
        status=MissingStatus.NOT_SURVEYED.value,
        subdomain=SITE,
        key=BUILDING_KEY,
        dependency=BUILDING_DEPENDENCY,
        revision=1,
    )
    land_reason = MissingReason(
        code="SURVEY_EXCLUDED",
        message="测绘结果已排除",
        status=MissingStatus.SURVEY_EXCLUDED.value,
        subdomain=SITE,
        key=LAND_KEY,
        dependency=LAND_DEPENDENCY,
        revision=1,
    )
    address_value = "上海市浦东新区测绘路 1 号"

    creators = {
        BUILDING_KEY: FakeAttributeCreator(
            log, BUILDING_KEY, lambda report: building_reason
        ),
        LAND_KEY: FakeAttributeCreator(
            log, LAND_KEY, lambda report: land_reason
        ),
        ADDRESS_KEY: FakeAttributeCreator(
            log, ADDRESS_KEY, lambda report: address_value
        ),
    }
    dependencies = {
        BUILDING_KEY: BUILDING_DEPENDENCY,
        LAND_KEY: LAND_DEPENDENCY,
        ADDRESS_KEY: ADDRESS_DEPENDENCY,
    }

    coordinator = SubdomainMissingCoordinator(region)
    return SimpleNamespace(
        region=region,
        log=log,
        probe=probe,
        creators=creators,
        dependencies=dependencies,
        coordinator=coordinator,
        building_reason=building_reason,
        land_reason=land_reason,
        address_value=address_value,
    )


def read_group(bundle: SimpleNamespace) -> dict[str, Any]:
    return bundle.coordinator.get_group(
        [BUILDING_KEY, LAND_KEY, ADDRESS_KEY],
        subdomain=SITE,
        probe=bundle.probe,
        creators=bundle.creators,
        dependencies=bundle.dependencies,
    )


def test_three_keys_share_probe_through_all_lifecycle_phases(
    bundle: SimpleNamespace,
) -> None:
    values = read_group(bundle)

    assert bundle.log.events == [
        ("probe", SITE),
        ("creator", BUILDING_KEY),
        ("creator", LAND_KEY),
        ("creator", ADDRESS_KEY),
    ]
    assert bundle.log.total("probe", SITE) == 1
    assert bundle.creators[BUILDING_KEY].calls == 1
    assert bundle.creators[LAND_KEY].calls == 1
    assert bundle.creators[ADDRESS_KEY].calls == 1

    assert values[BUILDING_KEY] == bundle.building_reason
    assert values[LAND_KEY] == bundle.land_reason
    assert values[ADDRESS_KEY] == bundle.address_value
    assert values[BUILDING_KEY].message == "暂无测绘"
    assert values[LAND_KEY].status == MissingStatus.SURVEY_EXCLUDED.value
    assert bundle.region.get(BUILDING_KEY) == bundle.building_reason
    assert bundle.region.get(LAND_KEY) == bundle.land_reason

    bundle.log.clear_events()
    assert read_group(bundle) == values
    assert bundle.log.events == []

    new_building = SurveyData(area="1234.5 平方米", revision=2)
    bundle.creators[BUILDING_KEY].override = new_building
    bundle.probe.revision = 2

    woken = bundle.coordinator.wake_dependency(
        BUILDING_DEPENDENCY,
        subdomain=SITE,
    )
    assert woken == [BUILDING_KEY]
    assert bundle.region.get(BUILDING_KEY) is NO_VALUE
    assert bundle.region.get(bundle.coordinator.probe_key(SITE)) is NO_VALUE

    bundle.log.clear_events()
    updated = read_group(bundle)
    assert bundle.log.events == [
        ("probe", SITE),
        ("creator", BUILDING_KEY),
    ]
    assert bundle.log.total("probe", SITE) == 2
    assert bundle.creators[BUILDING_KEY].calls == 2
    assert bundle.creators[LAND_KEY].calls == 1
    assert bundle.creators[ADDRESS_KEY].calls == 1
    assert updated[BUILDING_KEY] == new_building
    assert updated[LAND_KEY] == bundle.land_reason
    assert updated[ADDRESS_KEY] == bundle.address_value

    bundle.log.clear_events()
    bundle.region.invalidate()
    invalidated = read_group(bundle)

    assert bundle.log.events == [
        ("probe", SITE),
        ("creator", BUILDING_KEY),
        ("creator", LAND_KEY),
        ("creator", ADDRESS_KEY),
    ]
    assert bundle.log.total("probe", SITE) == 3
    assert bundle.creators[BUILDING_KEY].calls == 3
    assert bundle.creators[LAND_KEY].calls == 2
    assert bundle.creators[ADDRESS_KEY].calls == 2
    assert invalidated[BUILDING_KEY] == new_building
    assert invalidated[LAND_KEY] == bundle.land_reason
    assert invalidated[ADDRESS_KEY] == bundle.address_value

    bundle.log.clear_events()
    assert read_group(bundle) == invalidated
    assert bundle.log.events == []

    bundle.probe.failures = 1
    bundle.region.invalidate()
    bundle.log.clear_events()

    with pytest.raises(RuntimeError, match="probe contract unavailable"):
        read_group(bundle)

    assert bundle.log.events == [("probe", SITE)]
    assert bundle.creators[BUILDING_KEY].calls == 3
    assert bundle.creators[LAND_KEY].calls == 2
    assert bundle.creators[ADDRESS_KEY].calls == 2
    assert bundle.region.get(bundle.coordinator.probe_key(SITE)) is NO_VALUE

    bundle.probe.failures = 0
    bundle.log.clear_events()
    recovered = read_group(bundle)

    assert bundle.log.events == [
        ("probe", SITE),
        ("creator", BUILDING_KEY),
        ("creator", LAND_KEY),
        ("creator", ADDRESS_KEY),
    ]
    assert bundle.log.total("probe", SITE) == 5
    assert bundle.creators[BUILDING_KEY].calls == 4
    assert bundle.creators[LAND_KEY].calls == 3
    assert bundle.creators[ADDRESS_KEY].calls == 3
    assert recovered == invalidated

    bundle.log.clear_events()
    assert read_group(bundle) == recovered
    assert bundle.log.events == []


def test_creator_exception_propagates_and_is_not_cached_as_missing() -> None:
    region = CacheRegion()
    region.configure("dogpile.cache.memory")
    coordinator = SubdomainMissingCoordinator(region)

    def probe() -> SubdomainProbeReport:
        return SubdomainProbeReport(SITE, 1, {})

    def broken_creator(report: Any) -> MissingReason:
        raise RuntimeError("attribute source down")

    with pytest.raises(RuntimeError, match="attribute source down"):
        coordinator.get_group(
            [BUILDING_KEY],
            subdomain=SITE,
            probe=probe,
            creators={BUILDING_KEY: broken_creator},
            dependencies={BUILDING_KEY: BUILDING_DEPENDENCY},
        )

    assert region.get(BUILDING_KEY) is NO_VALUE
    assert not isinstance(region.get(BUILDING_KEY), MissingReason)

    def healthy_creator(report: Any) -> MissingReason:
        return MissingReason(
            code="RECOVERED",
            message="恢复后的业务缺失",
            dependency=BUILDING_DEPENDENCY,
        )

    result = coordinator.get_group(
        [BUILDING_KEY],
        subdomain=SITE,
        probe=probe,
        creators={BUILDING_KEY: healthy_creator},
        dependencies={BUILDING_KEY: BUILDING_DEPENDENCY},
    )
    assert isinstance(result[BUILDING_KEY], MissingReason)
    assert region.get(BUILDING_KEY).code == "RECOVERED"


def test_map_contract_keeps_distinct_reasons_from_one_probe() -> None:
    contract = MapMissingContract(
        SITE,
        {
            BUILDING_KEY: MissingBinding(
                BUILDING_DEPENDENCY,
                MissingReason(
                    "NO_SURVEY",
                    "暂无测绘",
                    status=MissingStatus.NOT_SURVEYED.value,
                ),
            ),
            LAND_KEY: MissingBinding(
                LAND_DEPENDENCY,
                MissingReason(
                    "EXCLUDED",
                    "测绘成果已排除",
                    status=MissingStatus.SURVEY_EXCLUDED.value,
                ),
            ),
            ADDRESS_KEY: MissingBinding(
                ADDRESS_DEPENDENCY,
                MissingReason("ADDRESS_FALLBACK", "地址未知"),
                value="上海市浦东新区测绘路 1 号",
                has_value=True,
            ),
        },
    )

    report = SubdomainProbeReport(SITE, 1, {})
    building = contract.resolve(BUILDING_KEY, report)
    land = contract.resolve(LAND_KEY, report)
    address = contract.resolve(ADDRESS_KEY, report)

    assert building.code == "NO_SURVEY"
    assert building.message == "暂无测绘"
    assert building.key == BUILDING_KEY
    assert building.dependency == BUILDING_DEPENDENCY
    assert land.code == "EXCLUDED"
    assert land.status == MissingStatus.SURVEY_EXCLUDED.value
    assert land.key == LAND_KEY
    assert address == "上海市浦东新区测绘路 1 号"

    updated_report = SubdomainProbeReport(
        SITE,
        2,
        {
            BUILDING_DEPENDENCY: MissingReason(
                "SURVEY_AVAILABLE",
                "测绘数据已到达",
            )
        },
    )
    updated_building = contract.resolve(BUILDING_KEY, updated_report)
    assert updated_building.code == "SURVEY_AVAILABLE"
    assert updated_building.key == BUILDING_KEY


def test_plain_get_or_create_and_region_invalidation_compose() -> None:
    region = CacheRegion()
    region.configure("dogpile.cache.memory")
    coordinator = SubdomainMissingCoordinator(region)
    calls = {"plain": 0, "probe": 0}

    def plain_creator() -> str:
        calls["plain"] += 1
        return "plain-value"

    assert region.get_or_create("ordinary-key", plain_creator) == "plain-value"
    assert region.get_or_create("ordinary-key", plain_creator) == "plain-value"
    assert calls["plain"] == 1

    coordinator.invalidate()
    assert region.get_or_create("ordinary-key", plain_creator) == "plain-value"
    assert calls["plain"] == 2

    def probe() -> SubdomainProbeReport:
        calls["probe"] += 1
        return SubdomainProbeReport(SITE, 1, {})

    def coordinated_creator(report: Any) -> MissingReason:
        return MissingReason("CONTRACT_MISS", "合同缺失")

    result = coordinator.get_group(
        ["coordinated-key"],
        subdomain="composition-site",
        probe=probe,
        creators={"coordinated-key": coordinated_creator},
        dependencies={"coordinated-key": "composition-dependency"},
    )
    assert result["coordinated-key"].code == "CONTRACT_MISS"
    assert calls["probe"] == 1

    coordinator.invalidate()
    result = coordinator.get_group(
        ["coordinated-key"],
        subdomain="composition-site",
        probe=probe,
        creators={"coordinated-key": coordinated_creator},
        dependencies={"coordinated-key": "composition-dependency"},
    )
    assert result["coordinated-key"].code == "CONTRACT_MISS"
    assert calls["probe"] == 2


def test_coordinator_contract_mode_and_contract_dependency_wake() -> None:
    region = CacheRegion()
    region.configure("dogpile.cache.memory")
    coordinator = SubdomainMissingCoordinator(region)
    contract = MapMissingContract(
        SITE,
        {
            BUILDING_KEY: MissingBinding(
                BUILDING_DEPENDENCY,
                MissingReason(
                    "NO_SURVEY",
                    "暂无测绘",
                    status=MissingStatus.NOT_SURVEYED.value,
                ),
            ),
            LAND_KEY: MissingBinding(
                LAND_DEPENDENCY,
                MissingReason(
                    "EXCLUDED",
                    "测绘结果已排除",
                    status=MissingStatus.SURVEY_EXCLUDED.value,
                ),
            ),
        },
    )
    probe_calls = 0

    def probe() -> SubdomainProbeReport:
        nonlocal probe_calls
        probe_calls += 1
        return SubdomainProbeReport(SITE, 1, {})

    keys = [BUILDING_KEY, LAND_KEY]
    values = coordinator.get_group(
        keys,
        subdomain=SITE,
        probe=probe,
        contract=contract,
    )

    assert probe_calls == 1
    assert values[BUILDING_KEY].code == "NO_SURVEY"
    assert values[LAND_KEY].code == "EXCLUDED"
    assert coordinator.dependency_graph.dependents(BUILDING_DEPENDENCY) == {
        BUILDING_KEY
    }

    assert (
        coordinator.get_group(
            keys,
            subdomain=SITE,
            probe=probe,
            contract=contract,
        )
        == values
    )
    assert probe_calls == 1

    assert coordinator.wake_dependency(
        LAND_DEPENDENCY,
        subdomain=SITE,
    ) == [LAND_KEY]
    assert region.get(LAND_KEY) is NO_VALUE
    assert region.get(BUILDING_KEY) == values[BUILDING_KEY]
