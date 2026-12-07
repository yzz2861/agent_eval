"""Coalesce related cache misses by subdomain and resolve contracts.

The :class:`SubdomainMissingCoordinator` is an optional layer on top of a
configured :class:`~dogpile.cache.region.CacheRegion`.  A group of real keys
which belong to one business subdomain shares one probe/cache entry.  The
probe may return a contract snapshot; each real key still receives its own
explicit :class:`MissingReason`.

Business missing results are ordinary cached values.  They are never
confused with :data:`~dogpile.cache.api.NO_VALUE`, which means that a cache
backend did not contain an entry.  Exceptions raised by probes or key
creators are intentionally not caught and therefore are never written as
business missing results.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from dataclasses import field
from dataclasses import replace
from enum import Enum
from threading import RLock
import time
from typing import Any
from typing import Callable
from typing import Iterable
from typing import Mapping
from typing import Protocol
from typing import Sequence
from typing import runtime_checkable

from .api import KeyType
from .api import NO_VALUE

__all__ = [
    "DependencyGraph",
    "MapMissingContract",
    "MissingBinding",
    "MissingContract",
    "MissingReason",
    "MissingStatus",
    "SubdomainMissingCoordinator",
    "SubdomainProbeReport",
]


class MissingStatus(str, Enum):
    """Stable business statuses for an explicit missing observation."""

    NOT_SURVEYED = "not_surveyed"
    SURVEY_EXCLUDED = "survey_excluded"
    NOT_COLLECTED = "not_collected"
    PENDING = "pending"
    CONTRACT_MISS = "contract_miss"


@dataclass(frozen=True)
class MissingReason:
    """An explicit, cacheable business missing reason.

    Unlike :data:`.api.NO_VALUE`, an instance of this class is a real cached
    payload and is returned by the normal ``get_or_create`` path.
    """

    code: str
    message: str
    status: str = MissingStatus.CONTRACT_MISS.value
    subdomain: str | None = None
    key: KeyType | None = None
    dependency: str | None = None
    revision: int | str | None = None
    details: Mapping[str, Any] = field(default_factory=dict)

    def with_context(self, **context: Any) -> MissingReason:
        """Return a copy with key/subdomain/dependency context attached."""
        return replace(self, **context)

    def __bool__(self) -> bool:
        return True


@dataclass(frozen=True)
class SubdomainProbeReport:
    """Result of one coalesced subdomain probe.

    ``observations`` maps dependency identifiers to contract observations.
    The observation values are interpreted by the application contract.
    """

    subdomain: str
    revision: int
    observations: Mapping[str, Any] = field(default_factory=dict)
    observed_at: float = field(default_factory=time.time)


@dataclass(frozen=True)
class MissingBinding:
    """Binding between one real cache key and one probe dependency."""

    dependency: str
    reason: MissingReason
    value: Any = None
    has_value: bool = False


@runtime_checkable
class MissingContract(Protocol):
    """Resolve one real key from a shared subdomain probe report."""

    subdomain: str

    def dependency_for(self, key: KeyType) -> str | None:
        """Return the probe dependency watched by ``key``."""
        ...

    def resolve(self, key: KeyType, report: Any) -> Any:
        """Return either a business value or a :class:`MissingReason`."""
        ...


class MapMissingContract:
    """A small mapping-based contract for grouped product attributes."""

    def __init__(
        self,
        subdomain: str,
        bindings: Mapping[KeyType, MissingBinding],
    ) -> None:
        self.subdomain = subdomain
        self.bindings = dict(bindings)

    def dependency_for(self, key: KeyType) -> str | None:
        binding = self.bindings.get(key)
        return binding.dependency if binding is not None else None

    def resolve(self, key: KeyType, report: Any) -> Any:
        binding = self.bindings[key]
        observation = self._observation(report, binding.dependency)

        if isinstance(observation, MissingReason):
            return observation.with_context(
                subdomain=self.subdomain,
                key=key,
                dependency=binding.dependency,
            )
        if observation is not None and observation is not NO_VALUE:
            return observation
        if binding.has_value:
            return binding.value
        return binding.reason.with_context(
            subdomain=self.subdomain,
            key=key,
            dependency=binding.dependency,
        )

    @staticmethod
    def _observation(report: Any, dependency: str) -> Any:
        if isinstance(report, SubdomainProbeReport):
            return report.observations.get(dependency)
        if isinstance(report, Mapping):
            return report.get(dependency)
        return None


class DependencyGraph:
    """Thread-safe mapping from data dependencies to real cache keys."""

    def __init__(self) -> None:
        self._dependents: dict[str, set[KeyType]] = defaultdict(set)
        self._dependencies: dict[KeyType, set[str]] = defaultdict(set)
        self._lock = RLock()

    def bind(
        self,
        key: KeyType,
        dependencies: str | Iterable[str] | None,
    ) -> None:
        if dependencies is None:
            new_dependencies: set[str] = set()
        elif isinstance(dependencies, str):
            new_dependencies = {dependencies}
        else:
            new_dependencies = set(dependencies)

        with self._lock:
            previous = self._dependencies.get(key, set())
            for dependency in previous - new_dependencies:
                self._dependents[dependency].discard(key)
            self._dependencies[key] = new_dependencies
            for dependency in new_dependencies:
                self._dependents[dependency].add(key)

    def dependents(self, dependency: str) -> frozenset[KeyType]:
        with self._lock:
            return frozenset(self._dependents.get(dependency, set()))

    def dependencies(self, key: KeyType) -> frozenset[str]:
        with self._lock:
            return frozenset(self._dependencies.get(key, set()))

    def remove_key(self, key: KeyType) -> None:
        with self._lock:
            for dependency in self._dependencies.pop(key, set()):
                self._dependents[dependency].discard(key)


GroupKeyCreator = Callable[[Any], Any]
ProbeCreator = Callable[[], Any]


class SubdomainMissingCoordinator:
    """Coalesce misses for keys in one subdomain before consulting a contract.

    The coordinator never replaces :meth:`CacheRegion.get_or_create` or
    :meth:`CacheRegion.invalidate`.  It stores the shared probe and each real
    key in the supplied region, so ordinary single-key reads and region-wide
    invalidation continue to compose with this layer.
    """

    def __init__(
        self,
        region: Any,
        *,
        probe_key_prefix: str = "dogpile:subdomain-missing-probe:",
    ) -> None:
        self.region = region
        self.probe_key_prefix = probe_key_prefix
        self.dependency_graph = DependencyGraph()
        self._subdomain_keys: dict[str, set[KeyType]] = defaultdict(set)
        self._lock = RLock()

    def probe_key(self, subdomain: str) -> KeyType:
        """Return the cache key used for one coalesced subdomain probe."""
        return f"{self.probe_key_prefix}{subdomain}"

    def get_probe(
        self,
        subdomain: str,
        probe: ProbeCreator,
        *,
        expiration_time: float | None = None,
    ) -> Any:
        """Return the shared probe report, creating it only on a cache miss."""
        return self.region.get_or_create(
            self.probe_key(subdomain),
            probe,
            expiration_time=expiration_time,
        )

    def get_group(
        self,
        keys: Sequence[KeyType],
        *,
        subdomain: str,
        probe: ProbeCreator,
        creators: Mapping[KeyType, GroupKeyCreator] | None = None,
        contract: MissingContract | None = None,
        dependencies: Mapping[KeyType, str | Iterable[str]] | None = None,
        expiration_time: float | None = None,
        probe_expiration_time: float | None = None,
    ) -> dict[KeyType, Any]:
        """Read a related key group using one shared subdomain probe.

        ``creators`` maps each real key to a zero-cache-argument creator that
        receives the shared probe report.  Alternatively, ``contract`` may
        provide ``resolve(key, report)``.  Each returned value is cached under
        its own real key and therefore may be a different
        :class:`MissingReason`.
        """
        unique_keys = tuple(dict.fromkeys(keys))
        if not unique_keys:
            return {}
        if creators is None and contract is None:
            raise ValueError(
                "get_group requires either creators or a MissingContract"
            )

        report = self.get_probe(
            subdomain,
            probe,
            expiration_time=probe_expiration_time,
        )

        results: dict[KeyType, Any] = {}
        for key in unique_keys:
            creator = self._key_creator(key, report, creators, contract)
            value = self.region.get_or_create(
                key,
                creator,
                expiration_time=expiration_time,
            )
            dependency = self._dependency_for(
                key,
                dependencies,
                contract,
                value,
            )
            if dependency is not None:
                self.dependency_graph.bind(key, dependency)
            with self._lock:
                self._subdomain_keys[subdomain].add(key)
            results[key] = value

        return results

    def bind_dependency(
        self,
        key: KeyType,
        dependency: str | Iterable[str],
    ) -> None:
        """Explicitly record that a real key depends on a probe item."""
        self.dependency_graph.bind(key, dependency)

    def wake_dependency(
        self,
        dependency: str,
        *,
        subdomain: str | None = None,
        refresh_probe: bool = True,
    ) -> list[KeyType]:
        """Delete only real keys watching ``dependency``.

        The shared probe entry is also deleted when ``subdomain`` is supplied,
        so the next read for a waking key observes the new contract state.
        Other real keys keep their cached business reasons and are not
        regenerated.
        """
        keys = list(self.dependency_graph.dependents(dependency))
        for key in keys:
            self.region.delete(key)
        if refresh_probe and subdomain is not None:
            self.region.delete(self.probe_key(subdomain))
        return keys

    def wake_key(self, key: KeyType) -> None:
        """Delete one real key and remove its dependency registrations."""
        self.region.delete(key)
        self.dependency_graph.remove_key(key)

    def delete_subdomain(self, subdomain: str) -> list[KeyType]:
        """Delete the probe and all real keys observed for one subdomain."""
        with self._lock:
            keys = sorted(self._subdomain_keys.get(subdomain, set()))
        for key in keys:
            self.region.delete(key)
        self.region.delete(self.probe_key(subdomain))
        return keys

    def invalidate(self, hard: bool = True) -> None:
        """Delegate a normal region invalidation to the underlying region."""
        self.region.invalidate(hard=hard)

    @staticmethod
    def _key_creator(
        key: KeyType,
        report: Any,
        creators: Mapping[KeyType, GroupKeyCreator] | None,
        contract: MissingContract | None,
    ) -> Callable[[], Any]:
        if creators is not None and key in creators:
            key_creator = creators[key]
            return lambda: key_creator(report)
        if contract is not None:
            return lambda: contract.resolve(key, report)
        raise KeyError(key)

    @staticmethod
    def _dependency_for(
        key: KeyType,
        dependencies: Mapping[KeyType, str | Iterable[str]] | None,
        contract: MissingContract | None,
        value: Any,
    ) -> str | Iterable[str] | None:
        if dependencies is not None and key in dependencies:
            return dependencies[key]
        if contract is not None:
            dependency = contract.dependency_for(key)
            if dependency is not None:
                return dependency
        if isinstance(value, MissingReason) and value.dependency is not None:
            return value.dependency
        return None
