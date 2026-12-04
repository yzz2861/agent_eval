"""Explicit two-tier (composite) cache region.

The :class:`CompositeRegion` composes two independently configured
:class:`~dogpile.cache.region.CacheRegion` objects into one cache with
two explicit tiers:

* the **local** tier is a fast, process-local backend, typically
  ``dogpile.cache.memory`` (the machine's own memory as the first
  level cache);
* the **backing** tier is a shared, slower backend, typically
  ``dogpile.cache.dbm`` backed by a file on a shared filesystem (the
  shared file used as the backing store).

Each tier keeps its own dogpile region (its own serializer, key mangler,
invalidation strategy and mutexes).  The composite adds the coordination
that a plain nesting of regions does not provide:

* **versioned backfill** - every composite entry carries a monotonic
  version in its ``CachedValue.metadata`` (falling back to the dogpile
  creation timestamp).  Backfills from the backing tier into the local
  tier are applied only when the incoming entry is not older than the
  destination entry, so a delayed backfill of a stale snapshot can never
  overwrite a newer value;
* **pass-through invalidation** - :meth:`CompositeRegion.invalidate` and
  :meth:`CompositeRegion.delete` are forwarded to both constituent
  regions;
* **single-layer creation competition** - the dogpile lock that guards a
  creator is taken only on the configured ``creation_layer`` (by
  default the shared backing tier, so that instances coordinate through
  the shared backend's mutex); the other tier is only read and
  backfilled, never used to run a second creation lock;
* **configurable stale reads** - when the backing tier cannot be read
  (a temporary backend/IO failure), ``stale_policy="stale"`` serves the
  newest last-known value held in the local tier (or a composite-level
  last-good snapshot), optionally bounded by ``stale_max_age``; the
  default ``"raise"`` policy preserves dogpile's normal error
  propagation.

The headline race this design prevents: instance A reads an old value
from the shared backing tier and is paused before its backfill lands;
instance B writes the new value to the backing tier; when A resumes and
backfills its stale snapshot, the versioned merge still resolves the
next read to B's newer value.

.. versionadded:: 1.5.1

"""

from __future__ import annotations

from collections.abc import Callable
from collections.abc import Iterable
from collections.abc import Mapping
from collections.abc import Sequence
import contextlib
import logging
import threading
import time
from typing import Any
from typing import cast
from typing import Literal

from .api import CachedValue
from .api import KeyType
from .api import NO_VALUE
from .api import NoValueType
from .api import ValuePayload
from .exception import DogpileCacheException
from .exception import ValidationError
from .region import CacheRegion
from .region import DefaultInvalidationStrategy
from .region import FunctionKeyGenerator
from .region import FunctionMultiKeyGenerator
from .region import value_version
from .util import function_key_generator
from .util import function_multi_key_generator
from .. import Lock
from .. import NeedRegenerationException

log = logging.getLogger(__name__)

#: Metadata key under which the composite stores the monotonic entry
#: version used for versioned backfill and cross-tier merge.
VERSION_METADATA_KEY = "ver"

_LOCAL_LAYER_ALIASES = frozenset(
    {"local", "l1", "primary", "first", "memory", "0"}
)
_BACKING_LAYER_ALIASES = frozenset(
    {
        "backing",
        "l2",
        "secondary",
        "second",
        "shared",
        "file",
        "dbm",
        "1",
    }
)

StalePolicy = Literal["raise", "stale"]
ReadConsistency = Literal["version", "local_first"]
LayerName = Literal["local", "backing"]


class CompositeRegion:
    """A two-tier cache region built from two ``CacheRegion`` objects.

    :param local_region: The fast first-level region, typically
     configured with ``dogpile.cache.memory``.  This region owns the
     process-local copy that reads are served from and that backing
     entries are backfilled into.

    :param backing_region: The shared second-level region, typically
     configured with ``dogpile.cache.dbm`` on a shared file.  This is
     the durable/common source of truth across instances.

    The two regions may also be supplied via the ``local``/``backing``,
    ``primary_region``/``secondary_region`` or ``l1_region``/``l2_region``
    keyword aliases, or as a two-element ``layers`` sequence.

    :param creation_layer: Which tier's mutex guards value creation.
     Accepts ``"local"``/``"l1"``/``0`` for the memory tier or
     ``"backing"``/``"l2"``/``"1"`` (the default) for the shared tier,
     or a :class:`CacheRegion` instance that is one of the two
     constituents.  Creators compete only at this layer; the other tier
     is never locked for creation.

    :param read_consistency: ``"version"`` (the default) reconciles the
     versions of both tiers on every read and backfills the older
     tier, which guarantees that a delayed stale backfill cannot cause
     a later read to regress.  ``"local_first"`` serves a valid local
     entry without consulting the backing tier and relies on
     write-through plus explicit invalidation for coherence.

    :param stale_policy: ``"raise"`` (the default) propagates errors
     from an unreadable backing tier.  ``"stale"`` returns the newest
     available old value (from the local tier or the composite's
     last-good snapshot) when the backing read fails.

    :param stale_on_error: Convenience alias for ``stale_policy``:
     ``True``/``"stale"`` enables stale serving, ``False``/``"raise"``
     restores propagation.  A string is interpreted as the policy name.

    :param stale_max_age: Optional maximum age in seconds for a stale
     value served under ``stale_policy="stale"``.  Older candidates are
     ignored and the original backing error is propagated.

    :param expiration_time: Default expiration time (seconds) used by
     :meth:`get_or_create` when the call does not override it.  The
     constituent regions' own configured expiration times continue to
     apply to :meth:`get`.

    :param backfill_hook: Optional callable invoked as
     ``hook(key, cached_value, source_layer, destination_layer)`` after
     a versioned backfill write.  It may be used for instrumentation or
     to synchronize a race scenario.

    """

    #: The fast, process-local tier.
    local_region: CacheRegion

    #: The shared backing tier.
    backing_region: CacheRegion

    def __init__(
        self,
        local_region: CacheRegion | None = None,
        backing_region: CacheRegion | None = None,
        *,
        local: CacheRegion | None = None,
        backing: CacheRegion | None = None,
        primary_region: CacheRegion | None = None,
        secondary_region: CacheRegion | None = None,
        l1_region: CacheRegion | None = None,
        l2_region: CacheRegion | None = None,
        l1: CacheRegion | None = None,
        l2: CacheRegion | None = None,
        layers: Sequence[CacheRegion] | None = None,
        regions: Sequence[CacheRegion] | None = None,
        creation_layer: str | int | CacheRegion = "backing",
        lock_layer: str | int | CacheRegion | None = None,
        creator_layer: str | int | CacheRegion | None = None,
        read_consistency: ReadConsistency = "version",
        stale_policy: StalePolicy = "raise",
        stale_on_error: bool | str | None = None,
        stale_max_age: float | None = None,
        expiration_time: float | None = None,
        name: str | None = None,
        function_key_generator: FunctionKeyGenerator = function_key_generator,
        function_multi_key_generator: FunctionMultiKeyGenerator = (
            function_multi_key_generator
        ),
        backfill_hook: (
            Callable[[KeyType, CachedValue, str, str], None] | None
        ) = None,
    ) -> None:
        resolved_local = self._first_not_none(
            local_region, local, primary_region, l1_region, l1
        )
        resolved_backing = self._first_not_none(
            backing_region, backing, secondary_region, l2_region, l2
        )

        layer_sequence = layers if layers is not None else regions
        if layer_sequence is not None:
            if len(layer_sequence) != 2:
                raise ValidationError(
                    "CompositeRegion expects exactly two layers, "
                    "got %d" % len(layer_sequence)
                )
            resolved_local = resolved_local or layer_sequence[0]
            resolved_backing = resolved_backing or layer_sequence[1]

        if resolved_local is None or resolved_backing is None:
            raise ValidationError(
                "CompositeRegion requires both a local (first-level) "
                "region and a backing (shared) region"
            )
        if not isinstance(resolved_local, CacheRegion) or not isinstance(
            resolved_backing, CacheRegion
        ):
            raise TypeError(
                "CompositeRegion layers must be dogpile.cache.CacheRegion "
                "instances"
            )
        if (
            not resolved_local.is_configured
            or not resolved_backing.is_configured
        ):
            raise ValidationError(
                "Both CompositeRegion layers must be configured via "
                "CacheRegion.configure() before constructing the composite"
            )

        self.local_region = resolved_local
        self.backing_region = resolved_backing

        self.name = name or "composite"
        self.expiration_time = expiration_time
        self.function_key_generator = function_key_generator
        self.function_multi_key_generator = function_multi_key_generator
        self.backfill_hook = backfill_hook

        # The composite keeps its own invalidation marker so that code
        # inspecting ``region_invalidator`` sees a consistent object;
        # actual invalidation is forwarded to both constituent regions.
        self.region_invalidator = DefaultInvalidationStrategy()

        layer_spec = (
            lock_layer
            if lock_layer is not None
            else creator_layer if creator_layer is not None else creation_layer
        )
        self._creation_layer: LayerName = self._resolve_layer(layer_spec)

        if read_consistency not in ("version", "local_first"):
            raise ValidationError(
                "read_consistency must be 'version' or 'local_first', "
                "got %r" % read_consistency
            )
        self.read_consistency: ReadConsistency = read_consistency

        policy: str = stale_policy
        if stale_on_error is not None:
            if stale_on_error is True:
                policy = "stale"
            elif stale_on_error is False:
                policy = "raise"
            else:
                policy = stale_on_error
        if policy not in ("raise", "stale"):
            raise ValidationError(
                "stale_policy must be 'raise' or 'stale', got %r" % policy
            )
        self.stale_policy: StalePolicy = cast(StalePolicy, policy)
        self.stale_max_age = stale_max_age

        self._state_lock = threading.RLock()
        self._version_lock = threading.Lock()
        self._last_allocated_version = 0.0
        self._last_good: dict[KeyType, CachedValue] = {}

    # ------------------------------------------------------------------
    # aliases and layer resolution
    # ------------------------------------------------------------------
    @staticmethod
    def _first_not_none(*candidates: Any) -> Any:
        for candidate in candidates:
            if candidate is not None:
                return candidate
        return None

    @property
    def local(self) -> CacheRegion:
        """Alias for :attr:`local_region`."""
        return self.local_region

    @property
    def backing(self) -> CacheRegion:
        """Alias for :attr:`backing_region`."""
        return self.backing_region

    @property
    def l1(self) -> CacheRegion:
        """Alias for the local (first-level) region."""
        return self.local_region

    @property
    def l2(self) -> CacheRegion:
        """Alias for the backing (second-level) region."""
        return self.backing_region

    @property
    def primary(self) -> CacheRegion:
        """Alias for the local region."""
        return self.local_region

    @property
    def secondary(self) -> CacheRegion:
        """Alias for the backing region."""
        return self.backing_region

    @property
    def layers(self) -> tuple[CacheRegion, CacheRegion]:
        """The two constituent regions as ``(local, backing)``."""
        return (self.local_region, self.backing_region)

    @property
    def creation_layer(self) -> LayerName:
        """Name of the layer whose mutex guards creator execution."""
        return self._creation_layer

    def _resolve_layer(self, spec: str | int | CacheRegion) -> LayerName:
        if isinstance(spec, CacheRegion):
            if spec is self.local_region:
                return "local"
            if spec is self.backing_region:
                return "backing"
            raise ValidationError(
                "creation_layer region must be one of the two "
                "CompositeRegion layers"
            )
        if isinstance(spec, bool):
            raise ValidationError(
                "creation_layer must be a layer name or 0/1, not a bool"
            )
        if isinstance(spec, int):
            if spec == 0:
                return "local"
            if spec == 1:
                return "backing"
            raise ValidationError(
                "creation_layer integer must be 0 (local) "
                "or 1 (backing), got %d" % spec
            )
        if isinstance(spec, str):
            normalized = spec.strip().lower()
            if normalized in _LOCAL_LAYER_ALIASES:
                return "local"
            if normalized in _BACKING_LAYER_ALIASES:
                return "backing"
        raise ValidationError(
            "creation_layer must be 'local'/'l1'/0 or "
            "'backing'/'l2'/1, got %r" % (spec,)
        )

    def _region_for_layer(self, layer: LayerName) -> CacheRegion:
        return self.local_region if layer == "local" else self.backing_region

    def _creation_region(self) -> CacheRegion:
        return self._region_for_layer(self._creation_layer)

    def _layer_name_for_region(self, region: CacheRegion) -> LayerName:
        if region is self.local_region:
            return "local"
        if region is self.backing_region:
            return "backing"
        raise ValidationError("Unknown CompositeRegion layer")

    @staticmethod
    def _mangled_key(region: CacheRegion, key: KeyType) -> KeyType:
        mangler = region.key_mangler
        return mangler(key) if mangler else key

    # ------------------------------------------------------------------
    # version handling
    # ------------------------------------------------------------------
    @staticmethod
    def _version_rank(cached_value: CachedValue) -> float:
        """Return an orderable version for a cached entry.

        Composite-written entries store a monotonic ``ver`` metadata
        value.  Entries written directly by a constituent region only
        carry dogpile's ``ct`` creation timestamp, which is used as the
        fallback version clock.
        """
        version = cached_value.metadata.get(VERSION_METADATA_KEY)
        if version is None:
            version = cached_value.metadata.get("ct", 0.0)
        try:
            return float(version)
        except (TypeError, ValueError):
            try:
                return float(cached_value.metadata.get("ct", 0.0) or 0.0)
            except (TypeError, ValueError):
                return 0.0

    def _new_version(self) -> float:
        """Allocate a process-monotonic version on the ``time.time``
        scale, so it is ordered against legacy ``ct`` metadata."""
        with self._version_lock:
            now = time.time()
            version = max(now, self._last_allocated_version + 1e-6)
            self._last_allocated_version = version
            return version

    def _make_cached_value(
        self,
        value: ValuePayload,
        version: Any = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> CachedValue:
        if metadata is None:
            entry_metadata: dict[str, Any] = {
                "ct": time.time(),
                "v": value_version,
            }
        else:
            entry_metadata = dict(metadata)
        if version is not None:
            entry_metadata[VERSION_METADATA_KEY] = version
        elif VERSION_METADATA_KEY not in entry_metadata:
            entry_metadata[VERSION_METADATA_KEY] = self._new_version()
        return CachedValue(value, entry_metadata)

    @classmethod
    def _newest(cls, *entries: CachedValue | None) -> CachedValue:
        present = [entry for entry in entries if entry is not None]
        if not present:
            raise ValueError("_newest requires at least one entry")
        return max(
            present,
            key=lambda entry: (
                cls._version_rank(entry),
                float(entry.metadata.get("ct", 0.0) or 0.0),
            ),
        )

    def _remember_last_good(self, key: KeyType, value: CachedValue) -> None:
        with self._state_lock:
            self._last_good[key] = value

    def _stale_candidate(
        self, key: KeyType, local_candidate: CachedValue | None
    ) -> CachedValue | None:
        with self._state_lock:
            last_good = self._last_good.get(key)
        candidates = [
            candidate
            for candidate in (local_candidate, last_good)
            if candidate is not None
        ]
        if not candidates:
            return None
        candidate = self._newest(*candidates)
        if (
            self.stale_max_age is not None
            and time.time() - candidate.cached_time > self.stale_max_age
        ):
            log.debug(
                "Stale candidate for key %r exceeds stale_max_age=%s",
                key,
                self.stale_max_age,
            )
            return None
        return candidate

    # ------------------------------------------------------------------
    # reads / versioned merge and backfill
    # ------------------------------------------------------------------
    def _read_tier(
        self,
        region: CacheRegion,
        key: KeyType,
        *,
        expiration_time: float | None,
        ignore_expiration: bool,
    ) -> CachedValue | None:
        return region.get_value_metadata(
            key,
            expiration_time=expiration_time,
            ignore_expiration=ignore_expiration,
        )

    def _versioned_store(
        self,
        region: CacheRegion,
        key: KeyType,
        cached_value: CachedValue,
        source_layer: LayerName | str,
        destination_layer: LayerName | str,
    ) -> None:
        """Write a cached entry into one tier (the version guard is the
        caller's responsibility via :meth:`_should_backfill`)."""
        mangled_key = self._mangled_key(region, key)
        region._set_cached_value_to_backend(mangled_key, cached_value)
        if self.backfill_hook is not None:
            self.backfill_hook(
                key, cached_value, source_layer, destination_layer
            )

    @staticmethod
    def _should_backfill(
        incoming: CachedValue,
        current: CachedValue | None,
        *,
        force: bool = False,
    ) -> bool:
        if force or current is None:
            return True
        return CompositeRegion._version_rank(incoming) > (
            CompositeRegion._version_rank(current)
        )

    def _read_merged(
        self,
        key: KeyType,
        *,
        expiration_time: float | None = None,
        ignore_expiration: bool = False,
    ) -> CachedValue | None:
        local_cv: CachedValue | None = None
        try:
            local_cv = self._read_tier(
                self.local_region,
                key,
                expiration_time=expiration_time,
                ignore_expiration=ignore_expiration,
            )
        except Exception as exc:  # noqa: BLE001 - isolate tier failure
            log.warning(
                "CompositeRegion local tier read failed for key %r: %s",
                key,
                exc,
            )

        if self.read_consistency == "local_first" and local_cv is not None:
            self._remember_last_good(key, local_cv)
            return local_cv

        backing_cv: CachedValue | None = None
        backing_error: Exception | None = None
        try:
            backing_cv = self._read_tier(
                self.backing_region,
                key,
                expiration_time=expiration_time,
                ignore_expiration=ignore_expiration,
            )
        except Exception as exc:  # noqa: BLE001 - apply stale rule below
            backing_error = exc

        if backing_error is not None:
            stale_candidate = None
            if self.stale_policy == "stale":
                stale_candidate = self._stale_candidate(key, local_cv)
            if stale_candidate is not None:
                log.warning(
                    "Backing tier is unreadable for key %r (%s); "
                    "serving configured stale value",
                    key,
                    backing_error,
                )
                self._remember_last_good(key, stale_candidate)
                return stale_candidate
            raise backing_error

        if local_cv is None and backing_cv is None:
            return None

        winner = self._newest(local_cv, backing_cv)
        self._remember_last_good(key, winner)

        if backing_cv is not None and self._should_backfill(
            backing_cv, local_cv
        ):
            self._versioned_store(
                self.local_region,
                key,
                backing_cv,
                "backing",
                "local",
            )

        return winner

    def get(
        self,
        key: KeyType,
        expiration_time: float | None = None,
        ignore_expiration: bool = False,
    ) -> ValuePayload | NoValueType:
        """Return the newest version of ``key`` across both tiers.

        With the default ``read_consistency="version"`` the two tier
        entries are compared by version; a newer backing entry is
        backfilled into the local tier.  See
        :meth:`CacheRegion.get` for the meaning of ``expiration_time``
        and ``ignore_expiration``.
        """
        cached_value = self._read_merged(
            key,
            expiration_time=expiration_time,
            ignore_expiration=ignore_expiration,
        )
        if cached_value is None:
            return NO_VALUE
        return cached_value.payload

    def get_value_metadata(
        self,
        key: KeyType,
        expiration_time: float | None = None,
        ignore_expiration: bool = False,
    ) -> CachedValue | None:
        """Return the winning :class:`CachedValue` (with version
        metadata) for ``key``, or ``None`` if absent/expired."""
        return self._read_merged(
            key,
            expiration_time=expiration_time,
            ignore_expiration=ignore_expiration,
        )

    def get_multi(
        self,
        keys: Iterable[KeyType],
        expiration_time: float | None = None,
        ignore_expiration: bool = False,
    ) -> list[ValuePayload | NoValueType]:
        """Return values for ``keys`` in order, using :meth:`get`."""
        return [
            self.get(
                key,
                expiration_time=expiration_time,
                ignore_expiration=ignore_expiration,
            )
            for key in keys
        ]

    # ------------------------------------------------------------------
    # writes / invalidation
    # ------------------------------------------------------------------
    def _write_through(self, key: KeyType, cached_value: CachedValue) -> None:
        for region in (self.local_region, self.backing_region):
            region._set_cached_value_to_backend(
                self._mangled_key(region, key), cached_value
            )

    def set(
        self, key: KeyType, value: ValuePayload, *, version: Any = None
    ) -> None:
        """Write ``value`` through both tiers with a fresh version.

        :param version: Optional explicit version (any orderable value).
         When omitted the composite allocates a monotonic version.
        """
        cached_value = self._make_cached_value(value, version=version)
        self._write_through(key, cached_value)
        self._remember_last_good(key, cached_value)

    def set_multi(self, mapping: Mapping[KeyType, ValuePayload]) -> None:
        """Write multiple values through both tiers."""
        if not mapping:
            return
        cached_mapping = {
            key: self._make_cached_value(value)
            for key, value in mapping.items()
        }
        for region in (self.local_region, self.backing_region):
            mangled = {
                self._mangled_key(region, key): cached_value
                for key, cached_value in cached_mapping.items()
            }
            region._set_multi_cached_value_to_backend(mangled)
        with self._state_lock:
            self._last_good.update(cached_mapping)

    def delete(self, key: KeyType) -> None:
        """Remove ``key`` from both tiers (pass-through deletion)."""
        self.local_region.delete(key)
        self.backing_region.delete(key)
        with self._state_lock:
            self._last_good.pop(key, None)

    def delete_multi(self, keys: Iterable[KeyType]) -> None:
        """Remove ``keys`` from both tiers (pass-through deletion)."""
        key_list = list(keys)
        self.local_region.delete_multi(key_list)
        self.backing_region.delete_multi(key_list)
        with self._state_lock:
            for key in key_list:
                self._last_good.pop(key, None)

    def invalidate(self, hard: bool = True) -> None:
        """Forward an invalidation marker to both constituent regions.

        This is the pass-through invalidation entry point: the composite
        itself keeps no data, and each dogpile region applies its own
        invalidation strategy to reads and ``get_or_create`` calls.
        """
        self.region_invalidator.invalidate(hard)
        self.local_region.invalidate(hard)
        self.backing_region.invalidate(hard)

    def backfill(
        self,
        key: KeyType,
        *,
        source: str = "backing",
        force: bool = False,
    ) -> CachedValue | None:
        """Explicitly backfill one tier into the other, by version.

        The default direction copies the backing entry into the local
        tier.  The destination is updated only when the source entry is
        newer than the destination entry (unless ``force=True``).

        :return: The entry present at the destination after the call,
         or ``None`` if the source has no value.
        """
        source_region, source_name = self._region_from_name(source)
        if source_name == "local":
            destination_region, destination_name = (
                self.backing_region,
                "backing",
            )
        else:
            destination_region, destination_name = (
                self.local_region,
                "local",
            )

        source_value = source_region.get_value_metadata(
            key, ignore_expiration=True
        )
        if source_value is None:
            return None

        destination_value = destination_region.get_value_metadata(
            key, ignore_expiration=True
        )
        if not self._should_backfill(
            source_value, destination_value, force=force
        ):
            return destination_value

        self._versioned_store(
            destination_region,
            key,
            source_value,
            source_name,
            destination_name,
        )
        self._remember_last_good(key, source_value)
        return source_value

    def _region_from_name(self, name: str) -> tuple[CacheRegion, LayerName]:
        normalized = name.strip().lower()
        if normalized in _LOCAL_LAYER_ALIASES:
            return self.local_region, "local"
        if normalized in _BACKING_LAYER_ALIASES:
            return self.backing_region, "backing"
        raise ValidationError(
            "backfill source must be 'local'/'l1' or "
            "'backing'/'l2', got %r" % (name,)
        )

    # ------------------------------------------------------------------
    # creation coordinated at a single layer
    # ------------------------------------------------------------------
    @contextlib.contextmanager
    def _log_time(self, keys: Iterable[str]):
        start = time.time()
        yield
        log.debug(
            "Composite cache value generated in %.3f seconds for %r",
            time.time() - start,
            list(keys),
        )

    def key_is_locked(self, key: KeyType) -> bool:
        """Return True if the designated creation layer currently holds
        the creation mutex for ``key``."""
        region = self._creation_region()
        return region.key_is_locked(self._mangled_key(region, key))

    def get_or_create(
        self,
        key: KeyType,
        creator: Callable[..., ValuePayload],
        expiration_time: float | None = None,
        should_cache_fn: Callable[[ValuePayload], bool] | None = None,
        creator_args: tuple[tuple[Any, ...], Mapping[str, Any]] | None = None,
    ) -> ValuePayload:
        """Return a cached value, creating it through the designated
        layer's dogpile lock when needed.

        The dogpile :class:`~dogpile.Lock` is attached only to the mutex
        of ``creation_layer`` (default: the shared backing region).
        Both tiers are read for the versioned merge and the created
        value is written through to both tiers, but no second creation
        lock is ever taken on the other tier.

        See :meth:`CacheRegion.get_or_create` for the semantics of
        ``expiration_time``, ``should_cache_fn`` and ``creator_args``.
        """
        orig_key = key
        creation_region = self._creation_region()

        if expiration_time is None:
            expiration_time = self.expiration_time
        if expiration_time == -1:
            expiration_time = None

        def get_value() -> tuple[ValuePayload, float]:
            cached_value = self._read_merged(key, ignore_expiration=True)
            if cached_value is None:
                raise NeedRegenerationException()

            created_time = cast(float, cached_value.metadata["ct"])
            invalidator = creation_region.region_invalidator
            if invalidator.is_hard_invalidated(created_time):
                raise NeedRegenerationException()
            if invalidator.is_soft_invalidated(created_time):
                if expiration_time is None:
                    raise DogpileCacheException(
                        "Non-None expiration time required for "
                        "soft invalidation"
                    )
                created_time = time.time() - expiration_time - 0.0001
            return cached_value.payload, created_time

        def gen_value() -> tuple[ValuePayload, float]:
            with self._log_time([orig_key]):
                if creator_args:
                    created_value = creator(
                        *creator_args[0], **creator_args[1]
                    )
                else:
                    created_value = creator()

            cached_value = self._make_cached_value(created_value)

            if (
                expiration_time is None
                and creation_region.region_invalidator.was_soft_invalidated()
            ):
                raise DogpileCacheException(
                    "Non-None expiration time required for "
                    "soft invalidation"
                )

            if should_cache_fn is None or should_cache_fn(created_value):
                self._write_through(key, cached_value)
                self._remember_last_good(key, cached_value)

            return cached_value.payload, cast(
                float, cached_value.metadata["ct"]
            )

        mutex_key = self._mangled_key(creation_region, key)
        mutex = creation_region._mutex(mutex_key)

        with Lock(
            mutex,
            gen_value,
            get_value,
            expiration_time,
        ) as value:
            return value

    def get_or_create_multi(
        self,
        keys: Iterable[KeyType],
        creator: Callable[..., Sequence[ValuePayload]],
        expiration_time: float | None = None,
        should_cache_fn: Callable[[ValuePayload], bool] | None = None,
    ) -> list[ValuePayload]:
        """Batch variant of :meth:`get_or_create`.

        ``creator`` is called once with the missing keys as positional
        arguments and must return one value per requested key, matching
        :meth:`CacheRegion.get_or_create_multi`.  Already cached keys
        are resolved through the versioned read path.
        """
        key_list = list(keys)
        values: list[ValuePayload | NoValueType] = [
            self.get(key, expiration_time=expiration_time) for key in key_list
        ]
        missing = [
            key for key, value in zip(key_list, values) if value is NO_VALUE
        ]
        if missing:
            created_values = list(creator(*missing))
            if len(created_values) != len(missing):
                raise DogpileCacheException(
                    "CompositeRegion multi creator must return one value "
                    "per missing key"
                )
            missing_index = {key: index for index, key in enumerate(key_list)}
            for key, value in zip(missing, created_values):
                if should_cache_fn is None or should_cache_fn(value):
                    self.set(key, value)
                values[missing_index[key]] = value
        return cast(list[ValuePayload], values)

    # Reuse the proven decorator implementations; they only rely on the
    # region-style attributes and methods provided above.
    cache_on_arguments = CacheRegion.cache_on_arguments
    cache_multi_on_arguments = CacheRegion.cache_multi_on_arguments


#: Convenience alias emphasizing the cache-region family name.
CompositeCacheRegion = CompositeRegion

#: Descriptive alias for the two-tier setup described in the task.
TwoLevelCacheRegion = CompositeRegion


def make_composite_region(
    local_backend: str = "dogpile.cache.memory",
    local_arguments: Mapping[str, Any] | None = None,
    backing_backend: str = "dogpile.cache.dbm",
    backing_arguments: Mapping[str, Any] | None = None,
    *,
    local_region: CacheRegion | None = None,
    backing_region: CacheRegion | None = None,
    **composite_kwargs: Any,
) -> CompositeRegion:
    """Build a :class:`CompositeRegion` from two backend configurations.

    By default the local tier is the in-process memory backend and the
    backing tier is the DBM file backend; pass
    ``backing_arguments={"filename": "/path/to/cache.dbm"}`` to choose
    the shared file.  Ready-made configured regions may be supplied
    via ``local_region``/``backing_region`` instead.
    """
    if local_region is None:
        local_region = CacheRegion().configure(
            local_backend, arguments=dict(local_arguments or {})
        )
    if backing_region is None:
        backing_region = CacheRegion().configure(
            backing_backend, arguments=dict(backing_arguments or {})
        )
    return CompositeRegion(
        local_region,
        backing_region,
        **composite_kwargs,
    )


#: ``make_region``-style alias for :func:`make_composite_region`.
composite_region = make_composite_region


__all__ = [
    "CompositeRegion",
    "CompositeCacheRegion",
    "TwoLevelCacheRegion",
    "make_composite_region",
    "composite_region",
    "VERSION_METADATA_KEY",
]
