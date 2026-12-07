import json

import pytest

from dogpile.cache import CacheRegion
from dogpile.cache import exception
from dogpile.cache.api import NO_VALUE
from dogpile.testing import eq_
from dogpile.testing.fixtures import _GenericBackendTestSuite
from dogpile.testing.fixtures import _GenericSerializerTestSuite


class MemoryBackendTest(_GenericBackendTestSuite):
    backend = "dogpile.cache.memory"
    backend_argument_names = ["cache_dict"]


class MemoryBackendSerializerTest(
    _GenericSerializerTestSuite, MemoryBackendTest
):
    pass


class MemoryPickleBackendTest(MemoryBackendTest):
    backend = "dogpile.cache.memory_pickle"


class MemoryBackendKeyGroupTest:
    def _region(self, backend="dogpile.cache.memory", **region_args):
        reg = CacheRegion(**region_args)
        reg.configure(backend)
        return reg

    def _failing_region(self, reg):
        original_set = reg.backend.set
        set_calls = []

        def fail_on_second_set(key, value):
            set_calls.append(key)
            if len(set_calls) == 2:
                raise RuntimeError("second write failed")
            original_set(key, value)

        reg.backend.set = fail_on_second_set
        return original_set

    @pytest.mark.parametrize(
        "region_args",
        [
            {},
            {
                "serializer": lambda value: json.dumps(value).encode(),
                "deserializer": json.loads,
            },
        ],
    )
    def test_failed_second_write_rolls_back_intermediate_values(
        self, region_args
    ):
        reg = self._region(**region_args)
        keys = ["tile-1", "tile-2", "tile-3"]
        reg.set_multi_group(
            dict(zip(keys, ["old-1", "old-2", "old-3"])), "page"
        )

        original_set = self._failing_region(reg)
        try:
            with pytest.raises(
                exception.CacheKeyGroupWriteError,
                match="second write failed",
            ) as ctx:
                reg.set_multi_group(
                    dict(zip(keys, ["new-1", "new-2", "new-3"])),
                    "page",
                )
        finally:
            reg.backend.set = original_set

        eq_(ctx.value.written_keys, [keys[0]])
        eq_(reg.get_multi(keys), ["old-1", "old-2", "old-3"])
        eq_(
            reg.get_multi(keys, group="page"),
            ["old-1", "old-2", "old-3"],
        )

    def test_external_single_key_does_not_complete_group_page(self):
        reg = self._region()
        reg.set("tile-1", "external")
        reg.set_multi_group(
            {"tile-2": "grouped-2", "tile-3": "grouped-3"}, "page"
        )

        eq_(reg.get("tile-1"), "external")
        eq_(
            reg.get_multi(["tile-1", "tile-2", "tile-3"], group="page"),
            [NO_VALUE, NO_VALUE, NO_VALUE],
        )


class MemoryPickleBackendKeyGroupTest(MemoryBackendKeyGroupTest):
    def _region(self, backend="dogpile.cache.memory_pickle", **region_args):
        return super()._region(backend, **region_args)
