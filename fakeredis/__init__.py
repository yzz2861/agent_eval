from . import _typing
from ._clients import (
    FakeAsyncRedis,
    FakeAsyncRedisConnection,
    FakeConnection,
    FakeRedis,
    FakeRedisConnection,
    FakeStrictRedis,
    TcpFakeServer,
)
from ._core import ACTIVE_EXPIRATION, READ_EXPIRATION, ExpirationRecord, FakeServer
from .aioredis import FakeConnection as FakeAsyncConnection

__version__ = _typing.lib_version
__author__ = "Daniel Moran"
__maintainer__ = "Daniel Moran"
__email__ = "daniel@moransoftware.ca"
__license__ = "BSD-3-Clause"
__url__ = "https://github.com/cunla/fakeredis-py"
__bugtrack_url__ = "https://github.com/cunla/fakeredis-py/issues"

__all__ = [
    "ACTIVE_EXPIRATION",
    "FakeAsyncConnection",
    "FakeAsyncRedis",
    "FakeAsyncRedisConnection",
    "FakeConnection",
    "FakeRedis",
    "FakeRedisConnection",
    "FakeServer",
    "FakeStrictRedis",
    "ExpirationRecord",
    "READ_EXPIRATION",
    "TcpFakeServer",
]

try:
    import valkey  # noqa: F401

    from ._clients._valkey import FakeAsyncValkey, FakeStrictValkey, FakeValkey  # noqa: F401

    __all__.extend(
        [
            "FakeAsyncValkey",
            "FakeStrictValkey",
            "FakeValkey",
        ]
    )
except ImportError:
    pass
