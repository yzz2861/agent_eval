"""
Proxy Backends
------------------

Provides a utility and a decorator class that allow for modifying the behavior
of different backends without altering the class itself or having to extend the
base backend.

.. versionadded:: 0.5.0  Added support for the :class:`.ProxyBackend` class.

"""

from __future__ import annotations

from collections.abc import Iterable
from collections.abc import Mapping
from collections.abc import Sequence
from dataclasses import dataclass
from dataclasses import field
from enum import Enum

from .api import BackendFormatted
from .api import BackendSetType
from .api import CacheBackend
from .api import CacheMutex
from .api import KeyType
from .api import NO_VALUE
from .api import SerializedReturnType
from .exception import PreconditionAbsent
from .exception import WriteRejected
from ..util.typing import Self


class WriteOutcome(Enum):
    """The confirmed outcome of an individual write operation."""

    CREATED = "created"
    OVERWRITTEN = "overwritten"
    REJECTED = "rejected"
    INVALIDATED = "invalidated"
    ERROR = "error"
    PRECONDITION_ABSENT = "precondition_absent"
    UNCONFIRMED = "unconfirmed"


@dataclass(frozen=True)
class WriteReceipt:
    """Confirmed feedback for one key in a write operation."""

    key: KeyType
    outcome: WriteOutcome
    precondition_existed: bool
    error: BaseException | None = None

    @property
    def confirmed(self) -> bool:
        """Return whether the intended value can be read back."""

        return self.outcome in (
            WriteOutcome.CREATED,
            WriteOutcome.OVERWRITTEN,
        )


@dataclass(frozen=True)
class WriteFeedbackBatch:
    """A per-key view of a write operation's confirmed results.

    A batch is not a transaction.  Some receipts may be confirmed while
    others were rejected or failed.
    """

    receipts: tuple[WriteReceipt, ...] = ()
    error: BaseException | None = None
    _receipts_by_key: Mapping[KeyType, WriteReceipt] = field(
        init=False, repr=False, compare=False
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "_receipts_by_key",
            {receipt.key: receipt for receipt in self.receipts},
        )

    def __iter__(self) -> Iterable[WriteReceipt]:
        return iter(self.receipts)

    def __len__(self) -> int:
        return len(self.receipts)

    def __getitem__(self, key: KeyType) -> WriteReceipt:
        return self._receipts_by_key[key]

    def get(self, key: KeyType) -> WriteReceipt | None:
        """Return the receipt for a key, if present."""

        return self._receipts_by_key.get(key)

    @property
    def confirmed(self) -> bool:
        """Return whether every attempted key was confirmed."""

        return bool(self.receipts) and all(
            receipt.confirmed for receipt in self.receipts
        )

    @property
    def partially_confirmed(self) -> bool:
        """Return whether at least one, but not all, keys confirmed."""

        confirmed = [receipt.confirmed for receipt in self.receipts]
        return any(confirmed) and not all(confirmed)

    @property
    def failed_keys(self) -> tuple[KeyType, ...]:
        """Return keys without a confirmed value."""

        return tuple(
            receipt.key
            for receipt in self.receipts
            if not receipt.confirmed
        )

    @property
    def confirmed_keys(self) -> tuple[KeyType, ...]:
        """Return keys whose intended value can be read back."""

        return tuple(
            receipt.key for receipt in self.receipts if receipt.confirmed
        )


class ProxyBackend(CacheBackend):
    """A decorator class for altering the functionality of backends.

    Basic usage::

        from dogpile.cache import make_region
        from dogpile.cache.proxy import ProxyBackend

        class MyFirstProxy(ProxyBackend):
            def get_serialized(self, key):
                # ... custom code goes here ...
                return self.proxied.get_serialized(key)

            def get(self, key):
                # ... custom code goes here ...
                return self.proxied.get(key)

            def set(self, key, value):
                # ... custom code goes here ...
                self.proxied.set(key)

        class MySecondProxy(ProxyBackend):
            def get_serialized(self, key):
                # ... custom code goes here ...
                return self.proxied.get_serialized(key)

            def get(self, key):
                # ... custom code goes here ...
                return self.proxied.get(key)


        region = make_region().configure(
            'dogpile.cache.dbm',
            expiration_time = 3600,
            arguments = {
                "filename":"/path/to/cachefile.dbm"
            },
            wrap = [ MyFirstProxy, MySecondProxy ]
        )

    Classes that extend :class:`.ProxyBackend` can be stacked
    together.  The ``.proxied`` property will always
    point to either the concrete backend instance or
    the next proxy in the chain that a method can be
    delegated towards.

    .. versionadded:: 0.5.0

    """

    def __init__(self, *arg, **kw):
        pass

    def wrap(self, backend: CacheBackend) -> Self:
        """Take a backend as an argument and setup the self.proxied property.
        Return an object that be used as a backend by a :class:`.CacheRegion`
        object.
        """
        assert isinstance(backend, CacheBackend) or isinstance(
            backend, ProxyBackend
        )
        self.proxied = backend
        return self

    #
    # Delegate any functions that are not already overridden to
    # the proxies backend
    #
    def get(self, key: KeyType) -> BackendFormatted:
        return self.proxied.get(key)

    def set(self, key: KeyType, value: BackendSetType) -> None:
        self.proxied.set(key, value)

    def delete(self, key: KeyType) -> None:
        self.proxied.delete(key)

    def get_multi(self, keys: Iterable[KeyType]) -> Sequence[BackendFormatted]:
        return self.proxied.get_multi(keys)

    def set_multi(self, mapping: Mapping[KeyType, BackendSetType]) -> None:
        self.proxied.set_multi(mapping)

    def delete_multi(self, keys: Iterable[KeyType]) -> None:
        self.proxied.delete_multi(keys)

    def get_mutex(self, key: KeyType) -> CacheMutex | None:
        return self.proxied.get_mutex(key)

    def get_serialized(self, key: KeyType) -> SerializedReturnType:
        return self.proxied.get_serialized(key)

    def get_serialized_multi(
        self, keys: Iterable[KeyType]
    ) -> Sequence[SerializedReturnType]:
        return self.proxied.get_serialized_multi(keys)

    def set_serialized(self, key: KeyType, value: bytes) -> None:
        self.proxied.set_serialized(key, value)

    def set_serialized_multi(self, mapping: Mapping[KeyType, bytes]) -> None:
        self.proxied.set_serialized_multi(mapping)


class WriteFeedbackProxy(ProxyBackend):
    """Proxy that records confirmed, per-key write feedback.

    Multi-key writes are forwarded one key at a time so partial backend
    failures remain observable.  They are therefore not represented as atomic
    transactions.
    """

    def __init__(self) -> None:
        self.last_write_feedback = WriteFeedbackBatch()

    def _read_back(
        self, key: KeyType, serialized: bool
    ) -> BackendFormatted:
        if serialized:
            return self.proxied.get_serialized(key)
        return self.proxied.get(key)

    def _write_to_backend(
        self,
        key: KeyType,
        value: BackendSetType,
        serialized: bool,
    ) -> None:
        if serialized:
            self.proxied.set_serialized(key, value)
        else:
            self.proxied.set(key, value)

    def _write_one(
        self,
        key: KeyType,
        value: BackendSetType,
        serialized: bool,
    ) -> WriteReceipt:
        try:
            precondition_existed = (
                self._read_back(key, serialized) is not NO_VALUE
            )
        except Exception as error:
            return WriteReceipt(key, WriteOutcome.ERROR, False, error)

        try:
            self._write_to_backend(key, value, serialized)
        except PreconditionAbsent as error:
            return WriteReceipt(
                key,
                WriteOutcome.PRECONDITION_ABSENT,
                precondition_existed,
                error,
            )
        except WriteRejected as error:
            return WriteReceipt(
                key,
                WriteOutcome.REJECTED,
                precondition_existed,
                error,
            )
        except Exception as error:
            return WriteReceipt(
                key,
                WriteOutcome.ERROR,
                precondition_existed,
                error,
            )

        try:
            actual = self._read_back(key, serialized)
        except Exception as error:
            return WriteReceipt(
                key,
                WriteOutcome.ERROR,
                precondition_existed,
                error,
            )
        if actual is NO_VALUE:
            outcome = WriteOutcome.INVALIDATED
        elif actual != value:
            outcome = WriteOutcome.UNCONFIRMED
        elif precondition_existed:
            outcome = WriteOutcome.OVERWRITTEN
        else:
            outcome = WriteOutcome.CREATED

        return WriteReceipt(
            key,
            outcome,
            precondition_existed,
        )

    def _record_set(
        self, mapping: Mapping[KeyType, BackendSetType], serialized: bool
    ) -> WriteFeedbackBatch:
        receipts: list[WriteReceipt] = []
        first_error: BaseException | None = None

        for key, value in mapping.items():
            receipt = self._write_one(key, value, serialized)
            receipts.append(receipt)
            if first_error is None and receipt.error is not None:
                first_error = receipt.error

        feedback = WriteFeedbackBatch(
            receipts=tuple(receipts), error=first_error
        )
        self.last_write_feedback = feedback
        return feedback

    def set_with_feedback(
        self, key: KeyType, value: BackendSetType
    ) -> WriteFeedbackBatch:
        return self._record_set({key: value}, False)

    def set(self, key: KeyType, value: BackendSetType) -> None:
        self._record_set({key: value}, False)

    def set_serialized_with_feedback(
        self, key: KeyType, value: bytes
    ) -> WriteFeedbackBatch:
        return self._record_set({key: value}, True)

    def set_serialized(self, key: KeyType, value: bytes) -> None:
        self._record_set({key: value}, True)

    def set_multi_with_feedback(
        self, mapping: Mapping[KeyType, BackendSetType]
    ) -> WriteFeedbackBatch:
        return self._record_set(mapping, False)

    def set_multi(
        self, mapping: Mapping[KeyType, BackendSetType]
    ) -> None:
        self._record_set(mapping, False)

    def set_serialized_multi_with_feedback(
        self, mapping: Mapping[KeyType, bytes]
    ) -> WriteFeedbackBatch:
        return self._record_set(mapping, True)

    def set_serialized_multi(
        self, mapping: Mapping[KeyType, bytes]
    ) -> None:
        self._record_set(mapping, True)
