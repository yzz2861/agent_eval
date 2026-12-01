from __future__ import annotations

import collections.abc as cabc
import time
import typing as t
from datetime import datetime
from datetime import timezone

from .encoding import base64_decode
from .encoding import base64_encode
from .encoding import bytes_to_int
from .encoding import int_to_bytes
from .encoding import want_bytes
from .exc import BadSignature
from .exc import BadTimeSignature
from .exc import SignatureExpired
from .serializer import _TSerialized
from .serializer import Serializer
from .signer import Signer


class TimedMetadata(t.NamedTuple):
    """Returned by :meth:`TimedSerializer.loads` when
    ``return_metadata`` is enabled. Describes which signer validated
    the value and whether re-signing with the current signer is
    recommended.
    """

    #: Index of the signer that validated the value, in the order
    #: produced by :meth:`.Serializer.iter_unsigners`. ``0`` is the
    #: primary signer configured on the serializer, higher indexes are
    #: fallback signers.
    signer_index: int

    #: The time the value was originally signed, as an aware
    #: :class:`datetime.datetime` in UTC.
    signed_at: datetime

    #: ``True`` if the value was validated by a fallback signer rather
    #: than the primary one, meaning it was signed with an outdated
    #: configuration and should be re-signed with :meth:`TimedSerializer.resign`.
    should_resign: bool


class TimestampSigner(Signer):
    """Works like the regular :class:`.Signer` but also records the time
    of the signing and can be used to expire signatures. The
    :meth:`unsign` method can raise :exc:`.SignatureExpired` if the
    unsigning failed because the signature is expired.
    """

    def get_timestamp(self) -> int:
        """Returns the current timestamp. The function must return an
        integer.
        """
        return int(time.time())

    def timestamp_to_datetime(self, ts: int) -> datetime:
        """Convert the timestamp from :meth:`get_timestamp` into an
        aware :class`datetime.datetime` in UTC.

        .. versionchanged:: 2.0
            The timestamp is returned as a timezone-aware ``datetime``
            in UTC rather than a naive ``datetime`` assumed to be UTC.
        """
        return datetime.fromtimestamp(ts, tz=timezone.utc)

    def sign(self, value: str | bytes) -> bytes:
        """Signs the given string and also attaches time information."""
        return self.sign_at(value, self.get_timestamp())

    def sign_at(self, value: str | bytes, timestamp: int) -> bytes:
        """Like :meth:`sign` but records the given ``timestamp`` instead
        of the current time. This is useful to re-sign a value while
        keeping its original age, so that it still expires at the same
        time as the original signature.
        """
        value = want_bytes(value)
        timestamp = base64_encode(int_to_bytes(timestamp))
        sep = want_bytes(self.sep)
        value = value + sep + timestamp
        return value + sep + self.get_signature(value)

    # Ignore overlapping signatures check, return_timestamp is the only
    # parameter that affects the return type.

    @t.overload
    def unsign(  # pyright: ignore
        self,
        signed_value: str | bytes,
        max_age: int | None = None,
        return_timestamp: t.Literal[False] = False,
    ) -> bytes: ...

    @t.overload
    def unsign(
        self,
        signed_value: str | bytes,
        max_age: int | None = None,
        return_timestamp: t.Literal[True] = True,
    ) -> tuple[bytes, datetime]: ...

    def unsign(
        self,
        signed_value: str | bytes,
        max_age: int | None = None,
        return_timestamp: bool = False,
    ) -> tuple[bytes, datetime] | bytes:
        """Works like the regular :meth:`.Signer.unsign` but can also
        validate the time. See the base docstring of the class for
        the general behavior. If ``return_timestamp`` is ``True`` the
        timestamp of the signature will be returned as an aware
        :class:`datetime.datetime` object in UTC.

        .. versionchanged:: 2.0
            The timestamp is returned as a timezone-aware ``datetime``
            in UTC rather than a naive ``datetime`` assumed to be UTC.
        """
        try:
            result = super().unsign(signed_value)
            sig_error = None
        except BadSignature as e:
            sig_error = e
            result = e.payload or b""

        sep = want_bytes(self.sep)

        # If there is no timestamp in the result there is something
        # seriously wrong. In case there was a signature error, we raise
        # that one directly, otherwise we have a weird situation in
        # which we shouldn't have come except someone uses a time-based
        # serializer on non-timestamp data, so catch that.
        if sep not in result:
            if sig_error:
                raise sig_error

            raise BadTimeSignature("timestamp missing", payload=result)

        value, ts_bytes = result.rsplit(sep, 1)
        ts_int: int | None = None
        ts_dt: datetime | None = None

        try:
            ts_int = bytes_to_int(base64_decode(ts_bytes))
        except Exception:
            pass

        # Signature is *not* okay. Raise a proper error now that we have
        # split the value and the timestamp.
        if sig_error is not None:
            if ts_int is not None:
                try:
                    ts_dt = self.timestamp_to_datetime(ts_int)
                except (ValueError, OSError, OverflowError) as exc:
                    # Windows raises OSError
                    # 32-bit raises OverflowError
                    raise BadTimeSignature(
                        "Malformed timestamp", payload=value
                    ) from exc

            raise BadTimeSignature(str(sig_error), payload=value, date_signed=ts_dt)

        # Signature was okay but the timestamp is actually not there or
        # malformed. Should not happen, but we handle it anyway.
        if ts_int is None:
            raise BadTimeSignature("Malformed timestamp", payload=value)

        # Check timestamp is not older than max_age
        if max_age is not None:
            age = self.get_timestamp() - ts_int

            if age > max_age:
                raise SignatureExpired(
                    f"Signature age {age} > {max_age} seconds",
                    payload=value,
                    date_signed=self.timestamp_to_datetime(ts_int),
                )

            if age < 0:
                raise SignatureExpired(
                    f"Signature age {age} < 0 seconds",
                    payload=value,
                    date_signed=self.timestamp_to_datetime(ts_int),
                )

        if return_timestamp:
            return value, self.timestamp_to_datetime(ts_int)

        return value

    def validate(self, signed_value: str | bytes, max_age: int | None = None) -> bool:
        """Only validates the given signed value. Returns ``True`` if
        the signature exists and is valid."""
        try:
            self.unsign(signed_value, max_age=max_age)
            return True
        except BadSignature:
            return False


class TimedSerializer(Serializer[_TSerialized]):
    """Uses :class:`TimestampSigner` instead of the default
    :class:`.Signer`.
    """

    default_signer: type[TimestampSigner] = TimestampSigner  # pyright: ignore

    def iter_unsigners(
        self, salt: str | bytes | None = None
    ) -> cabc.Iterator[TimestampSigner]:
        return t.cast("cabc.Iterator[TimestampSigner]", super().iter_unsigners(salt))

    # TODO: Signature is incompatible because parameters were added
    #  before salt.

    def _unsign_with_metadata(
        self, s: str | bytes, max_age: int | None, salt: str | bytes | None
    ) -> tuple[bytes, datetime, int]:
        """Validates the signature like :meth:`loads`, following the
        same primary-then-fallback signer order. Returns the unsigned
        payload, the signing timestamp, and the index of the signer
        that validated the value.
        """
        s = want_bytes(s)
        last_exception = None

        for signer_index, signer in enumerate(self.iter_unsigners(salt)):
            try:
                base64d, timestamp = signer.unsign(
                    s, max_age=max_age, return_timestamp=True
                )
                return base64d, timestamp, signer_index
            except SignatureExpired:
                # The signature was unsigned successfully but was
                # expired. Do not try the next signer.
                raise
            except BadSignature as err:
                last_exception = err

        raise t.cast(BadSignature, last_exception)

    def loads(  # type: ignore[override]
        self,
        s: str | bytes,
        max_age: int | None = None,
        return_timestamp: bool = False,
        salt: str | bytes | None = None,
        return_metadata: bool = False,
    ) -> t.Any:
        """Reverse of :meth:`dumps`, raises :exc:`.BadSignature` if the
        signature validation fails. If a ``max_age`` is provided it will
        ensure the signature is not older than that time in seconds. In
        case the signature is outdated, :exc:`.SignatureExpired` is
        raised. All arguments are forwarded to the signer's
        :meth:`~TimestampSigner.unsign` method.

        If ``return_metadata`` is enabled, a :class:`TimedMetadata`
        is returned along with the payload, identifying which signer
        validated the value, when it was signed, and whether re-signing
        is recommended. If ``return_timestamp`` is also enabled, the
        timestamp is returned between the payload and the metadata.

        .. versionadded:: 2.3
            The ``return_metadata`` parameter.
        """
        base64d, timestamp, signer_index = self._unsign_with_metadata(
            s, max_age, salt
        )
        payload = self.load_payload(base64d)

        if return_metadata:
            metadata = TimedMetadata(
                signer_index=signer_index,
                signed_at=timestamp,
                should_resign=signer_index > 0,
            )

            if return_timestamp:
                return payload, timestamp, metadata

            return payload, metadata

        if return_timestamp:
            return payload, timestamp

        return payload

    def resign(
        self,
        s: str | bytes,
        max_age: int | None = None,
        salt: str | bytes | None = None,
    ) -> _TSerialized:
        """Validates a signed value like :meth:`loads`, then signs the
        same payload again with the current (primary) signer. The
        original signing time is preserved, so the re-signed value
        expires at exactly the same time as the original for a given
        ``max_age``.

        This must be called explicitly to renew a value, for example
        when :meth:`loads` reports :attr:`TimedMetadata.should_resign`.

        .. versionadded:: 2.3
        """
        base64d, timestamp, _ = self._unsign_with_metadata(s, max_age, salt)
        signer = self.make_signer(salt)
        rv = t.cast(TimestampSigner, signer).sign_at(
            base64d, int(timestamp.timestamp())
        )

        if self.is_text_serializer:
            return rv.decode("utf-8")  # type: ignore[return-value]

        return rv  # type: ignore[return-value]

    def loads_unsafe(  # type: ignore[override]
        self,
        s: str | bytes,
        max_age: int | None = None,
        salt: str | bytes | None = None,
    ) -> tuple[bool, t.Any]:
        return self._loads_unsafe_impl(s, salt, load_kwargs={"max_age": max_age})
