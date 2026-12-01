"""Optional payload version registration and forward-upgrade protocol.

The :class:`~itsdangerous.url_safe.URLSafeSerializer` wire format signs a
URL-safe, optionally compressed JSON payload. Historically that payload was a
single raw JSON object with no schema marker. Services that evolve the payload
shape can opt into this module to:

* register named schema versions and the upgrade steps between them,
* read versionless legacy tickets and upgrade them forward to the current
  schema,
* reject signed, decoded tickets whose version is not registered at the
  version-conversion stage, and
* tell apart the four loading stages: signature verification, decompression,
  decoding (base64/serializer) and business version conversion.

The ordinary :meth:`itsdangerous.serializer.Serializer.loads` entry point is
unchanged and keeps using the caller's configured serializer; everything here
is opt-in through :class:`VersionedURLSafeSerializer`.
"""

from __future__ import annotations

import collections.abc as cabc
import enum
import typing as t
import zlib
from dataclasses import dataclass

from ._json import _CompactJSON
from .encoding import base64_decode
from .encoding import base64_encode
from .encoding import want_bytes
from .exc import BadData
from .exc import BadPayload
from .exc import BadSignature
from .serializer import _PDataSerializer
from .serializer import Serializer
from .signer import Signer

__all__ = [
    "LoadedToken",
    "PayloadUpgradeError",
    "PayloadVersionRegistry",
    "TokenDecodingError",
    "TokenDecompressionError",
    "TokenSignatureError",
    "TokenStage",
    "UnknownPayloadVersionError",
    "UnknownVersionError",
    "VersionedSerializer",
    "VersionedTokenError",
    "VersionedURLSafeSerializer",
    "VersionRegistry",
]

#: A schema version marker. Integer versions are conventional, but any
#: hashable JSON value (for example ``"v1"``) works.
VersionMarker = t.Any

#: A function that transforms a payload dictionary at one version into the
#: payload dictionary at the next registered version. The registry stamps the
#: target version field after the function returns.
UpgradeFunction = t.Callable[[dict[str, t.Any]], dict[str, t.Any]]

_UNSET = object()


class TokenStage(str, enum.Enum):
    """The pipeline stage at which a token failed.

    The enum members compare equal to their string values, so
    ``exc.stage == "version"`` works as well as ``exc.stage is TokenStage.VERSION``.
    """

    #: The HMAC signature did not verify (or no signer accepted the token).
    SIGNATURE = "signature"

    #: The payload carried the compression marker but ``zlib`` could not
    #: decompress it.
    DECOMPRESSION = "decompression"

    #: The URL-safe base64 envelope could not be decoded, or the configured
    #: serializer could not unserialize the payload bytes.
    DECODING = "decoding"

    #: The signed and decoded payload references a schema version that is
    #: unknown or has no registered upgrade path.
    VERSION = "version"


class VersionedTokenError(BadData):
    """Base class for errors raised by the versioned token protocol."""

    #: The pipeline stage this error belongs to. Concrete subclasses set this.
    stage: t.ClassVar[TokenStage]

    def __init__(
        self, message: str, *, original_error: Exception | None = None
    ) -> None:
        super().__init__(message)
        #: The underlying exception raised by a lower-level stage, if any.
        self.original_error = original_error


class TokenSignatureError(BadSignature):
    """Raised when signature verification fails at the :attr:`TokenStage.SIGNATURE`
    stage. This is a :class:`~itsdangerous.exc.BadSignature` subclass.
    """

    stage: t.ClassVar[TokenStage] = TokenStage.SIGNATURE

    def __init__(
        self,
        message: str,
        *,
        payload: t.Any | None = None,
        original_error: Exception | None = None,
    ) -> None:
        super().__init__(message, payload=payload)
        self.original_error = original_error


class TokenDecompressionError(BadPayload):
    """Raised when zlib decompression fails at the
    :attr:`TokenStage.DECOMPRESSION` stage. This is a
    :class:`~itsdangerous.exc.BadPayload` subclass.
    """

    stage: t.ClassVar[TokenStage] = TokenStage.DECOMPRESSION


class TokenDecodingError(BadPayload):
    """Raised when base64 decoding or serializer unserialization fails at the
    :attr:`TokenStage.DECODING` stage. This is a
    :class:`~itsdangerous.exc.BadPayload` subclass.
    """

    stage: t.ClassVar[TokenStage] = TokenStage.DECODING


class UnknownPayloadVersionError(VersionedTokenError):
    """Raised at the :attr:`TokenStage.VERSION` stage when a signed, decoded
    payload carries a schema version that is not registered, or when no
    upgrade chain leads from that version to the current version.
    """

    stage: t.ClassVar[TokenStage] = TokenStage.VERSION

    def __init__(
        self,
        version: VersionMarker,
        *,
        known_versions: cabc.Iterable[VersionMarker],
        message: str | None = None,
        original_error: Exception | None = None,
    ) -> None:
        #: The version marker found in the payload (``None`` for a missing
        #: version field when legacy support is disabled).
        self.version = version
        #: All version markers known to the registry at the time of failure.
        self.known_versions: tuple[VersionMarker, ...] = tuple(known_versions)

        if message is None:
            message = (
                f"Unknown payload schema version {version!r}; registered "
                f"versions are {list(self.known_versions)!r}."
            )

        super().__init__(message, original_error=original_error)


#: Short alias for :class:`UnknownPayloadVersionError`.
UnknownVersionError = UnknownPayloadVersionError


class PayloadUpgradeError(VersionedTokenError):
    """Raised at the :attr:`TokenStage.VERSION` stage when a registered upgrade
    step raises or returns an invalid result.
    """

    stage: t.ClassVar[TokenStage] = TokenStage.VERSION

    def __init__(
        self,
        message: str,
        *,
        from_version: VersionMarker,
        to_version: VersionMarker,
        original_error: Exception | None = None,
    ) -> None:
        super().__init__(message, original_error=original_error)
        #: The version the failing step started from.
        self.from_version = from_version
        #: The version the failing step was supposed to produce.
        self.to_version = to_version


@dataclass(frozen=True)
class UpgradeResult:
    """The outcome of running a :class:`PayloadVersionRegistry` migration."""

    #: The migrated payload at :attr:`target_version`.
    payload: dict[str, t.Any]
    #: The version marker read from the ticket (or the legacy sentinel).
    source_version: VersionMarker
    #: The registry's current version after migration.
    target_version: VersionMarker
    #: The ``(from_version, to_version)`` steps that were applied, in order.
    upgrades: tuple[tuple[VersionMarker, VersionMarker], ...]
    #: ``"legacy"`` for a versionless historical ticket, ``"versioned"``
    #: when the payload carried the version field.
    origin: str


@dataclass(frozen=True)
class LoadedToken:
    """A successfully loaded and upgraded token with stage metadata."""

    #: The upgraded business payload at the current schema version.
    payload: dict[str, t.Any]
    #: The version marker read from the ticket (or the legacy sentinel).
    source_version: VersionMarker
    #: The current registry version the payload was upgraded to.
    target_version: VersionMarker
    #: The ``(from_version, to_version)`` steps that were applied, in order.
    upgrades: tuple[tuple[VersionMarker, VersionMarker], ...]
    #: Whether the wire payload used the zlib compression marker.
    compressed: bool
    #: ``"legacy"`` for a versionless historical ticket, ``"versioned"``
    #: when the payload carried the version field.
    origin: str


class _UpgradeStep(t.NamedTuple):
    from_version: VersionMarker
    to_version: VersionMarker
    upgrade: UpgradeFunction


class PayloadVersionRegistry:
    """Registry of payload schema versions and the forward upgrade chain.

    A registry is configured by the application that issues tokens. The
    historical versionless JSON format is represented by the synthetic
    ``legacy_version`` (default ``0``); register an upgrade from that version
    to the first schema version to teach the loader how to migrate old
    tickets.

    .. code-block:: python

        registry = PayloadVersionRegistry(current_version=1)

        @registry.register_upgrade(0, 1)
        def legacy_to_v1(payload):
            return {
                "user_id": payload["uid"],
                "display_name": payload.get("full_name", payload.get("name")),
            }

    :param version_field: Name of the JSON object field holding the schema
        version. Defaults to ``"version"``.
    :param legacy_version: Synthetic version assigned to payloads that do not
        contain ``version_field``. Defaults to ``0``. Set to ``None`` to
        reject versionless payloads as unknown versions.
    :param current_version: The schema version issued by
        :meth:`VersionedURLSafeSerializer.dumps` and the end of the upgrade
        chain. Defaults to the target of the last registered upgrade.
    """

    def __init__(
        self,
        *,
        version_field: str = "version",
        legacy_version: VersionMarker | None = 0,
        current_version: VersionMarker | None = None,
    ) -> None:
        self.version_field: str = version_field
        self.legacy_version: VersionMarker | None = legacy_version
        self._steps: list[_UpgradeStep] = []
        self._by_from: dict[VersionMarker, _UpgradeStep] = {}
        self._versions: list[VersionMarker] = []
        self._current_version: VersionMarker | None = current_version

        if legacy_version is not None:
            self._add_version(legacy_version)

        if current_version is not None:
            self._add_version(current_version)

    def _add_version(self, version: VersionMarker) -> None:
        if version not in self._versions:
            self._versions.append(version)

    @property
    def versions(self) -> tuple[VersionMarker, ...]:
        """All version markers known to this registry, in registration order."""
        return tuple(self._versions)

    @property
    def current_version(self) -> VersionMarker:
        """The version new tokens are stamped with and upgrades target."""
        if self._current_version is None:
            if self._versions:
                return self._versions[-1]
            raise BadData("PayloadVersionRegistry has no current version.")
        return self._current_version

    def register_version(self, version: VersionMarker) -> None:
        """Mark ``version`` as a known schema without registering an upgrade."""
        self._add_version(version)

        if self._current_version is None:
            self._current_version = version

    def add_upgrade(
        self,
        from_version: VersionMarker,
        to_version: VersionMarker,
        upgrade: UpgradeFunction,
    ) -> UpgradeFunction:
        """Register ``upgrade`` as the migration from ``from_version`` to
        ``to_version``. Returns the function so it can also be used directly.
        """
        if from_version in self._by_from:
            raise ValueError(
                f"An upgrade from version {from_version!r} is already registered."
            )

        step = _UpgradeStep(from_version, to_version, upgrade)
        self._steps.append(step)
        self._by_from[from_version] = step
        self._add_version(from_version)
        self._add_version(to_version)

        if self._current_version is None:
            self._current_version = to_version

        return upgrade

    def register_upgrade(
        self, from_version: VersionMarker, to_version: VersionMarker
    ) -> t.Callable[[UpgradeFunction], UpgradeFunction]:
        """Decorator factory for :meth:`add_upgrade`.

        .. code-block:: python

            @registry.register_upgrade(0, 1)
            def upgrade(payload): ...
        """

        def decorator(upgrade: UpgradeFunction) -> UpgradeFunction:
            return self.add_upgrade(from_version, to_version, upgrade)

        return decorator

    def migrate(self, payload: t.Any) -> UpgradeResult:
        """Validate and upgrade a decoded payload dictionary to the current
        version. Raises :class:`UnknownPayloadVersionError` or
        :class:`PayloadUpgradeError` at the version-conversion stage.
        """
        if not isinstance(payload, dict):
            raise TokenDecodingError(
                "Versioned token payload must be a JSON object, got "
                f"{type(payload).__name__}."
            )

        current: dict[str, t.Any] = dict(payload)

        if self.version_field in current:
            source_version: VersionMarker = current[self.version_field]
            origin = "versioned"
        elif self.legacy_version is not None:
            source_version = self.legacy_version
            origin = "legacy"
        else:
            raise UnknownPayloadVersionError(
                None,
                known_versions=self.versions,
                message=(
                    f"Payload has no {self.version_field!r} field and no "
                    "legacy version is registered."
                ),
            )

        if source_version not in self._versions:
            raise UnknownPayloadVersionError(
                source_version, known_versions=self.versions
            )

        target = self.current_version
        upgrades: list[tuple[VersionMarker, VersionMarker]] = []
        version = source_version
        seen: set[VersionMarker] = set()

        while version != target:
            if version in seen:
                raise PayloadUpgradeError(
                    f"Upgrade chain from {source_version!r} contains a cycle "
                    f"at {version!r}.",
                    from_version=source_version,
                    to_version=version,
                )

            seen.add(version)
            step = self._by_from.get(version)

            if step is None:
                raise UnknownPayloadVersionError(
                    version,
                    known_versions=self.versions,
                    message=(
                        f"No registered upgrade path from version {version!r} "
                        f"to current version {target!r}."
                    ),
                )

            try:
                migrated = step.upgrade(current)
            except Exception as exc:
                raise PayloadUpgradeError(
                    f"Upgrade from {step.from_version!r} to "
                    f"{step.to_version!r} failed: {exc}",
                    from_version=step.from_version,
                    to_version=step.to_version,
                    original_error=exc,
                ) from exc

            if not isinstance(migrated, dict):
                raise PayloadUpgradeError(
                    f"Upgrade {step.from_version!r} -> {step.to_version!r} "
                    f"must return a dict, got {type(migrated).__name__}.",
                    from_version=step.from_version,
                    to_version=step.to_version,
                )

            migrated[self.version_field] = step.to_version
            current = migrated
            upgrades.append((step.from_version, step.to_version))
            version = step.to_version

        return UpgradeResult(
            payload=current,
            source_version=source_version,
            target_version=target,
            upgrades=tuple(upgrades),
            origin=origin,
        )


class VersionedURLSafeSerializer(Serializer[t.Any]):
    """URL-safe signed token codec with the optional version registry protocol.

    The wire format is identical to :class:`~itsdangerous.url_safe.URLSafeSerializer`
    (URL-safe base64, optional zlib compression marked by a leading ``.``,
    then the standard ``.signature`` suffix), so tickets issued by the existing
    service keep verifying. Loading runs the four explicit stages and returns
    the payload migrated to the registry's current schema version.

    Use :meth:`dumps` to issue current-version tickets and :meth:`dumps_legacy`
    to keep issuing the versionless historical format during a dual-issue
    rollout. The ordinary
    :class:`~itsdangerous.url_safe.URLSafeSerializer` ``loads`` entry is not
    affected and continues to use the caller's own serializer.

    :param secret_key: Secret key (or list of keys, oldest to newest) used
        for signing and verification, as with :class:`Serializer`.
    :param registry: The :class:`PayloadVersionRegistry` describing the known
        schema versions and upgrade chain.
    :param salt: Signer salt; must match the salt used by the issuing service.
    :param serializer: Optional object with ``dumps``/``loads`` used for the
        JSON payload. Defaults to :class:`~itsdangerous._json._CompactJSON`.
        Pass the same serializer the legacy service used (including a bytes
        serializer) to read its tickets.
    :param compress: Whether to zlib-compress payloads when they shrink, using
        the same heuristic as ``URLSafeSerializer``. Defaults to ``True``.
    """

    default_serializer: _PDataSerializer[t.Any] = _CompactJSON

    def __init__(
        self,
        secret_key: str | bytes | cabc.Iterable[str] | cabc.Iterable[bytes],
        registry: PayloadVersionRegistry,
        salt: str | bytes | None = b"itsdangerous",
        *,
        serializer: _PDataSerializer[t.Any] | None = None,
        serializer_kwargs: dict[str, t.Any] | None = None,
        signer: type[Signer] | None = None,
        signer_kwargs: dict[str, t.Any] | None = None,
        fallback_signers: list[
            dict[str, t.Any] | tuple[type[Signer], dict[str, t.Any]] | type[Signer]
        ]
        | None = None,
        compress: bool = True,
    ) -> None:
        super().__init__(
            secret_key,
            salt=salt,
            serializer=serializer,
            serializer_kwargs=serializer_kwargs,
            signer=signer,
            signer_kwargs=signer_kwargs,
            fallback_signers=fallback_signers,
        )

        self.registry: PayloadVersionRegistry = registry
        self.compress: bool = compress

    def _encode_payload(self, obj: t.Any) -> bytes:
        """Serialize, optionally compress and URL-safe base64-encode an object."""
        data = want_bytes(self.serializer.dumps(obj, **self.serializer_kwargs))

        if self.compress:
            compressed = zlib.compress(data)

            if len(compressed) < (len(data) - 1):
                data = compressed
                return b"." + base64_encode(data)

        return base64_encode(data)

    def _sign_wire(self, payload: bytes, salt: str | bytes | None) -> bytes:
        return self.make_signer(salt).sign(payload)

    def dumps(
        self,
        obj: t.Any,
        salt: str | bytes | None = None,
        *,
        version: t.Any = _UNSET,
    ) -> str | bytes:
        """Sign and encode ``obj`` as a current-version token.

        The registry's current version is stamped into the payload's version
        field. Pass ``version`` to stamp a specific registered version.
        """
        if not isinstance(obj, dict):
            raise TypeError(
                "Versioned token payload must be a dictionary representing the "
                "schema object."
            )

        target_version = self.registry.current_version if version is _UNSET else version
        envelope = dict(obj)
        envelope[self.registry.version_field] = target_version
        wire = self._encode_payload(envelope)
        signed = self._sign_wire(wire, salt)

        if self.is_text_serializer:
            return signed.decode("utf-8")

        return signed

    def dumps_legacy(self, obj: t.Any, salt: str | bytes | None = None) -> str | bytes:
        """Sign and encode ``obj`` as a versionless historical-format token.

        No schema version field is added, so the result is indistinguishable
        on the wire from tokens issued by the old ``URLSafeSerializer``.
        """
        wire = self._encode_payload(obj)
        signed = self._sign_wire(wire, salt)

        if self.is_text_serializer:
            return signed.decode("utf-8")

        return signed

    def _verify_signature(self, token: str | bytes, salt: str | bytes | None) -> bytes:
        """Stage 1: verify the signature and return the signed wire payload."""
        signed_token = want_bytes(token)
        last_error: BadSignature | None = None

        for unsigner in self.iter_unsigners(salt):
            try:
                return unsigner.unsign(signed_token)
            except BadSignature as exc:
                last_error = exc

        assert last_error is not None
        raise TokenSignatureError(
            f"Signature verification failed: {last_error.message}",
            payload=last_error.payload,
            original_error=last_error,
        ) from last_error

    def load_token(
        self, token: str | bytes, salt: str | bytes | None = None
    ) -> LoadedToken:
        """Verify, decode and upgrade a token, returning stage metadata.

        Raises the stage-specific errors:
        :class:`TokenSignatureError`, :class:`TokenDecodingError`,
        :class:`TokenDecompressionError` or
        :class:`UnknownPayloadVersionError` / :class:`PayloadUpgradeError`.
        """
        # Stage 1: signature verification.
        payload = self._verify_signature(token, salt)

        # Stage 2/3: envelope decoding and decompression. The leading ``.`` is
        # the compression marker used by URLSafeSerializer.
        compressed = payload.startswith(b".")

        if compressed:
            encoded = payload[1:]
        else:
            encoded = payload

        try:
            raw = base64_decode(encoded)
        except BadData as exc:
            raise TokenDecodingError(
                "Could not base64 decode the token payload because an "
                "exception occurred.",
                original_error=exc,
            ) from exc

        if compressed:
            try:
                raw = zlib.decompress(raw)
            except zlib.error as exc:
                raise TokenDecompressionError(
                    "Could not zlib decompress the token payload before "
                    "decoding the payload.",
                    original_error=exc,
                ) from exc

        # Stage 4: serializer decoding (JSON by default, or the caller's
        # configured serializer, text or bytes).
        try:
            if self.is_text_serializer:
                decoded = self.serializer.loads(raw.decode("utf-8"))
            else:
                decoded = self.serializer.loads(raw)
        except Exception as exc:
            raise TokenDecodingError(
                "Could not decode the token payload with the configured "
                "serializer because an exception occurred.",
                original_error=exc,
            ) from exc

        # Stage 5: business version conversion / forward upgrade.
        result = self.registry.migrate(decoded)

        return LoadedToken(
            payload=result.payload,
            source_version=result.source_version,
            target_version=result.target_version,
            upgrades=result.upgrades,
            compressed=compressed,
            origin=result.origin,
        )

    def loads(
        self, token: str | bytes, salt: str | bytes | None = None
    ) -> dict[str, t.Any]:
        """Reverse of :meth:`dumps`. Returns the upgraded current-schema payload.

        Accepts both text and binary tokens. See :meth:`load_token` for the
        full staged result and metadata.
        """
        return self.load_token(token, salt).payload


#: Concise alias for PayloadVersionRegistry.
VersionRegistry = PayloadVersionRegistry

#: Concise alias for VersionedURLSafeSerializer.
VersionedSerializer = VersionedURLSafeSerializer
