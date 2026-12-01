"""Acceptance tests for the optional payload version registry protocol.

The three golden tickets below are literal fixtures. Each one was signed with
the fixed test key TEST_SECRET_KEY through the stock URLSafeSerializer from
itsdangerous.url_safe, i.e. the exact wire format the apply service used
before the schema-version migration (HMAC-SHA1 with the django-concat key
derivation and TEST_SALT). The signature layer is never mocked.

The tests assert that the versionless legacy ticket upgrades forward to the
current schema, that the current ticket loads unchanged, and that a signed
ticket carrying an unknown version fails at the explicit version-conversion
stage rather than at signature, decompression or decoding.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from itsdangerous.encoding import base64_encode
from itsdangerous.exc import BadPayload
from itsdangerous.exc import BadSignature
from itsdangerous.signer import Signer
from itsdangerous.url_safe import URLSafeSerializer
from itsdangerous.versioned import LoadedToken
from itsdangerous.versioned import PayloadUpgradeError
from itsdangerous.versioned import PayloadVersionRegistry
from itsdangerous.versioned import TokenDecodingError
from itsdangerous.versioned import TokenDecompressionError
from itsdangerous.versioned import TokenSignatureError
from itsdangerous.versioned import TokenStage
from itsdangerous.versioned import UnknownPayloadVersionError
from itsdangerous.versioned import VersionedURLSafeSerializer

TEST_SECRET_KEY = "test-key-versioned-payload-0123456789abcdef"
TEST_SALT = "apply-service-url-token"

#: Old apply-service payload: versionless raw JSON carrying historical
#: redundant field pairs (uid/user_id and name/full_name duplicates).
LEGACY_PAYLOAD: dict[str, Any] = {
    "uid": 42,
    "user_id": 42,
    "name": "Grace",
    "full_name": "Grace Hopper",
    "role": "engineer",
    "is_admin": False,
    "email": "grace@example.com",
    "issued_at": 1760000000,
}

#: New apply-service schema v1: explicit schema version, redundant fields
#: removed and canonical names only.
CURRENT_PAYLOAD: dict[str, Any] = {
    "version": 1,
    "user_id": 42,
    "display_name": "Grace Hopper",
    "roles": ["engineer"],
    "admin": False,
}

#: A validly signed, well-formed ticket whose schema version is not registered
#: by this service (a future or otherwise unknown schema).
UNKNOWN_VERSION_PAYLOAD: dict[str, Any] = {
    "version": 99,
    "user_id": 42,
    "note": "future-schema",
}

#: Golden ticket 1: the versionless legacy format (zlib-compressed on the wire).
LEGACY_TICKET = (
    ".eJxNi8EKwjAQRH9F9hxERRRy8qZ_EZZmWhZ2k5AYKIj_blsRnNu8efOiLpH8-"
    "eSoN9TwK4kN5OleeQA5Grtq-Ge7Ry4FdZlq1pUiTZKwEWmBo0kiP7I2OIKx6OJM6_OGma0"
    "o9kO2TW4dMfCT_PF6OXzz_gBTUTBs.QKSPSH-KGXViQuOKhZtpZSW5zZ0"
)

#: Golden ticket 2: the new versioned schema v1 format.
CURRENT_TICKET = (
    "eyJ2ZXJzaW9uIjoxLCJ1c2VyX2lkIjo0MiwiZGlzcGxheV9uYW1lIjoiR3JhY2UgSG9wcG"
    "VyIiwicm9sZXMiOlsiZW5naW5lZXIiXSwiYWRtaW4iOmZhbHNlfQ.RwVMGFn4PkoFWlnxn"
    "L3_G5KNLZQ"
)

#: Golden ticket 3: signed by the test key but declaring unknown version 99.
UNKNOWN_VERSION_TICKET = (
    "eyJ2ZXJzaW9uIjo5OSwidXNlcl9pZCI6NDIsIm5vdGUiOiJmdXR1cmUtc2NoZW1hIn0.y1"
    "-oZa0V1Myc3BEUc9QLlctvR6A"
)

#: The canonical business object the legacy ticket must upgrade into.
EXPECTED_V1_PAYLOAD: dict[str, Any] = {
    "version": 1,
    "user_id": 42,
    "display_name": "Grace Hopper",
    "roles": ["engineer"],
    "admin": False,
}


def legacy_v0_to_v1(payload: dict[str, Any]) -> dict[str, Any]:
    """Apply service migration: drop redundant aliases and normalize v1."""
    user_id = payload.get("user_id", payload.get("uid"))
    display_name = payload.get("full_name") or payload.get("name")
    role = payload.get("role", "user")
    is_admin = payload.get("is_admin", role == "admin")

    return {
        "user_id": user_id,
        "display_name": display_name,
        "roles": [role] if role else [],
        "admin": bool(is_admin),
    }


def make_registry() -> PayloadVersionRegistry:
    registry = PayloadVersionRegistry(current_version=1)
    registry.add_upgrade(0, 1, legacy_v0_to_v1)
    return registry


def make_serializer(**kwargs: Any) -> VersionedURLSafeSerializer:
    options: dict[str, Any] = {"salt": TEST_SALT}
    options.update(kwargs)
    return VersionedURLSafeSerializer(TEST_SECRET_KEY, make_registry(), **options)


def stock_serializer() -> URLSafeSerializer:
    """The untouched ordinary entry point with the apply-service test key."""
    return URLSafeSerializer(TEST_SECRET_KEY, salt=TEST_SALT)


class BytesJSONSerializer:
    """A caller serializer that exchanges binary (bytes) payloads."""

    @staticmethod
    def dumps(obj: Any) -> bytes:
        return json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode(
            "utf-8"
        )

    @staticmethod
    def loads(payload: bytes) -> Any:
        return json.loads(payload)


@pytest.mark.parametrize(
    ("ticket", "raw_payload"),
    (
        (LEGACY_TICKET, LEGACY_PAYLOAD),
        (CURRENT_TICKET, CURRENT_PAYLOAD),
        (UNKNOWN_VERSION_TICKET, UNKNOWN_VERSION_PAYLOAD),
    ),
)
def test_golden_tickets_are_signed_by_the_test_key(ticket: str, raw_payload: Any):
    # The stock entry verifies the real HMAC signature and decodes the wire
    # payload without any version protocol involvement.
    assert stock_serializer().loads(ticket) == raw_payload


def test_golden_tickets_reject_a_different_test_key():
    other = URLSafeSerializer("a-different-test-key", salt=TEST_SALT)

    with pytest.raises(BadSignature):
        other.loads(LEGACY_TICKET)


def test_legacy_ticket_upgrades_forward_to_current_schema():
    serializer = make_serializer()

    loaded = serializer.load_token(LEGACY_TICKET)

    assert isinstance(loaded, LoadedToken)
    assert loaded.payload == EXPECTED_V1_PAYLOAD
    assert loaded.source_version == 0
    assert loaded.target_version == 1
    assert loaded.upgrades == ((0, 1),)
    assert loaded.origin == "legacy"
    assert loaded.compressed is True

    # The redundant historical fields are gone from the upgraded schema.
    assert "uid" not in loaded.payload
    assert "name" not in loaded.payload
    assert "full_name" not in loaded.payload
    assert "email" not in loaded.payload
    assert "issued_at" not in loaded.payload

    # The plain loads entry returns the same upgraded business payload.
    assert serializer.loads(LEGACY_TICKET) == EXPECTED_V1_PAYLOAD


def test_current_ticket_loads_without_an_upgrade():
    loaded = make_serializer().load_token(CURRENT_TICKET)

    assert loaded.payload == CURRENT_PAYLOAD
    assert loaded.source_version == 1
    assert loaded.target_version == 1
    assert loaded.upgrades == ()
    assert loaded.origin == "versioned"
    assert loaded.compressed is False

    assert make_serializer().loads(CURRENT_TICKET) == CURRENT_PAYLOAD


def test_unknown_version_ticket_fails_at_the_version_stage():
    serializer = make_serializer()

    with pytest.raises(UnknownPayloadVersionError) as exc_info:
        serializer.loads(UNKNOWN_VERSION_TICKET)

    error = exc_info.value

    # The failure is specifically the business version-conversion stage.
    assert error.stage is TokenStage.VERSION
    assert error.stage.value == "version"
    assert error.version == 99
    assert 0 in error.known_versions
    assert 1 in error.known_versions

    # It is not a signature or decoding failure: the ticket was signed by the
    # test key and its JSON payload decoded successfully (see the golden
    # ticket verification test).
    assert not isinstance(error, BadSignature)
    assert not isinstance(error, BadPayload)


def test_tampered_ticket_fails_at_signature_stage():
    tampered = LEGACY_TICKET[:-1] + ("A" if LEGACY_TICKET[-1] != "A" else "B")

    with pytest.raises(TokenSignatureError) as exc_info:
        make_serializer().loads(tampered)

    assert exc_info.value.stage is TokenStage.SIGNATURE
    assert isinstance(exc_info.value, BadSignature)

    foreign_key_ticket = URLSafeSerializer(
        "a-different-test-key", salt=TEST_SALT
    ).dumps(CURRENT_PAYLOAD)

    with pytest.raises(TokenSignatureError) as signature_exc:
        make_serializer().loads(foreign_key_ticket)

    assert signature_exc.value.stage is TokenStage.SIGNATURE


def test_invalid_base64_fails_at_decoding_stage():
    # Signed with the test key so signature verification passes; the signed
    # inner value is a payload that fails URL-safe base64 padding/decoding.
    signer = Signer(TEST_SECRET_KEY, salt=TEST_SALT)
    ticket = signer.sign(b"a")

    with pytest.raises(TokenDecodingError) as exc_info:
        make_serializer().loads(ticket)

    assert exc_info.value.stage is TokenStage.DECODING
    assert isinstance(exc_info.value, BadPayload)
    assert exc_info.value.original_error is not None


def test_invalid_zlib_fails_at_decompression_stage():
    signer = Signer(TEST_SECRET_KEY, salt=TEST_SALT)
    inner = b"." + base64_encode(b"this-is-not-a-zlib-stream")
    ticket = signer.sign(inner)

    with pytest.raises(TokenDecompressionError) as exc_info:
        make_serializer().loads(ticket)

    assert exc_info.value.stage is TokenStage.DECOMPRESSION
    assert isinstance(exc_info.value, BadPayload)
    assert exc_info.value.original_error is not None


def test_invalid_json_fails_at_decoding_stage():
    signer = Signer(TEST_SECRET_KEY, salt=TEST_SALT)
    inner = base64_encode(b"{not valid json")
    ticket = signer.sign(inner)

    with pytest.raises(TokenDecodingError) as exc_info:
        make_serializer().loads(ticket)

    assert exc_info.value.stage is TokenStage.DECODING
    assert isinstance(exc_info.value, BadPayload)


@pytest.mark.parametrize(
    ("ticket", "expected"),
    (
        (LEGACY_TICKET, EXPECTED_V1_PAYLOAD),
        (CURRENT_TICKET, CURRENT_PAYLOAD),
    ),
)
def test_text_and_binary_tokens_are_accepted(ticket: str, expected: dict[str, Any]):
    serializer = make_serializer()

    assert serializer.loads(ticket) == expected
    assert serializer.loads(ticket.encode("ascii")) == expected


def test_binary_serializer_round_trip_and_golden_legacy():
    serializer = VersionedURLSafeSerializer(
        TEST_SECRET_KEY,
        make_registry(),
        salt=TEST_SALT,
        serializer=BytesJSONSerializer(),
    )

    ticket = serializer.dumps(
        {"user_id": 7, "display_name": "Ada", "roles": ["admin"], "admin": True}
    )
    assert isinstance(ticket, bytes)

    loaded = serializer.load_token(ticket)
    assert loaded.payload["user_id"] == 7
    assert loaded.payload["version"] == 1

    # Text input is accepted even when the configured serializer is binary.
    assert serializer.loads(ticket.decode("ascii"))["user_id"] == 7

    # The binary JSON codec still reads the compact-JSON golden legacy ticket.
    assert serializer.loads(LEGACY_TICKET) == EXPECTED_V1_PAYLOAD


def test_ordinary_loads_entry_still_uses_callers_serializer():
    stock = stock_serializer()

    # The untouched entry performs no version conversion: the legacy ticket is
    # returned exactly as the old service wrote it, redundant fields included.
    assert stock.loads(LEGACY_TICKET) == LEGACY_PAYLOAD
    assert stock.loads(CURRENT_TICKET) == CURRENT_PAYLOAD
    assert stock.loads(UNKNOWN_VERSION_TICKET) == UNKNOWN_VERSION_PAYLOAD

    # A caller-supplied serializer is honored by the ordinary entry too.
    json_stock = URLSafeSerializer(TEST_SECRET_KEY, salt=TEST_SALT, serializer=json)
    assert json_stock.loads(LEGACY_TICKET) == LEGACY_PAYLOAD


def test_dual_issuance_reproduces_both_golden_formats():
    serializer = make_serializer()

    # New issuance is the versioned v1 wire format (byte-identical to the
    # golden current ticket).
    assert serializer.dumps(CURRENT_PAYLOAD) == CURRENT_TICKET

    # Transition-period legacy issuance is the versionless historical format
    # (byte-identical to the golden legacy ticket).
    assert serializer.dumps_legacy(LEGACY_PAYLOAD) == LEGACY_TICKET

    # Both formats verify through the stock entry and upgrade through the
    # versioned protocol.
    assert stock_serializer().loads(serializer.dumps(CURRENT_PAYLOAD)) == (
        CURRENT_PAYLOAD
    )
    assert stock_serializer().loads(serializer.dumps_legacy(LEGACY_PAYLOAD)) == (
        LEGACY_PAYLOAD
    )
    assert serializer.loads(serializer.dumps(CURRENT_PAYLOAD)) == CURRENT_PAYLOAD
    assert serializer.loads(serializer.dumps_legacy(LEGACY_PAYLOAD)) == (
        EXPECTED_V1_PAYLOAD
    )


def test_registry_applies_a_multi_step_upgrade_chain():
    def v1_to_v2(payload: dict[str, Any]) -> dict[str, Any]:
        payload["display_name"] = str(payload["display_name"]).upper()
        payload["schema_rev"] = 2
        return payload

    registry = PayloadVersionRegistry(current_version=2)
    registry.add_upgrade(0, 1, legacy_v0_to_v1)
    registry.add_upgrade(1, 2, v1_to_v2)
    serializer = VersionedURLSafeSerializer(TEST_SECRET_KEY, registry, salt=TEST_SALT)

    ticket = serializer.dumps_legacy(LEGACY_PAYLOAD)
    loaded = serializer.load_token(ticket)

    assert loaded.source_version == 0
    assert loaded.target_version == 2
    assert loaded.upgrades == ((0, 1), (1, 2))
    assert loaded.payload["version"] == 2
    assert loaded.payload["display_name"] == "GRACE HOPPER"
    assert loaded.payload["schema_rev"] == 2


def test_registry_rejects_duplicate_upgrade_registration():
    registry = PayloadVersionRegistry()
    registry.add_upgrade(0, 1, lambda payload: payload)

    with pytest.raises(ValueError):
        registry.add_upgrade(0, 2, lambda payload: payload)


def test_upgrader_failure_is_wrapped_at_version_stage():
    def broken_upgrade(payload: dict[str, Any]) -> dict[str, Any]:
        raise RuntimeError("migration boom")

    registry = PayloadVersionRegistry()
    registry.add_upgrade(0, 1, broken_upgrade)
    serializer = VersionedURLSafeSerializer(TEST_SECRET_KEY, registry, salt=TEST_SALT)
    ticket = stock_serializer().dumps({"version": 0, "user_id": 1})

    with pytest.raises(PayloadUpgradeError) as exc_info:
        serializer.loads(ticket)

    error = exc_info.value
    assert error.stage is TokenStage.VERSION
    assert error.from_version == 0
    assert error.to_version == 1
    assert isinstance(error.original_error, RuntimeError)


def test_versionless_ticket_is_unknown_when_legacy_disabled():
    registry = PayloadVersionRegistry(legacy_version=None, current_version=1)
    serializer = VersionedURLSafeSerializer(TEST_SECRET_KEY, registry, salt=TEST_SALT)
    ticket = stock_serializer().dumps({"hello": "world"})

    with pytest.raises(UnknownPayloadVersionError) as exc_info:
        serializer.loads(ticket)

    assert exc_info.value.stage is TokenStage.VERSION
    assert exc_info.value.version is None
    assert exc_info.value.known_versions == (1,)


def test_public_api_is_exported_from_package_root():
    import itsdangerous

    assert itsdangerous.VersionedURLSafeSerializer is VersionedURLSafeSerializer
    assert itsdangerous.PayloadVersionRegistry is PayloadVersionRegistry
    assert itsdangerous.TokenStage is TokenStage
    assert itsdangerous.UnknownPayloadVersionError is UnknownPayloadVersionError
    assert itsdangerous.VersionRegistry is PayloadVersionRegistry
    assert itsdangerous.VersionedSerializer is VersionedURLSafeSerializer


def test_registry_alias_is_usable():
    import itsdangerous

    registry = itsdangerous.VersionRegistry(current_version=1)
    assert isinstance(registry, PayloadVersionRegistry)
    serializer = itsdangerous.VersionedSerializer(
        TEST_SECRET_KEY, registry, salt=TEST_SALT
    )
    assert isinstance(serializer, VersionedURLSafeSerializer)
    assert serializer.loads(CURRENT_TICKET) == CURRENT_PAYLOAD
