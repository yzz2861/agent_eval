.. module:: itsdangerous.versioned

Versioned Payloads and Upgrades
================================

The URL-safe serializers sign a URL-safe, optionally compressed JSON payload.
Historically applications put a single raw JSON object in that payload with
no schema marker. When the payload shape changes (for example to add a schema
version and remove redundant historical fields), the optional versioned
protocol in this module provides:

- a :class:`PayloadVersionRegistry` for registering schema versions and the
  forward upgrade steps between them;
- a :class:`VersionedURLSafeSerializer` with the same wire format as
  :class:`~itsdangerous.url_safe.URLSafeSerializer`, so tickets issued by the
  existing service keep verifying;
- explicit, stage-tagged errors for signature verification, decompression,
  decoding and business version conversion;
- support for text and binary tokens, versionless historical tickets and
  unknown versions.

The ordinary ``loads`` entry point of
:class:`~itsdangerous.url_safe.URLSafeSerializer` and
:class:`~itsdangerous.serializer.Serializer` is unchanged and continues to
use the caller's configured serializer. The protocol here is entirely
opt-in.


Stages and Errors
-----------------

Loading a ticket runs the following stages in order. Each failure raises an
exception carrying a :attr:`~VersionedTokenError.stage` value from
:class:`TokenStage`.

1. **Signature verification** (``TokenStage.SIGNATURE``): the standard signer
   (including key rotation and fallback signers) verifies the HMAC. Failure
   raises :class:`TokenSignatureError`, a
   :class:`~itsdangerous.exc.BadSignature` subclass.
2. **Envelope decoding** (``TokenStage.DECODING``): URL-safe base64 decoding
   of the payload. Failure raises :class:`TokenDecodingError`, a
   :class:`~itsdangerous.exc.BadPayload` subclass.
3. **Decompression** (``TokenStage.DECOMPRESSION``): when the payload has the
   leading ``.`` compression marker, zlib decompresses it. Failure raises
   :class:`TokenDecompressionError`, also a
   :class:`~itsdangerous.exc.BadPayload` subclass.
4. **Payload decoding** (``TokenStage.DECODING``): the configured serializer
   (compact JSON by default, or the caller's own text or binary serializer)
   turns the bytes into a Python object. Failure raises
   :class:`TokenDecodingError`.
5. **Version conversion** (``TokenStage.VERSION``): the registry detects the
   schema version and applies the upgrade chain to the current version. An
   unknown version or a missing upgrade path raises
   :class:`UnknownPayloadVersionError`; a failing upgrade step raises
   :class:`PayloadUpgradeError`. Both are :class:`VersionedTokenError`
   subclasses (and therefore
   :class:`~itsdangerous.exc.BadData`), but not ``BadPayload``, so a version
   problem is distinguishable from a corrupt or undecodable ticket.

Because the version stage only runs after stages 1--4 succeed, a signed,
well-formed ticket that declares an unregistered version fails specifically at
the version-conversion stage.


Registering Versions and Upgrades
---------------------------------

The registry assigns the synthetic version ``0`` to versionless historical
payloads. Register an upgrade from that version to the first explicit schema
version. Each upgrade function receives the current payload dictionary and
returns the next-schema dictionary; the registry stamps the target version
field after the function returns.

.. code-block:: python

    from itsdangerous import PayloadVersionRegistry, VersionedURLSafeSerializer

    registry = PayloadVersionRegistry(current_version=1)

    @registry.register_upgrade(0, 1)
    def legacy_to_v1(payload):
        # Old tickets carried duplicated identity fields:
        # ``uid``/``user_id`` and ``name``/``full_name``.
        return {
            "user_id": payload.get("user_id", payload.get("uid")),
            "display_name": payload.get("full_name") or payload.get("name"),
            "roles": [payload["role"]] if payload.get("role") else [],
            "admin": bool(payload.get("is_admin", payload.get("role") == "admin")),
        }

    token_serializer = VersionedURLSafeSerializer(
        "test-secret-key", registry, salt="apply-service"
    )

    # A versionless legacy ticket is verified, decoded and upgraded forward.
    payload = token_serializer.loads(legacy_ticket)
    assert payload["version"] == 1
    assert "uid" not in payload

Use :meth:`PayloadVersionRegistry.add_upgrade` to register multiple steps
(``0 -> 1 -> 2``); :meth:`PayloadVersionRegistry.migrate` applies the whole
chain in order and returns a :class:`UpgradeResult` with the source version,
target version and applied steps.

Set ``legacy_version=None`` on the registry to reject versionless payloads as
unknown versions instead of upgrading them.


Dual Issuance During Migration
------------------------------

During a rollout the service can keep issuing both formats with the same key
and salt:

.. code-block:: python

    # New format: carries ``"version": 1`` and the cleaned schema.
    new_ticket = token_serializer.dumps(current_v1_payload)

    # Legacy format: versionless raw JSON, wire-compatible with the old service.
    old_ticket = token_serializer.dumps_legacy(legacy_shape_payload)

Both tickets are accepted by :meth:`VersionedURLSafeSerializer.loads`, which
always returns the payload migrated to the registry's current version. The
stock :class:`~itsdangerous.url_safe.URLSafeSerializer` with the same key and
salt also verifies both; its ``loads`` returns the raw payload without any
version conversion, preserving the existing caller serializer contract.


Text and Binary Tokens
----------------------

:meth:`VersionedURLSafeSerializer.loads` and :meth:`load_token` accept both
``str`` and ``bytes`` tokens. With the default text JSON serializer,
:meth:`~VersionedURLSafeSerializer.dumps` returns ``str``. Passing a serializer
whose ``dumps`` returns ``bytes`` (for example a JSON serializer that encodes
to UTF-8) makes ``dumps`` return ``bytes``; loading accepts either form.

:meth:`load_token` returns a :class:`LoadedToken` with the upgraded payload,
the detected source version (``0`` for a legacy ticket), the target version,
the applied upgrade steps, whether the wire payload was compressed and the
origin (``"legacy"`` or ``"versioned"``).


API Reference
-------------

.. autoclass:: PayloadVersionRegistry
    :members:

.. autoclass:: VersionedURLSafeSerializer
    :members:

.. autoclass:: LoadedToken
    :members:

.. autoclass:: UpgradeResult
    :members:

.. autoclass:: TokenStage
    :members:

.. autoexception:: VersionedTokenError
    :members:

.. autoexception:: TokenSignatureError
    :members:

.. autoexception:: TokenDecompressionError
    :members:

.. autoexception:: TokenDecodingError
    :members:

.. autoexception:: UnknownPayloadVersionError
    :members:

.. autoexception:: PayloadUpgradeError
    :members:
