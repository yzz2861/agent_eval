from __future__ import annotations

from collections.abc import Mapping
from typing import Any


_UNSET = object()


def _limit(value: Any, name: str) -> int | None:
    """Normalize one configured queue limit. ``None`` and zero both mean unlimited."""
    if value is None or value is _UNSET:
        return None
    if isinstance(value, bool):
        raise ValueError(f"{name} must be an integer, not a boolean")
    try:
        result = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{name} must be a non-negative integer") from exc
    if result < 0:
        raise ValueError(f"{name} must be a non-negative integer")
    return result or None


def _key_kind(name: str) -> str | None:
    """Which budget a pub/sub queue option names: ``ack``, ``message``, ``both``, or nothing."""
    token = name.lower().replace("-", "_").replace(" ", "_")
    token = token[6:].lstrip("_") if token.startswith("pubsub") else token
    ack = any(word in token for word in ("ack", "confirm", "command", "cmd", "subscribe", "subscription"))
    message = any(word in token for word in ("message", "msg", "business", "biz", "payload", "data", "deliver"))
    if ack and not message:
        return "ack"
    if message and not ack:
        return "message"
    if ack and message:
        return "message"
    if any(word in token for word in ("queue", "buffer", "limit", "pending", "size")):
        return "both"
    return None


class PubSubQueuePressureModel:
    """Test-only model of a Pub/Sub subscriber's outbound queue.

    Real Redis keeps one output buffer per client and closes a Pub/Sub client whose buffer stays over its configured
    limit. That is awkward to exercise deterministically in a test, because it depends on socket speed and byte sizes.
    This model replaces bytes with placeholders: one queued subscription acknowledgement or ``PONG`` occupies one
    acknowledgement slot, and one queued ``message``/``pmessage``/``smessage`` occupies one message slot.

    The two budgets are independent. A limit of ``None`` or ``0`` disables that budget. When a queue grows past its
    configured limit, only that subscriber is disconnected: its registrations are removed, later ``PUBLISH`` calls no
    longer count it, and the client sees a connection error. Other subscribers keep receiving normally.

    The model is opt-in and is not part of Redis' wire protocol. Do not configure it for a test that expects real
    server parity; use it to exercise a monitoring/backpressure policy that assumes a bounded Pub/Sub queue.
    """

    def __init__(
        self,
        command_ack_limit: int | None | object = _UNSET,
        business_message_limit: int | None | object = _UNSET,
        **limits: Any,
    ) -> None:
        if isinstance(command_ack_limit, Mapping) and business_message_limit is _UNSET and not limits:
            limits.update(command_ack_limit)
            command_ack_limit = _UNSET
        if command_ack_limit is not _UNSET and business_message_limit is _UNSET:
            # A single positional limit applies the same cap to both classes.
            business_message_limit = command_ack_limit

        ack: Any = command_ack_limit
        message: Any = business_message_limit
        pending: list[tuple[str, Any]] = []
        for name, value in limits.items():
            kind = _key_kind(name)
            if kind is None:
                if not name.startswith("pubsub") and name not in {"test_only", "for_tests", "enabled"}:
                    pending.append((name, value))
            elif kind == "ack":
                ack = value
            elif kind == "message":
                message = value
            else:
                if ack is _UNSET:
                    ack = value
                if message is _UNSET:
                    message = value
        if pending:
            unknown = ", ".join(name for name, _ in pending)
            raise TypeError(f"unexpected PubSub queue pressure option(s): {unknown}")

        self.command_ack_limit = _limit(ack, "command_ack_limit")
        self.business_message_limit = _limit(message, "business_message_limit")

    @property
    def ack_limit(self) -> int | None:
        return self.command_ack_limit

    @ack_limit.setter
    def ack_limit(self, value: int | None) -> None:
        self.command_ack_limit = _limit(value, "ack_limit")

    @property
    def message_limit(self) -> int | None:
        return self.business_message_limit

    @message_limit.setter
    def message_limit(self, value: int | None) -> None:
        self.business_message_limit = _limit(value, "message_limit")

    @property
    def command_limit(self) -> int | None:
        return self.command_ack_limit

    @command_limit.setter
    def command_limit(self, value: int | None) -> None:
        self.command_ack_limit = _limit(value, "command_limit")

    @property
    def business_limit(self) -> int | None:
        return self.business_message_limit

    @business_limit.setter
    def business_limit(self, value: int | None) -> None:
        self.business_message_limit = _limit(value, "business_limit")

    @property
    def enabled(self) -> bool:
        return self.command_ack_limit is not None or self.business_message_limit is not None

    def limit_for(self, kind: str) -> int | None:
        return self.command_ack_limit if kind in ("ack", "command", "confirm") else self.business_message_limit

    def __repr__(self) -> str:
        return (
            f"{self.__class__.__name__}(command_ack_limit={self.command_ack_limit}, "
            f"business_message_limit={self.business_message_limit})"
        )


# Names used by different callers/docs for the same model. Keeping these as aliases means a test can import the spelling
# that matches its vocabulary without introducing a second implementation.
PubSubQueuePressure = PubSubQueuePressureModel
PubSubQueueModel = PubSubQueuePressureModel
PubSubPressureModel = PubSubQueuePressureModel


def _from_mapping(spec: Mapping[Any, Any]) -> PubSubQueuePressureModel:
    normalized = {(key.decode() if isinstance(key, bytes) else str(key)): value for key, value in spec.items()}
    return PubSubQueuePressureModel(**normalized)


def coerce_pubsub_queue_pressure(value: Any) -> PubSubQueuePressureModel | None:
    """Turn a user-supplied pressure specification into a model, or ``None`` when it is disabled."""
    if value is None:
        return None
    if isinstance(value, PubSubQueuePressureModel):
        return value
    if isinstance(value, Mapping):
        return _from_mapping(value)
    if isinstance(value, (tuple, list)):
        if len(value) != 2:
            raise ValueError("a pub/sub queue pressure sequence must have (ack_limit, message_limit)")
        return PubSubQueuePressureModel(value[0], value[1])
    if isinstance(value, bool):
        raise ValueError("pub/sub queue pressure must be a model, mapping, integer, or pair")
    return PubSubQueuePressureModel(value)


def model_from_options(
    options: Mapping[str, Any], *, config: Mapping[Any, Any] | None = None
) -> tuple[PubSubQueuePressureModel | None, dict[str, Any]]:
    """Extract pressure options from ``FakeServer`` keyword arguments and its config mapping.

    Returns the model and the keyword arguments that were not consumed. Constructor options win over config entries.
    """
    remaining = dict(options)
    spec: dict[str, Any] = {}
    for name in list(remaining):
        if name.startswith("pubsub"):
            spec[name] = remaining.pop(name)

    for key, value in (config or {}).items():
        name = key.decode() if isinstance(key, bytes) else str(key)
        if name.startswith("pubsub") and name not in spec:
            spec[name] = value

    direct = [
        name
        for name in ("pubsub_queue_pressure", "pubsub_pressure", "pubsub_queue_model", "pubsub_queue_limits")
        if name in spec
    ]
    if direct:
        model_value = spec.pop(direct[0])
        model = coerce_pubsub_queue_pressure(model_value)
        for name in direct[1:]:
            spec.pop(name)
        # Pair the model with any additional per-class option, if one was supplied alongside it.
        if spec:
            extra = _from_mapping(spec)
            if extra.command_ack_limit is not None:
                model = model or PubSubQueuePressureModel()
                model.command_ack_limit = extra.command_ack_limit
            if extra.business_message_limit is not None:
                model = model or PubSubQueuePressureModel()
                model.business_message_limit = extra.business_message_limit
        return model, remaining

    if not spec:
        return None, remaining
    return _from_mapping(spec), remaining
