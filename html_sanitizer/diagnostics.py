import hashlib
import hmac
import logging
import secrets
from dataclasses import dataclass
from dataclasses import field


__all__ = (
    "DiagnosticCollector",
    "DiagnosticEvent",
    "PrivateVault",
    "ProcessorError",
)


logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class DiagnosticEvent:
    """
    Public-safe description of a single sanitization decision.

    Events only ever contain the rule which fired, the role of the node
    (a tag name such as "strong" or an attribute role such as "a@href")
    and an irreversible token. They never contain removed or rewritten
    content, so reports built from events cannot be used to reconstruct
    original values.
    """

    sequence: int
    rule: str
    role: str
    token: str
    detail: dict = field(default_factory=dict)


class PrivateVault:
    """
    Caller-held authorization boundary for diagnostic details.

    The vault is the only place where original values are retained. It is
    never exposed through reports or log output; callers who hold the
    vault may explicitly reveal() the original value behind a token.
    """

    def __init__(self):
        self._values = {}

    def _store(self, token, value):
        self._values[token] = value

    def reveal(self, token, default=None):
        """Return the original value stored under token, if any."""
        return self._values.get(token, default)

    def __len__(self):
        return len(self._values)

    def __repr__(self):
        # Deliberately does not disclose any stored values.
        return f"<{self.__class__.__name__} entries={len(self._values)}>"


class DiagnosticCollector:
    """
    Layered diagnostics sink for html_sanitizer.Sanitizer.

    The public layer (events and report()) only contains rules, node
    roles and irreversible tokens. The optional private layer (vault,
    only created with keep_private=True) maps tokens back to original
    values and is held separately by the caller.

    Tokens are HMAC digests keyed with a random per-run key which is
    destroyed when the run is sealed, so tokens cannot be reversed or
    reproduced after the fact -- not even by the holder of the
    collector. Only an authorized vault retains the mapping.
    """

    def __init__(self, *, keep_private=False):
        self.keep_private = keep_private
        self.vault = PrivateVault() if keep_private else None
        self.events = []
        self._key = None
        self._counter = 0

    def begin_run(self):
        """Start a sanitization run with a fresh random token key."""
        self._key = secrets.token_bytes(32)

    def seal(self):
        """End a run and destroy the token key, making tokens irreversible."""
        self._key = None

    def record(self, rule, role, *, value=None, **detail):
        """
        Record a sanitization decision.

        value is the removed or rewritten original content. It is only
        retained when the collector was created with keep_private=True
        and is then stored exclusively in the caller-held vault, keyed
        by the event's irreversible token.
        """
        if self._key is None:
            raise RuntimeError(
                "DiagnosticCollector.record() called outside of a sanitization run"
            )
        self._counter += 1
        mac = hmac.new(self._key, digestmod=hashlib.sha256)
        mac.update(str(self._counter).encode("ascii"))
        for part in (rule, role, value if isinstance(value, str) else ""):
            mac.update(b"\x00")
            mac.update(part.encode("utf-8", "surrogatepass"))
        token = mac.hexdigest()[:16]
        event = DiagnosticEvent(
            sequence=len(self.events) + 1,
            rule=rule,
            role=role,
            token=token,
            detail=dict(detail),
        )
        self.events.append(event)
        if value is not None and self.vault is not None:
            self.vault._store(token, value)
        # The event repr only contains public-safe fields by construction.
        logger.debug("html-sanitizer decision: %r", event)
        return event

    def report(self):
        """
        Return the public report: rules, node roles and tokens only.

        The report never contains original values and therefore cannot be
        used to reconstruct them.
        """
        return [
            {
                "sequence": event.sequence,
                "rule": event.rule,
                "role": event.role,
                "token": event.token,
                **event.detail,
            }
            for event in self.events
        ]


class ProcessorError(RuntimeError):
    """
    Raised when an element processor fails while diagnostics are active.

    The message deliberately only contains the processor name, the node
    role and the diagnostic token -- never any document content. The
    failing node's content, if retention was authorized, is available
    through the caller-held vault under the reported token.
    """
