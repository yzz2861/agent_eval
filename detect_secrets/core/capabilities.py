"""Plugin capability declarations and the offline execution gate.

Plugins may declare two independent capabilities at initialization time:

* ``LOCAL_ANALYSIS`` -- the plugin may inspect the local candidate and produce
  potential secrets without leaving the process.
* ``OUTBOUND_VERIFICATION`` -- the plugin may send a candidate to an external
  service in order to verify it.

Capabilities are deliberately fail-closed: a plugin that does not declare a
capability is never run automatically for that capability.  Offline mode is a
separate, explicit policy that denies outbound verification even when the
plugin declares the capability.  Both decisions go through this module so
that scanning, filtering, and audit reloads cannot drift apart.
"""

import re
import threading
from contextlib import contextmanager
from enum import Enum
from typing import Any
from typing import Dict
from typing import FrozenSet
from typing import Iterator
from typing import Iterable
from typing import List
from typing import Mapping
from typing import Optional
from typing import Set
from typing import Tuple

import requests

from ..constants import VerifiedResult
from ..settings import get_settings
from ..util.inject import call_function_with_arguments


class PluginCapability(Enum):
    LOCAL_ANALYSIS = 'local_analysis'
    OUTBOUND_VERIFICATION = 'outbound_verification'

    # Common aliases.  These are aliases, not additional capabilities, so that
    # plugin authors using either vocabulary declare the same gate.
    local_analysis = 'local_analysis'
    outbound_verification = 'outbound_verification'
    LOCAL = 'local_analysis'
    OUTBOUND = 'outbound_verification'
    LOCAL_SCAN = 'local_analysis'
    LOCAL_ANALYSIS_CAPABILITY = 'local_analysis'
    LOCAL_ANALYSIS_ONLY = 'local_analysis'
    OFFLINE = 'local_analysis'
    ONLINE = 'outbound_verification'
    NETWORK_VERIFY = 'outbound_verification'
    REMOTE_VERIFY = 'outbound_verification'
    EXTERNAL_VERIFY = 'outbound_verification'
    OUTBOUND_VERIFICATION_CAPABILITY = 'outbound_verification'
    OUTBOUND_ONLY = 'outbound_verification'
    REMOTE = 'outbound_verification'
    EXTERNAL = 'outbound_verification'
    NETWORK_VERIFICATION = 'outbound_verification'
    REMOTE_VERIFICATION = 'outbound_verification'
    EXTERNAL_VERIFICATION = 'outbound_verification'


# Convenient aliases for callers that prefer shorter names.
Capability = PluginCapability
PluginCapabilities = PluginCapability
LOCAL_ANALYSIS = PluginCapability.LOCAL_ANALYSIS
OUTBOUND_VERIFICATION = PluginCapability.OUTBOUND_VERIFICATION
NETWORK_VERIFICATION = PluginCapability.OUTBOUND_VERIFICATION
REMOTE_VERIFICATION = PluginCapability.OUTBOUND_VERIFICATION
EXTERNAL_VERIFICATION = PluginCapability.OUTBOUND_VERIFICATION

LOCAL_ANALYSIS_ONLY = frozenset({LOCAL_ANALYSIS})
LOCAL_AND_OUTBOUND = frozenset({LOCAL_ANALYSIS, OUTBOUND_VERIFICATION})


_CAPABILITY_ATTRIBUTES = (
    'capabilities',
    'capability',
    'plugin_capabilities',
    'declared_capabilities',
    'supported_capabilities',
    'CAPABILITIES',
)

_CAPABILITY_METHODS = (
    'capabilities',
    'get_capabilities',
    'declared_plugin_capabilities',
    'get_plugin_capabilities',
)

_BOOLEAN_CAPABILITY_ATTRIBUTES = {
    'supports_local_analysis': LOCAL_ANALYSIS,
    'supports_local_analysis_only': LOCAL_ANALYSIS,
    'supports_local_scan': LOCAL_ANALYSIS,
    'supports_local_scanning': LOCAL_ANALYSIS,
    'supports_offline_analysis': LOCAL_ANALYSIS,
    'supports_offline_scan': LOCAL_ANALYSIS,
    'supports_offline_scanning': LOCAL_ANALYSIS,
    'has_local_analysis': LOCAL_ANALYSIS,
    'has_local_analysis_capability': LOCAL_ANALYSIS,
    'LOCAL_ANALYSIS': LOCAL_ANALYSIS,
    'LOCAL_ANALYSIS_ENABLED': LOCAL_ANALYSIS,
    'local_analysis': LOCAL_ANALYSIS,
    'local_analysis_enabled': LOCAL_ANALYSIS,
    'local_analysis_capable': LOCAL_ANALYSIS,
    'local_scan': LOCAL_ANALYSIS,
    'offline_analysis': LOCAL_ANALYSIS,
    'offline_scan': LOCAL_ANALYSIS,
    'can_analyze': LOCAL_ANALYSIS,
    'can_scan_locally': LOCAL_ANALYSIS,
    'can_analyze_locally': LOCAL_ANALYSIS,
    'supports_outbound_verification': OUTBOUND_VERIFICATION,
    'supports_online_verification': OUTBOUND_VERIFICATION,
    'supports_verification': OUTBOUND_VERIFICATION,
    'supports_network': OUTBOUND_VERIFICATION,
    'has_outbound_verification': OUTBOUND_VERIFICATION,
    'has_outbound_verification_capability': OUTBOUND_VERIFICATION,
    'OUTBOUND_VERIFICATION': OUTBOUND_VERIFICATION,
    'OUTBOUND_VERIFICATION_ENABLED': OUTBOUND_VERIFICATION,
    'supports_remote_verification': OUTBOUND_VERIFICATION,
    'supports_external_verification': OUTBOUND_VERIFICATION,
    'supports_network_verification': OUTBOUND_VERIFICATION,
    'outbound_verification': OUTBOUND_VERIFICATION,
    'outbound_verification_capable': OUTBOUND_VERIFICATION,
    'online_verification': OUTBOUND_VERIFICATION,
    'remote_verification': OUTBOUND_VERIFICATION,
    'external_verification': OUTBOUND_VERIFICATION,
    'network_verification': OUTBOUND_VERIFICATION,
    'can_verify_outbound': OUTBOUND_VERIFICATION,
    'can_verify': OUTBOUND_VERIFICATION,
    'can_verify_externally': OUTBOUND_VERIFICATION,
    'can_verify_remotely': OUTBOUND_VERIFICATION,
    'verifies_remotely': OUTBOUND_VERIFICATION,
    'verification_is_remote': OUTBOUND_VERIFICATION,
    'does_network_verification': OUTBOUND_VERIFICATION,
    'network_enabled': OUTBOUND_VERIFICATION,
    'network_access': OUTBOUND_VERIFICATION,
    'external_verification_enabled': OUTBOUND_VERIFICATION,
    'requires_network': OUTBOUND_VERIFICATION,
    'uses_network': OUTBOUND_VERIFICATION,
    'supports_outbound': OUTBOUND_VERIFICATION,
    'supports_network_access': OUTBOUND_VERIFICATION,
}

_LOCAL_TOKENS = {
    'analysis',
    'analyze',
    'detect',
    'local',
    'localanalysis',
    'localanalysiscapability',
    'localanalysisonly',
    'localcapability',
    'localonly',
    'localscan',
    'localscanning',
    'offline',
    'offlineanalysis',
    'offlinescan',
    'offlinescanning',
    'scan',
}

_OUTBOUND_TOKENS = {
    'external',
    'externalverification',
    'externalverificationcapability',
    'externalverify',
    'network',
    'networkverification',
    'networkverify',
    'online',
    'onlineverification',
    'outbound',
    'outboundverification',
    'outboundverificationcapability',
    'remote',
    'remoteverification',
    'remoteverificationcapability',
    'remoteverify',
    'verification',
    'verify',
}


class PluginGateStats:
    """Small, observable counters for tests and diagnostics.

    ``outbound_calls`` only counts calls that actually crossed the gate into a
    plugin's ``verify`` method.  ``outbound_blocked`` counts candidates that
    requested verification but were stopped by capability/offline policy.
    """

    def __init__(self) -> None:
        self.local_executions = 0
        self.local_blocked = 0
        self.outbound_calls = 0
        self.outbound_blocked = 0
        self._lock = threading.Lock()

    @property
    def outbound_verification_calls(self) -> int:
        return self.outbound_calls

    @property
    def network_calls(self) -> int:
        return self.outbound_calls

    @property
    def verification_calls(self) -> int:
        return self.outbound_calls

    @property
    def blocked_outbound_calls(self) -> int:
        return self.outbound_blocked

    @property
    def blocked_outbound_verifications(self) -> int:
        return self.outbound_blocked

    def reset(self) -> None:
        with self._lock:
            self.local_executions = 0
            self.local_blocked = 0
            self.outbound_calls = 0
            self.outbound_blocked = 0

    def json(self) -> Dict[str, int]:
        return {
            'local_executions': self.local_executions,
            'local_blocked': self.local_blocked,
            'outbound_calls': self.outbound_calls,
            'outbound_blocked': self.outbound_blocked,
        }

    def _increment(self, attribute: str) -> None:
        with self._lock:
            setattr(self, attribute, getattr(self, attribute) + 1)

    def record_local_execution(self) -> None:
        self._increment('local_executions')

    def record_local_blocked(self) -> None:
        self._increment('local_blocked')

    def record_outbound_call(self) -> None:
        self._increment('outbound_calls')

    def record_outbound_blocked(self) -> None:
        self._increment('outbound_blocked')


_stats = PluginGateStats()


def get_gate_stats() -> PluginGateStats:
    return _stats


def reset_gate_stats() -> None:
    _stats.reset()


def _normalize_token(token: Any) -> Optional[PluginCapability]:
    if isinstance(token, PluginCapability):
        return token

    # Support capability enums from other modules without importing them.
    if hasattr(token, 'value') and not isinstance(token, (str, bytes, bool)):
        normalized = _normalize_token(getattr(token, 'value'))
        if normalized is not None:
            return normalized

    if hasattr(token, 'name'):
        token = getattr(token, 'name')

    if not isinstance(token, str):
        return None

    normalized = re.sub(r'[^a-z0-9]', '', token.lower())
    if normalized in _LOCAL_TOKENS:
        return LOCAL_ANALYSIS
    if normalized in _OUTBOUND_TOKENS:
        return OUTBOUND_VERIFICATION
    return None


def _extract_capabilities(value: Any) -> Set[PluginCapability]:
    output: Set[PluginCapability] = set()

    if value is None or value is False:
        return output

    if isinstance(value, str):
        for token in re.split(r'[,;|\s]+', value):
            normalized = _normalize_token(token)
            if normalized is not None:
                output.add(normalized)
        return output

    if isinstance(value, Mapping):
        for key, enabled in value.items():
            if enabled:
                output.update(_extract_capabilities(key))
        return output

    if isinstance(value, Iterable) and not isinstance(value, (bytes, bytearray)):
        for item in value:
            output.update(_extract_capabilities(item))
        return output

    normalized = _normalize_token(value)
    if normalized is not None:
        output.add(normalized)
        return output

    # Also support small capability objects (e.g. namespaces/dataclasses)
    # with boolean attributes.
    for attribute, capability in _BOOLEAN_CAPABILITY_ATTRIBUTES.items():
        try:
            if getattr(value, attribute):
                output.add(capability)
        except AttributeError:
            pass

    return output


def declared_capabilities(plugin: Any) -> FrozenSet[PluginCapability]:
    """Return the capabilities explicitly declared by ``plugin``.

    Supports class attributes (e.g. ``capabilities = {...}``), instance
    attributes set during ``__init__``, capability methods, and individual
    boolean flags.  Unknown declarations are ignored, and the default is the
    empty set (fail closed).
    """
    output: Set[PluginCapability] = set()

    candidates: List[Tuple[str, Any]] = []
    for attribute in _CAPABILITY_ATTRIBUTES:
        try:
            value = getattr(plugin, attribute)
        except AttributeError:
            continue

        if callable(value) and not isinstance(value, PluginCapability):
            try:
                value = value()
            except TypeError:
                continue

        candidates.append((attribute, value))

    for method_name in _CAPABILITY_METHODS:
        try:
            method = getattr(plugin, method_name)
        except AttributeError:
            continue
        if callable(method):
            if getattr(method, '__qualname__', '') == 'BasePlugin.get_capabilities':
                # This is the generic implementation; the attribute scan above
                # already covers what it reports.  Skipping it also prevents
                # recursive calls through ``declared_capabilities``.
                continue
            try:
                candidates.append((method_name, method()))
            except TypeError:
                continue

    for _, value in candidates:
        output.update(_extract_capabilities(value))

    for attribute, capability in _BOOLEAN_CAPABILITY_ATTRIBUTES.items():
        try:
            value = getattr(plugin, attribute)
        except AttributeError:
            continue
        if isinstance(value, bool) and value:
            output.add(capability)

    return frozenset(output)


# Common aliases used by callers and tests.
get_plugin_capabilities = declared_capabilities
get_declared_capabilities = declared_capabilities


def has_capability(plugin: Any, capability: PluginCapability) -> bool:
    return capability in declared_capabilities(plugin)


def supports_local_analysis(plugin: Any) -> bool:
    return has_capability(plugin, LOCAL_ANALYSIS)


def supports_outbound_verification(plugin: Any) -> bool:
    return has_capability(plugin, OUTBOUND_VERIFICATION)


def is_offline_mode() -> bool:
    return bool(getattr(get_settings(), 'offline', False))


is_offline = is_offline_mode


@contextmanager
def offline_mode(enabled: bool = True) -> Iterator[Any]:
    """Temporarily apply an explicit offline policy."""
    settings = get_settings()
    original = settings.offline
    settings.offline = enabled
    try:
        yield settings
    finally:
        settings.offline = original


forced_offline = offline_mode


def may_execute(plugin: Any, capability: PluginCapability) -> bool:
    """The single gate used by scanning, filtering, and audit reloads."""
    if capability not in declared_capabilities(plugin):
        if capability is LOCAL_ANALYSIS:
            _stats.record_local_blocked()
        else:
            _stats.record_outbound_blocked()
        return False

    if capability is OUTBOUND_VERIFICATION and is_offline_mode():
        _stats.record_outbound_blocked()
        return False

    return True


# Aliases for integrations that call the gate directly.
plugin_may_execute = may_execute
can_execute_plugin = may_execute
can_run_plugin = may_execute
is_plugin_allowed = may_execute


def verify_with_gate(
    plugin: Any,
    secret: str,
    context: Any = None,
) -> VerifiedResult:
    """Invoke a plugin's outbound verification only if the gate allows it."""
    if not may_execute(plugin, OUTBOUND_VERIFICATION):
        return VerifiedResult.UNVERIFIED

    kwargs: Dict[str, Any] = {'secret': secret}
    if context is not None:
        kwargs['context'] = context

    _stats.record_outbound_call()
    try:
        result = call_function_with_arguments(plugin.verify, **kwargs)
    except (requests.exceptions.RequestException, TypeError):
        return VerifiedResult.UNVERIFIED

    if not isinstance(result, VerifiedResult):
        return VerifiedResult.UNVERIFIED
    return result


def get_plugins_for_local_analysis(plugins: Optional[Iterable[Any]] = None) -> List[Any]:
    """Return only plugins permitted to perform automatic local analysis."""
    if plugins is None:
        from ..settings import get_plugins
        plugins = get_plugins()

    allowed = []
    for plugin in plugins:
        if may_execute(plugin, LOCAL_ANALYSIS):
            allowed.append(plugin)
    return allowed


get_scannable_plugins = get_plugins_for_local_analysis
