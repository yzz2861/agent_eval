import logging
from dataclasses import asdict

from regipy.control_sets import resolve_control_sets
from regipy.hive_types import SYSTEM_HIVE_TYPE
from regipy.plugins.plugin import Plugin

logger = logging.getLogger(__name__)

SELECT = r"\Select"


class ActiveControlSetPlugin(Plugin):
    NAME = "active_control_set"
    DESCRIPTION = "Get information on SYSTEM hive control sets"
    COMPATIBLE_HIVE = SYSTEM_HIVE_TYPE

    def run(self):
        subkey = self.registry_hive.get_key(SELECT)
        self.entries = list(subkey.iter_values(as_json=self.as_json))
        if self.as_json:
            self.entries = [asdict(x) for x in self.entries]

    def resolve(self, investigation_time=None, as_of=None):
        """Return the selector, selected control set, and fallback sources."""
        effective_time = investigation_time if investigation_time is not None else as_of
        if effective_time is None:
            effective_time = getattr(self, "investigation_time", None)
        return resolve_control_sets(
            self.registry_hive,
            investigation_time=effective_time,
            as_json=self.as_json,
        )
