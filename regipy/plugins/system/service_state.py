import datetime as dt
import logging
from typing import Optional, Union

from regipy.control_sets import build_control_set_service_report
from regipy.hive_types import SYSTEM_HIVE_TYPE
from regipy.plugins.plugin import Plugin

logger = logging.getLogger(__name__)


class ServiceStatePlugin(Plugin):
    """Compare service state from the selected and fallback control sets.

    Unlike ``ServicesPlugin``, which is a raw enumeration, every record here is
    tied to its originating control set and source path.  The same service may
    therefore appear more than once without one copy masking another.
    """

    NAME = "service_state"
    DESCRIPTION = "Compare service state across current and fallback control sets"
    COMPATIBLE_HIVE = SYSTEM_HIVE_TYPE

    def run(
        self,
        investigation_time: Optional[Union[dt.datetime, str, int, float]] = None,
        as_of: Optional[Union[dt.datetime, str, int, float]] = None,
        reference_time: Optional[Union[dt.datetime, str, int, float]] = None,
    ) -> None:
        if investigation_time is None:
            investigation_time = as_of if as_of is not None else reference_time
        if investigation_time is None:
            investigation_time = getattr(self, "investigation_time", None)
        self.entries = build_control_set_service_report(
            self.registry_hive,
            investigation_time=investigation_time,
            as_json=self.as_json,
        )


ControlSetServiceStatePlugin = ServiceStatePlugin
ControlSetServicesPlugin = ServiceStatePlugin
ServiceControlSetStatePlugin = ServiceStatePlugin
ServiceControlSetPlugin = ServiceStatePlugin
