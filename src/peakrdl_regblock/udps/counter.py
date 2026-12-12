from typing import Any

from systemrdl.component import Field
from systemrdl.node import Node
from systemrdl.udp import UDPDefinition


class CounterNetSaturate(UDPDefinition):
    """
    Opt in to same-cycle net-change accounting for saturating counters.
    """
    name = "counter_net_saturate"
    valid_components = {Field}
    valid_type = bool
    default_assignment = False

    def validate(self, node: Node, value: Any) -> None:
        if value and not node.get_property("counter"):
            self.msg.error(
                "The property is only valid for counter fields.",
                node.property_src_ref.get(self.name, node.inst_src_ref)
            )


class CounterNet(CounterNetSaturate):
    """Compatibility alias for the net-change saturating counter mode."""
    name = "counter_net"


class NetSaturate(CounterNetSaturate):
    """Compatibility alias for the net-change saturating counter mode."""
    name = "net_saturate"


class CounterNetChange(CounterNetSaturate):
    """Compatibility alias for the net-change saturating counter mode."""
    name = "counter_net_change"


class CounterSaturateMode(UDPDefinition):
    """
    Selects counter accounting mode. The default is the legacy sequential mode.
    """
    name = "counter_saturate_mode"
    valid_components = {Field}
    valid_type = str
    default_assignment = "legacy"


class CounterNetMode(CounterSaturateMode):
    """Compatibility alias for counter saturation mode selection."""
    name = "counter_net_mode"
