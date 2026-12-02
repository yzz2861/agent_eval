# -*- coding: utf-8 -*-
"""
Static diagnostics for ``transitions`` machines.

This module adds a graph-analysis diagnostic to the library. It walks the
configured transition graph of a :class:`~transitions.core.Machine`
(including the scoped events of :class:`~transitions.extensions.nesting.HierarchicalMachine`
and parallel states) and answers three questions for the model's *current*
parallel configuration:

1. Which states/configurations are statically reachable?
2. Which states have no state-changing exit ("missing exit")?
3. Which states can only be escaped through guards whose outcome cannot be
   determined from the graph alone ("opaque guards")?

It also produces one concrete, checkable trigger path to a requested goal.

The analysis is strictly structural: guard predicates stored in
:class:`~transitions.core.Condition` and all business callbacks are inspected
as references only and are **never invoked**. Consequently running
:func:`diagnose` cannot trigger any model/business callback.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, FrozenSet, List, Optional, Tuple

__all__ = [
    "GuardKind",
    "StaticGuard",
    "GuardInfo",
    "GraphEdge",
    "StateFinding",
    "PathStep",
    "DiagnosticPath",
    "DiagnosticReport",
    "diagnose",
    "find_path",
]


class GuardKind(str, Enum):
    """Static classification of a transition guard."""

    NONE = "none"
    """The transition has no guard."""

    CONSTANT = "constant"
    """The guard exposes a statically known boolean outcome (see :class:`StaticGuard`)."""

    OPAQUE = "opaque"
    """A runtime predicate (model method, lambda, callable, ...) that the
    graph analysis must not evaluate and therefore cannot decide."""


class StaticGuard(object):
    """A guard with a statically known result.

    The diagnostic recognizes the ``static_value`` attribute without calling
    the guard and treats the edge as statically available when
    ``static_value`` matches the condition's ``target``. The object itself is
    callable so the transition can still be executed through the regular
    machine entry point.
    """

    def __init__(self, value, name=None):
        self.static_value = bool(value)
        self.name = name if name is not None else (
            "static_true" if self.static_value else "static_false")

    def __call__(self, *args, **kwargs):
        return self.static_value

    def __repr__(self):
        return "StaticGuard(%s, name=%r)" % (self.static_value, self.name)


@dataclass(frozen=True)
class GuardInfo:
    """Structural description of a single :class:`~transitions.core.Condition`."""

    name: str
    kind: GuardKind
    target: bool = True
    static_value: Optional[bool] = None
    raw: Any = field(default=None, repr=False, compare=False)

    @property
    def passes_statically(self):
        """Return the statically known pass result, or ``None`` when opaque."""
        if self.kind is GuardKind.NONE:
            return True
        if self.kind is GuardKind.CONSTANT:
            return self.static_value == self.target
        return None


@dataclass(frozen=True)
class GraphEdge:
    """A resolved transition edge in the fully qualified state graph."""

    edge_id: int
    trigger: str
    source: str
    dest: Optional[str]
    guards: Tuple[GuardInfo, ...]
    scope: Tuple[str, ...]
    auto: bool = False

    @property
    def is_internal(self):
        """Internal transitions (``dest is None``) do not change state."""
        return self.dest is None

    @property
    def has_opaque_guard(self):
        return any(guard.kind is GuardKind.OPAQUE for guard in self.guards)

    @property
    def statically_available(self):
        """True when every guard is absent or statically known to pass."""
        return all(guard.passes_statically is True for guard in self.guards)

    @property
    def checkable(self):
        """Alias for :attr:`statically_available`.

        A path made of checkable edges can be followed without evaluating any
        opaque business predicate.
        """
        return self.statically_available

    def guard_names(self):
        return [guard.name for guard in self.guards]


@dataclass
class StateFinding:
    """Diagnostic findings for one registered state."""

    state: str
    in_configuration: bool = False
    is_final: bool = False
    is_container: bool = False
    outgoing: List[GraphEdge] = field(default_factory=list)

    @property
    def state_changing_outgoing(self):
        return [edge for edge in self.outgoing if not edge.is_internal]

    @property
    def has_exit(self):
        return bool(self.state_changing_outgoing)

    @property
    def has_checkable_exit(self):
        return any(edge.statically_available for edge in self.state_changing_outgoing)

    @property
    def has_opaque_exit(self):
        return any(edge.has_opaque_guard for edge in self.state_changing_outgoing)

    @property
    def missing_exit(self):
        """A leaf state with no state-changing exit and not declared final.

        Composite/container states (parallel regions and their parents) are
        excluded because their transitions live in child states.
        """
        return not self.has_exit and not self.is_final and not self.is_container

    @property
    def opaque_only_escape(self):
        """All state-changing exits depend on at least one opaque guard."""
        exits = self.state_changing_outgoing
        return bool(exits) and not self.has_checkable_exit and self.has_opaque_exit

    @property
    def statically_blocked_escape(self):
        """All exits carry a constant guard that is known not to pass."""
        exits = self.state_changing_outgoing
        if not exits or self.has_checkable_exit or self.has_opaque_exit:
            return False
        return all(not edge.statically_available for edge in exits)

    def problem_tags(self):
        tags = []
        if self.missing_exit:
            tags.append("missing_exit")
        if self.opaque_only_escape:
            tags.append("opaque_guard_only")
        if self.statically_blocked_escape:
            tags.append("statically_blocked")
        if self.is_final and not self.has_exit:
            tags.append("terminal_final")
        return tags

    def warning_tags(self):
        """Non-blocking caveats for a state that also has a checkable exit."""
        tags = []
        if self.has_checkable_exit and self.has_opaque_exit:
            tags.append("opaque_guarded_exit")
        if self.is_container and self.has_exit:
            tags.append("container_with_direct_edges")
        return tags

    def all_tags(self):
        return self.problem_tags() + self.warning_tags()


@dataclass(frozen=True)
class PathStep:
    """One trigger of a diagnostic path."""

    trigger: str
    edge: GraphEdge
    configuration: Tuple[str, ...]


@dataclass(frozen=True)
class DiagnosticPath:
    """A concrete trigger sequence from the start configuration to a goal."""

    goal: Tuple[str, ...]
    start: Tuple[str, ...]
    steps: Tuple[PathStep, ...]
    checkable: bool

    @property
    def triggers(self):
        return tuple(step.trigger for step in self.steps)

    @property
    def edges(self):
        return tuple(step.edge for step in self.steps)

    @property
    def opaque_guard_count(self):
        return sum(1 for edge in self.edges for guard in edge.guards
                   if guard.kind is GuardKind.OPAQUE)

    def is_empty(self):
        return not self.steps


@dataclass
class DiagnosticReport:
    """Result of a static machine diagnosis."""

    machine_name: str
    separator: str
    configuration: Tuple[str, ...]
    edges: Tuple[GraphEdge, ...]
    auto_edges: Tuple[GraphEdge, ...]
    findings: Dict[str, StateFinding]
    reachable_configurations: Tuple[Tuple[str, ...], ...]
    reachable_states: FrozenSet[str]
    checkable_reachable_states: FrozenSet[str]
    goal: Tuple[str, ...] = ()
    checkable_path: Optional[DiagnosticPath] = None
    topology_path: Optional[DiagnosticPath] = None
    config_limit_reached: bool = False

    @property
    def recommended(self):
        """The preferred path: a checkable path when one exists, else the
        guard-agnostic topology path (which may contain opaque guards)."""
        return self.checkable_path or self.topology_path

    def active_findings(self):
        """Findings for states active in the diagnosed configuration."""
        active = set(self.configuration)
        result = []
        for state_name, finding in self.findings.items():
            if state_name in active or any(
                    leaf == state_name or leaf.startswith(state_name + self.separator)
                    for leaf in self.configuration):
                if finding.all_tags():
                    result.append(finding)
        return result

    def problem_states(self):
        return [finding for finding in self.findings.values() if finding.problem_tags()]

    def to_dict(self):
        """Return a JSON-friendly, callback-free representation of the report."""
        def edge_dict(edge):
            return {
                "edge_id": edge.edge_id,
                "trigger": edge.trigger,
                "source": edge.source,
                "dest": edge.dest,
                "scope": list(edge.scope),
                "auto": edge.auto,
                "checkable": edge.checkable,
                "guards": [{
                    "name": guard.name,
                    "kind": guard.kind.value,
                    "target": guard.target,
                    "static_value": guard.static_value,
                    "passes_statically": guard.passes_statically,
                } for guard in edge.guards],
            }

        return {
            "machine_name": self.machine_name,
            "separator": self.separator,
            "configuration": list(self.configuration),
            "goal": list(self.goal),
            "edges": [edge_dict(edge) for edge in self.edges],
            "auto_edges": [edge_dict(edge) for edge in self.auto_edges],
            "findings": {name: {
                "in_configuration": finding.in_configuration,
                "is_final": finding.is_final,
                "is_container": finding.is_container,
                "tags": finding.problem_tags(),
                "warning_tags": finding.warning_tags(),
                "outgoing": [edge.edge_id for edge in finding.outgoing],
            } for name, finding in sorted(self.findings.items())},
            "reachable_states": sorted(self.reachable_states),
            "checkable_reachable_states": sorted(self.checkable_reachable_states),
            "checkable_path": None if self.checkable_path is None else {
                "triggers": list(self.checkable_path.triggers),
                "checkable": self.checkable_path.checkable,
                "steps": [{
                    "trigger": step.trigger,
                    "edge_id": step.edge.edge_id,
                    "configuration": list(step.configuration),
                } for step in self.checkable_path.steps],
            },
            "topology_path": None if self.topology_path is None else {
                "triggers": list(self.topology_path.triggers),
                "checkable": self.topology_path.checkable,
                "opaque_guard_count": self.topology_path.opaque_guard_count,
                "steps": [{
                    "trigger": step.trigger,
                    "edge_id": step.edge.edge_id,
                    "configuration": list(step.configuration),
                } for step in self.topology_path.steps],
            },
        }

    def format_text(self):
        """Render a compact English text report (the demo adds a localized view)."""
        lines = []
        lines.append("Transitions static diagnostic: %s" % self.machine_name)
        lines.append("Separator: '%s'" % self.separator)
        lines.append("Current configuration (%d active state(s)):"
                     % len(self.configuration))
        for state_name in self.configuration:
            lines.append("  - %s" % state_name)
        lines.append("")
        lines.append("Graph: %d business edge(s), %d auto convenience edge(s) excluded/included."
                     % (len(self.edges), len(self.auto_edges)))
        lines.append("Topologically reachable states: %d; checkable-reachable: %d."
                     % (len(self.reachable_states), len(self.checkable_reachable_states)))
        lines.append("")
        lines.append("State findings:")
        if not self.findings:
            lines.append("  (no registered states)")
        for name in sorted(self.findings):
            finding = self.findings[name]
            tags = finding.problem_tags()
            marker = " [ACTIVE]" if finding.in_configuration else ""
            lines.append("  - %s%s: %s" % (name, marker, ", ".join(tags) or "ok"))
            for edge in finding.state_changing_outgoing:
                guard_labels = [
                    "%s:%s" % (guard.name, guard.kind.value)
                    for guard in edge.guards
                ]
                guards = ", ".join(guard_labels) or "unguarded"
                lines.append("      %s -> %s via '%s' (%s)" % (
                    edge.source, edge.dest, edge.trigger, guards))
        lines.append("")
        if self.goal:
            lines.append("Goal: %s" % " + ".join(self.goal))
            labeled_paths = (
                ("checkable path", self.checkable_path),
                ("topology path", self.topology_path),
            )
            for label, path in labeled_paths:
                lines.append("%s:" % label)
                if path is None:
                    lines.append("  (no static path found)")
                    continue
                if path.is_empty():
                    lines.append("  (goal already satisfied by current configuration)")
                    continue
                for index, step in enumerate(path.steps, 1):
                    guard_text = " [opaque guards: %s]" % ", ".join(
                        step.edge.guard_names()) if step.edge.has_opaque_guard else ""
                    lines.append("  %d. %s: %s -> %s%s" % (
                        index, step.trigger, step.edge.source, step.edge.dest,
                        guard_text))
        lines.append("")
        lines.append("Side-effect guarantee: analysis only reads graph metadata; "
                     "no guard or business callback was invoked.")
        return "\n".join(lines)


def _guard_name(func):
    if isinstance(func, str):
        return func
    name = getattr(func, "name", None)
    if isinstance(name, str) and name:
        return name
    return getattr(func, "__name__", None) or type(func).__name__ or repr(func)


def _classify_condition(condition):
    func = condition.func
    target = bool(getattr(condition, "target", True))
    static_value = getattr(func, "static_value", None)
    if isinstance(static_value, bool):
        return GuardInfo(
            name=_guard_name(func),
            kind=GuardKind.CONSTANT,
            target=target,
            static_value=static_value,
            raw=func,
        )
    return GuardInfo(
        name=_guard_name(func),
        kind=GuardKind.OPAQUE,
        target=target,
        raw=func,
    )


def _separator_for(machine):
    state_cls = getattr(machine, "state_cls", None)
    separator = getattr(state_cls, "separator", None)
    if separator is None:
        separator = getattr(machine, "separator", "_")
    return separator or "_"


@dataclass
class _Node:
    fq: str
    obj: Any
    path: Tuple[str, ...]
    children: Dict[str, "_Node"] = field(default_factory=dict)
    events: Any = None


def _build_nodes(machine, separator):
    nodes = {}

    def add_state(state_obj, path):
        fq = separator.join(path)
        node = _Node(fq=fq, obj=state_obj, path=tuple(path),
                     events=getattr(state_obj, "events", None))
        nodes[fq] = node
        child_states = getattr(state_obj, "states", None)
        if isinstance(child_states, dict):
            for child_name, child_obj in child_states.items():
                node.children[child_name] = add_state(child_obj, path + (child_name,))
        return node

    for state_name, state_obj in getattr(machine, "states", {}).items():
        path_element = state_name.name if hasattr(state_name, "name") else str(state_name)
        add_state(state_obj, (path_element,))
    return nodes


def _resolve_name(raw, base_path, known, separator):
    if raw is None:
        return None
    if not isinstance(raw, str):
        raw = getattr(raw, "name", None) or str(raw)
    if raw in known:
        return raw
    joined = separator.join(base_path + (raw,)) if base_path else raw
    if joined in known:
        return joined
    suffix = separator + raw
    matches = [fq for fq in known if fq.endswith(suffix)]
    if len(matches) == 1:
        return matches[0]
    if matches:
        return sorted(matches, key=len)[0]
    return joined


def _collect_edges(machine, nodes, separator):
    business_edges = []
    auto_edges = []
    edge_id = 0
    known = set(nodes)

    def ingest(events, scope):
        nonlocal edge_id
        if not events:
            return
        for trigger, event in events.items():
            transition_map = getattr(event, "transitions", None)
            if transition_map is None:
                continue
            for source_key, transitions in transition_map.items():
                for transition in transitions:
                    source = _resolve_name(getattr(transition, "source", source_key),
                                           scope, known, separator)
                    dest = _resolve_name(getattr(transition, "dest", None),
                                         scope, known, separator)
                    guards = tuple(_classify_condition(condition)
                                   for condition in getattr(transition, "conditions", []) or [])
                    edge = GraphEdge(
                        edge_id=edge_id,
                        trigger=str(trigger),
                        source=source,
                        dest=dest,
                        guards=guards,
                        scope=tuple(scope),
                        auto=str(trigger).startswith("to_"),
                    )
                    edge_id += 1
                    if edge.auto:
                        auto_edges.append(edge)
                    else:
                        business_edges.append(edge)

    ingest(getattr(machine, "events", {}), ())
    for node in nodes.values():
        ingest(node.events, node.path)
    return tuple(business_edges), tuple(auto_edges)


def _current_configuration(machine, model):
    if model is None:
        models = getattr(machine, "models", [])
        model = models[0] if models else machine
    attribute = getattr(machine, "model_attribute", "state")
    current = getattr(model, attribute, None)
    if current is None:
        current = getattr(machine, "initial", None)
    if isinstance(current, (list, tuple)):
        configuration = tuple(str(item) for item in current)
    elif current is not None:
        configuration = (str(current),)
    else:
        configuration = ()
    return model, configuration


def _normalize_goal(target):
    if target is None:
        return ()
    if isinstance(target, str):
        return (target,)
    return tuple(str(item) for item in target)


def _state_matches(state_name, goal_name, separator):
    return state_name == goal_name or state_name.endswith(separator + goal_name)


def _goal_satisfied(configuration, goal, separator):
    if not goal:
        return False
    for goal_name in goal:
        if not any(_state_matches(state_name, goal_name, separator)
                   for state_name in configuration):
            return False
    return True


def _expand_destination(dest, nodes, separator):
    node = nodes.get(dest)
    if node is None:
        return (dest,)
    if not node.children:
        return (dest,)
    initial = getattr(node.obj, "initial", None)
    if initial is None:
        leaves = []
        for child in node.children.values():
            leaves.extend(_expand_destination(child.fq, nodes, separator))
        return tuple(dict.fromkeys(leaves)) or (dest,)
    initial_names = initial if isinstance(initial, (list, tuple)) else (initial,)
    expanded = []
    for initial_name in initial_names:
        name = initial_name.name if hasattr(initial_name, "name") else str(initial_name)
        candidate = name if name in nodes else separator.join((dest, name))
        if candidate not in nodes:
            matches = [fq for fq in nodes if fq.endswith(separator + name)]
            if len(matches) == 1:
                candidate = matches[0]
        expanded.extend(_expand_destination(candidate, nodes, separator))
    return tuple(dict.fromkeys(expanded)) or (dest,)


def _apply_edge(configuration, edge, nodes, separator):
    """Return the next configuration frozenset, or ``None`` if not applicable."""
    active = [state_name for state_name in configuration
              if state_name == edge.source
              or state_name.startswith(edge.source + separator)]
    if not active:
        return None
    if edge.dest is None:
        return frozenset(configuration)
    destination_leaves = _expand_destination(edge.dest, nodes, separator)
    removed = set(active)
    return (frozenset(state_name for state_name in configuration if state_name not in removed)
            | frozenset(destination_leaves))


def _reconstruct(parent, goal_config, start_config):
    steps_reversed = []
    current = goal_config
    while current != start_config:
        previous, step = parent[current]
        steps_reversed.append(step)
        current = previous
    steps_reversed.reverse()
    return tuple(steps_reversed)


def _search(start_configuration, edges, nodes, separator, goal, checkable_only, max_configs):
    start = frozenset(start_configuration)
    if _goal_satisfied(start, goal, separator):
        return DiagnosticPath(
            goal=tuple(goal),
            start=tuple(sorted(start)),
            steps=(),
            checkable=True,
        )
    parent = {start: None}
    queue = deque([start])
    limit_reached = False
    while queue:
        current = queue.popleft()
        for edge in edges:
            if checkable_only and not edge.statically_available:
                continue
            following = _apply_edge(current, edge, nodes, separator)
            if following is None or following in parent:
                continue
            step = PathStep(trigger=edge.trigger, edge=edge,
                            configuration=tuple(sorted(following)))
            parent[following] = (current, step)
            if _goal_satisfied(following, goal, separator):
                steps = _reconstruct(parent, following, start)
                checkable = all(step.edge.statically_available for step in steps)
                return DiagnosticPath(goal=tuple(goal), start=tuple(sorted(start)),
                                      steps=steps, checkable=checkable)
            queue.append(following)
            if len(parent) >= max_configs:
                limit_reached = True
                queue.clear()
                break
        if limit_reached:
            break
    return None


def _reachability(start_configuration, edges, nodes, separator, max_configs):
    start = frozenset(start_configuration)
    seen = {start}
    queue = deque([start])
    limit_reached = False
    while queue:
        current = queue.popleft()
        for edge in edges:
            following = _apply_edge(current, edge, nodes, separator)
            if following is None or following in seen:
                continue
            seen.add(following)
            queue.append(following)
            if len(seen) >= max_configs:
                limit_reached = True
                queue.clear()
                break
        if limit_reached:
            break
    configurations = tuple(tuple(sorted(config)) for config in sorted(seen, key=lambda c: sorted(c)))
    states = set()
    for config in seen:
        for state_name in config:
            states.add(state_name)
            parts = state_name.split(separator)
            for index in range(1, len(parts)):
                states.add(separator.join(parts[:index]))
    return configurations, frozenset(states), limit_reached


def diagnose(machine, target=None, model=None, include_auto=False, max_configs=20000):
    """Run a static diagnostic on ``machine`` without invoking any callback.

    Args:
        machine: A :class:`~transitions.core.Machine` or a nested/parallel
            :class:`~transitions.extensions.nesting.HierarchicalMachine`.
        target: Optional goal state name (``str``) or an iterable of state
            names that must all be present in the reached configuration.
            Names may be fully qualified or use the leaf's short name.
        model: The model whose current configuration should be analyzed.
            Defaults to the machine's first attached model (or the machine
            itself when it acts as its own model).
        include_auto: When ``True``, include the automatically generated
            ``to_<state>`` convenience transitions in the graph. They are
            excluded by default because they are navigation shortcuts rather
            than modeled business transitions.
        max_configs: Safety bound for the configuration-space search.

    Returns:
        DiagnosticReport: Structured reachability, findings and path results.

    Note:
        This function only reads graph metadata. Guards and business callbacks
        are never called.
    """
    separator = _separator_for(machine)
    model, configuration = _current_configuration(machine, model)
    nodes = _build_nodes(machine, separator)
    business_edges, auto_edges = _collect_edges(machine, nodes, separator)
    analyzed_edges = business_edges
    if include_auto:
        analyzed_edges = tuple(
            sorted(business_edges + auto_edges, key=lambda edge: edge.edge_id)
        )

    goal = _normalize_goal(target)
    configurations, reachable_states, limit_reached = _reachability(
        configuration, analyzed_edges, nodes, separator, max_configs)
    checkable_edges = tuple(
        edge for edge in analyzed_edges if edge.statically_available
    )
    _, checkable_states, _ = _reachability(
        configuration, checkable_edges, nodes, separator, max_configs)

    findings = {}
    active_set = set(configuration)
    for fq, node in nodes.items():
        state_obj = node.obj
        is_final = bool(getattr(state_obj, "final", False))
        finding = StateFinding(
            state=fq,
            in_configuration=fq in active_set,
            is_final=is_final,
            is_container=bool(node.children),
        )
        findings[fq] = finding
    for edge in analyzed_edges:
        finding = findings.get(edge.source)
        if finding is None:
            finding = StateFinding(state=edge.source,
                                   in_configuration=edge.source in active_set)
            findings[edge.source] = finding
        finding.outgoing.append(edge)
        if edge.dest is not None and edge.dest not in findings:
            findings[edge.dest] = StateFinding(state=edge.dest)

    checkable_path = None
    topology_path = None
    if goal:
        checkable_path = _search(configuration, analyzed_edges, nodes, separator,
                                 goal, checkable_only=True, max_configs=max_configs)
        topology_path = _search(configuration, analyzed_edges, nodes, separator,
                                goal, checkable_only=False, max_configs=max_configs)

    machine_name = getattr(machine, "name", None) or type(machine).__name__
    return DiagnosticReport(
        machine_name=machine_name,
        separator=separator,
        configuration=configuration,
        edges=analyzed_edges,
        auto_edges=auto_edges,
        findings=findings,
        reachable_configurations=configurations,
        reachable_states=reachable_states,
        checkable_reachable_states=checkable_states,
        goal=goal,
        checkable_path=checkable_path,
        topology_path=topology_path,
        config_limit_reached=limit_reached,
    )


def find_path(
    machine, target, model=None, checkable_only=False,
    include_auto=False, max_configs=20000,
):
    """Find one concrete path from the current configuration to ``target``.

    This is a thin convenience wrapper around :func:`diagnose` returning the
    requested :class:`DiagnosticPath` (or ``None`` when no path exists).
    """
    report = diagnose(machine, target=target, model=model,
                      include_auto=include_auto, max_configs=max_configs)
    if checkable_only:
        return report.checkable_path
    return report.topology_path
