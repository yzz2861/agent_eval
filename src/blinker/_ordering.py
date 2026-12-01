from __future__ import annotations

import collections.abc as c
import heapq
import typing as t

from ._utilities import make_id

#: Identity of a receiver or constraint target, as used by ``Signal``.
NodeId = c.Hashable

#: Directed ordering edges: ``edges[u]`` holds the nodes that must be
#: dispatched after ``u`` (a ``u -> v`` edge means ``u`` is before ``v``).
OrderEdges = dict[NodeId, set[NodeId]]


class OrderingError(ValueError):
    """Raised when ``before``/``after`` constraints cannot be satisfied.

    The only way this is raised is when the constraint graph contains a
    cycle, for example two receivers each declaring that they run before the
    other.
    """


def constraint_target_ids(value: t.Any) -> list[NodeId]:
    """Normalize a ``before``/``after`` argument into receiver identity ids.

    A single target (any object accepted by :func:`make_id`, usually a
    receiver callable) or an iterable of targets may be given. Strings and
    bytes are treated as one target instead of being expanded character by
    character.
    """
    if value is None:
        return []

    if isinstance(value, (str, bytes)) or not isinstance(value, c.Iterable):
        return [make_id(value)]

    return [make_id(target) for target in value]


def add_constraint_edges(
    edges: OrderEdges,
    node: NodeId,
    before: c.Iterable[NodeId],
    after: c.Iterable[NodeId],
) -> None:
    """Add the edges declared by one connection to *edges* in place."""
    for target in before:
        edges.setdefault(node, set()).add(target)

    for target in after:
        edges.setdefault(target, set()).add(node)


def cycle_path(edges: c.Mapping[NodeId, c.Set[NodeId]]) -> list[NodeId] | None:
    """Return the nodes of a cycle in *edges*, repeating the start node at
    the end, or ``None`` when the graph is acyclic.
    """
    white, gray, black = 0, 1, 2
    color: dict[NodeId, int] = {}

    for root in edges:
        if color.get(root, white) != white:
            continue

        color[root] = gray
        path: list[NodeId] = [root]
        stack: list[tuple[NodeId, t.Iterator[NodeId]]] = [
            (root, iter(edges.get(root, ())))
        ]

        while stack:
            node, neighbors = stack[-1]
            descended = False

            for nxt in neighbors:
                state = color.get(nxt, white)

                if state == gray:
                    start = path.index(nxt)
                    return [*path[start:], nxt]

                if state == white:
                    color[nxt] = gray
                    path.append(nxt)
                    stack.append((nxt, iter(edges.get(nxt, ()))))
                    descended = True
                    break

            if not descended:
                color[node] = black
                stack.pop()
                path.pop()

    return None


def sort_receiver_ids(
    ids: c.Iterable[NodeId],
    sequence: c.Mapping[NodeId, int],
    edges: c.Mapping[NodeId, c.Set[NodeId]],
) -> list[NodeId]:
    """Return *ids* in dispatch order.

    Edges from *edges* are hard constraints (``u`` before ``v``). Nodes that
    are not ordered relative to each other are broken by their registration
    sequence from *sequence*, so unconstrained receivers keep the order in
    which they were connected.
    """
    nodes = list(ids)

    if len(nodes) <= 1:
        return nodes

    node_set = set(nodes)
    adjacency: dict[NodeId, list[NodeId]] = {node: [] for node in nodes}
    indegree: dict[NodeId, int] = {node: 0 for node in nodes}
    has_constraint = False

    for node in nodes:
        for target in edges.get(node, ()):
            if target in node_set:
                adjacency[node].append(target)
                indegree[target] += 1
                has_constraint = True

    if not has_constraint:
        return sorted(nodes, key=lambda node: sequence.get(node, 0))

    # ``(sequence, tie_breaker, node)`` keeps the heap comparable even when
    # node ids have different types; sequence values are unique for connected
    # receivers anyway.
    ready: list[tuple[int, int, NodeId]] = []
    for tie_breaker, node in enumerate(nodes):
        if indegree[node] == 0:
            heapq.heappush(ready, (sequence.get(node, 0), tie_breaker, node))

    ordered: list[NodeId] = []
    tie_breaker = len(nodes)

    while ready:
        _, _, node = heapq.heappop(ready)
        ordered.append(node)

        for target in adjacency[node]:
            indegree[target] -= 1

            if indegree[target] == 0:
                heapq.heappush(ready, (sequence.get(target, 0), tie_breaker, target))
                tie_breaker += 1

    if len(ordered) != len(nodes):
        cycle = cycle_path(edges)
        detail = " -> ".join(repr(node) for node in cycle) if cycle else ""
        raise OrderingError(
            "Cannot dispatch receivers in before/after order: constraint "
            f"cycle detected{': ' + detail if detail else '.'}"
        )

    return ordered
