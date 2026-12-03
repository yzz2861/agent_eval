# SPDX-License-Identifier: MIT

"""
Tests for `attrs.asdict`'s *retain_references* and the companion
`attrs.restore_references`.
"""

import pytest

import attr
import attrs


@attrs.define
class Rule:
    """A mutable alert-routing rule that routes may share."""

    name: str
    threshold: int = 0


@attrs.define
class Route:
    target: str
    rule: Rule


@attrs.define
class Router:
    routes: list


@attrs.define
class Node:
    name: str
    peer: object = None


@attrs.frozen
class FrozenRule:
    name: str


@attrs.define
class FrozenRoute:
    target: str
    rule: FrozenRule


def _router():
    """
    Two routes sharing one mutable rule, plus a third route with an
    equal-but-independent rule.
    """
    shared = Rule("shared", 1)
    independent = Rule("shared", 1)
    return Router(
        [
            Route("a", shared),
            Route("b", shared),
            Route("c", independent),
        ]
    )


class TestRetainReferences:
    def test_shared_identity_preserved(self):
        """
        After a roundtrip, the two routes that shared a rule share one
        again, while the equal-but-independent route keeps its own.
        """
        data = attrs.asdict(_router(), retain_references=True)

        restored = attrs.restore_references(data)
        route_a, route_b, route_c = restored.routes

        assert route_a.rule is route_b.rule
        assert route_c.rule is not route_a.rule
        assert route_c.rule == route_a.rule

    def test_mutation_of_shared_node_is_visible_everywhere(self):
        """
        Mutating the restored shared rule affects both routes that
        reference it, but not the independent lookalike.
        """
        data = attrs.asdict(_router(), retain_references=True)
        restored = attrs.restore_references(data)

        restored.routes[0].rule.threshold = 99

        assert restored.routes[1].rule.threshold == 99
        assert restored.routes[2].rule.threshold == 1

    def test_unshared_structure_has_no_identities(self):
        """
        Structures without sharing contain neither definitions nor
        references -- only genuinely shared nodes carry an identity.
        """
        router = Router([Route("a", Rule("x")), Route("b", Rule("y"))])

        data = attrs.asdict(router, retain_references=True)

        def walk(node):
            if isinstance(node, dict):
                assert "__attrs_def__" not in node
                assert "__attrs_ref__" not in node
                for v in node.values():
                    walk(v)
            elif isinstance(node, list):
                for i in node:
                    walk(i)

        walk(data)
        assert attrs.restore_references(data) == router

    def test_shared_container_identity_preserved(self):
        """
        A builtin container shared between two fields is shared again
        after the roundtrip.
        """
        shared = [Rule("r")]
        router = Router([Route("a", Rule("x"))])
        holder = Node(
            "holder",
            peer={"left": shared, "right": shared, "router": router},
        )

        restored = attrs.restore_references(
            attrs.asdict(holder, retain_references=True)
        )

        assert restored.peer["left"] is restored.peer["right"]
        assert restored.peer["router"].routes[0].rule.name == "x"

    def test_frozen_instances(self):
        """
        Frozen classes are reconstructed bypassing their __init__ and
        keep shared identities.
        """
        shared = FrozenRule("f")
        holder = Node(
            "h", peer=[FrozenRoute("a", shared), FrozenRoute("b", shared)]
        )

        restored = attrs.restore_references(
            attrs.asdict(holder, retain_references=True)
        )

        assert restored.peer[0].rule is restored.peer[1].rule
        assert restored.peer[0].rule == shared

    def test_attr_namespace(self):
        """
        The classic attr namespace exposes the same functionality.
        """
        data = attr.asdict(_router(), retain_references=True)
        restored = attr.restore_references(data)

        assert restored.routes[0].rule is restored.routes[1].rule

    def test_classes_registry(self):
        """
        Classes that can't be imported (e.g. locals) can be supplied
        using the *classes* argument.
        """

        @attrs.define
        class Local:
            rule: Rule

        shared = Rule("shared")
        holder = Node("h", peer=[Local(shared), Local(shared)])
        data = attrs.asdict(holder, retain_references=True)

        restored = attrs.restore_references(data, classes=[Local, Rule])

        assert restored.peer[0].rule is restored.peer[1].rule

    def test_unresolvable_class_reported(self):
        """
        A class that can neither be imported nor found in *classes* ends
        up in the report.
        """

        @attrs.define
        class Local:
            rule: Rule

        data = attrs.asdict(Local(Rule("r")), retain_references=True)

        with pytest.raises(attrs.exceptions.UnrestorableError) as ei:
            attrs.restore_references(data)

        assert any("Local" in p for p in ei.value.problems)


class TestCycles:
    def test_cycle_roundtrip(self):
        """
        Reference cycles between attrs instances survive the roundtrip.
        """
        a = Node("a")
        b = Node("b")
        a.peer = b
        b.peer = a

        restored = attrs.restore_references(
            attrs.asdict(a, retain_references=True)
        )

        assert restored.peer.peer is restored
        assert restored.peer.name == "b"

    def test_cycle_through_list(self):
        """
        Cycles running through mutable containers are reconstructed.
        """
        box = Node("box", peer=[])
        box.peer.append(box)

        restored = attrs.restore_references(
            attrs.asdict(box, retain_references=True)
        )

        assert restored.peer[0] is restored

    def test_cycle_not_allowed(self):
        """
        With allow_cycles=False, a cycle raises ReferenceCycleError while
        mere sharing is still fine.
        """
        a = Node("a")
        a.peer = a

        with pytest.raises(attrs.exceptions.ReferenceCycleError):
            attrs.asdict(a, retain_references=True, allow_cycles=False)

        # Sharing without a cycle is not a cycle.
        data = attrs.asdict(
            _router(), retain_references=True, allow_cycles=False
        )
        restored = attrs.restore_references(data)
        assert restored.routes[0].rule is restored.routes[1].rule

    def test_cycle_through_immutable_container_reported(self):
        """
       A cycle through an immutable container serializes fine, but
       cannot be reconstructed and is reported.
       """
        inner = []
        holder = Node("h", peer=(inner,))
        # Close a cycle that runs through the tuple itself.
        inner.append(holder.peer)

        data = attrs.asdict(holder, retain_references=True)

        with pytest.raises(attrs.exceptions.UnrestorableError) as ei:
            attrs.restore_references(data)

        assert any("immutable" in p for p in ei.value.problems)


class TestRestoreReports:
    def test_filtered_required_field_reported(self):
        """
        A field without a default that has been filtered out during
        serialization is reported on restore.
        """
        data = attrs.asdict(
            _router(),
            retain_references=True,
            filter=lambda a, v: a.name != "name",
        )

        with pytest.raises(attrs.exceptions.UnrestorableError) as ei:
            attrs.restore_references(data)

        assert any("'name'" in p for p in ei.value.problems)

    def test_filtered_field_with_default_uses_default(self):
        """
        A filtered-out field that has a default is restored to its
        default instead of being reported.
        """
        data = attrs.asdict(
            _router(),
            retain_references=True,
            filter=lambda a, v: a.name != "threshold",
        )

        restored = attrs.restore_references(data)

        assert restored.routes[0].rule.threshold == 0
        assert restored.routes[0].rule is restored.routes[1].rule

    def test_dangling_reference_reported(self):
        """
        A reference whose definition got lost (e.g. filtered out or
        dropped in transit) is reported.
        """
        data = attrs.asdict(_router(), retain_references=True)
        # Lose the node that defines the shared rule.
        del data["routes"][0]

        with pytest.raises(attrs.exceptions.UnrestorableError) as ei:
            attrs.restore_references(data)

        assert any("reference" in p for p in ei.value.problems)

    def test_problems_are_listed_in_message(self):
        """
        The exception message contains the collected problems.
        """
        with pytest.raises(attrs.exceptions.UnrestorableError) as ei:
            attrs.restore_references({"__attrs_ref__": 42})

        assert "42" in str(ei.value)
        assert ei.value.problems
