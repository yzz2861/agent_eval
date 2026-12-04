# SPDX-License-Identifier: MIT

import inspect

import attr
import attrs
import pytest

from attrs.exceptions import ComposeConflictError, NotAnAttrsClassError


@attrs.define
class Names:
    first: str
    last: str = "Doe"


@attrs.define
class Contact:
    email: str = ""
    phone: str = ""


@attrs.define
class EmailA:
    email: str = ""


@attrs.define
class EmailB:
    email: str = ""


class TestComposePlan:
    def test_reports_field_sources(self):
        """
        The plan reports which part each field came from.
        """
        plan = attrs.compose_plan("Rule", Names, Contact)

        assert plan.name == "Rule"
        assert plan.parts == (Names, Contact)
        assert plan.field_sources == {
            "first": Names,
            "last": Names,
            "email": Contact,
            "phone": Contact,
        }
        assert plan.source_of("phone") is Contact
        assert plan.source_of("first") is Names
        assert plan.redefinitions == ()
        assert plan.slots is True

    def test_source_of_unknown_field(self):
        """
        source_of() raises KeyError for unknown fields.
        """
        plan = attrs.compose_plan("Rule", Names)

        with pytest.raises(KeyError):
            plan.source_of("nope")

    def test_callable_plan_delegates_to_make_class(self):
        """
        Calling the plan builds an attrs class whose __init__ parameters
        match the plan, in order.
        """
        plan = attrs.compose_plan("Rule", Names, Contact)
        cls = plan()

        assert attrs.has(cls)
        assert cls.__name__ == "Rule"
        assert hasattr(cls, "__slots__")
        assert [f.name for f in attrs.fields(cls)] == [
            "first",
            "last",
            "email",
            "phone",
        ]
        assert plan.parameters == ("first", "last", "email", "phone")

        params = list(inspect.signature(cls.__init__).parameters)
        assert params[1:] == list(plan.parameters)

        inst = cls("Jane", email="j@example.com")
        assert inst.first == "Jane"
        assert inst.last == "Doe"
        assert inst.email == "j@example.com"
        assert inst.phone == ""

    def test_build_equivalent_to_call(self):
        """
        plan.build() and plan() both delegate to make_class.
        """
        plan = attrs.compose_plan("Rule", Names)

        assert attrs.has(plan.build())
        assert attrs.has(plan())

    def test_build_passes_through_attributes_arguments(self):
        """
        Extra keyword arguments are forwarded to make_class / attr.s.
        """
        plan = attrs.compose_plan("Rule", Names)
        cls = plan(frozen=True)

        with pytest.raises(attrs.exceptions.FrozenInstanceError):
            cls("a").first = "b"

    def test_compatible_redefinition_is_recorded(self):
        """
        Identical re-declarations are compatible and reported as
        redefinitions; the field keeps its first position.
        """
        plan = attrs.compose_plan("Rule", EmailA, EmailB)

        assert len(plan.redefinitions) == 1
        redefinition = plan.redefinitions[0]
        assert redefinition.name == "email"
        assert redefinition.previous is EmailA
        assert redefinition.current is EmailB

        (composed,) = plan.fields
        assert composed.origin is EmailB
        assert composed.redefined_from == (EmailA,)

        cls = plan()
        assert [f.name for f in attrs.fields(cls)] == ["email"]
        assert cls().email == ""

    def test_incompatible_redefinition_points_out_both_fields(self):
        """
        Conflicting re-declarations raise ComposeConflictError naming the
        field and both declaring classes.
        """

        @attrs.define
        class DefaultOne:
            x: int = 1

        @attrs.define
        class DefaultTwo:
            x: int = 2

        with pytest.raises(ComposeConflictError) as ei:
            attrs.compose_plan("Rule", DefaultOne, DefaultTwo)

        msg = str(ei.value)
        assert "'x'" in msg
        assert "DefaultOne" in msg
        assert "DefaultTwo" in msg
        assert "default" in msg

    def test_alias_collision_points_out_both_fields(self):
        """
        Two fields sharing one __init__ alias raise ComposeConflictError
        naming both fields and both declaring classes.
        """

        @attrs.define
        class AliasX:
            x: str = attrs.field(alias="v")

        @attrs.define
        class AliasY:
            y: str = attrs.field(alias="v")

        with pytest.raises(ComposeConflictError) as ei:
            attrs.compose_plan("Rule", AliasX, AliasY)

        msg = str(ei.value)
        assert "'v'" in msg
        assert "'x'" in msg
        assert "'y'" in msg
        assert "AliasX" in msg
        assert "AliasY" in msg

    def test_private_attribute_alias_collision(self):
        """
        A private attribute's default alias can collide with another field.
        """

        @attrs.define
        class PrivateX:
            _value: int

        @attrs.define
        class PlainValue:
            value: int

        with pytest.raises(ComposeConflictError) as ei:
            attrs.compose_plan("Rule", PrivateX, PlainValue)

        assert "'value'" in str(ei.value)

    def test_default_order_violation_points_out_both_fields(self):
        """
        A mandatory field following a defaulted one raises
        ComposeConflictError naming both fields and their classes.
        """

        @attrs.define
        class WithDefault:
            a: int = 1

        @attrs.define
        class Mandatory:
            b: int

        with pytest.raises(ComposeConflictError) as ei:
            attrs.compose_plan("Rule", WithDefault, Mandatory)

        msg = str(ei.value)
        assert "'a'" in msg
        assert "'b'" in msg
        assert "WithDefault" in msg
        assert "Mandatory" in msg

    def test_kw_only_mandatory_after_default_is_fine(self):
        """
        Keyword-only mandatory fields may follow defaulted ones.
        """

        @attrs.define
        class WithDefault:
            a: int = 1

        @attrs.define
        class MandatoryKwOnly:
            b: int = attrs.field(kw_only=True)

        plan = attrs.compose_plan("Rule", WithDefault, MandatoryKwOnly)
        cls = plan()

        assert cls(1, b=2).b == 2
        assert plan.parameters == ("a", "b")

    def test_slots_mismatch_requires_explicit_slots(self):
        """
        Parts disagreeing on slots raise ComposeConflictError unless slots=
        is passed explicitly.
        """

        @attrs.define
        class Slotted:
            x: int

        @attrs.define(slots=False)
        class Unslotted:
            y: int

        with pytest.raises(ComposeConflictError) as ei:
            attrs.compose_plan("Rule", Slotted, Unslotted)

        msg = str(ei.value)
        assert "Slotted" in msg
        assert "Unslotted" in msg

        plan = attrs.compose_plan("Rule", Slotted, Unslotted, slots=True)
        assert plan.slots is True
        assert hasattr(plan(), "__slots__")

        plan = attrs.compose_plan("Rule", Slotted, Unslotted, slots=False)
        assert plan.slots is False
        assert not hasattr(plan(), "__slots__")

    def test_non_attrs_part_rejected(self):
        """
        Parts that are not attrs classes are rejected.
        """
        with pytest.raises(NotAnAttrsClassError):
            attrs.compose_plan("Rule", Names, dict)

        with pytest.raises(NotAnAttrsClassError):
            attrs.compose_plan("Rule", Names("a"))

    def test_no_parts_rejected(self):
        """
        At least one part is required.
        """
        with pytest.raises(ValueError, match="at least one"):
            attrs.compose_plan("Rule")

    def test_declaration_order_independence(self):
        """
        Two declaration orders yielding the same composable rule produce
        classes whose accepted parameters match their plans -- and each
        other.
        """

        @attrs.define
        class PartA:
            a: int
            b: str

        @attrs.define
        class PartB:
            c: float

        @attrs.define
        class PartC:
            d: int = 0

        plan_ab = attrs.compose_plan("Rule", PartA, PartB, PartC)
        plan_ba = attrs.compose_plan("Rule", PartB, PartA, PartC)

        cls_ab = plan_ab()
        cls_ba = plan_ba()

        def accepted(cls):
            return {
                name: param.default
                for name, param in inspect.signature(
                    cls.__init__
                ).parameters.items()
                if name != "self"
            }

        # Both classes accept the same parameters with the same defaults.
        assert accepted(cls_ab) == accepted(cls_ba)

        # And each class's parameters match its own plan.
        for plan, cls in [(plan_ab, cls_ab), (plan_ba, cls_ba)]:
            params = list(inspect.signature(cls.__init__).parameters)
            assert params[1:] == list(plan.parameters)
            assert set(plan.parameters) == {"a", "b", "c", "d"}

        # Both classes accept the same keyword arguments.
        kwargs = {"a": 1, "b": "x", "c": 2.0, "d": 3}
        assert attrs.asdict(cls_ab(**kwargs)) == attrs.asdict(cls_ba(**kwargs))

    def test_field_settings_are_preserved(self):
        """
        Converters, validators, metadata, and defaults survive composition.
        """

        @attrs.define
        class Settings:
            x: int = attrs.field(
                converter=int,
                validator=attrs.validators.gt(0),
                metadata={"unit": "kg"},
                default="1",
            )

        cls = attrs.compose_plan("Rule", Settings)()

        inst = cls("2")
        assert inst.x == 2
        assert attrs.fields(cls).x.metadata["unit"] == "kg"

        with pytest.raises(ValueError):
            cls(-1)

        assert cls().x == 1

    def test_factory_defaults_are_preserved(self):
        """
        Factory defaults keep working in the composed class.
        """

        @attrs.define
        class WithFactory:
            items: list = attrs.field(factory=list)

        cls = attrs.compose_plan("Rule", WithFactory)()

        first, second = cls(), cls()
        assert first.items == []
        first.items.append(1)
        assert second.items == []

    def test_init_false_fields_are_not_parameters(self):
        """
        Fields with init=False are composed but not accepted as parameters.
        """

        @attrs.define
        class Derived:
            x: int
            double: int = attrs.field(init=False, default=0)

        plan = attrs.compose_plan("Rule", Derived)

        assert plan.parameters == ("x",)
        assert [f.name for f in plan.fields] == ["x", "double"]
        assert plan()(1).double == 0

    def test_exposed_in_both_namespaces(self):
        """
        The compose API is available from both attr and attrs.
        """
        assert attr.compose_plan is attrs.compose_plan
        assert attr.ComposePlan is attrs.ComposePlan
        assert attr.ComposedField is attrs.ComposedField
        assert attr.FieldRedefinition is attrs.FieldRedefinition
