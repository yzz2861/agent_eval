# SPDX-License-Identifier: MIT

"""
Tests for `attrs.check_factory` / `attrs.adapt_factory`: compatibility
validation and call adaptation for third-party factory callables.
"""

import attrs
import pytest

from attrs.exceptions import IncompatibleFactoryError, NotAnAttrsClassError


class TestBillingPluginDemo:
    """
    The motivating scenario: a third-party billing plugin provides its own
    factory function and promises to accept configuration delivered
    according to an attrs class declaration.
    """

    @pytest.fixture
    def demo(self):
        """
        An attrs class with inheritance, an alias, a keyword-only field,
        and a custom default factory; plus a compatible plugin factory.
        """
        factory_calls = []

        def make_request_id():
            factory_calls.append(())
            return f"req-{len(factory_calls)}"

        @attrs.define
        class BillingConfig:
            api_key: str
            retries: int = 3

        @attrs.define
        class PluginConfig(BillingConfig):
            endpoint: str = attrs.field(kw_only=True, alias="url")
            request_id: str = attrs.field(
                default=attrs.Factory(make_request_id)
            )

        received = {}

        def plugin_factory(
            api_key, retries=1, url="http://localhost", request_id=""
        ):
            received.update(
                api_key=api_key,
                retries=retries,
                url=url,
                request_id=request_id,
            )
            return "billing-client"

        return PluginConfig, plugin_factory, received, factory_calls

    def test_check_does_not_construct_anything(self, demo):
        """
        Validation is load-time only: no instance is built and no default
        factory runs.
        """
        cls, factory, _, factory_calls = demo

        assert attrs.check_factory(cls, factory) is None

        assert factory_calls == []

    def test_delivery_triggers_default_factory_exactly_once(self, demo):
        """
        A normal delivery resolves the custom default factory once and
        maps the config onto the plugin signature, alias included.
        """
        cls, factory, received, factory_calls = demo

        deliver = attrs.adapt_factory(cls, factory)
        assert factory_calls == []  # adapting constructs nothing either

        result = deliver(
            {"api_key": "secret", "endpoint": "https://pay.example"}
        )

        assert result == "billing-client"
        assert received == {
            "api_key": "secret",
            # The attrs default is delivered, not the plugin's own.
            "retries": 3,
            # The kw-only field arrives under its init alias.
            "url": "https://pay.example",
            "request_id": "req-1",
        }
        assert len(factory_calls) == 1

    def test_delivery_with_explicit_value_skips_default_factory(self, demo):
        """
        If the config provides a value, the default factory is not called.
        """
        cls, factory, received, factory_calls = demo
        deliver = attrs.adapt_factory(cls, factory)

        deliver(
            {"api_key": "k", "endpoint": "https://x", "request_id": "given"}
        )

        assert received["request_id"] == "given"
        assert factory_calls == []

    def test_missing_required_parameter_reported_at_load_time(self, demo):
        """
        A plugin whose signature lacks one required parameter fails at
        load time, and the error names the field.
        """
        cls, _, _, _ = demo

        def broken_factory(
            retries=1, url="http://localhost", request_id=""
        ): ...  # forgot the inherited, required api_key parameter

        with pytest.raises(IncompatibleFactoryError) as exc_info:
            attrs.check_factory(cls, broken_factory)

        assert exc_info.value.missing == ("api_key",)
        assert "api_key" in str(exc_info.value)

        with pytest.raises(IncompatibleFactoryError):
            attrs.adapt_factory(cls, broken_factory)


@attrs.define
class _Base:
    name: str
    _token: str = attrs.field(alias="token")


@attrs.define
class _Child(_Base):
    timeout: int = attrs.field(default=30, kw_only=True)


class TestCheckFactory:
    def test_inherited_fields_and_aliases(self):
        """
        Inherited fields participate, private-name mangling and explicit
        aliases are honored.
        """
        seen = {}

        def factory(name, token, timeout=1):
            seen.update(name=name, token=token, timeout=timeout)

        attrs.check_factory(_Child, factory)
        attrs.adapt_factory(_Child, factory)(
            {"name": "n", "_token": "t", "timeout": 5}
        )

        assert seen == {"name": "n", "token": "t", "timeout": 5}

    def test_var_keyword_factory_accepts_everything(self):
        """
        A factory taking **kwargs is compatible with any attrs class.
        """

        def factory(**kwargs):
            return kwargs

        attrs.check_factory(_Child, factory)
        result = attrs.adapt_factory(_Child, factory)(
            {"name": "n", "_token": "t"}
        )

        assert result == {"name": "n", "token": "t", "timeout": 30}

    def test_positional_only_parameter(self):
        """
        Positional-only factory parameters are matched by alias and
        delivered positionally.
        """

        def factory(name, token, /, timeout=1):
            return name, token, timeout

        attrs.check_factory(_Child, factory)
        assert attrs.adapt_factory(_Child, factory)(
            {"name": "n", "_token": "t"}
        ) == ("n", "t", 30)

    def test_kw_only_field_vs_positional_only_parameter(self):
        """
        A keyword-only field cannot be delivered to a positional-only
        parameter.
        """

        @attrs.define
        class Cfg:
            x: int = attrs.field(kw_only=True)

        def factory(x, /): ...

        with pytest.raises(IncompatibleFactoryError) as exc_info:
            attrs.check_factory(Cfg, factory)

        assert exc_info.value.missing == ("x",)

    def test_unsatisfied_factory_parameter(self):
        """
        A required factory parameter that no field maps to is reported.
        """

        def factory(name, token, extra): ...

        with pytest.raises(IncompatibleFactoryError) as exc_info:
            attrs.check_factory(_Child, factory)

        assert exc_info.value.unsatisfied == ("extra",)
        assert "extra" in str(exc_info.value)

    def test_optional_field_not_accepted_is_skipped(self):
        """
        Optional fields the factory does not accept are omitted, so the
        factory's own default applies.
        """

        def factory(name, token):
            return name, token

        attrs.check_factory(_Child, factory)
        assert attrs.adapt_factory(_Child, factory)(
            {"name": "n", "_token": "t"}
        ) == ("n", "t")

    def test_not_an_attrs_class(self):
        """
        Plain classes are rejected.
        """

        class Plain:
            pass

        with pytest.raises(NotAnAttrsClassError):
            attrs.check_factory(Plain, lambda: None)


class TestAdaptFactoryDelivery:
    def test_keyword_config_and_defaults(self):
        """
        Config can be passed as keyword arguments; omitted fields fall
        back to the attrs defaults.
        """

        def factory(name, token, timeout=1):
            return name, token, timeout

        deliver = attrs.adapt_factory(_Child, factory)

        assert deliver(name="n", _token="t") == ("n", "t", 30)

    def test_missing_required_field_at_delivery(self):
        """
        Omitting a required field at delivery time raises TypeError.
        """

        def factory(name, token, timeout=1): ...

        deliver = attrs.adapt_factory(_Child, factory)

        with pytest.raises(TypeError, match="missing required field"):
            deliver({"name": "n"})

    def test_unknown_field_rejected(self):
        """
        Config keys that are not fields of the class raise TypeError.
        """

        def factory(**kwargs): ...

        deliver = attrs.adapt_factory(_Child, factory)

        with pytest.raises(TypeError, match="unknown fields"):
            deliver({"name": "n", "_token": "t", "nope": 1})

    def test_undeliverable_field_rejected(self):
        """
        Passing a value for an optional field the factory does not accept
        raises TypeError instead of silently dropping it.
        """

        def factory(name, token): ...

        deliver = attrs.adapt_factory(_Child, factory)

        with pytest.raises(TypeError, match="does not accept fields"):
            deliver({"name": "n", "_token": "t", "timeout": 5})

    def test_takes_self_default_cannot_be_resolved(self):
        """
        Factory defaults with takes_self=True need an instance, so they
        cannot be resolved by the adapter.
        """

        @attrs.define
        class Cfg:
            x: list = attrs.field(
                default=attrs.Factory(lambda self: [], takes_self=True)
            )

        def factory(x): ...

        deliver = attrs.adapt_factory(Cfg, factory)

        with pytest.raises(TypeError, match="takes_self"):
            deliver({})

    def test_adapter_exposes_wrapped_factory(self):
        """
        The adapter points at the original factory via __wrapped__.
        """

        def factory(name, token): ...

        deliver = attrs.adapt_factory(_Child, factory)

        assert deliver.__wrapped__ is factory
        assert "_Child" in repr(deliver)
