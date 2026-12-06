"""Tests for optional declarative macro contract dispatch.

The reconciliation editor story uses three imported templates:

* macro_dispatch/amount_legacy.html -- the first generation, a macro that
  only accepts pre-formatted text (contract legacy-text, priority 10);
* macro_dispatch/amount_modern.html -- the second generation, a macro that
  accepts a structured reconciliation item plus a caller fragment and has a
  keyword default (digits=2) (contract modern-struct, priority 20);
* macro_dispatch/reconciliation_editor.html -- the editor that imports both
  generations and composes them into one priority-ordered dispatch.
"""

import asyncio
from pathlib import Path

import pytest
from jinja2 import DispatchMacro
from jinja2 import macro_dispatch
from jinja2 import MacroContract
from jinja2 import MacroDispatchError
from jinja2 import nodes
from jinja2.environment import Environment
from jinja2.exceptions import TemplateRuntimeError
from jinja2.exceptions import TemplateSyntaxError
from jinja2.loaders import DictLoader
from jinja2.loaders import FileSystemLoader
from jinja2.runtime import Macro

TEMPLATES_DIR = Path(__file__).parent / "res" / "templates"
DISPATCH_DIR = "macro_dispatch"
EDITOR_TEMPLATE = f"{DISPATCH_DIR}/reconciliation_editor.html"
LEGACY_TEMPLATE = f"{DISPATCH_DIR}/amount_legacy.html"
MODERN_TEMPLATE = f"{DISPATCH_DIR}/amount_modern.html"


def money(value, digits=2):
    return f"¥{float(value):,.{digits}f}"


@pytest.fixture
def recon_env():
    env = Environment(loader=FileSystemLoader(TEMPLATES_DIR))
    env.filters["money"] = money
    return env


RECON_CONTEXT = {
    "legacy_text": "1,234.56",
    "recon_item": {"currency": "CNY", "amount": 1234.56},
    "caller_note": "月末核对备注",
}


def _segments(output):
    text_start = output.index('id="text-case"')
    struct_start = output.index('id="struct-case"')
    return output[text_start:struct_start], output[struct_start:]


class TestThreeImportedTemplates:
    def test_amount_format_comes_from_matched_macro(self, recon_env):
        output = recon_env.get_template(EDITOR_TEMPLATE).render(**RECON_CONTEXT)
        text_segment, struct_segment = _segments(output)

        # The text call hits the old generation: the legacy marker and the
        # text-only amount formatting, with no modern format leaking in.
        assert 'data-format="LEGACY_AMOUNT_FORMAT"' in text_segment
        assert 'data-contract="legacy-text"' in text_segment
        assert "旧版金额：1,234.56元（旧账格式）" in text_segment
        assert "NEW_AMOUNT_FORMAT" not in text_segment

        # The structured item + caller + keyword default hits the new
        # generation: money uses the default digits=2 and the caller
        # fragment is rendered inside the macro that actually matched.
        assert 'data-format="NEW_AMOUNT_FORMAT"' in struct_segment
        assert 'data-contract="modern-struct"' in struct_segment
        assert "¥1,234.56" in struct_segment
        assert "精度 2" in struct_segment
        assert 'data-slot="CALLER_SLOT"' in struct_segment
        assert 'data-note="CALLER_NOTE"' in struct_segment
        assert "月末核对备注" in struct_segment
        assert "LEGACY_AMOUNT_FORMAT" not in struct_segment
        assert "旧账格式" not in struct_segment

    def test_imported_generations_expose_contracts(self, recon_env):
        legacy = recon_env.get_template(LEGACY_TEMPLATE).module
        modern = recon_env.get_template(MODERN_TEMPLATE).module

        assert isinstance(legacy.format_amount, DispatchMacro)
        assert isinstance(modern.format_amount, DispatchMacro)

        legacy_candidate = legacy.format_amount.candidates[0]
        modern_candidate = modern.format_amount.candidates[0]

        assert isinstance(legacy_candidate.macro, Macro)
        assert isinstance(modern_candidate.macro, Macro)
        assert legacy_candidate.contract.name == "legacy-text"
        assert legacy_candidate.contract.priority == 10
        assert legacy_candidate.contract.template == LEGACY_TEMPLATE
        assert modern_candidate.contract.name == "modern-struct"
        assert modern_candidate.contract.priority == 20
        assert modern_candidate.contract.template == MODERN_TEMPLATE

    def test_no_match_points_at_call_and_lists_contracts(self, recon_env):
        # Both editor calls receive unsupported shapes (an integer where the
        # legacy contract wants text and the modern contract wants a mapping
        # plus caller).  The text-case call is the first to fail.
        with pytest.raises(MacroDispatchError) as exc_info:
            recon_env.get_template(EDITOR_TEMPLATE).render(
                legacy_text=123,
                recon_item=123,
                caller_note="x",
            )

        error = exc_info.value
        assert issubclass(MacroDispatchError, TemplateRuntimeError)
        assert error.macro_name == "format_amount"
        assert error.location is not None
        assert "line 14" in error.location
        assert "reconciliation_editor.html" in error.location

        message = str(error)
        assert "reconciliation_editor.html" in message
        assert "legacy-text" in message
        assert "modern-struct" in message
        assert "priority=10" in message
        assert "priority=20" in message
        assert LEGACY_TEMPLATE in message
        assert MODERN_TEMPLATE in message
        assert "did not match" in message
        # Candidates are reported in evaluation (priority) order.
        assert message.index("modern-struct") < message.index("legacy-text")
        assert len(error.candidates) == 2

    def test_no_match_driver_over_imports(self, recon_env):
        driver = (
            "{% import 'macro_dispatch/amount_legacy.html' as l %}"
            "{% import 'macro_dispatch/amount_modern.html' as m %}"
            "{% set amt = macro_dispatch(l.format_amount, m.format_amount) %}"
            "{{ amt(98765) }}"
        )
        with pytest.raises(MacroDispatchError) as exc_info:
            recon_env.from_string(driver).render()

        message = str(exc_info.value)
        assert "no macro contract matched for 'format_amount'" in message
        assert "legacy-text" in message and "modern-struct" in message
        assert "amount_legacy.html" in message
        assert "amount_modern.html" in message

    def test_macro_dispatch_helper_merges_imported_groups(self, recon_env):
        legacy = recon_env.get_template(LEGACY_TEMPLATE).module.format_amount
        modern = recon_env.get_template(MODERN_TEMPLATE).module.format_amount

        merged = macro_dispatch(recon_env, legacy, modern)

        assert isinstance(merged, DispatchMacro)
        assert [c.contract.name for c in merged.candidates] == [
            "modern-struct",
            "legacy-text",
        ]

    def test_async_three_imported_templates(self):
        env = Environment(loader=FileSystemLoader(TEMPLATES_DIR), enable_async=True)
        env.filters["money"] = money
        template = env.get_template(EDITOR_TEMPLATE)
        output = asyncio.run(template.render_async(**RECON_CONTEXT))
        text_segment, struct_segment = _segments(output)

        assert "LEGACY_AMOUNT_FORMAT" in text_segment
        assert "NEW_AMOUNT_FORMAT" in struct_segment
        assert "¥1,234.56" in struct_segment
        assert "月末核对备注" in struct_segment


class TestPriorityOrder:
    def test_highest_priority_wins_when_all_match(self):
        env = Environment()
        source = (
            '{% macro pick() priority=10 contract="low" %}LOW{% endmacro %}'
            '{% macro pick() priority=30 contract="high" %}HIGH{% endmacro %}'
            '{% macro pick() priority=20 contract="mid" %}MID{% endmacro %}'
            "{{ pick() }}"
        )
        output = env.from_string(source).render()
        assert "HIGH" in output
        assert "LOW" not in output
        assert "MID" not in output

    def test_equal_priority_keeps_declaration_order(self):
        env = Environment()
        source = (
            '{% macro pick() priority=10 contract="first" %}FIRST{% endmacro %}'
            '{% macro pick() priority=10 contract="second" %}SECOND{% endmacro %}'
            "{{ pick() }}"
        )
        output = env.from_string(source).render()
        assert "FIRST" in output
        assert "SECOND" not in output

    def test_contract_fallthrough_follows_priority(self):
        env = Environment()
        source = (
            '{% macro fmt(value) priority=20 contract="structured" '
            "when value is mapping %}STRUCT:{{ value.kind }}{% endmacro %}"
            '{% macro fmt(value) priority=10 contract="text" '
            "when value is string %}TEXT:{{ value }}{% endmacro %}"
            '{{ fmt("hello") }}|{{ fmt({"kind": "recon"}) }}'
        )
        output = env.from_string(source).render()
        assert "TEXT:hello" in output
        assert "STRUCT:recon" in output

    def test_compiler_builds_runtime_priority_order(self):
        env = Environment()
        template = env.from_string(
            "{% macro f() priority=1 %}one{% endmacro %}"
            "{% macro f() priority=9 %}nine{% endmacro %}"
        )
        group = template.module.f
        assert isinstance(group, DispatchMacro)
        assert [c.contract.priority for c in group.candidates] == [9, 1]


class TestBackwardCompatibility:
    def test_plain_macro_without_clause_is_unchanged(self):
        env = Environment()
        template = env.from_string(
            '{% macro echo(x) %}<{{ x }}>{% endmacro %}{{ echo("ok") }}'
        )
        assert template.render() == "<ok>"

        module = env.from_string("{% macro echo(x) %}<{{ x }}>{% endmacro %}").module
        assert isinstance(module.echo, Macro)
        assert not isinstance(module.echo, DispatchMacro)

    def test_single_contracted_macro_still_calls_normally(self):
        env = Environment()
        template = env.from_string(
            '{% macro shout(text) contract="shout" when text is string %}'
            "{{ text | upper }}{% endmacro %}{{ shout('hi') }}"
        )
        assert template.render() == "HI"

    def test_macro_node_defaults_have_no_dispatch_clause(self):
        env = Environment()
        parsed = env.parse("{% macro f(a, b=2) %}{{ a }}{{ b }}{% endmacro %}")
        macro_node = parsed.find(nodes.Macro)
        assert macro_node is not None
        assert getattr(macro_node, "dispatch_contract", None) is None
        assert macro_node.dispatch_priority is None
        assert macro_node.dispatch_contract_name is None


class TestClauseParsing:
    @pytest.mark.parametrize(
        "source",
        [
            "{% macro f(x) priority=not_an_int %}{% endmacro %}",
            "{% macro f(x) bogus=1 %}{% endmacro %}",
            "{% macro f(x) contract=123 %}{% endmacro %}",
            '{% macro f(x) priority="high" %}{% endmacro %}',
            "{% macro f(x) when %}{% endmacro %}",
        ],
    )
    def test_invalid_dispatch_clause_raises(self, source):
        env = Environment()
        with pytest.raises(TemplateSyntaxError):
            env.parse(source)


class TestPythonAPI:
    def test_dispatch_macro_with_python_contracts(self):
        env = Environment(
            loader=DictLoader(
                {
                    "text.html": (
                        "{% macro fmt(value) %}TEXT[{{ value }}]{% endmacro %}"
                    ),
                    "struct.html": (
                        "{% macro fmt(item) %}STRUCT[{{ item.kind }}]{% endmacro %}"
                    ),
                }
            )
        )
        text_macro = env.get_template("text.html").module.fmt
        struct_macro = env.get_template("struct.html").module.fmt

        group = DispatchMacro(env, "fmt")
        group.add_candidate(
            struct_macro,
            MacroContract(
                name="struct-py",
                priority=20,
                predicate=lambda item: isinstance(item, dict),
                param_names=("item",),
            ),
        )
        group.add_candidate(
            text_macro,
            MacroContract(
                name="text-py",
                priority=10,
                predicate=lambda value: isinstance(value, str),
                param_names=("value",),
            ),
        )

        assert group("hello") == "TEXT[hello]"
        assert group({"kind": "recon"}) == "STRUCT[recon]"

        with pytest.raises(MacroDispatchError) as exc_info:
            group(42)
        message = str(exc_info.value)
        assert exc_info.value.macro_name == "fmt"
        assert "struct-py" in message
        assert "text-py" in message
        assert exc_info.value.candidates[0].contract.name == "struct-py"

    def test_unconditional_contract_matches_every_call(self):
        env = Environment()
        macro = env.from_string("{% macro f(x) %}OK[{{ x }}]{% endmacro %}").module.f
        group = DispatchMacro(env, "f")
        group.add_candidate(macro, MacroContract(name="fallback", priority=0))
        assert group("anything") == "OK[anything]"
