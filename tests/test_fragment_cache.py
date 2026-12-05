import jinja2
import pytest
from jinja2 import DictLoader
from jinja2 import Environment
from jinja2.exceptions import TemplateSyntaxError
from jinja2.fragment_cache import FragmentCache
from jinja2.fragment_cache import FragmentCacheExtension


def make_environment(templates=None, *, async_mode=False, cache=None, **kwargs):
    environment = Environment(
        loader=DictLoader(templates or {}),
        extensions=[FragmentCacheExtension],
        enable_async=async_mode,
        **kwargs,
    )
    if cache is not None:
        environment.fragment_cache = cache
    return environment


def new_events(cache, count):
    return cache.events()[count:]


def test_public_exports():
    assert jinja2.FragmentCache is FragmentCache
    assert jinja2.FragmentCacheExtension is FragmentCacheExtension


def test_explicit_cache_hit_and_dependency_explanation():
    calls = 0

    def expensive_fixed_data():
        nonlocal calls
        calls += 1
        return "fixed-layer"

    environment = make_environment()
    cache = environment.fragment_cache
    environment.globals["expensive_fixed_data"] = expensive_fixed_data
    template = environment.from_string(
        '{% fragment_cache "report" depends=version %}'
        "{{ expensive_fixed_data() }}-{{ value }}"
        "{% endfragment_cache %}"
    )

    assert template.render(version="v1", value="a") == "fixed-layer-a"
    assert template.render(version="v1", value="a") == "fixed-layer-a"
    assert calls == 1
    assert [event.outcome for event in cache.events()] == ["recompute", "hit"]

    hit = cache.events()[1]
    assert hit.block == "report"
    assert "命中" in hit.reasons[0]
    assert len(hit.fingerprint["declared_dependencies"]) == 64

    template.render(version="v2", value="a")
    assert calls == 2
    changed = cache.events()[-1]
    assert changed.outcome == "recompute"
    assert any(item["component"] == "declared_dependencies" for item in changed.changed)

    template.render(version="v2", value="b")
    assert calls == 3
    changed = cache.events()[-1]
    assert any(
        item["component"] == "context_variable:value" for item in changed.changed
    )


def test_explicit_context_constraints_boundary():
    environment = make_environment()
    cache = environment.fragment_cache
    template = environment.from_string(
        '{% fragment_cache "scoped" context=["tenant"] %}'
        "{{ tenant }}/{{ user }}"
        "{% endfragment_cache %}"
        '{% fragment_cache "tenant_only" %}{{ tenant }}{% endfragment_cache %}'
    )

    count = len(cache.events())
    assert template.render(tenant="east", user="u1") == "east/u1east"
    assert [event.outcome for event in new_events(cache, count)] == [
        "recompute",
        "recompute",
    ]

    count = len(cache.events())
    assert template.render(tenant="east", user="u1") == "east/u1east"
    assert [event.outcome for event in new_events(cache, count)] == ["hit", "hit"]

    count = len(cache.events())
    assert template.render(tenant="east", user="u2") == "east/u2east"
    assert [event.outcome for event in new_events(cache, count)] == [
        "recompute",
        "hit",
    ]

    count = len(cache.events())
    assert template.render(tenant="west", user="u2") == "west/u2west"
    assert [event.outcome for event in new_events(cache, count)] == [
        "recompute",
        "recompute",
    ]


def test_block_template_artifact_change_invalidates():
    source_v1 = '{% fragment_cache "only" %}{{ "hello" }}{% endfragment_cache %}'
    source_v2 = '{% fragment_cache "only" %}{{ "hello!" }}{% endfragment_cache %}'
    loader = DictLoader({"report.html": source_v1})
    environment = Environment(
        loader=loader, extensions=[FragmentCacheExtension], auto_reload=True
    )
    cache = environment.fragment_cache
    template = environment.get_template("report.html")

    assert template.render() == "hello"
    assert template.render() == "hello"
    assert cache.events()[-1].outcome == "hit"

    loader.mapping["report.html"] = source_v2
    reloaded = environment.get_template("report.html")
    assert reloaded is not template
    assert reloaded.render() == "hello!"

    changed = cache.events()[-1]
    assert changed.outcome == "recompute"
    assert any(item["component"] == "block_artifact" for item in changed.changed)


def test_dynamic_include_target_and_artifact_participate():
    templates = {
        "main.html": (
            '{% fragment_cache "included" depends=request %}'
            "{% include request.template %}"
            "{% endfragment_cache %}"
        ),
        "a.html": "A={{ request.id }}",
        "b.html": "B={{ request.id }}",
    }
    environment = make_environment(templates)
    cache = environment.fragment_cache
    main = environment.get_template("main.html")

    request_a = {"id": 1, "template": "a.html"}
    assert main.render(request=request_a) == "A=1"
    assert main.render(request=request_a) == "A=1"
    assert cache.events()[-1].outcome == "hit"

    request_a2 = {"id": 2, "template": "a.html"}
    assert main.render(request=request_a2) == "A=2"
    changed = cache.events()[-1]
    assert changed.outcome == "recompute"
    assert any(
        item["component"] == "context_variable:request" for item in changed.changed
    )

    templates["a.html"] = "A2={{ request.id }}"
    assert main.render(request=request_a2) == "A2=2"
    changed = cache.events()[-1]
    assert changed.outcome == "recompute"
    assert any(item["component"].startswith("include:") for item in changed.changed)

    request_b = {"id": 2, "template": "b.html"}
    assert main.render(request=request_b) == "B=2"
    changed = cache.events()[-1]
    assert changed.outcome == "recompute"
    assert any(item["component"].startswith("include:") for item in changed.changed)


def test_super_chain_parent_template_change_invalidates():
    templates = {
        "base.html": "{% block content %}BASE-{{ marker }}{% endblock %}",
        "child.html": (
            '{% extends "base.html" %}'
            "{% block content %}"
            '{% fragment_cache "summary" context=["marker"] %}'
            "{{ super() }}-CHILD"
            "{% endfragment_cache %}"
            "{% endblock %}"
        ),
    }
    environment = make_environment(templates)
    cache = environment.fragment_cache
    child = environment.get_template("child.html")

    assert child.render(marker="v1") == "BASE-v1-CHILD"
    assert child.render(marker="v1") == "BASE-v1-CHILD"
    assert cache.events()[-1].outcome == "hit"

    templates["base.html"] = "{% block content %}BASE-V2{% endblock %}"
    assert child.render(marker="v1") == "BASE-V2-CHILD"

    changed = cache.events()[-1]
    assert changed.outcome == "recompute"
    assert any(
        item["component"] == "inheritance:super-chain" for item in changed.changed
    )


def test_undeclared_filter_side_effect_is_never_skipped():
    calls = 0

    def side_effect(value):
        nonlocal calls
        calls += 1
        return f"{value}:{calls}"

    cache = FragmentCache()
    environment = make_environment(cache=cache)
    environment.filters["side_effect"] = side_effect
    template = environment.from_string(
        '{% fragment_cache "audited" %}{{ value|side_effect }}{% endfragment_cache %}'
    )

    assert template.render(value="x") == "x:1"
    assert template.render(value="x") == "x:2"
    assert calls == 2
    assert len(cache.events()) == 2
    assert all(event.outcome == "bypass" for event in cache.events())
    assert all("side_effect" in event.reasons[0] for event in cache.events())


def test_declared_pure_filter_can_be_cached():
    calls = 0

    def pure_format(value):
        nonlocal calls
        calls += 1
        return value.upper()

    cache = FragmentCache(pure_filters={"pure_format"})
    environment = make_environment(cache=cache)
    environment.filters["pure_format"] = pure_format
    template = environment.from_string(
        '{% fragment_cache "formatted" %}{{ value|pure_format }}{% endfragment_cache %}'
    )

    assert template.render(value="abc") == "ABC"
    assert template.render(value="abc") == "ABC"
    assert calls == 1
    assert [event.outcome for event in cache.events()] == ["recompute", "hit"]

    tag_cache = FragmentCache()
    tag_environment = make_environment(cache=tag_cache)
    tag_environment.filters["tag_pure"] = pure_format
    tag_template = tag_environment.from_string(
        '{% fragment_cache "tag_formatted" pure_filters=["tag_pure"] %}'
        "{{ value|tag_pure }}"
        "{% endfragment_cache %}"
    )
    assert tag_template.render(value="def") == "DEF"
    assert tag_template.render(value="def") == "DEF"
    assert calls == 2
    assert [event.outcome for event in tag_cache.events()] == ["recompute", "hit"]


def test_async_render_uses_cache_and_awaits_async_callables(run_async_fn):
    calls = 0

    async def async_fixed_data():
        nonlocal calls
        calls += 1
        return "async-fixed"

    environment = make_environment(async_mode=True)
    cache = environment.fragment_cache
    environment.globals["async_fixed_data"] = async_fixed_data
    template = environment.from_string(
        '{% fragment_cache "async_report" depends=version %}'
        "{{ async_fixed_data() }}"
        "{% endfragment_cache %}"
    )

    async def scenario():
        return [
            await template.render_async(version="a"),
            await template.render_async(version="a"),
            await template.render_async(version="b"),
        ]

    assert run_async_fn(scenario) == [
        "async-fixed",
        "async-fixed",
        "async-fixed",
    ]
    assert calls == 2
    assert [event.outcome for event in cache.events()] == [
        "recompute",
        "hit",
        "recompute",
    ]


def test_nested_explicit_cache_outer_bypasses_to_preserve_inner():
    environment = make_environment()
    cache = environment.fragment_cache
    template = environment.from_string(
        '{% fragment_cache "outer" %}'
        '{% fragment_cache "inner" %}{{ value }}{% endfragment_cache %}'
        "{% endfragment_cache %}"
    )

    assert template.render(value="x") == "x"
    assert template.render(value="x") == "x"
    outcomes = [(event.block, event.outcome) for event in cache.events()]
    assert outcomes == [
        ("outer", "bypass"),
        ("inner", "recompute"),
        ("outer", "bypass"),
        ("inner", "hit"),
    ]


def test_unknown_option_is_syntax_error():
    environment = make_environment()
    source = '{% fragment_cache "x" bogus=1 %}{% endfragment_cache %}'
    with pytest.raises(TemplateSyntaxError, match="unknown fragment_cache option"):
        environment.from_string(source)


def test_tag_accepts_comma_separated_options():
    environment = make_environment()
    cache = environment.fragment_cache
    template = environment.from_string(
        '{% fragment_cache "comma_block", depends=version, context=["tenant"] %}'
        "{{ tenant }}-{{ version }}"
        "{% endfragment_cache %}"
    )

    assert template.render(tenant="east", version=7) == "east-7"
    assert template.render(tenant="east", version=7) == "east-7"
    assert [event.outcome for event in cache.events()] == ["recompute", "hit"]


def test_cache_clear_resets_audit_and_entries():
    environment = make_environment()
    cache = environment.fragment_cache
    template = environment.from_string(
        '{% fragment_cache "clearable" %}{{ value }}{% endfragment_cache %}'
    )
    template.render(value="a")
    template.render(value="a")
    assert cache.hits == 1
    cache.clear()
    assert cache.events() == []
    assert cache.hits == 0
    template.render(value="a")
    assert cache.events()[-1].outcome == "recompute"
