import pytest
from jinja2 import compose_segments
from jinja2 import CompositionConfigurationError
from jinja2 import CompositionCycleError
from jinja2 import DictLoader
from jinja2 import Environment
from jinja2 import SegmentComposition
from jinja2 import SegmentSource
from markupsafe import Markup

CONTRACT_TEMPLATES = {
    "contract/base.html": (
        "合同正文|{% block clause %}基础块[{{ base_copy }}]{% endblock %}"
        "|{% block signature %}签署区{% endblock %}"
    ),
    "partners/acme.html": (
        "{% block clause %}合作方文案[{{ partner_copy }}]引用 -> "
        "{{ super() }}{% endblock %}"
    ),
    "campaigns/summer.html": (
        "{% block clause %}活动文案[{{ campaign_copy }}]引用 -> "
        "{{ super() }}{% endblock %}"
    ),
}

CONTRACT_PRIORITY = ("campaign", "partner", "base")


def make_contract_composition(environment=None, autoescape=False):
    if environment is None:
        environment = Environment(
            loader=DictLoader(CONTRACT_TEMPLATES), autoescape=autoescape
        )
    return SegmentComposition(
        environment,
        [
            SegmentSource("base", "contract/base.html"),
            SegmentSource("partner", "partners/acme.html"),
            SegmentSource("campaign", "campaigns/summer.html"),
        ],
        priority=CONTRACT_PRIORITY,
    )


def test_campaign_partner_base_super_order_is_exact():
    composition = make_contract_composition()

    assert composition.block_sources("clause") == (
        "campaign",
        "partner",
        "base",
    )

    result = composition.render(
        campaign_copy="夏日优惠",
        partner_copy="ACME合作条款",
        base_copy="标准合同条款",
    )

    assert result == (
        "合同正文|"
        "活动文案[夏日优惠]引用 -> "
        "合作方文案[ACME合作条款]引用 -> "
        "基础块[标准合同条款]"
        "|签署区"
    )


def test_unoverridden_block_uses_base_and_repeated_renders_are_stable():
    composition = make_contract_composition()

    first = composition.render(
        campaign_copy="活动一", partner_copy="合作一", base_copy="基础一"
    )
    second = composition.render(
        campaign_copy="活动二", partner_copy="合作二", base_copy="基础二"
    )

    assert first.endswith("|签署区")
    assert second.endswith("|签署区")
    assert "活动一" in first and "基础一" in first
    assert "活动二" in second and "基础二" in second
    assert (
        composition.render(
            campaign_copy="活动一", partner_copy="合作一", base_copy="基础一"
        )
        == first
    )


def test_scoped_loop_variables_reach_every_super_layer():
    environment = Environment(
        loader=DictLoader(
            {
                "base.html": (
                    "{% for item in items %}<p>"
                    "{% block paragraph scoped %}{{ item }}-base{% endblock %}"
                    "</p>{% endfor %}"
                ),
                "partner.html": (
                    "{% block paragraph %}partner:{{ item }}>{{ super() }}"
                    "{% endblock %}"
                ),
                "campaign.html": (
                    "{% block paragraph %}campaign:{{ item }}>{{ super() }}"
                    "{% endblock %}"
                ),
            }
        )
    )
    composition = SegmentComposition(
        environment,
        [
            SegmentSource("base", "base.html"),
            SegmentSource("partner", "partner.html"),
            SegmentSource("campaign", "campaign.html"),
        ],
        priority=["campaign", "partner", "base"],
    )

    assert composition.render(items=["甲", "乙"]) == (
        "<p>campaign:甲>partner:甲>甲-base</p><p>campaign:乙>partner:乙>乙-base</p>"
    )


def test_super_super_can_skip_an_intermediate_source():
    environment = Environment()
    composition = SegmentComposition(
        environment,
        [
            SegmentSource("base", source="{% block clause %}BASE{% endblock %}"),
            SegmentSource(
                "partner",
                source="{% block clause %}PARTNER {{ super() }}{% endblock %}",
            ),
            SegmentSource(
                "campaign",
                source="{% block clause %}CAMPAIGN {{ super.super() }}{% endblock %}",
            ),
        ],
        priority=["campaign", "partner", "base"],
    )

    assert composition.render() == "CAMPAIGN BASE"


@pytest.mark.parametrize(
    ("autoescape", "expected_fragment"),
    [
        (
            True,
            "活动文案[&lt;script&gt;]引用 -> "
            "合作方文案[&lt;b&gt;]引用 -> "
            "基础块[&lt;i&gt;]",
        ),
        (
            False,
            "活动文案[<script>]引用 -> 合作方文案[<b>]引用 -> 基础块[<i>]",
        ),
    ],
)
def test_escaping_follows_composition_environment(autoescape, expected_fragment):
    composition = make_contract_composition(autoescape=autoescape)

    result = composition.render(
        campaign_copy="<script>",
        partner_copy="<b>",
        base_copy="<i>",
    )

    assert expected_fragment in result


def test_markup_values_remain_safe_under_autoescape():
    composition = make_contract_composition(autoescape=True)

    result = composition.render(
        campaign_copy=Markup("<strong>活动</strong>"),
        partner_copy="合作方",
        base_copy="基础",
    )

    assert "活动文案[<strong>活动</strong>]" in result
    assert "&lt;strong&gt;" not in result


def test_accepts_compiled_templates_mapping_and_convenience_function():
    environment = Environment()
    base = environment.from_string("{% block x %}base{% endblock %}")
    partner = environment.from_string(
        "{% block x %}partner {{ super() }}{% endblock %}"
    )
    campaign = environment.from_string(
        "{% block x %}campaign {{ super() }}{% endblock %}"
    )

    composition = compose_segments(
        environment,
        {
            "base": base,
            "partner": SegmentSource("partner", template=partner),
            "campaign": SegmentSource("campaign", source=campaign),
        },
        priority=["campaign", "partner", "base"],
    )

    assert composition.render() == "campaign partner base"


def test_dependency_cycle_is_reported_with_source_chain_before_render():
    environment = Environment()
    sources = [
        SegmentSource(
            "campaign",
            source="{% block clause %}campaign{% endblock %}",
            depends_on=["partner"],
        ),
        SegmentSource(
            "partner",
            source="{% block clause %}partner{% endblock %}",
            depends_on=["campaign"],
        ),
    ]

    with pytest.raises(CompositionCycleError) as exc_info:
        SegmentComposition(environment, sources, priority=["campaign", "partner"])

    error = exc_info.value
    assert error.cycle == ("campaign", "partner")
    assert "campaign -> partner -> campaign" in str(error)
    assert issubclass(CompositionCycleError, Exception)


def test_self_cycle_and_unknown_dependency_are_rejected():
    environment = Environment()

    with pytest.raises(CompositionCycleError, match="self -> self"):
        SegmentComposition(
            environment,
            [
                SegmentSource(
                    "self",
                    source="{% block x %}self{% endblock %}",
                    depends_on=["self"],
                )
            ],
            priority=["self"],
        )

    with pytest.raises(CompositionConfigurationError, match="unknown source 'missing'"):
        SegmentComposition(
            environment,
            [
                SegmentSource(
                    "campaign",
                    source="{% block x %}campaign{% endblock %}",
                    depends_on=["missing"],
                )
            ],
            priority=["campaign"],
        )


@pytest.mark.parametrize(
    "priority",
    [
        ["campaign", "partner"],
        ["campaign", "partner", "base", "extra"],
        ["campaign", "campaign", "partner", "base"],
    ],
)
def test_priority_must_match_unique_sources(priority):
    environment = Environment()
    sources = [
        SegmentSource("campaign", source="{% block x %}c{% endblock %}"),
        SegmentSource("partner", source="{% block x %}p{% endblock %}"),
        SegmentSource("base", source="{% block x %}b{% endblock %}"),
    ]

    with pytest.raises(CompositionConfigurationError):
        SegmentComposition(environment, sources, priority=priority)


def test_duplicate_source_names_are_rejected():
    environment = Environment()
    sources = [
        SegmentSource("same", source="{% block x %}first{% endblock %}"),
        SegmentSource("same", source="{% block x %}second{% endblock %}"),
    ]

    with pytest.raises(CompositionConfigurationError, match="unique"):
        SegmentComposition(environment, sources, priority=["same"])


def test_async_composition_preserves_order(run_async_fn):
    environment = Environment(loader=DictLoader(CONTRACT_TEMPLATES), enable_async=True)
    composition = make_contract_composition(environment)

    async def render():
        return await composition.render_async(
            campaign_copy="异步活动",
            partner_copy="异步合作方",
            base_copy="异步基础",
        )

    assert run_async_fn(render) == (
        "合同正文|"
        "活动文案[异步活动]引用 -> "
        "合作方文案[异步合作方]引用 -> "
        "基础块[异步基础]"
        "|签署区"
    )
