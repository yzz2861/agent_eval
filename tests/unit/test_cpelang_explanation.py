from cpe.cpe2_3 import CPE2_3
from cpe.cpeset2_3 import CPESet2_3
from cpe.cpelang2_3 import CPELanguage2_3
from cpe.cpelang_explanation import (
    FALSE,
    TRUE,
    UNKNOWN,
    ExplainLimits,
    explain_cpe_language,
)


def cpe_name(part, product, version="1.0"):
    return "cpe:2.3:{0}:acme:{1}:{2}:*:*:*:*:*:*:*".format(
        part, product, version)


def fact(part, product):
    return '<cpe:fact-ref name="{0}" />'.format(cpe_name(part, product))


def logical(operator, contents, negate=False):
    return ('<cpe:logical-test operator="{0}" negate="{1}">{2}'
            '</cpe:logical-test>').format(
                operator, "TRUE" if negate else "FALSE", contents)


def platform(contents):
    return ('<cpe:platform-specification '
            'xmlns:cpe="http://cpe.mitre.org/language/2.0">'
            '<cpe:platform>{0}</cpe:platform>'
            '</cpe:platform-specification>').format(contents)


def values(*items):
    return dict((cpe_name(part, product), value)
                for (part, product), value in items)


def test_all_irreducible_paths_are_returned_with_roles():
    product = fact("a", "agent")
    linux = fact("o", "linux")
    x86 = fact("h", "x86")
    windows = fact("o", "windows")
    x64 = fact("h", "x64")
    expression = platform(logical("AND", product + logical(
        "OR", logical("AND", linux + x86) + logical("AND", windows + x64))))

    result = explain_cpe_language(expression, condition_values=values(
        (("a", "agent"), TRUE),
        (("o", "linux"), TRUE),
        (("h", "x86"), TRUE),
        (("o", "windows"), FALSE),
        (("h", "x64"), FALSE),
    ))

    assert result.status == "complete"
    assert result.matched
    assert result.coverage_ok
    assert result.irreducible
    assert len(result.explanations) == 1
    explanation = result.explanations[0]
    assert [item.cpe_name for item in explanation.product_conditions] == [
        cpe_name("a", "agent")]
    assert sorted(item.cpe_name for item in explanation.environment_conditions) == [
        cpe_name("h", "x86"), cpe_name("o", "linux")]


def test_duplicate_and_subsumed_branches_are_deduplicated():
    expression = platform(logical("OR",
        fact("a", "agent") +
        logical("AND", fact("a", "agent") + fact("o", "linux")) +
        logical("AND", fact("a", "agent") + fact("o", "linux"))))

    result = explain_cpe_language(expression, condition_values=values(
        (("a", "agent"), TRUE),
        (("o", "linux"), TRUE),
    ))

    assert result.status == "complete"
    assert len(result.explanations) == 1
    assert [item.cpe_name for item in result.explanations[0].literals] == [
        cpe_name("a", "agent")]


def test_negation_and_unknown_are_not_collapsed_to_false():
    expression = platform(logical("AND",
        logical("OR", fact("a", "blocked"), negate=True) +
        logical("OR", fact("o", "linux") + fact("o", "windows"))))

    result = explain_cpe_language(expression, condition_values=values(
        (("a", "blocked"), FALSE),
        (("o", "linux"), UNKNOWN),
        (("o", "windows"), TRUE),
    ))

    assert result.status == "complete"
    assert result.matched
    assert result.unknown_preserved
    assert len(result.explanations) == 1
    literals = result.explanations[0].literals
    assert sorted((item.cpe_name, item.expected) for item in literals) == [
        (cpe_name("a", "blocked"), False),
        (cpe_name("o", "windows"), True),
    ]


def test_unknown_required_branch_does_not_produce_a_hit():
    expression = platform(logical(
        "OR", fact("a", "agent") + fact("o", "linux")))

    result = explain_cpe_language(expression, condition_values=values(
        (("a", "agent"), FALSE),
        (("o", "linux"), UNKNOWN),
    ))

    assert result.status == "complete"
    assert result.truth == UNKNOWN
    assert not result.matched
    assert result.explanations == ()


def test_excluded_middle_with_unknown_is_not_treated_as_true():
    expression = platform(logical(
        "AND", fact("a", "agent") + logical(
            "OR", fact("o", "linux") + logical(
                "OR", fact("o", "linux"), negate=True))))

    result = explain_cpe_language(expression, condition_values=values(
        (("a", "agent"), TRUE),
        (("o", "linux"), UNKNOWN),
    ))

    assert result.truth == UNKNOWN
    assert not result.matched
    assert result.explanations == ()


def test_shared_conditions_map_to_every_explanation_using_them():
    shared = fact("a", "agent")
    expression = platform(logical(
        "AND", shared + logical("OR", fact("o", "linux") +
                                      fact("o", "windows"))))

    result = explain_cpe_language(expression, condition_values=values(
        (("a", "agent"), TRUE),
        (("o", "linux"), TRUE),
        (("o", "windows"), TRUE),
    ))

    assert len(result.explanations) == 2
    mappings = [item for item in result.condition_map
                if item.cpe_name == cpe_name("a", "agent")]
    assert len(mappings) == 1
    assert mappings[0].explanation_indices == (0, 1)
    assert result.coverage_ok
    assert result.irreducible


def test_cpe_set_evaluation_preserves_product_and_environment_roles():
    product = cpe_name("a", "agent")
    environment = cpe_name("o", "linux")
    expression = platform(logical("AND", fact("a", "agent") +
                                              fact("o", "linux")))
    cpeset = CPESet2_3()
    cpeset.append(CPE2_3(product))
    cpeset.append(CPE2_3(environment))

    result = CPELanguage2_3(expression).explain_matches(cpeset)

    assert result.matched
    assert result.coverage_ok
    assert result.irreducible
    assert result.explanations[0].product_conditions[0].cpe_name == product
    assert result.explanations[0].environment_conditions[0].cpe_name == environment


def test_bounded_result_is_explicitly_incomplete():
    contents = "".join(fact("a", "agent{0}".format(index))
                       for index in range(8))
    expression = platform(logical("OR", contents))
    condition_values = dict(
        (cpe_name("a", "agent{0}".format(index)), TRUE)
        for index in range(8))

    result = explain_cpe_language(
        expression, condition_values=condition_values,
        limits=ExplainLimits(max_explanations=3, max_work=10000,
                             max_assignments=100000))

    assert result.status == "incomplete"
    assert result.incomplete is not None
    assert result.incomplete.limit_name == "max_explanations"
    assert len(result.explanations) <= 3


def test_bounded_verification_reports_the_untested_domain():
    contents = "".join(fact("a", "agent{0}".format(index))
                       for index in range(12))
    expression = platform(logical("OR", contents))
    condition_values = dict(
        (cpe_name("a", "agent{0}".format(index)),
         TRUE if index == 0 else UNKNOWN)
        for index in range(12))

    result = explain_cpe_language(
        expression, condition_values=condition_values,
        limits=ExplainLimits(max_assignments=100))

    assert result.matched
    assert len(result.explanations) == 1
    assert result.status == "incomplete"
    assert result.incomplete.limit_name == "max_assignments"
    assert "177147" in result.incomplete.message
