import os

from cpe.cpeaudit import CPEAudit2_3

TEST_DIR = os.path.dirname(os.path.abspath(__file__))
EXPR_XML = os.path.join(TEST_DIR, "..", "expression2_3.xml")
EXPR_JSON = os.path.join(TEST_DIR, "..", "expression2_3.json")

SOLARIS_58 = "cpe:2.3:o:sun:solaris:5.8:*:*:*:*:*:*:*"
SOLARIS_59 = "cpe:2.3:o:sun:solaris:5.9:*:*:*:*:*:*:*"
WEBLOGIC_81 = "cpe:2.3:a:bea:weblogic:8.1:*:*:*:*:*:*:*"


def _wrap(inner):
    return ('<cpe:platform-specification '
            'xmlns:cpe="http://cpe.mitre.org/language/2.0">'
            '<cpe:platform id="p1">{0}</cpe:platform>'
            '</cpe:platform-specification>'.format(inner))


def test_full_coverage_needs_no_material():
    """TEST: records covering the whole expression decide it at once."""
    audit = CPEAudit2_3(EXPR_XML, isFile=True)
    report = audit.reverse_evaluate([SOLARIS_59, WEBLOGIC_81])
    assert report.conclusion is True
    assert report.determined
    assert report.material(True) == []
    assert report.material(False) == []
    assert len(report.established) == 2
    assert len(report.open_items) == 1


def test_partial_records_minimal_material():
    """TEST: partial records leave the conclusion undetermined and the
    minimal material is the single missing fact-ref, reserved on-site."""
    audit = CPEAudit2_3(EXPR_XML, isFile=True)
    report = audit.reverse_evaluate([SOLARIS_59])
    assert report.conclusion is None
    assert not report.determined

    plans = report.material(True)
    assert len(plans) == 1
    plan = plans[0]
    assert plan.items == (WEBLOGIC_81,)
    assert plan.onsite == WEBLOGIC_81
    assert plan.documentary == ()

    # The satisfied leaf keeps the candidate record as evidence
    established = {i.name: i for i in report.established}
    assert SOLARIS_59 in established
    assert len(established[SOLARIS_59].candidates) == 1


def test_shared_subexpression_keeps_multiple_candidate_sets():
    """TEST: a logically shared subexpression is evaluated once, so the
    minimal material keeps two alternative single-item evidence sets."""
    expr = _wrap(
        '<cpe:logical-test operator="AND" negate="FALSE">'
        '<cpe:logical-test operator="OR" negate="FALSE">'
        '<cpe:fact-ref name="cpe:2.3:a:vendor:prod_a:1.0:*:*:*:*:*:*:*"/>'
        '<cpe:fact-ref name="cpe:2.3:a:vendor:prod_b:1.0:*:*:*:*:*:*:*"/>'
        '</cpe:logical-test>'
        '<cpe:logical-test operator="OR" negate="FALSE">'
        '<cpe:fact-ref name="cpe:2.3:a:vendor:prod_a:1.0:*:*:*:*:*:*:*"/>'
        '<cpe:fact-ref name="cpe:2.3:a:vendor:prod_b:1.0:*:*:*:*:*:*:*"/>'
        '</cpe:logical-test>'
        '</cpe:logical-test>')
    audit = CPEAudit2_3(expr)
    report = audit.reverse_evaluate([])
    assert report.conclusion is None

    plans = report.material(True)
    assert len(plans) == 2
    items = sorted(p.items for p in plans)
    assert items == [("cpe:2.3:a:vendor:prod_a:1.0:*:*:*:*:*:*:*",),
                     ("cpe:2.3:a:vendor:prod_b:1.0:*:*:*:*:*:*:*",)]


def test_unknown_fields_keep_multiple_candidate_records():
    """TEST: a fact-ref with unknown fields (ANY) matched by several
    records keeps every candidate record as evidence."""
    expr = _wrap(
        '<cpe:logical-test operator="AND" negate="FALSE">'
        '<cpe:fact-ref name="cpe:2.3:o:sun:solaris:*:*:*:*:*:*:*:*"/>'
        '</cpe:logical-test>')
    audit = CPEAudit2_3(expr)
    report = audit.reverse_evaluate([SOLARIS_58, SOLARIS_59])
    assert report.conclusion is True
    assert len(report.established) == 1
    item = report.established[0]
    assert len(item.candidates) == 2
    assert "version" in item.unknown_fields


def test_negate_supports_both_conclusions():
    """TEST: negated logical tests yield minimal material for both the
    positive and the negative conclusion."""
    prod_a = "cpe:2.3:a:vendor:prod_a:1.0:*:*:*:*:*:*:*"
    prod_b = "cpe:2.3:a:vendor:prod_b:1.0:*:*:*:*:*:*:*"
    expr = _wrap(
        '<cpe:logical-test operator="OR" negate="FALSE">'
        '<cpe:fact-ref name="{0}"/>'
        '<cpe:logical-test operator="AND" negate="TRUE">'
        '<cpe:fact-ref name="{1}"/>'
        '</cpe:logical-test>'
        '</cpe:logical-test>'.format(prod_a, prod_b))
    audit = CPEAudit2_3(expr)
    report = audit.reverse_evaluate([])
    assert report.conclusion is None

    plans_true = report.material(True)
    assert sorted(p.items for p in plans_true) == [(prod_a,), (prod_b,)]

    plans_false = report.material(False)
    assert len(plans_false) == 1
    assert plans_false[0].items == (prod_a, prod_b)
    assert plans_false[0].onsite in (prod_a, prod_b)


def test_onsite_item_prefers_unknown_fields():
    """TEST: the item reserved for the on-site check is the one whose
    fields records cannot settle conclusively."""
    any_fields = "cpe:2.3:a:bea:weblogic:8.1:*:*:*:*:*:*:*"
    full_fields = ("cpe:2.3:a:bea:weblogic:8.1:sp2:pro:en-us:word:"
                   "windows:x64:patched")
    expr = _wrap(
        '<cpe:logical-test operator="AND" negate="FALSE">'
        '<cpe:fact-ref name="{0}"/>'
        '<cpe:fact-ref name="{1}"/>'
        '</cpe:logical-test>'.format(any_fields, full_fields))
    audit = CPEAudit2_3(expr)
    report = audit.reverse_evaluate([])

    plans = report.material(True)
    assert len(plans) == 1
    plan = plans[0]
    assert plan.items == (any_fields, full_fields)
    assert plan.onsite == any_fields
    assert plan.documentary == (full_fields,)


def test_json_expression():
    """TEST: JSON applicability expressions are audited as well."""
    audit = CPEAudit2_3(EXPR_JSON, isFile=True, isJSON=True)
    report = audit.reverse_evaluate([WEBLOGIC_81])
    assert report.conclusion is None

    plans = report.material(True)
    assert sorted(p.items for p in plans) == [(SOLARIS_58,), (SOLARIS_59,)]


def test_cpeset_input():
    """TEST: known records can also be passed as a CPESet2_3."""
    from cpe.cpe2_3_fs import CPE2_3_FS
    from cpe.cpeset2_3 import CPESet2_3

    cpeset = CPESet2_3()
    cpeset.append(CPE2_3_FS(SOLARIS_58))
    cpeset.append(CPE2_3_FS(WEBLOGIC_81))

    audit = CPEAudit2_3(EXPR_XML, isFile=True)
    report = audit.reverse_evaluate(cpeset)
    assert report.conclusion is True
