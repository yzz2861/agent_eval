from datetime import date
from textwrap import dedent
from uuid import UUID

from sigma.collection import SigmaCollection
from sigma.processing.pipeline import ProcessingPipeline
from sigma.retirement import (
    BlockerCode,
    DependencyKind,
    DependencyOrigin,
    RuleAssociation,
    RuleDependencyIndex,
    RuleReplacement,
    build_dependency_index,
)

BASE = UUID("11111111-1111-4111-8111-111111111111")
DEPENDENT = UUID("22222222-2222-4222-8222-222222222222")
REPLACEMENT = UUID("33333333-3333-4333-8333-333333333333")
SECOND = UUID("44444444-4444-4444-8444-444444444444")
MISSING = UUID("55555555-5555-4555-8555-555555555555")


def rule_yaml(
    rule_id: UUID,
    title: str = "Rule",
    related: UUID | None = None,
    relation: str = "derived",
) -> str:
    lines = [f"title: {title}", f"id: {rule_id}"]
    if related is not None:
        lines.extend(["related:", f"  - id: {related}", f"    type: {relation}"])
    lines.extend(
        [
            "logsource:",
            "  category: test",
            "detection:",
            "  selection:",
            "    field: value",
            "  condition: selection",
        ]
    )
    return "\n".join(lines) + "\n"


def collection_from_yaml(*documents: str) -> SigmaCollection:
    return SigmaCollection.from_yaml("---\n".join(documents))


def test_index_collects_direct_related_correlation_and_external_edges():
    correlation = dedent(f"""
        title: Correlation
        id: {SECOND}
        status: test
        correlation:
          type: event_count
          rules:
            - {BASE}
          group-by:
            - field
          timespan: 5m
          condition:
            gte: 1
        """)
    related_to_external = dedent(f"""
        title: External relation
        id: {DEPENDENT}
        related:
          - id: {MISSING}
            type: derived
        logsource:
          category: test
        detection:
          selection:
            field: value
          condition: selection
        """)
    collection = collection_from_yaml(rule_yaml(BASE), correlation, related_to_external)
    index = build_dependency_index(collection)

    assert index.dependencies_of(SECOND) == (BASE,)
    assert index.dependencies_of(DEPENDENT) == ()
    assert len(index.external_items) == 1
    external = index.external_items[0]
    assert external.source == DEPENDENT
    assert external.kind is DependencyKind.EXTERNAL
    assert external.origin is DependencyOrigin.RELATED
    assert external.reference == str(MISSING)


def test_index_adds_transformed_pipeline_edges():
    pipeline = ProcessingPipeline.from_yaml(dedent("""
            name: derive-reference
            transformations:
              - id: reference-base
                type: set_custom_attribute
                attribute: depends_on
                value:
                  - 11111111-1111-4111-8111-111111111111
            """))
    index = RuleDependencyIndex.from_collection(
        collection_from_yaml(rule_yaml(BASE), rule_yaml(DEPENDENT)),
        pipelines=[pipeline],
    )

    transformed = [edge for edge in index.edges if edge.source == DEPENDENT and edge.target == BASE]
    assert len(transformed) == 1
    assert transformed[0].kind is DependencyKind.TRANSFORMED
    assert transformed[0].origin is DependencyOrigin.PIPELINE
    assert transformed[0].pipeline == "derive-reference"


def test_batch_retirement_orders_dependents_before_dependencies():
    collection = collection_from_yaml(
        rule_yaml(DEPENDENT, "Dependent", related=BASE),
        rule_yaml(BASE, "Base"),
        rule_yaml(SECOND, "Independent"),
    )
    plan = RuleDependencyIndex.from_collection(collection).plan_retirement(
        [BASE, DEPENDENT, SECOND]
    )

    assert plan.can_execute
    assert plan.batches[0].rule_ids == (DEPENDENT, SECOND)
    assert plan.batches[1].rule_ids == (BASE,)


def test_replacement_covers_kept_dependent():
    collection = collection_from_yaml(
        rule_yaml(BASE, "Base"),
        rule_yaml(DEPENDENT, "Dependent", related=BASE),
        rule_yaml(REPLACEMENT, "Replacement"),
    )
    plan = collection.plan_retirement(
        [BASE], replacements=[RuleReplacement(BASE, REPLACEMENT, covers={DEPENDENT})]
    )

    assert plan.can_execute
    assert plan.replacement_coverage[BASE] == {DEPENDENT}


def test_replacement_obsolete_metadata_does_not_count_as_runtime_dependency():
    collection = collection_from_yaml(
        rule_yaml(BASE, "Base"),
        rule_yaml(DEPENDENT, "Dependent", related=BASE),
        rule_yaml(REPLACEMENT, "Replacement", related=BASE, relation="obsolete"),
    )
    plan = collection.plan_retirement(
        [BASE], replacements=[RuleReplacement(BASE, REPLACEMENT, covers={DEPENDENT})]
    )

    assert plan.can_execute


def test_missing_replacement_blocks_with_minimal_dependency_chain():
    collection = collection_from_yaml(
        rule_yaml(BASE, "Base"),
        rule_yaml(DEPENDENT, "Dependent", related=BASE),
    )
    plan = RuleDependencyIndex.from_collection(collection).plan_retirement([BASE])

    assert not plan.can_execute
    blocker = next(b for b in plan.blockers if b.code is BlockerCode.MISSING_REPLACEMENT)
    assert blocker.chain == (DEPENDENT, BASE)
    assert blocker.target == BASE
    assert blocker.dependent == DEPENDENT


def test_replacement_not_effective_blocks_until_effective_date():
    collection = collection_from_yaml(
        rule_yaml(BASE, "Base"),
        rule_yaml(DEPENDENT, "Dependent", related=BASE),
        rule_yaml(REPLACEMENT, "Replacement"),
    )
    replacement = RuleReplacement(
        old_id=BASE,
        new_id=REPLACEMENT,
        effective_on=date(2027, 1, 1),
    )
    index = RuleDependencyIndex.from_collection(collection)
    blocked = index.plan_retirement([BASE], replacements=[replacement], as_of=date(2026, 11, 30))

    assert not blocked.can_execute
    blocker = next(b for b in blocked.blockers if b.code is BlockerCode.REPLACEMENT_NOT_EFFECTIVE)
    assert blocker.chain == (DEPENDENT, BASE, REPLACEMENT)

    active = index.plan_retirement([BASE], replacements=[replacement], as_of=date(2027, 1, 1))
    assert active.can_execute


def test_partial_replacement_coverage_blocks():
    collection = collection_from_yaml(
        rule_yaml(BASE, "Base"),
        rule_yaml(DEPENDENT, "Dependent", related=BASE),
        rule_yaml(SECOND, "Second dependent", related=BASE),
        rule_yaml(REPLACEMENT, "Replacement"),
    )
    plan = RuleDependencyIndex.from_collection(collection).plan_retirement(
        [BASE],
        replacements=[RuleReplacement(BASE, REPLACEMENT, covers={DEPENDENT})],
    )

    assert not plan.can_execute
    blocker = next(
        b for b in plan.blockers if b.code is BlockerCode.INCOMPLETE_REPLACEMENT_COVERAGE
    )
    assert blocker.dependent == SECOND
    assert blocker.chain == (SECOND, BASE)


def test_cycle_blocks_with_minimal_cycle_chain():
    collection = collection_from_yaml(
        rule_yaml(BASE, "Base", related=DEPENDENT),
        rule_yaml(DEPENDENT, "Dependent", related=BASE),
    )
    plan = RuleDependencyIndex.from_collection(collection).plan_retirement([BASE, DEPENDENT])

    assert not plan.can_execute
    assert plan.batches == ()
    blocker = next(b for b in plan.blockers if b.code is BlockerCode.DEPENDENCY_CYCLE)
    assert blocker.chain in {
        (BASE, DEPENDENT, BASE),
        (DEPENDENT, BASE, DEPENDENT),
    }


def test_duplicate_rule_id_blocks():
    collection = collection_from_yaml(rule_yaml(BASE, "First"), rule_yaml(BASE, "Second"))
    plan = RuleDependencyIndex.from_collection(collection).plan_retirement([BASE])

    assert not plan.can_execute
    assert any(blocker.code is BlockerCode.DUPLICATE_RULE_ID for blocker in plan.blockers)


def test_explicit_association_is_direct_edge():
    index = RuleDependencyIndex.from_collection(
        collection_from_yaml(rule_yaml(BASE), rule_yaml(DEPENDENT)),
        associations=[RuleAssociation(DEPENDENT, BASE, "derived-from")],
    )

    edge = next(e for e in index.edges if e.source == DEPENDENT)
    assert edge.target == BASE
    assert edge.kind is DependencyKind.DIRECT
    assert edge.origin is DependencyOrigin.ASSOCIATION


def test_strict_external_reference_blocks_with_chain():
    collection = collection_from_yaml(rule_yaml(BASE, "Base", related=MISSING))
    index = RuleDependencyIndex.from_collection(collection)
    plan = index.plan_retirement([BASE], strict_external=True)

    assert not plan.can_execute
    blocker = next(b for b in plan.blockers if b.code is BlockerCode.UNRESOLVED_EXTERNAL)
    assert blocker.chain == (BASE, str(MISSING))


def test_plan_serialization_contains_batches_and_blocker_chains():
    collection = collection_from_yaml(
        rule_yaml(DEPENDENT, "Dependent", related=BASE),
        rule_yaml(BASE, "Base"),
    )
    plan = collection.plan_retirement([BASE, DEPENDENT])
    serialized = plan.to_dict()

    assert serialized["can_execute"] is True
    assert serialized["batches"][0]["rule_ids"] == [str(DEPENDENT)]
    assert serialized["blockers"] == []
