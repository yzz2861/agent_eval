from cpe.alternatives import (
    Alternative,
    AlternativeSolver,
    STATUS_ACCEPTABLE,
    STATUS_MINOR_CHANGE,
    STATUS_SUPPORT_UNKNOWN,
    STATUS_UNAVAILABLE,
)


WIDGET_VULNERABLE = "cpe:2.3:a:acme:widget:1.0:*:*:*:*:*:*:*"
WIDGET_PATCHED = "cpe:2.3:a:acme:widget:1.1:*:*:*:*:*:*:*"
WIDGET_NEXT = "cpe:2.3:a:acme:widget:2.0:*:*:*:*:*:*:*"
GADGET_VULNERABLE = "cpe:2.3:a:acme:gadget:3.0:*:*:*:*:*:*:*"
GADGET_PATCHED = "cpe:2.3:a:acme:gadget:3.1:*:*:*:*:*:*:*"
GADGET_UNLISTED = "cpe:2.3:a:acme:gadget:4.0:*:*:*:*:*:*:*"
DRIVER_OLD = "cpe:2.3:a:acme:driver:5.0:*:*:*:*:*:*:*"
DRIVER_NEW = "cpe:2.3:a:acme:driver:6.0:*:*:*:*:*:*:*"
DRIVER_LTS = "cpe:2.3:a:acme:driver:7.0:*:*:*:*:*:*:*"


def solver():
    rejected_combinations = (
        ("widget-next", "gadget-patched", "driver-new"),
    )
    return AlternativeSolver(
        affected_cpes=[WIDGET_VULNERABLE, GADGET_VULNERABLE, DRIVER_OLD],
        support_directory=[
            WIDGET_PATCHED,
            WIDGET_NEXT,
            GADGET_PATCHED,
            DRIVER_NEW,
            DRIVER_LTS,
        ],
        rejected_combinations=rejected_combinations,
    )


def groups():
    return [
        [
            Alternative(WIDGET_VULNERABLE, label="widget-vulnerable"),
            Alternative(WIDGET_PATCHED, label="widget-patched"),
            Alternative(
                WIDGET_NEXT,
                minor_change=True,
                label="widget-next",
            ),
        ],
        [
            Alternative(GADGET_VULNERABLE, label="gadget-vulnerable"),
            Alternative(GADGET_PATCHED, label="gadget-patched"),
            Alternative(GADGET_UNLISTED, label="gadget-unlisted"),
        ],
        [
            Alternative(DRIVER_OLD, label="driver-old"),
            Alternative(DRIVER_NEW, label="driver-new"),
            Alternative(DRIVER_LTS, label="driver-lts"),
        ],
    ]


def test_solver_distinguishes_all_required_combination_states():
    results = solver().solve(groups())
    statuses = {result.status for result in results}

    assert statuses == {
        STATUS_ACCEPTABLE,
        STATUS_MINOR_CHANGE,
        STATUS_SUPPORT_UNKNOWN,
        STATUS_UNAVAILABLE,
    }

    acceptable = next(
        result
        for result in results
        if result.status == STATUS_ACCEPTABLE
    )
    assert acceptable.labels == (
        "widget-patched",
        "gadget-patched",
        "driver-new",
    )

    minor_change = next(
        result
        for result in results
        if result.status == STATUS_MINOR_CHANGE
    )
    assert minor_change.labels == (
        "widget-next",
        "gadget-patched",
        "driver-lts",
    )
    assert any(
        "minor integration change" in reason
        for reason in minor_change.reasons
    )

    unknown = next(
        result
        for result in results
        if result.status == STATUS_SUPPORT_UNKNOWN
    )
    assert unknown.labels[1] == "gadget-unlisted"
    assert "not found in the caller support directory" in unknown.reasons


def test_individually_acceptable_alternative_can_violate_combination_rule():
    current_solver = solver()
    widget_next = Alternative(
        WIDGET_NEXT,
        label="widget-next",
    )
    gadget_patched = Alternative(
        GADGET_PATCHED,
        label="gadget-patched",
    )

    assert (
        current_solver.evaluate_alternative(widget_next).status
        == STATUS_ACCEPTABLE
    )
    assert (
        current_solver.evaluate_alternative(gadget_patched).status
        == STATUS_ACCEPTABLE
    )

    combination = next(
        item
        for item in current_solver.solve(groups())
        if item.labels == (
            "widget-next",
            "gadget-patched",
            "driver-new",
        )
    )

    assert combination.status == STATUS_UNAVAILABLE
    assert any(
        "explicitly rejected" in reason
        for reason in combination.reasons
    )


def test_requires_and_conflicts_also_reject_combinations():
    current_solver = AlternativeSolver(
        affected_cpes=[WIDGET_VULNERABLE],
        support_directory=[WIDGET_PATCHED, GADGET_PATCHED, DRIVER_NEW],
    )
    current_groups = [
        [
            Alternative(
                WIDGET_PATCHED, requires=("bridge",), label="widget"
            )
        ],
        [
            Alternative(
                GADGET_PATCHED, conflicts=("driver",), label="gadget"
            )
        ],
        [Alternative(DRIVER_NEW, label="driver")],
    ]

    assert current_solver.best_available(current_groups) is None
    assert all(
        item.status == STATUS_UNAVAILABLE
        for item in current_solver.solve(current_groups)
    )
