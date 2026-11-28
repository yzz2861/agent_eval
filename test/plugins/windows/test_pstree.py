import datetime
from types import SimpleNamespace

from volatility3.plugins.windows import pstree


UTC = datetime.timezone.utc


def _time(value):
    return datetime.datetime(2024, 1, 1, tzinfo=UTC) + datetime.timedelta(
        seconds=value
    )


def _process(offset, pid, ppid, created, exited=None):
    return SimpleNamespace(
        vol=SimpleNamespace(offset=offset),
        UniqueProcessId=pid,
        InheritedFromUniqueProcessId=ppid,
        get_create_time=lambda: _time(created),
        get_exit_time=lambda: _time(exited) if exited is not None else None,
    )


def _reused_pid_processes():
    return [
        _process(0x100, 10, 0, 0, 10),
        _process(0x200, 10, 0, 20),
        _process(0x300, 13, 10, 5),
        _process(0x400, 11, 10, 15),
        _process(0x500, 12, 10, 25),
    ]


def test_reused_pid_separates_confirmed_and_candidate_edges():
    lineage = pstree.build_process_lineage(
        _reused_pid_processes(), capture_time=_time(30)
    )

    confirmed_children = {
        edge.child_key: edge.parent_key for edge in lineage.confirmed_edges
    }
    assert confirmed_children == {0x300: 0x100, 0x500: 0x200}
    assert 0x400 not in lineage.confirmed_parents

    candidate_children = {
        child_key: {edge.parent_key for edge in edges}
        for child_key, edges in lineage.candidate_parents.items()
    }
    assert candidate_children[0x300] == {0x200}
    assert candidate_children[0x400] == {0x100, 0x200}
    assert candidate_children[0x500] == {0x100}
    assert all(edge.status == "candidate" for edge in lineage.candidate_edges)
    assert 0x400 in lineage.roots


def test_lineage_is_stable_across_enumeration_orders():
    processes = _reused_pid_processes()
    expected = pstree.build_process_lineage(processes, capture_time=_time(30))

    for reordered in (reversed(processes), processes[2:] + processes[:2]):
        assert (
            pstree.build_process_lineage(reordered, capture_time=_time(30))
            == expected
        )


def test_ambiguous_parents_without_temporal_evidence_remain_candidates():
    processes = [
        SimpleNamespace(
            vol=SimpleNamespace(offset=0x100),
            UniqueProcessId=10,
            InheritedFromUniqueProcessId=0,
            get_create_time=lambda: None,
            get_exit_time=lambda: None,
        ),
        SimpleNamespace(
            vol=SimpleNamespace(offset=0x200),
            UniqueProcessId=10,
            InheritedFromUniqueProcessId=0,
            get_create_time=lambda: None,
            get_exit_time=lambda: None,
        ),
        _process(0x300, 11, 10, 5),
    ]

    lineage = pstree.build_process_lineage(processes)

    assert lineage.confirmed_edges == ()
    assert {
        edge.parent_key for edge in lineage.candidate_parents[0x300]
    } == {0x100, 0x200}


def test_temporally_excluded_single_parent_remains_candidate():
    processes = [
        _process(0x100, 10, 0, 0, 10),
        _process(0x200, 11, 10, 15),
    ]

    lineage = pstree.build_process_lineage(
        processes, capture_time=_time(20)
    )

    assert lineage.confirmed_edges == ()
    assert lineage.candidate_parents[0x200][0].reason == (
        "parent_exited_before_child_creation"
    )


def test_confirmed_cycle_is_downgraded_to_candidate_edge():
    processes = [
        _process(0x100, 1, 2, 0),
        _process(0x200, 2, 1, 0),
    ]

    lineage = pstree.build_process_lineage(processes)

    assert lineage.confirmed_edges == ()
    assert {edge.reason for edge in lineage.candidate_edges} == {
        "directed_cycle"
    }
    assert set(lineage.roots) == {0x100, 0x200}
