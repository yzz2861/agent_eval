#!/usr/bin/env python3
"""Acceptance verification for the relationship-driven deactivation plan.

This script mirrors the acceptance procedure in the task statement:

A. Preview a project retirement; between preview and submit a *second*
   connection inserts the missing project -> sampling-location reference;
   the shared location must remain in the active roster after submit.
B. A cyclic model relationship graph must produce the exact cycle path and
   submission must be refused.
C. Database-native cascade (``ON DELETE CASCADE``) is enabled only on edges
   explicitly allowed by the caller; the default plan is fully explicit and
   the default FKs stay ``NO ACTION``.

Run with the project virtualenv::

    .venv/bin/python verify_retirement.py

Exit code ``0`` means every acceptance check passed.
"""

from __future__ import annotations

import os
import sqlite3
import sys
import tempfile
import traceback
from datetime import datetime

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import peewee
from peewee import BooleanField, CharField, DeferredForeignKey, ForeignKeyField, Model, SqliteDatabase

import deactivation_plan as dp


def fk_on_delete_actions(db: SqliteDatabase, table: str) -> list[str]:
    """Return the ON DELETE actions from PRAGMA foreign_key_list.

    Columns: id, seq, table, from, to, on_update, on_delete, match.
    """
    return [row[6] for row in db.execute_sql(f'PRAGMA foreign_key_list({table})').fetchall()]


class Reporter:
    def __init__(self) -> None:
        self.checks = 0
        self.failures: list[str] = []

    def section(self, title: str) -> None:
        print()
        print('#' * 78)
        print(f'# {title}')
        print('#' * 78)

    def check(self, condition: bool, message: str) -> None:
        self.checks += 1
        print(('  PASS  ' if condition else '  FAIL  ') + message)
        if not condition:
            self.failures.append(message)


def temp_db_path(name: str) -> str:
    base = os.environ.get('TMPDIR') or tempfile.gettempdir()
    os.makedirs(base, exist_ok=True)
    path = os.path.join(base, f'{name}_{os.getpid()}.sqlite3')
    for suffix in ('', '-wal', '-shm'):
        try:
            os.remove(path + suffix)
        except FileNotFoundError:
            pass
    return path


def scenario_shared_reference(rep: Reporter) -> None:
    rep.section('A. Preview -> second connection adds reference -> submit')
    path = temp_db_path('dp_accept_a')
    db = SqliteDatabase(path, pragmas={'foreign_keys': 1})
    db.bind(dp.DOMAIN_MODELS)
    db.connect()
    db.create_tables(dp.DOMAIN_MODELS, safe=True)
    demo = dp.seed_demo(db, create_tables=False)
    project = demo.project
    other_project = demo.other_project

    print('--- PREVIEW PLAN (before the second connection) ---')
    plan = dp.build_plan(db, dp.SampleProject, project.id)
    print(plan.render_text())

    rep.check(not plan.blocked, 'preview plan is not blocked by cycles')
    rep.check(len(plan.native_actions()) == 0,
              'no native-cascade action when no edge is allow-listed')
    deactivate_map = {(a.model.__name__, a.pk): a for a in plan.deactivate_actions()}
    keep_map = {(a.model.__name__, a.pk): a for a in plan.keep_actions()}

    rep.check(('ProjectTag', demo.tag.id) in deactivate_map,
              'preview plans deactivation of the project tag')
    rep.check(('ImportBatch', demo.batch.id) in deactivate_map,
              'preview plans deactivation of the import batch')
    rep.check(('SampleProject', project.id) in deactivate_map,
              'preview plans deactivation of the root project')
    rep.check(('SamplingLocation', demo.location_pending.id) in deactivate_map,
              'LOC-A (no external reference yet) is a deactivation candidate at preview')
    rep.check(('SamplingLocation', demo.location_exclusive.id) in deactivate_map,
              'LOC-B (exclusive location) is a deactivation candidate')
    rep.check(('SamplingLocation', demo.location_shared.id) in keep_map,
              'LOC-C already shared with active P2 is kept at preview')

    rep.check(dp.ProjectTag.get_by_id(demo.tag.id).is_active is True,
              'preview is read-only: tag still active')
    rep.check(dp.SamplingLocation.get_by_id(demo.location_pending.id).is_active is True,
              'preview is read-only: LOC-A still active')

    on_delete = fk_on_delete_actions(db, 'project_tag')
    rep.check(bool(on_delete) and all(action == 'NO ACTION' for action in on_delete),
              'default foreign keys use NO ACTION (native cascade not enabled)')

    print('--- SECOND CONNECTION ADDS P2 -> LOC-A REFERENCE ---')
    second = sqlite3.connect(path)
    second.execute(
        'INSERT INTO project_location_link (project_id, location_id, created_at) '
        'VALUES (?, ?, ?)',
        (other_project.id, demo.location_pending.id,
         datetime.now().isoformat(sep=' ')),
    )
    second.commit()
    ref_count = second.execute(
        'SELECT COUNT(*) FROM project_location_link WHERE location_id = ?',
        (demo.location_pending.id,),
    ).fetchone()[0]
    rep.check(ref_count == 2,
              f'second connection committed the new reference (links for LOC-A = {ref_count})')
    second.close()

    print('--- SUBMIT (re-plans against live state in one transaction) ---')
    result = dp.submit_plan(plan, db)
    print(result.render_text())

    rep.check(result.committed, 'submission transaction committed')
    rep.check(dp.ProjectTag.get_by_id(demo.tag.id).is_active is False,
              'retiring project tag is deactivated after submit')
    rep.check(dp.ImportBatch.get_by_id(demo.batch.id).is_active is False,
              'retiring project import batch is deactivated after submit')
    rep.check(dp.SampleProject.get_by_id(project.id).is_active is False,
              'retiring project itself is deactivated')
    rep.check(dp.SampleProject.get_by_id(other_project.id).is_active is True,
              'the other (sharing) project remains active')
    rep.check(dp.ProjectTag.get_by_id(demo.other_tag.id).is_active is True,
              'the other project tag remains active and untouched')
    rep.check(dp.SamplingLocation.get_by_id(demo.location_exclusive.id).is_active is False,
              'exclusive LOC-B is deactivated')
    rep.check(dp.SamplingLocation.get_by_id(demo.location_pending.id).is_active is True,
              'shared LOC-A stays active after the late reference is observed')
    rep.check(dp.SamplingLocation.get_by_id(demo.location_shared.id).is_active is True,
              'already-shared LOC-C stays active')

    active_codes = sorted(
        row.code for row in
        dp.SamplingLocation.select().where(dp.SamplingLocation.is_active == True)  # noqa: E712
    )
    rep.check(active_codes == ['LOC-A', 'LOC-C'],
              f'active location roster is exactly [LOC-A, LOC-C] (got {active_codes})')

    rescued = [d for d in result.drift
               if 'SamplingLocation' in d and 'deactivate -> submit=keep' in d]
    rep.check(bool(rescued), f'drift report records the LOC-A rescue: {result.drift}')

    db.close()


def scenario_cycle(rep: Reporter) -> None:
    rep.section('B. Cycle path is reported and submission is blocked')
    path = temp_db_path('dp_accept_b')
    cycle_db = SqliteDatabase(path)

    class CycleBase(Model):
        class Meta:
            database = cycle_db

    class CycleA(CycleBase):
        name = CharField()
        b = DeferredForeignKey('CycleB', null=True, backref='as_')

    class CycleB(CycleBase):
        name = CharField()
        a = ForeignKeyField(CycleA, null=True, backref='bs')

    class LoopNode(CycleBase):
        name = CharField()
        parent = ForeignKeyField('self', null=True, backref='children')

    cycle_db.connect()
    cycle_db.create_tables([CycleA, CycleB, LoopNode])
    cycle_a = CycleA.create(name='A1')
    cycle_b = CycleB.create(name='B1', a=cycle_a)
    CycleA.update(b=cycle_b).where(CycleA.id == cycle_a.id).execute()
    loop_node = LoopNode.create(name='loop-root')

    graph = dp.RelationshipGraph.for_root(CycleA)
    cycles = graph.find_cycles()
    rep.check(len(cycles) >= 1, f'mutual FK cycle detected ({len(cycles)} cycle(s))')
    cycle_path = cycles[0].path_text if cycles else ''
    print(f'CYCLE PATH (mutual): {cycle_path}')
    rep.check('CycleA' in cycle_path and 'CycleB' in cycle_path and '->' in cycle_path,
              'reported cycle path names both models and the FK hops')

    plan = dp.build_plan(cycle_db, CycleA, cycle_a.id)
    print(plan.render_text())
    rep.check(plan.blocked, 'preview plan is marked blocked when the graph cycles')
    rep.check(bool(plan.cycle_path), 'blocked plan exposes the cycle path')

    refused = False
    try:
        dp.submit_plan(plan, cycle_db)
    except dp.CycleDetectedError as exc:
        refused = True
        print(f'SUBMIT REFUSED: {exc}')
        rep.check('CycleA' in exc.cycle_path and 'CycleB' in exc.cycle_path,
                  'CycleDetectedError carries the offending path')
    rep.check(refused, 'submit_plan raises CycleDetectedError instead of writing')

    raised_preview = False
    try:
        dp.build_plan(cycle_db, CycleA, cycle_a.id, raise_on_cycle=True)
    except dp.CycleDetectedError:
        raised_preview = True
    rep.check(raised_preview,
              'build_plan(raise_on_cycle=True) raises CycleDetectedError at preview')

    loop_plan = dp.build_plan(cycle_db, LoopNode, loop_node.id)
    print(f'CYCLE PATH (self-reference): {loop_plan.cycle_path}')
    rep.check(loop_plan.blocked and 'LoopNode' in loop_plan.cycle_path,
              'self-referential FK cycle is also reported with its path')

    cycle_db.close()


def scenario_native_cascade(rep: Reporter) -> None:
    rep.section('C. Native cascade is opt-in per edge only')

    # C1: default policy -> explicit plan, FK stays NO ACTION and does not cascade.
    path_default = temp_db_path('dp_accept_c1')
    db_default = SqliteDatabase(path_default, pragmas={'foreign_keys': 1})

    class DefaultParent(Model):
        name = CharField()
        is_active = BooleanField(default=True)

        class Meta:
            database = db_default

    class DefaultChild(Model):
        parent = ForeignKeyField(DefaultParent)
        name = CharField()
        is_active = BooleanField(default=True)

        class Meta:
            database = db_default

    db_default.connect()
    db_default.create_tables([DefaultParent, DefaultChild])
    default_on_delete = fk_on_delete_actions(db_default, 'defaultchild')
    rep.check(bool(default_on_delete) and all(action == 'NO ACTION' for action in default_on_delete),
              'default edge DDL emits NO ACTION (no native cascade)')
    parent = DefaultParent.create(name='P')
    DefaultChild.create(parent=parent, name='tag')

    default_graph = dp.RelationshipGraph.for_root(DefaultParent)
    tag_edge = next(edge for edge in default_graph.edges if edge.source is DefaultChild)
    rep.check(not dp.edge_is_allowed(tag_edge, dp.normalize_edge_allowlist(None)),
              'edge is not native-cascade allowed without an explicit allowlist')
    default_plan = dp.build_plan(db_default, DefaultParent, parent.id)
    rep.check(any(a.model is DefaultChild and a.kind == dp.ACTION_DEACTIVATE
                   for a in default_plan.actions),
               'default plan enumerates child rows as explicit deactivation steps')

    delete_blocked = False
    try:
        DefaultParent.delete_by_id(parent.id)
    except Exception as exc:  # noqa: BLE001 - expect FK enforcement
        delete_blocked = True
        print(f'Default NO ACTION blocks parent deletion: {type(exc).__name__}: {exc}')
    rep.check(delete_blocked,
              'with the default edge, the database does not cascade (FK violation)')
    rep.check(DefaultChild.select().count() == 1,
              'child row survives the blocked parent delete')
    db_default.close()

    # C2: explicitly allowed edge -> CASCADE DDL, plan delegates, cascade fires.
    path_allowed = temp_db_path('dp_accept_c2')
    db_allowed = SqliteDatabase(path_allowed, pragmas={'foreign_keys': 1})

    class CascadeParent(Model):
        name = CharField()
        is_active = BooleanField(default=True)

        class Meta:
            database = db_allowed

    class CascadeChild(Model):
        parent = ForeignKeyField(CascadeParent)
        name = CharField()

        class Meta:
            database = db_allowed

    allowed_edges = [dp.EdgeKey('CascadeChild', 'parent', 'CascadeParent')]
    dp.create_tables_with_policy(db_allowed, [CascadeParent, CascadeChild], allowed_edges)
    allowed_on_delete = fk_on_delete_actions(db_allowed, 'cascadechild')
    rep.check(any(action == 'CASCADE' for action in allowed_on_delete),
              'explicitly allowed edge DDL emits ON DELETE CASCADE')

    cascade_parent = CascadeParent.create(name='P2')
    CascadeChild.create(parent=cascade_parent, name='child')
    native_plan = dp.build_plan(db_allowed, CascadeParent, cascade_parent.id,
                                allowed_native_edges=allowed_edges)
    print(native_plan.render_text())
    native_actions = native_plan.native_actions()
    rep.check(len(native_actions) == 1
              and native_actions[0].edge_label == 'CascadeChild.parent -> CascadeParent',
              f'plan marks only the allowed edge as native: '
              f'{[a.edge_label for a in native_actions]}')
    rep.check(not any(a.model is CascadeChild and a.kind == dp.ACTION_DEACTIVATE
                      for a in native_plan.actions),
              'native-allowed edge is not expanded into explicit row steps')

    CascadeParent.delete_by_id(cascade_parent.id)
    rep.check(CascadeChild.select().count() == 0,
              'native ON DELETE CASCADE removes child rows on the allowed edge')
    db_allowed.close()


def run_acceptance() -> int:
    print('=' * 78)
    print('deactivation_plan acceptance verification')
    print(f'Python {sys.version.split()[0]} | Peewee {peewee.__version__}')
    print('=' * 78)
    reporter = Reporter()
    for scenario in (scenario_shared_reference, scenario_cycle, scenario_native_cascade):
        try:
            scenario(reporter)
        except Exception:  # noqa: BLE001
            reporter.check(False, f'{scenario.__name__} raised an exception:\n'
                                  + traceback.format_exc())

    print()
    print('=' * 78)
    print(f'Total checks: {reporter.checks} | failures: {len(reporter.failures)}')
    if reporter.failures:
        print('ACCEPTANCE FAILED:')
        for failure in reporter.failures:
            print(f'  - {failure}')
        return 1
    print('ALL ACCEPTANCE CHECKS PASSED')
    return 0


if __name__ == '__main__':
    raise SystemExit(run_acceptance())
