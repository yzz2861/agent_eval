"""Unit/acceptance tests for deactivation_plan.

Run directly (no pytest dependency)::

    .venv/bin/python tests/test_deactivation_plan.py

or via unittest::

    .venv/bin/python -m unittest tests.test_deactivation_plan
"""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from peewee import (
    BooleanField,
    CharField,
    DeferredForeignKey,
    ForeignKeyField,
    Model,
    SqliteDatabase,
)

import deactivation_plan as dp


class RetirementScenarioTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.mkdtemp(prefix='dp_unittest_')
        self.db_path = os.path.join(self.tmp_dir, 'retirement.db')
        self.db = SqliteDatabase(self.db_path, pragmas={'foreign_keys': 1})
        self.db.bind(dp.DOMAIN_MODELS)
        self.db.connect()
        self.db.create_tables(dp.DOMAIN_MODELS, safe=True)
        self.demo = dp.seed_demo(self.db, create_tables=False)

    def tearDown(self) -> None:
        try:
            self.db.close()
        except Exception:
            pass
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def _active_location_codes(self) -> list[str]:
        return sorted(
            row.code for row in
            dp.SamplingLocation.select().where(dp.SamplingLocation.is_active == True)  # noqa: E712
        )

    def test_preview_then_submit_second_connection_rescues_shared_location(self):
        demo = self.demo
        plan = dp.build_plan(self.db, dp.SampleProject, demo.project.id)

        self.assertFalse(plan.blocked)
        self.assertEqual(plan.native_actions(), [])
        deactivate = {(a.model.__name__, a.pk): a for a in plan.deactivate_actions()}
        keep = {(a.model.__name__, a.pk): a for a in plan.keep_actions()}

        self.assertIn(('ProjectTag', demo.tag.id), deactivate)
        self.assertIn(('ImportBatch', demo.batch.id), deactivate)
        self.assertIn(('SampleProject', demo.project.id), deactivate)
        self.assertIn(('SamplingLocation', demo.location_pending.id), deactivate)
        self.assertIn(('SamplingLocation', demo.location_exclusive.id), deactivate)
        self.assertIn(('SamplingLocation', demo.location_shared.id), keep)

        self.assertTrue(dp.ProjectTag.get_by_id(demo.tag.id).is_active)
        self.assertTrue(dp.SamplingLocation.get_by_id(demo.location_pending.id).is_active)

        second = sqlite3.connect(self.db_path)
        second.execute(
            'INSERT INTO project_location_link (project_id, location_id, created_at) '
            'VALUES (?, ?, ?)',
            (demo.other_project.id, demo.location_pending.id,
             datetime.now().isoformat(sep=' ')),
        )
        second.commit()
        second.close()

        result = dp.submit_plan(plan, self.db)
        self.assertTrue(result.committed)

        self.assertFalse(dp.ProjectTag.get_by_id(demo.tag.id).is_active)
        self.assertFalse(dp.ImportBatch.get_by_id(demo.batch.id).is_active)
        self.assertFalse(dp.SampleProject.get_by_id(demo.project.id).is_active)
        self.assertTrue(dp.SampleProject.get_by_id(demo.other_project.id).is_active)
        self.assertTrue(dp.ProjectTag.get_by_id(demo.other_tag.id).is_active)
        self.assertFalse(dp.SamplingLocation.get_by_id(demo.location_exclusive.id).is_active)
        self.assertTrue(dp.SamplingLocation.get_by_id(demo.location_pending.id).is_active)
        self.assertTrue(dp.SamplingLocation.get_by_id(demo.location_shared.id).is_active)
        self.assertEqual(self._active_location_codes(), ['LOC-A', 'LOC-C'])

        change = [d for d in result.drift if 'deactivate -> submit=keep' in d]
        self.assertTrue(change, f'expected rescue drift, got {result.drift}')

        payload = json.loads(plan.to_json())
        self.assertEqual(payload['status'], 'ready')

    def test_one_call_retire_without_late_reference_deactivates_exclusive(self):
        demo = self.demo
        plan_preview = dp.retire(
            self.db, dp.SampleProject, demo.project.id, preview=True
        )
        self.assertFalse(plan_preview.blocked)

        result = dp.retire_project(demo.project.id, db=self.db)
        self.assertTrue(result.committed)
        self.assertFalse(dp.SampleProject.get_by_id(demo.project.id).is_active)
        self.assertFalse(dp.ProjectTag.get_by_id(demo.tag.id).is_active)
        self.assertFalse(dp.ImportBatch.get_by_id(demo.batch.id).is_active)
        self.assertFalse(dp.SamplingLocation.get_by_id(demo.location_pending.id).is_active)
        self.assertFalse(dp.SamplingLocation.get_by_id(demo.location_exclusive.id).is_active)
        self.assertTrue(dp.SamplingLocation.get_by_id(demo.location_shared.id).is_active)
        self.assertEqual(self._active_location_codes(), ['LOC-C'])

    def test_root_not_found(self):
        with self.assertRaises(dp.RootNotFoundError):
            dp.build_plan(self.db, dp.SampleProject, 999999)


class CycleGraphTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.mkdtemp(prefix='dp_cycle_')
        self.db_path = os.path.join(self.tmp_dir, 'cycle.db')
        self.db = SqliteDatabase(self.db_path)
        self.db.connect()

        class CycleBase(Model):
            class Meta:
                database = self.db

        class CycleA(CycleBase):
            name = CharField()
            b = DeferredForeignKey('CycleB', null=True, backref='as_')

        class CycleB(CycleBase):
            name = CharField()
            a = ForeignKeyField(CycleA, null=True, backref='bs')

        class LoopNode(CycleBase):
            name = CharField()
            parent = ForeignKeyField('self', null=True, backref='children')

        self.CycleA = CycleA
        self.CycleB = CycleB
        self.LoopNode = LoopNode
        self.db.create_tables([CycleA, CycleB, LoopNode])
        self.cycle_a = CycleA.create(name='A')
        self.cycle_b = CycleB.create(name='B', a=self.cycle_a)
        CycleA.update(b=self.cycle_b).where(CycleA.id == self.cycle_a.id).execute()
        self.loop_node = LoopNode.create(name='loop')

    def tearDown(self) -> None:
        self.db.close()
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def test_mutual_cycle_path_blocks_submission(self):
        graph = dp.RelationshipGraph.for_root(self.CycleA)
        cycles = graph.find_cycles()
        self.assertTrue(cycles)
        path_text = cycles[0].path_text
        self.assertIn('CycleA', path_text)
        self.assertIn('CycleB', path_text)
        self.assertIn('->', path_text)

        plan = dp.build_plan(self.db, self.CycleA, self.cycle_a.id)
        self.assertTrue(plan.blocked)
        self.assertIn('CycleA', plan.cycle_path)

        with self.assertRaises(dp.CycleDetectedError) as ctx:
            dp.submit_plan(plan, self.db)
        self.assertIn('CycleA', ctx.exception.cycle_path)
        self.assertIn('CycleB', ctx.exception.cycle_path)

        with self.assertRaises(dp.CycleDetectedError):
            dp.build_plan(self.db, self.CycleA, self.cycle_a.id, raise_on_cycle=True)

        rendered = plan.render_text()
        self.assertIn('BLOCKED', rendered)
        self.assertIn('CycleA.b -> CycleB.a -> CycleA', rendered)

    def test_self_reference_cycle_reported(self):
        plan = dp.build_plan(self.db, self.LoopNode, self.loop_node.id)
        self.assertTrue(plan.blocked)
        self.assertEqual(plan.cycle_path, 'LoopNode.parent -> LoopNode')


class NativeCascadePolicyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.mkdtemp(prefix='dp_cascade_')

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def test_edge_spec_parsing_and_matching(self):
        key = dp.EdgeKey.parse('ProjectTag.project -> SampleProject')
        self.assertEqual((key.source, key.field, key.target),
                         ('ProjectTag', 'project', 'SampleProject'))
        wildcard = dp.EdgeKey.parse(('ProjectTag', 'project'))
        self.assertEqual(wildcard.target, '*')
        allowed = dp.normalize_edge_allowlist([
            'ProjectTag.project -> SampleProject',
            ('ImportBatch', 'project'),
        ])
        graph = dp.RelationshipGraph(dp.DOMAIN_MODELS)
        tag_edge = next(edge for edge in graph.edges if edge.source is dp.ProjectTag)
        batch_edge = next(edge for edge in graph.edges if edge.source is dp.ImportBatch)
        link_location_edge = next(
            edge for edge in graph.edges
            if edge.source is dp.ProjectLocationLink and edge.field.name == 'location'
        )
        self.assertTrue(dp.edge_is_allowed(tag_edge, allowed))
        self.assertTrue(dp.edge_is_allowed(batch_edge, allowed))
        self.assertFalse(dp.edge_is_allowed(link_location_edge, allowed))

    def test_default_is_explicit_and_allowed_edge_uses_native_cascade(self):
        db_path = os.path.join(self.tmp_dir, 'cascade.db')
        db = SqliteDatabase(db_path, pragmas={'foreign_keys': 1})

        class Parent(Model):
            name = CharField()
            is_active = BooleanField(default=True)

            class Meta:
                database = db

        class Child(Model):
            parent = ForeignKeyField(Parent)
            name = CharField()
            is_active = BooleanField(default=True)

            class Meta:
                database = db

        db.connect()
        db.create_tables([Parent, Child])
        on_delete = [row[6] for row in db.execute_sql(
            'PRAGMA foreign_key_list(child)').fetchall()]
        self.assertEqual(on_delete, ['NO ACTION'])

        parent = Parent.create(name='p')
        Child.create(parent=parent, name='c')
        default_plan = dp.build_plan(db, Parent, parent.id)
        self.assertTrue(any(a.model is Child and a.kind == dp.ACTION_DEACTIVATE
                          for a in default_plan.actions))
        with self.assertRaises(Exception):
            Parent.delete_by_id(parent.id)
        self.assertEqual(Child.select().count(), 1)
        db.close()

        allowed_path = os.path.join(self.tmp_dir, 'cascade_allowed.db')
        db2 = SqliteDatabase(allowed_path, pragmas={'foreign_keys': 1})

        class AllowedParent(Model):
            name = CharField()
            is_active = BooleanField(default=True)

            class Meta:
                database = db2

        class AllowedChild(Model):
            parent = ForeignKeyField(AllowedParent)
            name = CharField()

            class Meta:
                database = db2

        allowed = [dp.EdgeKey('AllowedChild', 'parent', 'AllowedParent')]
        dp.create_tables_with_policy(db2, [AllowedParent, AllowedChild], allowed)
        on_delete = [row[6] for row in db2.execute_sql(
            'PRAGMA foreign_key_list(allowedchild)').fetchall()]
        self.assertEqual(on_delete, ['CASCADE'])

        ap = AllowedParent.create(name='ap')
        AllowedChild.create(parent=ap, name='ac')
        plan = dp.build_plan(db2, AllowedParent, ap.id, allowed_native_edges=allowed)
        natives = plan.native_actions()
        self.assertEqual(len(natives), 1)
        self.assertEqual(natives[0].edge_label,
                         'AllowedChild.parent -> AllowedParent')
        self.assertFalse(any(a.model is AllowedChild and a.kind == dp.ACTION_DEACTIVATE
                             for a in plan.actions))

        AllowedParent.delete_by_id(ap.id)
        self.assertEqual(AllowedChild.select().count(), 0)
        db2.close()


class CliSmokeTests(unittest.TestCase):
    def test_cli_seed_plan_retire(self):
        tmp_dir = tempfile.mkdtemp(prefix='dp_cli_')
        db_path = os.path.join(tmp_dir, 'cli.db')
        cli = os.path.join(ROOT, 'deactivation_plan.py')
        env = dict(os.environ)
        try:
            seed = subprocess.run(
                [sys.executable, cli, '--db', db_path, 'seed'],
                capture_output=True, text=True, cwd=ROOT, env=env, timeout=60,
            )
            self.assertEqual(seed.returncode, 0, seed.stderr)
            self.assertIn('Seeded demo data', seed.stdout)

            plan = subprocess.run(
                [sys.executable, cli, '--db', db_path, 'plan', '1'],
                capture_output=True, text=True, cwd=ROOT, env=env, timeout=60,
            )
            self.assertEqual(plan.returncode, 0, plan.stderr)
            self.assertIn('STATUS: READY', plan.stdout)
            self.assertIn('ProjectTag#1', plan.stdout)

            retire = subprocess.run(
                [sys.executable, cli, '--db', db_path, 'retire', '1'],
                capture_output=True, text=True, cwd=ROOT, env=env, timeout=60,
            )
            self.assertEqual(retire.returncode, 0, retire.stderr)
            self.assertIn('Committed / 已提交: True', retire.stdout)

            conn = sqlite3.connect(db_path)
            try:
                project_active = conn.execute(
                    'SELECT is_active FROM sample_project WHERE id=1').fetchone()[0]
                tag_active = conn.execute(
                    'SELECT is_active FROM project_tag WHERE id=1').fetchone()[0]
                shared_active = conn.execute(
                    "SELECT is_active FROM sampling_location WHERE code='LOC-C'").fetchone()[0]
            finally:
                conn.close()
            self.assertEqual(project_active, 0)
            self.assertEqual(tag_active, 0)
            self.assertEqual(shared_active, 1)
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == '__main__':
    unittest.main(verbosity=2)
