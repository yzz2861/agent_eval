"""Three-file scenario verification for snapshot read routing.

The tests build three files with identical schema:

* primary.db - writable primary, advanced to version 3;
* replica_old.db - read-only snapshot frozen at version 1 (旧副本);
* replica_fresh.db - read-only snapshot replicated at version 2 after the
  asynchronous catch-up (异步更新).

They verify version-barrier routing (old snapshot vs fresh replica vs
primary fallback), the driver connection that executed the business SQL via
PRAGMA database_list and a sqlite3.connect spy/trace, and that relationship
loading, explicit atomic/savepoint and prefetch inside one business read
all touch a single SQLite file. Retry attempts are auditable per business
id including failover to the primary, and the exhibition page service
returns the associated values of the file that served the read.
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from peewee import CharField, ForeignKeyField, IntegerField, Model, TextField
from playhouse.shortcuts import prefetch

from playhouse.snapshot_router import (
    RouteLog,
    Replicator,
    SnapshotRouter,
    normalize_db_path,
    read_file_version,
    sqlite_readonly_uri,
)

import exhibition_pages as ep


DOMAIN_TABLES = ('exhibition', 'zone', 'page', 'page_section')


class DriverSpy(object):
    """Record sqlite3 connections, their main file and traced SQL."""

    def __init__(self):
        self.connections = []
        self._real_connect = sqlite3.connect
        self._patcher = None

    def __enter__(self):
        spy = self

        def recording_connect(database, *args, **kwargs):
            conn = spy._real_connect(database, *args, **kwargs)
            try:
                rows = conn.execute('PRAGMA database_list').fetchall()
                main_file = next(
                    (normalize_db_path(row[2]) for row in rows
                     if row[1] == 'main'),
                    None)
            except sqlite3.Error:
                main_file = None
            record = {
                'arg': database,
                'main_file': main_file,
                'conn': conn,
                'sql': [],
            }
            conn.set_trace_callback(
                lambda statement, rec=record: rec['sql'].append(statement))
            spy.connections.append(record)
            return conn

        self._patcher = mock.patch.object(sqlite3, 'connect', recording_connect)
        self._patcher.start()
        return self

    def __exit__(self, exc_type, exc, tb):
        self._patcher.stop()
        for record in self.connections:
            try:
                record['conn'].close()
            except Exception:
                pass

    def domain_records(self):
        pattern = re.compile(
            r'\b(?:' + '|'.join(sorted(DOMAIN_TABLES, key=len, reverse=True))
            + r')\b', re.IGNORECASE)
        return [
            record for record in self.connections
            if any(pattern.search(statement) for statement in record['sql'])
        ]


def readonly_conn(path):
    return sqlite3.connect(sqlite_readonly_uri(path), uri=True, timeout=5)


def oracle_bundle(path):
    """Independent oracle: page plus its associated zone/exhibition/sections."""
    conn = readonly_conn(path)
    try:
        page = conn.execute(
            'SELECT p.title, z.name, e.name FROM page p '
            'JOIN zone z ON p.zone_id = z.id '
            'JOIN exhibition e ON z.exhibition_id = e.id '
            'WHERE p.slug = ?', ('home',)).fetchone()
        sections = [row[0] for row in conn.execute(
            'SELECT body FROM page_section WHERE page_id = 1 '
            'ORDER BY sort_order, id')]
        page_count = conn.execute('SELECT COUNT(*) FROM page').fetchone()[0]
        version = int(conn.execute(
            "SELECT value FROM snapshot_meta WHERE key = 'version'").fetchone()[0])
        return {
            'title': page[0],
            'zone_name': page[1],
            'exhibition_name': page[2],
            'sections': sections,
            'page_count': page_count,
            'version': version,
        }
    finally:
        conn.close()


def create_three_file_scene(base):
    """Build primary(v3), old replica(v1) and fresh replica(v2)."""
    paths = {
        'primary': os.path.join(base, 'primary.db'),
        'old': os.path.join(base, 'replica_old.db'),
        'fresh': os.path.join(base, 'replica_fresh.db'),
    }
    schema = [
        'CREATE TABLE exhibition (id INTEGER PRIMARY KEY, '
        'code TEXT NOT NULL UNIQUE, name TEXT NOT NULL)',
        'CREATE TABLE zone (id INTEGER PRIMARY KEY, exhibition_id INTEGER '
        'NOT NULL REFERENCES exhibition(id), name TEXT NOT NULL, '
        'sort_order INTEGER DEFAULT 0)',
        "CREATE TABLE page (id INTEGER PRIMARY KEY, zone_id INTEGER "
        "REFERENCES zone(id), slug TEXT NOT NULL UNIQUE, title TEXT NOT NULL, "
        "status TEXT DEFAULT 'published', revision INTEGER DEFAULT 1)",
        "CREATE TABLE page_section (id INTEGER PRIMARY KEY, page_id INTEGER "
        "NOT NULL REFERENCES page(id), kind TEXT DEFAULT 'text', title TEXT, "
        "body TEXT, sort_order INTEGER DEFAULT 0)",
        'CREATE TABLE snapshot_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)',
    ]

    conn = sqlite3.connect(paths['primary'], isolation_level=None)
    for statement in schema:
        conn.execute(statement)
    conn.execute("INSERT INTO exhibition (id, code, name) VALUES "
                 "(1, 'expo-1', '未来科技展区')")
    conn.execute("INSERT INTO zone (id, exhibition_id, name, sort_order) "
                 "VALUES (1, 1, '主展区', 1)")
    conn.execute("INSERT INTO page (id, zone_id, slug, title, status, revision) "
                 "VALUES (1, 1, 'home', '展区首页-v1', 'published', 1)")
    conn.execute("INSERT INTO page (id, zone_id, slug, title, status, revision) "
                 "VALUES (2, 1, 'about', '关于展区-v1', 'published', 1)")
    conn.execute("INSERT INTO page_section (id, page_id, kind, title, body, "
                 "sort_order) VALUES (1, 1, 'hero', '欢迎', '旧副本上的欢迎文案', 1)")
    conn.execute("INSERT INTO snapshot_meta (key, value) VALUES ('version', '1')")
    conn.close()
    Replicator(paths['primary']).snapshot(paths['old'])

    conn = sqlite3.connect(paths['primary'], isolation_level=None)
    conn.execute("UPDATE page SET title = '展区首页-v2' WHERE id = 1")
    conn.execute("UPDATE zone SET name = '主展区·异步更新' WHERE id = 1")
    conn.execute("INSERT INTO page_section (id, page_id, kind, title, body, "
                 "sort_order) VALUES (2, 1, 'text', '新增板块', '异步更新后的文案', 2)")
    conn.execute("INSERT INTO page (id, zone_id, slug, title, status, revision) "
                 "VALUES (3, 1, 'new-arrival', '新品发布页-v2', 'published', 2)")
    conn.execute("UPDATE snapshot_meta SET value = '2' WHERE key = 'version'")
    conn.close()
    Replicator(paths['primary']).snapshot(paths['fresh'])

    conn = sqlite3.connect(paths['primary'], isolation_level=None)
    conn.execute("UPDATE page SET title = '展区首页-v3' WHERE id = 1")
    conn.execute("UPDATE zone SET name = '主展区·回主扩容' WHERE id = 1")
    conn.execute("INSERT INTO page (id, zone_id, slug, title, status, revision) "
                 "VALUES (4, 1, 'emergency', '临时公告页-v3', 'published', 3)")
    conn.execute("UPDATE snapshot_meta SET value = '3' WHERE key = 'version'")
    conn.close()
    return paths


def make_scene_models(router):
    class Exhibition(Model):
        code = CharField(max_length=64)
        name = CharField(max_length=128)

        class Meta:
            database = router
            table_name = 'exhibition'

    class Zone(Model):
        exhibition = ForeignKeyField(
            Exhibition, column_name='exhibition_id', backref='zones')
        name = CharField(max_length=128)
        sort_order = IntegerField(default=0)

        class Meta:
            database = router
            table_name = 'zone'

    class Page(Model):
        zone = ForeignKeyField(Zone, column_name='zone_id', backref='pages',
                               null=True)
        slug = CharField(max_length=128)
        title = CharField(max_length=255)
        status = CharField(max_length=32, default='published')
        revision = IntegerField(default=1)

        class Meta:
            database = router
            table_name = 'page'

    class PageSection(Model):
        page = ForeignKeyField(Page, column_name='page_id', backref='sections')
        kind = CharField(max_length=32, default='text')
        title = CharField(max_length=255, null=True)
        body = TextField(null=True)
        sort_order = IntegerField(default=0)

        class Meta:
            database = router
            table_name = 'page_section'

    return Exhibition, Zone, Page, PageSection


class ThreeFileRoutingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = self.tmp.name
        self.paths = create_three_file_scene(self.base)
        self.log = RouteLog()
        self.observer_events = []
        self.router = SnapshotRouter(
            self.paths['primary'],
            [self.paths['old'], self.paths['fresh']],
            route_log=self.log,
            observers=[lambda event, **kw:
                       self.observer_events.append((event, kw))])

    def tearDown(self):
        try:
            self.router.close()
        except Exception:
            pass
        self.tmp.cleanup()

    def real(self, key):
        return os.path.realpath(self.paths[key])

    def test_scene_versions_and_readonly_snapshots(self):
        self.assertEqual(read_file_version(self.paths['primary']), 3)
        self.assertEqual(read_file_version(self.paths['old']), 1)
        self.assertEqual(read_file_version(self.paths['fresh']), 2)
        for key in ('old', 'fresh'):
            mode = os.stat(self.paths[key]).st_mode
            self.assertFalse(mode & 0o022, 'snapshot file must be read-only')
        self.assertTrue(os.stat(self.paths['primary']).st_mode & 0o200)
        old_oracle = oracle_bundle(self.paths['old'])
        fresh_oracle = oracle_bundle(self.paths['fresh'])
        primary_oracle = oracle_bundle(self.paths['primary'])
        self.assertEqual(old_oracle['title'], '展区首页-v1')
        self.assertEqual(old_oracle['sections'], ['旧副本上的欢迎文案'])
        self.assertEqual(old_oracle['page_count'], 2)
        self.assertEqual(fresh_oracle['title'], '展区首页-v2')
        self.assertEqual(fresh_oracle['zone_name'], '主展区·异步更新')
        self.assertEqual(fresh_oracle['sections'],
                         ['旧副本上的欢迎文案', '异步更新后的文案'])
        self.assertEqual(fresh_oracle['page_count'], 3)
        self.assertEqual(primary_oracle['title'], '展区首页-v3')
        self.assertEqual(primary_oracle['zone_name'], '主展区·回主扩容')
        self.assertEqual(primary_oracle['page_count'], 4)

    def test_without_barrier_serves_old_snapshot(self):
        oracle = oracle_bundle(self.paths['old'])
        with DriverSpy() as spy:
            with self.router.route(business_id='default-read') as decision:
                title = self.router.execute_sql(
                    "SELECT title FROM page WHERE slug = 'home'").fetchone()[0]
                driver_inside = decision.driver_path
        self.assertEqual(decision.selected_name, 'replica_old')
        self.assertEqual(decision.reason, 'snapshot-preferred')
        self.assertEqual(decision.observed_version, 1)
        self.assertEqual(decision.status, 'succeeded')
        self.assertEqual(title, oracle['title'])
        self.assertEqual(driver_inside, self.real('old'))
        self.assertEqual(decision.driver_path, self.real('old'))
        domain = spy.domain_records()
        self.assertTrue(domain)
        self.assertEqual({record['main_file'] for record in domain},
                         {self.real('old')})
        opened = [kw for event, kw in self.observer_events
                  if event == 'connection_opened']
        self.assertEqual(len(opened), 1)
        self.assertEqual(opened[0]['source'].name, 'replica_old')
        self.assertEqual(opened[0]['driver_path'], self.real('old'))
        self.assertTrue(any(record['conn'] is opened[0]['conn']
                            for record in spy.connections))
        recorded = self.log.for_business('default-read')
        self.assertEqual(
            [(d.attempt, d.selected_name, d.status) for d in recorded],
            [(1, 'replica_old', 'succeeded')])

    def test_min_version_2_routes_to_async_fresh_replica(self):
        oracle = oracle_bundle(self.paths['fresh'])
        with DriverSpy() as spy:
            with self.router.route(min_version=2,
                                   business_id='v2-read') as decision:
                row = self.router.execute_sql(
                    'SELECT p.title, z.name FROM page p JOIN zone z '
                    'ON p.zone_id = z.id WHERE p.slug = ?',
                    ('home',)).fetchone()
                bodies = [r[0] for r in self.router.execute_sql(
                    'SELECT body FROM page_section WHERE page_id = 1 '
                    'ORDER BY sort_order, id').fetchall()]
        self.assertEqual(decision.selected_name, 'replica_fresh')
        self.assertEqual(decision.reason, 'min-version-satisfied')
        self.assertEqual(decision.observed_version, 2)
        self.assertEqual(decision.driver_path, self.real('fresh'))
        candidate = {c['name']: c for c in decision.candidates}
        self.assertEqual(candidate['replica_old']['version'], 1)
        self.assertEqual(candidate['replica_old']['eligible'], False)
        self.assertEqual(candidate['replica_old']['reason'], 'version-below-min')
        self.assertEqual(candidate['replica_fresh']['eligible'], True)
        self.assertEqual(row[0], oracle['title'])
        self.assertEqual(row[1], oracle['zone_name'])
        self.assertEqual(bodies, oracle['sections'])
        domain = spy.domain_records()
        self.assertEqual({record['main_file'] for record in domain},
                         {self.real('fresh')})

    def test_min_version_3_falls_back_to_primary(self):
        oracle = oracle_bundle(self.paths['primary'])
        with DriverSpy() as spy:
            with self.router.route(min_version=3,
                                   business_id='v3-read') as decision:
                title = self.router.execute_sql(
                    "SELECT title FROM page WHERE slug = 'home'").fetchone()[0]
                count = self.router.execute_sql(
                    'SELECT COUNT(*) FROM page').fetchone()[0]
        self.assertEqual(decision.selected_name, 'primary')
        self.assertEqual(decision.selected_role, 'primary')
        self.assertEqual(decision.reason, 'fallback-primary-stale-snapshot')
        self.assertEqual(decision.observed_version, 3)
        self.assertEqual(decision.driver_path, self.real('primary'))
        self.assertEqual(title, oracle['title'])
        self.assertEqual(count, oracle['page_count'])
        reasons = {c['name']: c['reason'] for c in decision.candidates}
        self.assertEqual(reasons['replica_old'], 'version-below-min')
        self.assertEqual(reasons['replica_fresh'], 'version-below-min')
        domain = spy.domain_records()
        self.assertEqual({record['main_file'] for record in domain},
                         {self.real('primary')})

    def test_explicit_source_pin_and_log_queries(self):
        with self.router.route(source_name='replica_fresh',
                               business_id='pin-fresh') as decision:
            version = self.router.execute_sql(
                'SELECT value FROM snapshot_meta').fetchone()[0]
        self.assertEqual(decision.selected_name, 'replica_fresh')
        self.assertEqual(int(version), 2)
        self.assertEqual(len(self.log.by_source('replica_fresh')), 1)
        self.assertEqual(self.log.latest().business_id, 'pin-fresh')
        self.assertEqual(len(self.log.for_business('missing')), 0)

    def test_audit_jsonl_records_decisions(self):
        audit_path = os.path.join(self.base, 'route-audit.jsonl')
        router = SnapshotRouter(
            self.paths['primary'], [self.paths['old'], self.paths['fresh']],
            audit_path=audit_path)
        try:
            with router.route(min_version=2, business_id='audit-case'):
                router.execute_sql('SELECT 1').fetchone()
            with open(audit_path, 'r', encoding='utf-8') as handle:
                lines = [json.loads(line) for line in handle if line.strip()]
        finally:
            router.close()
        self.assertEqual(len(lines), 1)
        self.assertEqual(lines[0]['business_id'], 'audit-case')
        self.assertEqual(lines[0]['selected_name'], 'replica_fresh')
        self.assertEqual(lines[0]['requested_min_version'], 2)
        self.assertTrue(lines[0]['driver_path'].endswith('replica_fresh.db'))


class BusinessReadConsistencyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.paths = create_three_file_scene(self.tmp.name)
        self.observer_events = []
        self.router = SnapshotRouter(
            self.paths['primary'],
            [self.paths['old'], self.paths['fresh']],
            observers=[lambda event, **kw:
                       self.observer_events.append((event, kw))])
        (self.Exhibition, self.Zone, self.Page,
         self.PageSection) = make_scene_models(self.router)

    def tearDown(self):
        try:
            self.router.close()
        except Exception:
            pass
        self.tmp.cleanup()

    def test_relations_atomic_and_prefetch_share_one_connection(self):
        fresh_real = os.path.realpath(self.paths['fresh'])
        oracle = oracle_bundle(self.paths['fresh'])
        self.assertIs(self.Page._meta.database, self.router)
        self.assertIs(self.PageSection._meta.database, self.router)

        with DriverSpy() as spy:
            with self.router.route(min_version=2,
                                   business_id='consistency-read') as decision:
                page = self.Page.get(self.Page.slug == 'home')
                zone = page.zone
                exhibition = zone.exhibition
                lazy_bodies = [
                    section.body for section in
                    page.sections.order_by(
                        self.PageSection.sort_order, self.PageSection.id)]

                with self.router.atomic():
                    section_count = (
                        self.PageSection.select()
                        .where(self.PageSection.page == page)
                        .count())
                    with self.router.savepoint():
                        first = (
                            self.PageSection.select()
                            .where(self.PageSection.page == page)
                            .order_by(self.PageSection.sort_order,
                                      self.PageSection.id)
                            .first())

                pages = list(prefetch(
                    self.Page.select().order_by(self.Page.id),
                    self.PageSection.select().order_by(
                        self.PageSection.sort_order, self.PageSection.id)))
                prefetched_home = next(item for item in pages
                                       if item.slug == 'home')
                prefetch_bodies = [section.body
                                   for section in prefetched_home.sections]
                inside_driver = decision.driver_path

        self.assertEqual(decision.selected_name, 'replica_fresh')
        self.assertEqual(inside_driver, fresh_real)
        self.assertEqual(decision.driver_path, fresh_real)
        self.assertEqual(page.title, oracle['title'])
        self.assertEqual(zone.name, oracle['zone_name'])
        self.assertEqual(exhibition.name, oracle['exhibition_name'])
        self.assertEqual(lazy_bodies, oracle['sections'])
        self.assertEqual(prefetch_bodies, oracle['sections'])
        self.assertEqual(section_count, len(oracle['sections']))
        self.assertEqual(first.body, oracle['sections'][0])
        self.assertEqual(len(pages), oracle['page_count'])

        domain_records = spy.domain_records()
        self.assertTrue(domain_records, 'expected domain SQL to be traced')
        files_used = {record['main_file'] for record in domain_records}
        self.assertEqual(files_used, {fresh_real},
                         'business read mixed SQLite files: %r' % files_used)

        router_opened = [kw for event, kw in self.observer_events
                         if event == 'connection_opened']
        self.assertEqual(len(router_opened), 1,
                         'one pinned business connection expected')
        self.assertEqual(router_opened[0]['driver_path'], fresh_real)
        router_conn_record = next(
            record for record in spy.connections
            if record['conn'] is router_opened[0]['conn'])
        traced = chr(10).join(router_conn_record['sql']).upper()
        self.assertIn('BEGIN', traced)
        self.assertIn('SAVEPOINT', traced)
        self.assertTrue(any('PAGE_SECTION' in sql.upper()
                            for sql in router_conn_record['sql']))


class RetryAuditTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.paths = create_three_file_scene(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_transient_failure_retries_same_source_and_logs_attempts(self):
        log = RouteLog()
        router = SnapshotRouter(self.paths['primary'],
                                [self.paths['old'], self.paths['fresh']],
                                route_log=log)
        attempts = {'count': 0}

        def operation(db, decision):
            attempts['count'] += 1
            if attempts['count'] == 1:
                raise sqlite3.OperationalError('simulated transient lock')
            return 'served-by-' + decision.selected_name

        try:
            result = router.run_business_read(
                operation, min_version=2, business_id='retry-same',
                attempts=2, failover=False)
        finally:
            router.close()

        self.assertEqual(result, 'served-by-replica_fresh')
        records = log.for_business('retry-same')
        self.assertEqual([record.attempt for record in records], [1, 2])
        self.assertEqual([record.selected_name for record in records],
                         ['replica_fresh', 'replica_fresh'])
        self.assertEqual(records[0].status, 'failed')
        self.assertIn('simulated transient lock', records[0].error)
        self.assertEqual(records[1].status, 'succeeded')

    def test_source_failure_failover_to_primary_is_auditable(self):
        log = RouteLog()
        router = SnapshotRouter(self.paths['primary'],
                                [self.paths['old'], self.paths['fresh']],
                                route_log=log)
        original_connect = router._connect
        fault_state = {'faulted': False}

        def faulty_connect():
            decision = router.active_decision
            if (decision is not None
                    and decision.selected_name == 'replica_fresh'
                    and not fault_state['faulted']):
                fault_state['faulted'] = True
                raise sqlite3.OperationalError('simulated replica I/O failure')
            return original_connect()

        router._connect = faulty_connect

        def operation(db, decision):
            return db.execute_sql('SELECT COUNT(*) FROM page').fetchone()[0]

        try:
            count = router.run_business_read(
                operation, min_version=2, business_id='retry-failover',
                attempts=2, failover=True)
        finally:
            router.close()

        self.assertEqual(count, 4)
        records = log.for_business('retry-failover')
        self.assertEqual([(r.attempt, r.selected_name) for r in records],
                         [(1, 'replica_fresh'), (2, 'primary')])
        self.assertEqual(records[0].status, 'failed')
        self.assertIn('replica I/O failure', records[0].error)
        self.assertEqual(records[1].status, 'succeeded')
        self.assertEqual(records[1].driver_path,
                         os.path.realpath(self.paths['primary']))
        self.assertEqual(len(log.by_source('primary')), 1)

    def test_non_retryable_error_propagates_after_one_attempt(self):
        log = RouteLog()
        router = SnapshotRouter(self.paths['primary'],
                                [self.paths['old'], self.paths['fresh']],
                                route_log=log)

        def operation(db, decision):
            raise ValueError('business logic bug')

        try:
            with self.assertRaises(ValueError):
                router.run_business_read(
                    operation, min_version=2, business_id='no-retry',
                    attempts=3)
        finally:
            router.close()
        records = log.for_business('no-retry')
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0].status, 'failed')


class ExhibitionPageServiceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = self.tmp.name
        self.primary = os.path.join(self.base, 'service_primary.db')
        self.replica = os.path.join(self.base, 'service_replica.db')
        self.service = ep.ExhibitionPageService.create(
            self.primary, [self.replica])
        self.service.create_schema()
        self.service.seed_world()

    def tearDown(self):
        try:
            self.service.router.close()
        except Exception:
            pass
        self.tmp.cleanup()

    def test_write_version_barrier_and_page_associated_values(self):
        page, version = self.service.publish_page(
            slug='home', title='首页-v1',
            sections=[{'kind': 'hero', 'title': '欢迎', 'body': '初始文案'}])
        self.assertEqual(version, 1)
        Replicator(self.primary).snapshot(self.replica)

        _, version = self.service.publish_page(
            slug='home', title='首页-v2', revision=2,
            sections=[
                {'kind': 'hero', 'title': '欢迎', 'body': '更新文案'},
                {'kind': 'text', 'title': '新板块', 'body': '第二段文案'},
            ])
        self.assertEqual(version, 2)

        old_view = self.service.get_page_bundle(
            slug='home', min_version=1, business_id='svc-barrier-1')
        self.assertEqual(old_view.route_name, 'service_replica')
        self.assertEqual(old_view.title, '首页-v1')
        self.assertEqual(old_view.zone_name, '主展区')
        self.assertEqual(old_view.exhibition_name, '未来科技展区')
        self.assertEqual([s.body for s in old_view.sections], ['初始文案'])
        self.assertEqual(old_view.section_count, 1)
        self.assertEqual(old_view.lazy_section_bodies, ['初始文案'])
        self.assertEqual(old_view.prefetched_titles, ['首页-v1'])
        self.assertEqual(old_view.prefetched_section_counts, {page.id: 1})
        self.assertEqual(old_view.driver_path, os.path.realpath(self.replica))

        new_view = self.service.get_page_bundle(
            slug='home', min_version=2, business_id='svc-barrier-2')
        self.assertEqual(new_view.route_name, 'primary')
        self.assertEqual(new_view.route_reason,
                         'fallback-primary-stale-snapshot')
        self.assertEqual(new_view.title, '首页-v2')
        self.assertEqual(new_view.zone_name, '主展区')
        self.assertEqual([s.body for s in new_view.sections],
                         ['更新文案', '第二段文案'])
        self.assertEqual(new_view.section_count, 2)
        self.assertEqual(new_view.prefetched_section_counts, {page.id: 2})
        self.assertEqual(new_view.driver_path, os.path.realpath(self.primary))

        fast_view = self.service.get_page_bundle(
            slug='home', business_id='svc-fast')
        self.assertEqual(fast_view.route_name, 'service_replica')
        self.assertEqual(fast_view.title, '首页-v1')

        audit = {d.business_id: d.selected_name
                 for d in self.service.router.route_log.records()}
        self.assertEqual(audit['svc-barrier-1'], 'service_replica')
        self.assertEqual(audit['svc-barrier-2'], 'primary')
        self.assertEqual(audit['svc-fast'], 'service_replica')

    def test_driver_spy_confirms_service_fallback_connection(self):
        self.service.publish_page(
            slug='home', title='首页-v1',
            sections=[{'kind': 'hero', 'body': 'only'}])
        Replicator(self.primary).snapshot(self.replica)
        self.service.publish_page(
            slug='home', title='首页-v2',
            sections=[{'kind': 'hero', 'body': 'first'},
                      {'kind': 'text', 'body': 'second'}])
        # Drop warm setup connections so the verified business read opens its
        # driver connection while the connect spy/trace is installed.
        self.service.router.close()
        with DriverSpy() as spy:
            bundle = self.service.get_page_bundle(
                slug='home', min_version=2, business_id='svc-spy-fallback')
        self.assertEqual(bundle.route_name, 'primary')
        self.assertEqual(bundle.title, '首页-v2')
        domain = spy.domain_records()
        self.assertTrue(domain)
        self.assertEqual({record['main_file'] for record in domain},
                         {os.path.realpath(self.primary)})
        self.assertEqual(bundle.driver_path, os.path.realpath(self.primary))


class ChinesePathRoutingTests(unittest.TestCase):
    def test_chinese_directory_and_filename_round_trip(self):
        tmp = tempfile.TemporaryDirectory()
        try:
            base = os.path.join(tmp.name, '展区目录')
            os.makedirs(base)
            primary = os.path.join(base, '主库.db')
            replica = os.path.join(base, '快照副本.db')
            conn = sqlite3.connect(primary, isolation_level=None)
            conn.execute('CREATE TABLE page (id INTEGER PRIMARY KEY, title TEXT)')
            conn.execute("INSERT INTO page (id, title) VALUES (1, '中文页面')")
            conn.execute('CREATE TABLE snapshot_meta (key TEXT PRIMARY KEY, '
                         'value TEXT)')
            conn.execute("INSERT INTO snapshot_meta (key, value) "
                         "VALUES ('version', '7')")
            conn.close()
            Replicator(primary).snapshot(replica)
            router = SnapshotRouter(primary, [replica])
            try:
                with DriverSpy() as spy:
                    with router.route(min_version=7,
                                      business_id='chinese-path') as decision:
                        title = router.execute_sql(
                            'SELECT title FROM page WHERE id = 1').fetchone()[0]
                self.assertEqual(title, '中文页面')
                self.assertEqual(decision.selected_name, '快照副本')
                self.assertEqual(decision.driver_path,
                                 os.path.realpath(replica))
                domain = spy.domain_records()
                self.assertEqual({record['main_file'] for record in domain},
                                 {os.path.realpath(replica)})
            finally:
                router.close()
        finally:
            tmp.cleanup()


class AliasModuleTests(unittest.TestCase):
    def test_alias_modules_export_same_router_class(self):
        import snapshot_router as top_core
        import read_replica as top_rr
        import snapshot as top_snap
        import playhouse.read_replica as ph_rr
        import playhouse.snapshot as ph_snap
        self.assertIs(top_core.SnapshotRouter, ep.SnapshotRouter)
        self.assertIs(top_rr.ReadReplicaRouter, ep.SnapshotRouter)
        self.assertIs(top_snap.Snapshot, ep.SnapshotRouter)
        self.assertIs(ph_rr.ReadReplicaRouter, ep.SnapshotRouter)
        self.assertIs(ph_snap.Snapshot, ep.SnapshotRouter)


if __name__ == '__main__':
    unittest.main(verbosity=2)
