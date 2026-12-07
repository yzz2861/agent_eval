"""End-to-end demonstration of snapshot read routing with three SQLite files.

Simulates the exhibition deployment:

* primary.db       - the single writable primary, advanced to version 3;
* replica_old.db   - read-only snapshot frozen at version 1 (旧副本);
* replica_fresh.db - read-only snapshot replicated at version 2 after the
                     replicator caught up asynchronously (异步更新).

The script prints the version-barrier routing matrix, the driver file that
actually served each read (cross-checked with PRAGMA database_list), a Peewee
page bundle loaded with joins/relations/atomic/prefetch, and an audited
retry. Artifacts go to a temp directory or the path given as argv[1].

Run: .venv/bin/python examples/snapshot_replica_demo.py
"""

from __future__ import annotations

import os
import sqlite3
import sys
import tempfile

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from playhouse.snapshot_router import Replicator, RouteLog, SnapshotRouter
from exhibition_pages import ExhibitionPageService


SCHEMA = [
    'CREATE TABLE exhibition (id INTEGER PRIMARY KEY, code TEXT UNIQUE, name TEXT)',
    'CREATE TABLE zone (id INTEGER PRIMARY KEY, exhibition_id INTEGER, '
    'name TEXT, sort_order INTEGER)',
    "CREATE TABLE page (id INTEGER PRIMARY KEY, zone_id INTEGER, slug TEXT UNIQUE, "
    "title TEXT, status TEXT DEFAULT 'published', revision INTEGER)",
    'CREATE TABLE page_section (id INTEGER PRIMARY KEY, page_id INTEGER, kind TEXT, '
    'title TEXT, body TEXT, sort_order INTEGER)',
    "CREATE TABLE snapshot_meta (key TEXT PRIMARY KEY, value TEXT)",
]


def build_scene(base_dir):
    paths = {
        'primary': os.path.join(base_dir, 'primary.db'),
        'old': os.path.join(base_dir, 'replica_old.db'),
        'fresh': os.path.join(base_dir, 'replica_fresh.db'),
    }

    conn = sqlite3.connect(paths['primary'], isolation_level=None)
    for statement in SCHEMA:
        conn.execute(statement)
    conn.execute("INSERT INTO exhibition VALUES (1, 'expo-1', '未来科技展区')")
    conn.execute("INSERT INTO zone VALUES (1, 1, '主展区', 1)")
    conn.execute("INSERT INTO page VALUES "
                 "(1, 1, 'home', '展区首页-v1', 'published', 1)")
    conn.execute("INSERT INTO page_section VALUES "
                 "(1, 1, 'hero', '欢迎', '旧副本上的欢迎文案', 1)")
    conn.execute("INSERT INTO snapshot_meta VALUES ('version', '1')")
    conn.close()
    Replicator(paths['primary']).snapshot(paths['old'])

    conn = sqlite3.connect(paths['primary'], isolation_level=None)
    conn.execute("UPDATE page SET title = '展区首页-v2' WHERE id = 1")
    conn.execute("UPDATE zone SET name = '主展区·异步更新' WHERE id = 1")
    conn.execute("INSERT INTO page_section VALUES "
                 "(2, 1, 'text', '新增板块', '异步更新后的文案', 2)")
    conn.execute("INSERT INTO page VALUES "
                 "(3, 1, 'new-arrival', '新品发布页-v2', 'published', 2)")
    conn.execute("UPDATE snapshot_meta SET value = '2' WHERE key = 'version'")
    conn.close()
    Replicator(paths['primary']).snapshot(paths['fresh'])

    conn = sqlite3.connect(paths['primary'], isolation_level=None)
    conn.execute("UPDATE page SET title = '展区首页-v3' WHERE id = 1")
    conn.execute("UPDATE zone SET name = '主展区·回主扩容' WHERE id = 1")
    conn.execute("INSERT INTO page VALUES "
                 "(4, 1, 'emergency', '临时公告页-v3', 'published', 3)")
    conn.execute("UPDATE snapshot_meta SET value = '3' WHERE key = 'version'")
    conn.close()
    return paths


def main():
    base_dir = sys.argv[1] if len(sys.argv) > 1 else tempfile.mkdtemp(
        prefix='snapshot_demo_', dir=os.environ.get('TMPDIR') or None)
    os.makedirs(base_dir, exist_ok=True)
    paths = build_scene(base_dir)
    name_to_path = {
        'primary': paths['primary'],
        'replica_old': paths['old'],
        'replica_fresh': paths['fresh'],
    }

    print('Scene directory: ' + base_dir)
    for label, key in (('primary (write)', 'primary'),
                       ('old replica v1', 'old'),
                       ('fresh replica v2', 'fresh')):
        print('  %-18s %s' % (label, paths[key]))
    print()

    route_log = RouteLog()
    router = SnapshotRouter(
        paths['primary'], [paths['old'], paths['fresh']],
        route_log=route_log,
        audit_path=os.path.join(base_dir, 'route_audit.jsonl'))

    print('Routing matrix for page slug=home:')
    for min_version in (None, 1, 2, 3):
        barrier = '-' if min_version is None else str(min_version)
        with router.route(min_version=min_version,
                           business_id='demo-min-' + barrier) as decision:
            row = router.execute_sql(
                'SELECT p.title, z.name FROM page p JOIN zone z '
                'ON p.zone_id = z.id WHERE p.slug = ?', ('home',)).fetchone()
            bodies = [r[0] for r in router.execute_sql(
                'SELECT body FROM page_section WHERE page_id = 1 '
                'ORDER BY sort_order, id').fetchall()]
        expected_driver = os.path.realpath(name_to_path[decision.selected_name])
        assert decision.driver_path == expected_driver, (
            decision.driver_path, expected_driver)
        print('  min=%-2s -> %-15s reason=%-32s v=%s driver=%-16s '
              'page=%s zone=%s sections=%s' % (
                  barrier, decision.selected_name, decision.reason,
                  decision.observed_version,
                  os.path.basename(decision.driver_path or ''),
                  row[0], row[1], bodies))
    print()

    print('Peewee service bundle, min_version=2 (join + relations + atomic + prefetch):')
    service = ExhibitionPageService(router)
    bundle = service.get_page_bundle(
        slug='home', min_version=2, business_id='demo-service-v2')
    print('  route=%s (%s) driver=%s' % (
        bundle.route_name, bundle.route_reason,
        os.path.basename(bundle.driver_path or '')))
    print('  page=%s zone=%s exhibition=%s' % (
        bundle.title, bundle.zone_name, bundle.exhibition_name))
    print('  sections=%s' % [s.body for s in bundle.sections])
    print('  prefetched_titles=%s counts=%s' % (
        bundle.prefetched_titles, bundle.prefetched_section_counts))
    print()

    print('Retry audit (first attempt fails transiently, same source retried):')
    attempts = {'count': 0}

    def flaky_operation(db, decision):
        attempts['count'] += 1
        if attempts['count'] == 1:
            raise sqlite3.OperationalError('simulated transient lock')
        return 'ok'

    result = router.run_business_read(
        flaky_operation, min_version=2, business_id='demo-retry',
        attempts=2, failover=False)
    print('  result=' + result)
    for record in route_log.for_business('demo-retry'):
        print('  attempt=%s source=%s status=%s error=%s' % (
            record.attempt, record.selected_name, record.status,
            record.error or '-'))
    print()
    print('Audit trail: %d decision(s); JSONL at %s' % (
        len(route_log), os.path.join(base_dir, 'route_audit.jsonl')))
    router.close()
    print('Demo completed successfully.')


if __name__ == '__main__':
    main()
