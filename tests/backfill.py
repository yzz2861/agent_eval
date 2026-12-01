import unittest

from peewee import CharField
from peewee import CompositeKey
from peewee import IntegerField
from peewee import Model
from peewee import SqliteDatabase

from playhouse.backfill import BackfillConflictError
from playhouse.backfill import BackfillCycleError
from playhouse.backfill import BackfillUnresolvedReferenceError
from playhouse.backfill import SQLiteBackfiller


database = SqliteDatabase(':memory:')


class RouteHistory(Model):
    line_id = CharField()
    station_id = IntegerField()
    upstream_line_id = CharField(null=True)
    upstream_station_id = IntegerField(null=True)
    version = IntegerField(default=1)

    class Meta:
        database = database
        primary_key = CompositeKey('line_id', 'station_id')
        legacy_table_names = False


class StationMapping(Model):
    line_id = CharField()
    station_id = IntegerField()
    upstream_line_id = CharField(null=True)
    upstream_station_id = IntegerField(null=True)
    version = IntegerField(default=1)

    class Meta:
        database = database
        primary_key = CompositeKey('line_id', 'station_id')
        legacy_table_names = False

    @classmethod
    def record(cls, line_id, station_id, upstream_line_id=None,
               upstream_station_id=None, version=1):
        """The application's normal write entry-point."""
        return (cls.replace(line_id=line_id, station_id=station_id,
                            upstream_line_id=upstream_line_id,
                            upstream_station_id=upstream_station_id,
                            version=version)
                .execute())


def history_dependencies(row):
    if row.upstream_station_id is None:
        return ()
    return [(row.upstream_line_id or row.line_id,
             row.upstream_station_id)]


def write_mapping(row, dependencies, context):
    dep = dependencies[0] if dependencies else (None, None)
    return StationMapping.record(
        line_id=row.line_id,
        station_id=row.station_id,
        upstream_line_id=dep[0],
        upstream_station_id=dep[1],
        version=row.version)


class BackfillTestCase(unittest.TestCase):
    def setUp(self):
        database.connect(reuse_if_open=True)
        self.reset_tables()

    def reset_tables(self):
        database.execute_sql(
            'DROP TABLE IF EXISTS route_history_backfill_checkpoint')
        database.execute_sql(
            'DROP TABLE IF EXISTS route_history_backfill_progress')
        database.drop_tables([RouteHistory, StationMapping], safe=True)
        database.create_tables([RouteHistory, StationMapping])

    def add_history(self, rows):
        RouteHistory.insert_many(
            rows,
            fields=[RouteHistory.line_id, RouteHistory.station_id,
                    RouteHistory.upstream_line_id,
                    RouteHistory.upstream_station_id,
                    RouteHistory.version]).execute()

    def mapping_rows(self):
        return [(row.line_id, row.station_id, row.upstream_line_id,
                 row.upstream_station_id)
                for row in StationMapping.select().order_by(
                    StationMapping.line_id, StationMapping.station_id)]

    def make_backfiller(self, **kwargs):
        kwargs.setdefault('dependencies', history_dependencies)
        kwargs.setdefault('apply', write_mapping)
        return SQLiteBackfiller(RouteHistory, StationMapping, **kwargs)

    def test_out_of_order_composite_keys(self):
        # Rows are deliberately inserted out of dependency order.  Station 3
        # depends on station 2 and station 2 depends on station 1.
        self.add_history([
            ('L1', 3, 'L1', 2, 1),
            ('L1', 1, None, None, 1),
            ('L1', 4, 'L1', 1, 1),
            ('L1', 2, 'L1', 1, 1),
        ])

        result = self.make_backfiller(segment_size=2).run()

        self.assertTrue(result.complete)
        self.assertFalse(result.resumed)
        self.assertEqual(result.processed, 4)
        self.assertGreaterEqual(result.segments, 2)
        self.assertEqual(self.mapping_rows(), [
            ('L1', 1, None, None),
            ('L1', 2, 'L1', 1),
            ('L1', 3, 'L1', 2),
            ('L1', 4, 'L1', 1),
        ])

    def test_upstream_node_added_during_upgrade(self):
        # This upstream node is not part of route history.  It is added by the
        # upgrade using the same write entry-point the application uses.
        StationMapping.record('L1', 99, 'L0', 1, 7)
        self.add_history([('L1', 10, 'L1', 99, 1)])

        result = self.make_backfiller().run()

        self.assertTrue(result.complete)
        self.assertEqual(self.mapping_rows(), [
            ('L1', 10, 'L1', 99),
            ('L1', 99, 'L0', 1),
        ])

        # The original business write path still works after the backfill.
        StationMapping.record('L1', 11, 'L1', 10, 1)
        self.assertIsNotNone(StationMapping.get_by_id(('L1', 11)))

    def test_cycle_reports_keys_and_edges(self):
        self.add_history([
            ('L1', 1, 'L1', 2, 1),
            ('L1', 2, 'L1', 3, 1),
            ('L1', 3, 'L1', 1, 1),
        ])

        with self.assertRaises(BackfillCycleError) as ctx:
            self.make_backfiller(segment_size=1).run()

        error = ctx.exception
        self.assertEqual(set(error.keys), {
            ('L1', 1), ('L1', 2), ('L1', 3),
        })
        self.assertEqual(set(error.edges), {
            (('L1', 1), ('L1', 2)),
            (('L1', 2), ('L1', 3)),
            (('L1', 3), ('L1', 1)),
        })
        self.assertTrue(error.cycles)
        self.assertIn("('L1', 1)", str(error))
        self.assertIn('->', str(error))

    def test_unresolved_reference_reports_key_and_edge(self):
        self.add_history([('L1', 1, 'L1', 404, 1)])

        with self.assertRaises(BackfillUnresolvedReferenceError) as ctx:
            self.make_backfiller().run()

        error = ctx.exception
        self.assertEqual(error.keys, [('L1', 1)])
        self.assertEqual(error.edges, [(('L1', 1), ('L1', 404))])
        self.assertIn(('L1', 404), error.missing)
        self.assertIn('404', str(error))

    def test_upgrade_inserts_upstream_before_scan_watermark(self):
        # Station 50 comes first and points at station 10.  Station 10 is
        # added by a later upgrade, so its key is *before* the checkpoint.
        self.add_history([('L1', 50, 'L1', 10, 1)])
        backfiller = self.make_backfiller()

        with self.assertRaises(BackfillUnresolvedReferenceError):
            backfiller.run()

        RouteHistory.insert(
            line_id='L1', station_id=10, upstream_line_id=None,
            upstream_station_id=None, version=1).execute()

        result = backfiller.run()

        self.assertTrue(result.complete)
        self.assertEqual(self.mapping_rows(), [
            ('L1', 10, None, None),
            ('L1', 50, 'L1', 10),
        ])

    def test_modified_processed_source_row_located(self):
        self.add_history([
            ('L1', 1, None, None, 1),
            ('L1', 2, 'L1', 1, 1),
        ])
        backfiller = self.make_backfiller()
        backfiller.run()

        (RouteHistory.update(version=2)
         .where((RouteHistory.line_id == 'L1') &
                (RouteHistory.station_id == 2))
         .execute())

        with self.assertRaises(BackfillConflictError) as ctx:
            backfiller.run()

        error = ctx.exception
        self.assertEqual(error.keys, [('L1', 2)])
        self.assertEqual(error.conflicts[0].kind, 'source_changed')
        self.assertIn("('L1', 2)", str(error))

    def test_modified_processed_target_row_located(self):
        self.add_history([('L1', 1, None, None, 1)])
        backfiller = self.make_backfiller(target_version_field='version')
        backfiller.run()

        (StationMapping.update(version=9)
         .where((StationMapping.line_id == 'L1') &
                (StationMapping.station_id == 1))
         .execute())

        with self.assertRaises(BackfillConflictError) as ctx:
            backfiller.run()

        self.assertEqual(ctx.exception.conflicts[0].kind, 'target_changed')
        self.assertEqual(ctx.exception.keys, [('L1', 1)])

    def test_resume_after_second_segment_failure_matches_one_shot(self):
        rows = [
            ('L1', 1, None, None, 1),
            ('L1', 2, 'L1', 1, 1),
            ('L1', 3, 'L1', 2, 1),
            ('L1', 4, 'L1', 3, 1),
            ('L1', 5, 'L1', 4, 1),
        ]

        # Reference result, completed in one pass.
        self.add_history(rows)
        one_shot = self.make_backfiller(segment_size=2)
        one_shot_result = one_shot.run()
        expected = self.mapping_rows()

        # Fresh database for the interrupted run.
        self.reset_tables()
        self.add_history(rows)

        attempts = []

        def fail_before_second_commit(row, dependencies, context):
            attempts.append(row.station_id)
            if row.station_id == 4 and attempts.count(4) == 1:
                raise RuntimeError('simulated failure before commit')
            return write_mapping(row, dependencies, context)

        interrupted = self.make_backfiller(
            segment_size=2, apply=fail_before_second_commit)

        with self.assertRaises(RuntimeError):
            interrupted.run()

        checkpoint = interrupted.Checkpoint.get_by_id(interrupted.name)
        self.assertEqual(checkpoint.status, 'running')
        self.assertEqual(checkpoint.last_key, '["L1",2]')
        # The first segment committed, the failed second segment rolled back.
        self.assertEqual(self.mapping_rows(), expected[:2])

        resumed_result = interrupted.run()

        self.assertTrue(resumed_result.complete)
        self.assertTrue(resumed_result.resumed)
        self.assertEqual(resumed_result.processed, 5)
        self.assertEqual(self.mapping_rows(), expected)
        self.assertEqual(one_shot_result.processed, resumed_result.processed)


if __name__ == '__main__':
    unittest.main()
