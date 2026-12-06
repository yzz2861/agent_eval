import os
import tempfile

from peewee import *
from playhouse.record_merge import (
    MergeConflictError,
    PlannedDeletion,
    StaleMergePlanError,
    apply_merge_plan,
    preview_merge,
)

from .base import ModelTestCase
from .base import TestModel
from .base import requires_sqlite


class ArchiveLocation(TestModel):
    name = CharField(unique=True)


class ArchiveRecord(TestModel):
    location = ForeignKeyField(ArchiveLocation, backref='records')
    code = CharField()

    class Meta:
        indexes = ((('location', 'code'), True),)


class LocationRelation(TestModel):
    location = ForeignKeyField(ArchiveLocation, backref='relations')
    parent = ForeignKeyField(ArchiveLocation, backref='child_relations',
                             null=True)
    code = CharField()

    class Meta:
        indexes = ((('location', 'code'), True),)


class ExternalLocation(TestModel):
    location_code = CharField(unique=True)


class ExternalReference(TestModel):
    location = ForeignKeyField(
        ExternalLocation,
        field=ExternalLocation.location_code,
        backref='references')


MODELS = [
    ArchiveLocation,
    ArchiveRecord,
    LocationRelation,
    ExternalLocation,
    ExternalReference]


@requires_sqlite
class RecordMergeTestCase(ModelTestCase):
    database = None
    requires = MODELS

    def setUp(self):
        fd, self.path = tempfile.mkstemp(suffix='.db')
        os.close(fd)
        os.unlink(self.path)
        self.database = SqliteDatabase(
            self.path,
            pragmas={'foreign_keys': 1, 'journal_mode': 'wal'})
        super(RecordMergeTestCase, self).setUp()

    def tearDown(self):
        try:
            super(RecordMergeTestCase, self).tearDown()
        finally:
            if not self.database.is_closed():
                self.database.close()
            for suffix in ('', '-wal', '-shm'):
                try:
                    os.unlink(self.path + suffix)
                except OSError:
                    pass

    def test_preview_reports_references_conflicts_and_rolls_back(self):
        duplicate = ArchiveLocation.create(name='duplicate')
        canonical = ArchiveLocation.create(name='canonical')
        moving = ArchiveRecord.create(location=duplicate, code='A')
        canonical_record = ArchiveRecord.create(location=canonical, code='A')
        untouched = ArchiveRecord.create(location=duplicate, code='B')
        self_relation = LocationRelation.create(
            location=duplicate, parent=duplicate, code='self')

        with self.assertRaises(MergeConflictError) as conflict_error:
            preview_merge(self.database, ArchiveLocation, duplicate, canonical)
        self.assertEqual(conflict_error.exception.args[0][0].keep,
                         (canonical_record.id,))

        def resolver(conflict):
            self.assertEqual(conflict.model, ArchiveRecord)
            self.assertEqual(conflict.field, ArchiveRecord.location)
            self.assertEqual(
                [field.name for field in conflict.index_fields],
                ['location', 'code'])
            self.assertEqual(conflict.key, (canonical.id, 'A'))
            self.assertEqual(conflict.rows,
                             ((moving.id,), (canonical_record.id,)))
            return canonical_record

        preview = preview_merge(
            self.database, ArchiveLocation, duplicate, canonical, resolver)
        self.assertEqual(len(preview.operations), 3)
        self.assertEqual(preview.operations[0].model, ArchiveRecord)
        self.assertEqual(preview.operations[0].row, (untouched.id,))
        self.assertEqual(preview.operations[0].old_value, (duplicate.id,))
        self.assertEqual(preview.operations[0].new_value, (canonical.id,))
        relation_operations = [
            operation for operation in preview.operations
            if operation.model is LocationRelation]
        self.assertEqual(
            [operation.field.name for operation in relation_operations],
            ['location', 'parent'])
        self.assertTrue(all(operation.row == (self_relation.id,)
                            for operation in relation_operations))
        self.assertTrue(all(operation.old_value == (duplicate.id,)
                            and operation.new_value == (canonical.id,)
                            for operation in relation_operations))
        self.assertEqual(preview.plan.deletions,
                         (PlannedDeletion(ArchiveRecord, (moving.id,)),
                          PlannedDeletion(ArchiveLocation, (duplicate.id,))))
        self.assertEqual(preview.conflicts[0].keep, (canonical_record.id,))
        self.assertEqual(preview.conflicts[0].drop, ((moving.id,),))

        self.assertEqual(ArchiveRecord.get_by_id(moving.id).location_id,
                         duplicate.id)
        self.assertEqual(ArchiveLocation.get_by_id(duplicate.id).id,
                         duplicate.id)
        self.assertEqual(LocationRelation.get_by_id(
            self_relation.id).location_id, duplicate.id)

    def test_apply_remounts_self_reference_and_deletes_source(self):
        duplicate = ArchiveLocation.create(name='duplicate')
        canonical = ArchiveLocation.create(name='canonical')
        relation = LocationRelation.create(
            location=duplicate, parent=canonical, code='keep')
        self_relation = LocationRelation.create(
            location=duplicate, parent=duplicate, code='self')

        preview = preview_merge(
            self.database, ArchiveLocation, duplicate, canonical)
        apply_merge_plan(preview.plan)

        self.assertTrue(ArchiveLocation.get_or_none(
            ArchiveLocation.id == canonical.id))
        self.assertIsNone(ArchiveLocation.get_or_none(
            ArchiveLocation.id == duplicate.id))
        relation = LocationRelation.get_by_id(relation.id)
        self_relation = LocationRelation.get_by_id(self_relation.id)
        self.assertEqual(relation.location_id, canonical.id)
        self.assertEqual(self_relation.location_id, canonical.id)
        self.assertEqual(self_relation.parent_id, canonical.id)

    def test_preview_can_keep_source_record(self):
        duplicate = ArchiveLocation.create(name='kept-duplicate')
        canonical = ArchiveLocation.create(name='kept-canonical')
        record = ArchiveRecord.create(location=duplicate, code='keep-source')

        preview = preview_merge(
            self.database, ArchiveLocation, duplicate, canonical,
            delete_source=False)
        apply_merge_plan(preview.plan)

        self.assertEqual(preview.plan.deletions, ())
        self.assertIsNotNone(ArchiveLocation.get_by_id(duplicate.id))
        self.assertEqual(ArchiveRecord.get_by_id(record.id).location_id,
                         canonical.id)

    def test_concurrent_reference_makes_preview_stale(self):
        duplicate = ArchiveLocation.create(name='duplicate')
        canonical = ArchiveLocation.create(name='canonical')
        existing = ArchiveRecord.create(location=duplicate, code='existing')
        preview = preview_merge(
            self.database, ArchiveLocation, duplicate, canonical)

        other_db = SqliteDatabase(
            self.path,
            pragmas={'foreign_keys': 1, 'journal_mode': 'wal'})
        other_db.connect()
        try:
            with other_db.atomic('IMMEDIATE'):
                other_db.execute_sql(
                    'INSERT INTO archive_record (location_id, code) '
                    'VALUES (?, ?)',
                    (duplicate.id, 'concurrent'))
        finally:
            other_db.close()

        with self.assertRaises(StaleMergePlanError):
            apply_merge_plan(preview.plan)

        self.assertEqual(ArchiveRecord.get_by_id(existing.id).location_id,
                         duplicate.id)
        self.assertEqual(ArchiveLocation.select().count(), 2)
        self.assertEqual(ArchiveRecord.select().count(), 2)

    def test_concurrent_first_reference_makes_empty_preview_stale(self):
        duplicate = ArchiveLocation.create(name='duplicate-empty')
        canonical = ArchiveLocation.create(name='canonical-empty')
        preview = preview_merge(
            self.database, ArchiveLocation, duplicate, canonical)

        other_db = SqliteDatabase(
            self.path,
            pragmas={'foreign_keys': 1, 'journal_mode': 'wal'})
        other_db.connect()
        try:
            with other_db.atomic('IMMEDIATE'):
                cursor = other_db.execute_sql(
                    'INSERT INTO archive_record (location_id, code) '
                    'VALUES (?, ?)',
                    (duplicate.id, 'new'))
                created_id = cursor.lastrowid
        finally:
            other_db.close()

        with self.assertRaises(StaleMergePlanError):
            apply_merge_plan(preview.plan)
        self.assertEqual(ArchiveRecord.get_by_id(created_id).location_id,
                         duplicate.id)

    def test_concurrent_unique_index_change_makes_preview_stale(self):
        duplicate = ArchiveLocation.create(name='schema-duplicate')
        canonical = ArchiveLocation.create(name='schema-canonical')
        preview = preview_merge(
            self.database, ArchiveLocation, duplicate, canonical)

        other_db = SqliteDatabase(
            self.path,
            pragmas={'foreign_keys': 1, 'journal_mode': 'wal'})
        other_db.connect()
        try:
            with other_db.atomic('IMMEDIATE'):
                other_db.execute_sql(
                    'CREATE UNIQUE INDEX archive_record_code_idx '
                    'ON archive_record (code)')
        finally:
            other_db.close()

        with self.assertRaises(StaleMergePlanError):
            apply_merge_plan(preview.plan)

    def test_foreign_key_to_non_primary_relation_field(self):
        duplicate = ExternalLocation.create(location_code='dup-code')
        canonical = ExternalLocation.create(location_code='canonical-code')
        reference = ExternalReference.create(location=duplicate)

        preview = preview_merge(
            self.database, ExternalLocation, duplicate, canonical)
        apply_merge_plan(preview.plan)

        self.assertEqual(preview.operations[0].old_value, ('dup-code',))
        self.assertEqual(preview.operations[0].new_value,
                         ('canonical-code',))
        self.assertEqual(ExternalReference.get_by_id(reference.id).location_id,
                         'canonical-code')

    def test_resolves_multiple_composite_unique_conflicts(self):
        duplicate = ArchiveLocation.create(name='source-duplicate')
        canonical = ArchiveLocation.create(name='source-canonical')
        first = ArchiveRecord.create(location=duplicate, code='same')
        second = ArchiveRecord.create(location=duplicate, code='other')
        ArchiveRecord.create(location=canonical, code='same')
        ArchiveRecord.create(location=canonical, code='other')

        with self.assertRaises(MergeConflictError):
            preview_merge(self.database, ArchiveLocation, duplicate, canonical)

        def resolver(conflict):
            return conflict.rows[1]

        preview = preview_merge(
            self.database, ArchiveLocation, duplicate, canonical, resolver)
        apply_merge_plan(preview.plan)

        self.assertIsNone(ArchiveRecord.get_or_none(
            ArchiveRecord.id == first.id))
        self.assertIsNone(ArchiveRecord.get_or_none(
            ArchiveRecord.id == second.id))
        kept_records = ArchiveRecord.select().order_by(ArchiveRecord.id)
        self.assertEqual([record.code for record in kept_records],
                         ['same', 'other'])
        self.assertTrue(all(record.location_id == canonical.id
                            for record in kept_records))
