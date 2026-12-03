import datetime

from peewee import CharField
from peewee import CompositeKey
from peewee import DateTimeField
from peewee import JOIN
from peewee import ForeignKeyField
from peewee import IntegerField
from peewee import PaginationSession
from peewee import fn

from .base import ModelTestCase
from .base import get_in_memory_db
from .base import requires_models
from .base import TestModel


class SupplierCategory(TestModel):
    name = CharField()


class Supplier(TestModel):
    name = CharField()
    score = IntegerField()
    checked_at = DateTimeField()
    category = ForeignKeyField(SupplierCategory, null=True)


class SupplierNote(TestModel):
    supplier = ForeignKeyField(Supplier, backref='notes')
    content = CharField()


class SupplierRevision(TestModel):
    supplier_id = IntegerField()
    revision = IntegerField()
    score = IntegerField()

    class Meta:
        primary_key = CompositeKey('supplier_id', 'revision')


class PaginationSessionTestCase(ModelTestCase):
    database = None

    def setUp(self):
        self.database = get_in_memory_db()
        super(PaginationSessionTestCase, self).setUp()

    def create_suppliers(self):
        checked_at = datetime.datetime(2026, 12, 1, 9, 0)
        suppliers = []
        for index, score in enumerate((90, 85, 80, 70, 60)):
            suppliers.append(Supplier.create(
                name='supplier-%d' % index,
                score=score,
                checked_at=checked_at + datetime.timedelta(minutes=index)))
        return suppliers

    @requires_models(SupplierCategory, Supplier)
    def test_retains_initial_order_and_reports_current_state(self):
        suppliers = self.create_suppliers()
        session = PaginationSession(self.ordered_query(), page_size=2)

        first = session.get_page()
        self.assertEqual([row.id for row in first.rows],
                         [suppliers[0].id, suppliers[1].id])

        (Supplier
         .update(score=100)
         .where(Supplier.id == suppliers[2].id)
         .execute())
        suppliers[1].delete_instance()

        second = session.next_page()
        self.assertEqual(second.keys, [suppliers[2].id, suppliers[3].id])
        self.assertEqual([row.id for row in second.rows],
                         [suppliers[2].id, suppliers[3].id])
        self.assertEqual(second.rows[0].score, 100)
        self.assertEqual(second.deleted, [])

        third = session.next_page()
        self.assertEqual(third.keys, [suppliers[4].id])
        self.assertEqual([row.id for row in third.rows], [suppliers[4].id])
        self.assertFalse(third.has_next)

        deleted_page = session.get_page(1)
        self.assertEqual(deleted_page.keys,
                         [suppliers[0].id, suppliers[1].id])
        self.assertEqual([row.id for row in deleted_page.rows],
                         [suppliers[0].id])
        self.assertEqual(deleted_page.deleted, [suppliers[1].id])

    def ordered_query(self):
        return (Supplier
                .select()
                .order_by(Supplier.score.desc(),
                          Supplier.checked_at.desc(),
                          Supplier.id))

    @requires_models(SupplierCategory, Supplier)
    def test_refresh_disabled_returns_snapshot_values(self):
        suppliers = self.create_suppliers()
        session = PaginationSession(self.ordered_query(), page_size=2,
                                    refresh=False)

        first = session.get_page()
        (Supplier
         .update(score=100)
         .where(Supplier.id == suppliers[2].id)
         .execute())
        suppliers[1].delete_instance()

        repeated = session.get_page(1)
        self.assertEqual(repeated.rows[0].score, 90)
        self.assertEqual(len(repeated.rows), 2)
        self.assertEqual(repeated.deleted, [])

        second = session.next_page()
        self.assertEqual(second.rows[0].score, 100)

    @requires_models(SupplierCategory, Supplier)
    def test_joined_query_works_on_sqlite(self):
        category = SupplierCategory.create(name='core')
        suppliers = self.create_suppliers()
        suppliers[0].category = category
        suppliers[0].save()
        query = (Supplier
                 .select(Supplier, SupplierCategory)
                 .join(SupplierCategory, JOIN.LEFT_OUTER)
                 .order_by(Supplier.score.desc(),
                           Supplier.checked_at.desc(),
                           Supplier.id))

        session = PaginationSession(query, page_size=2)
        page = session.get_page()

        self.assertEqual([row.id for row in page.rows],
                         [suppliers[0].id, suppliers[1].id])
        self.assertEqual(page.rows[0].category.name, 'core')

    @requires_models(SupplierCategory, Supplier, SupplierNote)
    def test_joined_duplicate_rows_are_deduplicated(self):
        suppliers = self.create_suppliers()
        SupplierNote.create(supplier=suppliers[0], content='first')
        SupplierNote.create(supplier=suppliers[0], content='second')
        query = (Supplier
                 .select(Supplier, SupplierNote)
                 .join(SupplierNote, JOIN.LEFT_OUTER)
                 .order_by(Supplier.score.desc(), Supplier.id))

        session = PaginationSession(query, page_size=2)

        self.assertEqual(session.get_page().keys,
                         [suppliers[0].id, suppliers[1].id])

    @requires_models(SupplierRevision)
    def test_composite_primary_key(self):
        first = SupplierRevision.create(supplier_id=1, revision=1, score=90)
        second = SupplierRevision.create(supplier_id=1, revision=2, score=80)
        query = (SupplierRevision
                 .select()
                 .order_by(SupplierRevision.score.desc()))

        session = query.pagination_session(page_size=1)
        page = session.get_page()

        self.assertEqual(page.keys, [(first.supplier_id, first.revision)])
        second.delete_instance()
        self.assertEqual(session.get_page(2).deleted,
                         [(second.supplier_id, second.revision)])

    @requires_models(SupplierCategory, Supplier)
    def test_empty_and_out_of_range_page(self):
        session = PaginationSession(self.ordered_query(), page_size=2)

        page = session.get_page()

        self.assertEqual(page.rows, [])
        self.assertEqual(page.keys, [])
        self.assertEqual(page.deleted, [])
        self.assertFalse(page.has_next)
        self.assertFalse(page.has_previous)

    @requires_models(SupplierCategory, Supplier)
    def test_grouped_queries_are_rejected(self):
        query = (Supplier
                 .select(Supplier.score, fn.COUNT(Supplier.id))
                 .group_by(Supplier.score))

        with self.assertRaises(ValueError):
            PaginationSession(query)

    @requires_models(SupplierCategory, Supplier)
    def test_retains_original_query_offset(self):
        suppliers = self.create_suppliers()
        query = (Supplier
                 .select()
                 .order_by(Supplier.score.desc(), Supplier.id)
                 .offset(1)
                 .limit(2))

        page = query.pagination_session(page_size=2).get_page()

        self.assertEqual(page.keys,
                         [suppliers[1].id, suppliers[2].id])
        self.assertEqual([row.id for row in page.rows],
                         [suppliers[1].id, suppliers[2].id])

    @requires_models(SupplierCategory, Supplier)
    def test_iterates_snapshot_pages(self):
        suppliers = self.create_suppliers()
        session = PaginationSession(self.ordered_query(), page_size=2)
        session.get_page()
        suppliers[1].delete_instance()

        pages = list(session.get_pages())

        self.assertEqual([page.number for page in pages], [1, 2, 3])
        self.assertEqual(pages[0].deleted, [suppliers[1].id])
        self.assertEqual([key for page in pages for key in page.keys],
                         [supplier.id for supplier in suppliers])
