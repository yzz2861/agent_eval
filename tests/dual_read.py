from decimal import Decimal as D

from peewee import DecimalField
from peewee import IntegerField
from peewee import fn
from peewee import Value
from playhouse.dual_read import DualReadDifference
from playhouse.dual_read import execute_dual_read

from .base import ModelTestCase
from .base import TestModel
from .base import get_in_memory_db


database = get_in_memory_db()


class LegacySettlement(TestModel):
    freight = IntegerField()

    class Meta:
        database = database
        table_name = 'legacy_settlement'


class DecimalSettlement(TestModel):
    freight = DecimalField(decimal_places=2, auto_round=True)

    class Meta:
        database = database
        table_name = 'decimal_settlement'


class TestDualRead(ModelTestCase):
    database = database
    requires = [LegacySettlement, DecimalSettlement]

    def detail_query(self, model, decimal_places=2, rounded=True):
        if model is LegacySettlement:
            freight = model.freight / Value('100.0')
            if rounded:
                freight = fn.ROUND(freight, decimal_places)
            freight = freight.alias('freight')
        else:
            freight = model.freight
            if rounded:
                freight = fn.ROUND(freight, decimal_places)
            freight = freight.alias('freight')
        return (model
                .select(model.id, freight)
                .order_by(model.id.desc()))

    def aggregate_query(self, model):
        if model is LegacySettlement:
            freight_total = fn.SUM(
                fn.ROUND(model.freight / Value('100.0'), 1)).alias(
                'freight_total')
        else:
            freight_total = fn.ROUND(
                fn.SUM(fn.ROUND(model.freight, 2)), 2).alias(
                'freight_total')
        return model.select(freight_total)

    def test_equivalent_integer_and_decimal_reads(self):
        LegacySettlement.create(id=1, freight=1234)
        DecimalSettlement.create(id=1, freight=D('12.34'))
        transaction_states = []

        result = execute_dual_read(
            self.database,
            lambda: transaction_states.append(
                self.database.in_transaction()) or self.detail_query(
                LegacySettlement),
            lambda: transaction_states.append(
                self.database.in_transaction()) or self.detail_query(
                DecimalSettlement),
            key='id')

        self.assertTrue(result.matched)
        self.assertEqual(transaction_states, [True, True])
        self.assertFalse(self.database.in_transaction())
        self.assertEqual(result.differences, [])
        self.assertEqual(type(result.new_rows[0]['freight']), D)
        self.assertEqual(type(result.old_rows[0]['freight']), D)
        self.assertEqual(type(
            self.detail_query(LegacySettlement).dicts().get()['freight']),
            float)
        self.assertEqual(result.old_rows[0]['freight'],
                         result.new_rows[0]['freight'])

    def test_ordering_difference_does_not_create_value_diff(self):
        LegacySettlement.create(id=1, freight=1234)
        LegacySettlement.create(id=2, freight=1000)
        DecimalSettlement.create(id=1, freight=D('12.34'))
        DecimalSettlement.create(id=2, freight=D('10.00'))

        result = execute_dual_read(
            self.database,
            self.detail_query(LegacySettlement).order_by(
                LegacySettlement.id.desc()),
            self.detail_query(DecimalSettlement).order_by(
                DecimalSettlement.id.asc()),
            key='id')

        self.assertTrue(result.matched)
        self.assertEqual(result.differences, [])
        self.assertEqual(
            [row['id'] for row in result.old_rows], [D('2'), D('1')])
        self.assertEqual(
            [row['id'] for row in result.new_rows], [D('1'), D('2')])

    def test_column_difference_is_reported_without_key_lookup(self):
        LegacySettlement.create(id=1, freight=1234)
        DecimalSettlement.create(id=1, freight=D('12.34'))
        old_query = self.detail_query(LegacySettlement)
        new_query = DecimalSettlement.select(
            DecimalSettlement.id,
            DecimalSettlement.freight.alias('delivery_fee'))

        result = execute_dual_read(self.database, old_query, new_query,
                                   key='id')

        self.assertFalse(result.matched)
        self.assertEqual(result.differences, [
            DualReadDifference(
                'column', None, 'freight', 'present', 'missing'),
            DualReadDifference(
                'column', None, 'delivery_fee', 'missing', 'present')])

    def test_rounding_offset_and_aggregate_are_located(self):
        LegacySettlement.create(id=1, freight=1001)
        LegacySettlement.create(id=2, freight=1234)
        DecimalSettlement.create(id=1, freight=D('10.01'))
        DecimalSettlement.create(id=2, freight=D('12.30'))

        detail_result = execute_dual_read(
            self.database,
            self.detail_query(LegacySettlement, 1),
            self.detail_query(DecimalSettlement, rounded=False),
            key='id')
        aggregate_result = execute_dual_read(
            self.database,
            self.aggregate_query(LegacySettlement),
            self.aggregate_query(DecimalSettlement))

        self.assertFalse(detail_result.matched)
        self.assertEqual(detail_result.differences, [
            DualReadDifference(
                'value', (1,), 'freight', D('10.00'), D('10.01'))])
        self.assertFalse(aggregate_result.matched)
        self.assertEqual(aggregate_result.differences, [
            DualReadDifference(
                'value', 0, 'freight_total',
                D('22.3'), D('22.31'))])
