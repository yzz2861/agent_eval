import os
import tempfile
import time
import unittest

from peewee import SqliteDatabase

from playhouse.durable_notifications import DurableNotificationBus
from playhouse.durable_notifications import FAILED
from playhouse.durable_notifications import DELIVERED


class DurableNotificationTestCase(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.database_path = os.path.join(self.temp_dir.name, 'notifications.db')
        self.databases = []
        self.db = self._make_database()
        self.db.execute_sql(
            'CREATE TABLE business_record ('
            'id INTEGER PRIMARY KEY, name TEXT NOT NULL)')
        self.bus = DurableNotificationBus(self.db)

    def tearDown(self):
        for database in reversed(self.databases):
            if not database.is_closed():
                database.close()
        self.temp_dir.cleanup()

    def _make_database(self):
        database = SqliteDatabase(
            self.database_path,
            pragmas={'journal_mode': 'wal', 'synchronous': 'normal'})
        self.databases.append(database)
        return database

    def _reopen(self):
        self.db.close()
        self.db = self._make_database()
        self.bus = DurableNotificationBus(self.db)
        return self.db, self.bus

    def _insert_business_rows(self, count, start=0):
        for index in range(start, start + count):
            self.db.execute_sql(
                'INSERT INTO business_record (id, name) VALUES (?, ?)',
                (index, 'record-%d' % index))

    def _publish_change_batch(self, count, batch_id='batch-36'):
        with self.db.atomic():
            self._insert_business_rows(count)
            for index in range(count):
                self.bus.publish(
                    'record.changed',
                    {'id': index},
                    notification_id='event-%03d' % index,
                    batch_id=batch_id,
                    change_id='change-%03d' % index,
                    entity_table='business_record',
                    operation='insert',
                    record_key=index)

    def _table_count(self, table):
        return self.db.execute_sql(
            'SELECT COUNT(*) FROM %s' % table).fetchone()[0]

    def test_rollback_creates_no_business_rows_or_notifications(self):
        calls = []
        self.bus.register_handler(lambda notification: calls.append(notification.id),
                                   name='indexer')

        with self.assertRaises(RuntimeError):
            with self.db.atomic():
                self.db.execute_sql(
                    'INSERT INTO business_record (id, name) VALUES (?, ?)',
                    (1, 'rolled-back'))
                self.bus.publish(
                    'record.changed', {'id': 1},
                    notification_id='rolled-back-event')
                raise RuntimeError('rollback now')

        self.assertEqual(self._table_count('business_record'), 0)
        self.assertEqual(self._table_count('durable_notification_batch'), 0)
        self.assertEqual(self._table_count('durable_notification_event'), 0)
        self.assertEqual(self._table_count('durable_notification_delivery'), 0)
        self.assertEqual(calls, [])
        self.assertEqual(self.bus.dispatch().processed, 0)

    def test_failed_handler_does_not_block_other_receiver_or_later_events(self):
        failed_calls = []
        healthy_calls = []

        def failing_handler(notification):
            failed_calls.append(notification.id)
            if notification.id == 'event-1':
                raise ValueError('first receiver failed')

        def healthy_handler(notification):
            healthy_calls.append(notification.id)

        self.bus.register_handler(failing_handler, name='receiver-a')
        self.bus.register_handler(healthy_handler, name='receiver-b')

        with self.db.atomic():
            self._insert_business_rows(2)
            self.bus.publish(
                'record.changed', {'id': 1}, notification_id='event-1')
            self.bus.publish(
                'record.changed', {'id': 2}, notification_id='event-2')

        report = self.bus.dispatch()

        self.assertEqual(report.processed, 4)
        self.assertEqual(report.succeeded, 3)
        self.assertEqual(report.failed, 1)
        self.assertEqual(failed_calls, ['event-1', 'event-2'])
        self.assertEqual(healthy_calls, ['event-1', 'event-2'])
        failed_state = self.bus.delivery_status('receiver-a', 'event-1')
        healthy_state = self.bus.delivery_status('receiver-b', 'event-1')
        self.assertEqual(failed_state['status'], FAILED)
        self.assertIn('first receiver failed', failed_state['last_error'])
        self.assertEqual(healthy_state['status'], DELIVERED)

        second_report = self.bus.dispatch()
        self.assertEqual(len(failed_calls), 3)
        self.assertEqual(len(healthy_calls), 2)
        self.assertEqual(second_report.failed, 1)
        self.assertEqual(second_report.succeeded, 0)
        self.assertEqual(second_report.skipped, 3)
        self.assertEqual(
            self.bus.delivery_status('receiver-b', 'event-1')['attempts'], 1)

    def test_reopen_recovers_36_notifications_without_business_scan(self):
        successful_calls = []
        failing_calls = []

        def successful_handler(notification):
            successful_calls.append(notification.id)

        def failing_handler(notification):
            failing_calls.append(notification.id)
            raise ValueError('index unavailable')

        self.bus.register_handler(successful_handler, name='index-good')
        self.bus.register_handler(failing_handler, name='index-bad')
        self._publish_change_batch(36)

        first_report = self.bus.dispatch()
        self.assertEqual(first_report.succeeded, 36)
        self.assertEqual(first_report.failed, 36)
        self.assertEqual(len(successful_calls), 36)
        self.assertEqual(len(failing_calls), 36)

        self.db.close()
        started = time.perf_counter()
        reopened_db = self._make_database()
        reopened_bus = DurableNotificationBus(reopened_db)
        first_pending = reopened_bus.next_pending('index-bad')
        visibility_seconds = time.perf_counter() - started

        self.assertIsNotNone(first_pending)
        self.assertEqual(first_pending.id, 'event-000')
        self.assertLess(visibility_seconds, 0.15)

        takeover_calls = []
        already_done_calls = []

        def takeover_handler(notification):
            takeover_calls.append(notification.id)

        def duplicate_success_handler(notification):
            already_done_calls.append(notification.id)

        reopened_bus.register_handler(
            takeover_handler, name='index-bad')
        reopened_bus.register_handler(
            duplicate_success_handler, name='index-good')
        second_report = reopened_bus.dispatch()

        self.assertEqual(second_report.failed, 0)
        self.assertEqual(len(takeover_calls), 36)
        self.assertEqual(already_done_calls, [])

        for index in range(36):
            notification_id = 'event-%03d' % index
            bad_state = reopened_bus.delivery_status(
                'index-bad', notification_id)
            good_state = reopened_bus.delivery_status(
                'index-good', notification_id)
            self.assertEqual(bad_state['status'], DELIVERED)
            self.assertEqual(bad_state['attempts'], 2)
            self.assertEqual(good_state['status'], DELIVERED)
            self.assertEqual(good_state['attempts'], 1)

        self.assertEqual(
            reopened_db.execute_sql(
                'SELECT COUNT(*) FROM business_record').fetchone()[0], 36)
        self.assertEqual(
            reopened_bus.db.execute_sql(
                'SELECT COUNT(*) FROM durable_notification_event').fetchone()[0],
            36)

        plan = reopened_db.execute_sql(
            '''EXPLAIN QUERY PLAN
               SELECT e.notification_id
               FROM durable_notification_event e
               LEFT JOIN durable_notification_delivery d
                 ON d.notification_id = e.notification_id
                AND d.consumer = 'index-bad'
               WHERE d.id IS NULL OR d.status IN ('pending', 'failed', 'in_progress')
               ORDER BY e.seq
               LIMIT 1''').fetchall()
        plan_text = ' '.join(str(row) for row in plan).lower()
        self.assertNotIn('business_record', plan_text)

    def test_interrupted_claim_is_reclaimed_after_reopen(self):
        self.bus.publish(
            'index', {'value': 1}, notification_id='interrupted-event')
        consumer = self.bus.consumer('worker')
        claimed = consumer.claim(limit=1)
        self.assertEqual([notification.id for notification in claimed],
                         ['interrupted-event'])
        self.assertEqual(
            self.bus.delivery_status('worker', 'interrupted-event')['status'],
            'in_progress')

        self.db.close()
        reopened_db = self._make_database()
        reopened_bus = DurableNotificationBus(
            reopened_db, recover_on_start=False)
        self.assertEqual(reopened_bus.recover('worker'), 1)

        handled = []
        report = reopened_bus.consumer('worker').run_once(
            lambda notification: handled.append(notification.id))

        self.assertEqual(report.failed, 0)
        self.assertEqual(handled, ['interrupted-event'])
        self.assertEqual(
            reopened_bus.delivery_status('worker', 'interrupted-event')['status'],
            DELIVERED)

    def test_pull_consumer_ack_and_nack_preserve_order(self):
        for index in range(3):
            self.bus.publish(
                'pull', {'index': index}, notification_id='pull-%d' % index)

        consumer = self.bus.consumer('search-index')
        pending = consumer.fetch(limit=10)
        self.assertEqual(
            [notification.id for notification in pending],
            ['pull-0', 'pull-1', 'pull-2'])

        consumer.ack(pending[0])
        consumer.nack(pending[1], 'downstream unavailable')

        remaining = consumer.fetch(limit=10)
        self.assertEqual(
            [notification.id for notification in remaining],
            ['pull-1', 'pull-2'])

        _, reopened_bus = self._reopen()
        reopened_consumer = reopened_bus.consumer('search-index')
        reopened_pending = reopened_consumer.fetch(limit=10)
        self.assertEqual(
            [notification.id for notification in reopened_pending],
            ['pull-1', 'pull-2'])

        reopened_consumer.ack(reopened_pending[0])
        reopened_consumer.ack(reopened_pending[1])
        self.assertEqual(reopened_consumer.fetch(), [])

    def test_stable_notification_identity_is_idempotent(self):
        first_id = self.bus.publish(
            'identity', {'value': 1}, notification_id='stable-id',
            idempotency_key='business-key-1')
        second_id = self.bus.publish(
            'identity', {'value': 2}, notification_id='stable-id',
            idempotency_key='business-key-2')
        key_id = self.bus.publish(
            'identity', {'value': 3}, idempotency_key='business-key-1')

        self.assertEqual(first_id, 'stable-id')
        self.assertEqual(second_id, 'stable-id')
        self.assertEqual(key_id, 'stable-id')
        self.assertEqual(self._table_count('durable_notification_event'), 1)

        _, reopened_bus = self._reopen()
        notification = reopened_bus.next_pending('default')
        self.assertIsNotNone(notification)
        self.assertEqual(notification.id, 'stable-id')
        self.assertEqual(notification.payload, {'value': 1})


if __name__ == '__main__':
    unittest.main()
