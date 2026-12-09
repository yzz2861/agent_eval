"""Durable transactional notifications for SQLite-backed Peewee apps.

Business changes and notification records are committed in the same database
transaction.  Every registered receiver has an independent delivery record,
so a handler failure is recorded and retried without suppressing other
receivers or later notifications.
"""

import json
import logging
import time
import uuid
from dataclasses import dataclass
from dataclasses import field
from typing import Any
from typing import List
from typing import Mapping
from typing import Optional

from peewee import SqliteDatabase


logger = logging.getLogger('peewee.durable_notifications')


PENDING = 'pending'
IN_PROGRESS = 'in_progress'
DELIVERED = 'delivered'
FAILED = 'failed'


class NotificationError(Exception):
    """Base class for durable notification failures."""


class NotificationHandlerError(NotificationError):
    def __init__(self, consumer, notification_id, error):
        self.consumer = consumer
        self.notification_id = notification_id
        self.original_error = error
        super().__init__(
            'notification %r for consumer %r failed: %s' %
            (notification_id, consumer, error))


@dataclass
class Notification:
    id: str
    batch_id: str
    sequence: int
    event_type: str
    payload: Any = None
    created_at: float = 0.0
    consumer: Optional[str] = None
    attempts: int = 0
    delivery_status: Optional[str] = None
    last_error: Optional[str] = None
    change_id: Optional[str] = None
    entity_table: Optional[str] = None
    operation: Optional[str] = None
    record_key: Optional[str] = None


@dataclass
class DeliveryOutcome:
    consumer: str
    notification_id: str
    delivered: bool
    attempts: int
    error: Optional[str] = None
    exception: Optional[BaseException] = None
    result: Any = None
    notification: Optional[Notification] = None
    skipped: bool = False

    @property
    def ok(self):
        return self.delivered


@dataclass
class DispatchReport:
    outcomes: List[DeliveryOutcome] = field(default_factory=list)

    @property
    def processed(self):
        return len(self.outcomes)

    @property
    def succeeded(self):
        return sum(1 for outcome in self.outcomes
                   if outcome.delivered and not outcome.skipped)

    @property
    def skipped(self):
        return sum(1 for outcome in self.outcomes if outcome.skipped)

    @property
    def failed(self):
        return sum(1 for outcome in self.outcomes if not outcome.delivered)

    def __bool__(self):
        return bool(self.outcomes)


class NotificationConsumer:
    """Pull-oriented view of one named receiver."""

    def __init__(self, bus, name, handler=None):
        self.bus = bus
        self.name = name
        self.handler = handler

    def fetch(self, limit=100):
        return self.bus.pending(self.name, limit=limit)

    def claim(self, limit=1):
        return self.bus.claim(self.name, limit=limit)

    def ack(self, notification):
        return self.bus.ack(notification, self.name)

    def nack(self, notification, error=''):
        return self.bus.nack(notification, error, self.name)

    def run_once(self, handler=None, limit=None, raise_on_error=False):
        active_handler = handler or self.handler
        if active_handler is None:
            raise NotificationError('consumer %r has no handler' % self.name)
        return self.bus.dispatch(
            consumers={self.name: active_handler},
            limit=limit,
            raise_on_error=raise_on_error)


class DurableNotificationBus:
    """Transactional outbox and per-consumer delivery state."""

    def __init__(self, database, *, prefix='durable_notification',
                 consumer='default', create_schema=True,
                 recover_on_start=True, error_limit=2000, clock=time.time):
        if not isinstance(database, SqliteDatabase):
            raise TypeError(
                'DurableNotificationBus requires a peewee SqliteDatabase')
        self.db = database
        self.prefix = prefix
        self.consumer_name = consumer
        self.error_limit = error_limit
        self._clock = clock
        self.handlers = {}
        self.handler_filters = {}

        self.batches_table = self._table_name('batch')
        self.events_table = self._table_name('event')
        self.deliveries_table = self._table_name('delivery')
        self.batches_index = self._index_name('batch_event')
        self.events_idempotency_index = self._index_name('event_idempotency')
        self.events_change_index = self._index_name('event_change')
        self.deliveries_consumer_index = self._index_name('delivery_consumer')
        self.deliveries_pending_index = self._index_name('delivery_pending')

        if create_schema:
            self.create_schema()
        if recover_on_start:
            self.recover()

    def _table_name(self, suffix):
        return '%s_%s' % (self.prefix, suffix)

    def _index_name(self, suffix):
        return 'idx_%s_%s' % (self.prefix, suffix)

    @staticmethod
    def _quote(identifier):
        return '"%s"' % identifier.replace('"', '""')

    def _now(self):
        return self._clock()

    def create_schema(self):
        batches = self._quote(self.batches_table)
        events = self._quote(self.events_table)
        deliveries = self._quote(self.deliveries_table)
        statements = (
            '''CREATE TABLE IF NOT EXISTS %s (
                batch_id TEXT PRIMARY KEY,
                created_at REAL NOT NULL,
                metadata TEXT NOT NULL DEFAULT '{}'
            )''' % batches,
            '''CREATE TABLE IF NOT EXISTS %s (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                notification_id TEXT NOT NULL UNIQUE,
                batch_id TEXT NOT NULL,
                event_type TEXT NOT NULL,
                payload TEXT NOT NULL DEFAULT '{}',
                idempotency_key TEXT,
                change_id TEXT,
                entity_table TEXT,
                operation TEXT,
                record_key TEXT,
                created_at REAL NOT NULL
            )''' % events,
            '''CREATE INDEX IF NOT EXISTS %s
                ON %s (batch_id, seq)''' % (
                    self._quote(self.batches_index), events),
            '''CREATE UNIQUE INDEX IF NOT EXISTS %s
                ON %s (idempotency_key)
                WHERE idempotency_key IS NOT NULL''' % (
                    self._quote(self.events_idempotency_index), events),
            '''CREATE INDEX IF NOT EXISTS %s
                ON %s (change_id)
                WHERE change_id IS NOT NULL''' % (
                    self._quote(self.events_change_index), events),
            '''CREATE TABLE IF NOT EXISTS %s (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                consumer TEXT NOT NULL,
                notification_id TEXT NOT NULL,
                status TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                last_error TEXT,
                claimed_at REAL,
                delivered_at REAL,
                updated_at REAL NOT NULL,
                UNIQUE (consumer, notification_id)
            )''' % deliveries,
            '''CREATE INDEX IF NOT EXISTS %s
                ON %s (consumer, status, notification_id)''' % (
                    self._quote(self.deliveries_consumer_index), deliveries),
            '''CREATE INDEX IF NOT EXISTS %s
                ON %s (consumer, notification_id)
                WHERE status != 'delivered'\n''' % (
                    self._quote(self.deliveries_pending_index), deliveries),
        )
        for statement in statements:
            self.db.execute_sql(statement)

    def consumer(self, name, handler=None):
        return NotificationConsumer(self, name, handler)

    def register_handler(self, handler, name=None, event_types=None):
        if not callable(handler):
            raise TypeError('notification handler must be callable')
        if name is None:
            name = getattr(handler, '__name__', None) or (
                'handler-%d' % (len(self.handlers) + 1))
        if event_types is None:
            filters = None
        elif isinstance(event_types, str):
            filters = frozenset((event_types,))
        else:
            filters = frozenset(event_types)
        self.handlers[name] = handler
        self.handler_filters[name] = filters
        return name

    add_handler = register_handler

    def on_notification(self, name=None, event_types=None):
        def decorator(handler):
            return self.register_handler(
                handler, name=name, event_types=event_types)
        return decorator

    def attach_after_commit(self, database=None):
        database = database or self.db

        def run_after_commit():
            try:
                self.dispatch()
            except Exception:
                logger.exception('durable notification dispatch failed; '
                                 'pending deliveries remain recoverable')

        database.after_commit(run_after_commit)
        return self

    def recover(self, consumer=None):
        """Reclaim claims left by a process that was interrupted."""
        sql = 'UPDATE %s SET status = ?, updated_at = ? WHERE status = ?' % (
            self._quote(self.deliveries_table))
        params = [PENDING, self._now(), IN_PROGRESS]
        if consumer is not None:
            sql += ' AND consumer = ?'
            params.append(consumer)
        cursor = self.db.execute_sql(sql, params)
        return cursor.rowcount if cursor.rowcount is not None else 0

    def _active_batch_id(self, batch_id):
        if batch_id:
            return batch_id
        transactions = getattr(self.db._state, 'transactions', [])
        outer = None
        for transaction in transactions:
            if type(transaction).__name__ == '_transaction':
                outer = transaction
                break
        if outer is None and transactions:
            outer = transactions[0]
        if outer is not None:
            current = getattr(outer, '_durable_notification_batch_id', None)
            if current is None:
                current = uuid.uuid4().hex
                try:
                    setattr(outer, '_durable_notification_batch_id', current)
                except (AttributeError, TypeError):
                    pass
            return current
        return uuid.uuid4().hex

    @staticmethod
    def _encode_payload(payload):
        if payload is None:
            return '{}'
        if isinstance(payload, str):
            return json.dumps(payload, ensure_ascii=False)
        return json.dumps(
            payload, ensure_ascii=False, default=str, separators=(',', ':'))

    @staticmethod
    def _decode_payload(value):
        if value is None:
            return None
        try:
            return json.loads(value)
        except (TypeError, ValueError):
            return value

    @staticmethod
    def _notification_identity(value):
        if isinstance(value, Notification):
            return value.id
        return str(value)

    def publish(self, event_type='notification', payload=None, *,
                notification_id=None, batch_id=None, idempotency_key=None,
                change=None, change_id=None, entity_table=None, operation=None,
                record_key=None, metadata=None, consumers=None,
                create_delivery=True):
        change_data = dict(change or {})
        change_id = (change_id or change_data.get('change_id') or
                     change_data.get('id'))
        entity_table = entity_table or change_data.get('entity_table') or change_data.get('table')
        operation = operation or change_data.get('operation')
        record_key = (record_key or change_data.get('record_key') or
                      change_data.get('record_id') or change_data.get('key'))
        if notification_id is None:
            notification_id = uuid.uuid4().hex
        batch_id = self._active_batch_id(batch_id)
        now = self._now()
        payload_text = self._encode_payload(payload)
        metadata_text = json.dumps(
            metadata or {}, ensure_ascii=False, default=str,
            separators=(',', ':'))

        with self.db.atomic():
            existing = self.db.execute_sql(
                'SELECT notification_id FROM %s WHERE notification_id = ?' %
                self._quote(self.events_table),
                (notification_id,)).fetchone()
            if existing is not None:
                return existing[0]

            if idempotency_key is not None:
                existing_key = self.db.execute_sql(
                    'SELECT notification_id FROM %s WHERE idempotency_key = ?' %
                    self._quote(self.events_table),
                    (idempotency_key,)).fetchone()
                if existing_key is not None:
                    return existing_key[0]

            self.db.execute_sql(
                'INSERT OR IGNORE INTO %s (batch_id, created_at, metadata) '
                'VALUES (?, ?, ?)' % self._quote(self.batches_table),
                (batch_id, now, metadata_text))
            self.db.execute_sql(
                '''INSERT INTO %s (
                    notification_id, batch_id, event_type, payload,
                    idempotency_key, change_id, entity_table, operation,
                    record_key, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''' %
                self._quote(self.events_table),
                (notification_id, batch_id, event_type, payload_text,
                 idempotency_key, change_id, entity_table, operation,
                 str(record_key) if record_key is not None else None, now))

            if create_delivery:
                if consumers is None:
                    consumer_names = list(self.handlers.keys())
                elif isinstance(consumers, Mapping):
                    consumer_names = list(consumers.keys())
                else:
                    consumer_names = list(consumers)
                for consumer_name in consumer_names:
                    self._insert_pending_delivery(
                        consumer_name, notification_id, now)

        return notification_id

    def _insert_pending_delivery(self, consumer, notification_id, now=None):
        self.db.execute_sql(
            '''INSERT OR IGNORE INTO %s (
                consumer, notification_id, status, attempts, updated_at)
               VALUES (?, ?, ?, 0, ?)''' %
            self._quote(self.deliveries_table),
            (consumer, notification_id, PENDING, now or self._now()))

    def _event_row(self, row):
        return Notification(
            id=row[0], batch_id=row[1], sequence=row[2],
            event_type=row[3], payload=self._decode_payload(row[4]),
            change_id=row[5], entity_table=row[6], operation=row[7],
            record_key=row[8], created_at=row[9])

    def _notification_from_delivery_row(self, row, consumer):
        notification = self._event_row(row[:10])
        notification.consumer = consumer
        notification.attempts = row[10] or 0
        notification.delivery_status = row[11]
        notification.last_error = row[12]
        return notification

    def _list_events(self, limit=-1):
        cursor = self.db.execute_sql(
            'SELECT notification_id, batch_id, seq, event_type, payload, '
            'change_id, entity_table, operation, record_key, created_at '
            'FROM %s ORDER BY seq ASC, notification_id ASC LIMIT ?' %
            self._quote(self.events_table),
            (limit,))
        return [self._event_row(row) for row in cursor.fetchall()]

    def pending(self, consumer=None, limit=100):
        consumer = consumer or self.consumer_name
        limit = -1 if limit is None else int(limit)
        rows = self.db.execute_sql(
            '''SELECT e.notification_id, e.batch_id, e.seq, e.event_type,
                      e.payload, e.change_id, e.entity_table, e.operation,
                      e.record_key, e.created_at,
                      d.attempts, d.status, d.last_error
               FROM %s e
               LEFT JOIN %s d
                 ON d.notification_id = e.notification_id AND d.consumer = ?
               WHERE d.id IS NULL OR d.status IN (?, ?, ?)
               ORDER BY e.seq ASC, e.notification_id ASC
               LIMIT ?''' % (
                self._quote(self.events_table),
                self._quote(self.deliveries_table)),
            (consumer, PENDING, FAILED, IN_PROGRESS, limit)).fetchall()
        return [self._notification_from_delivery_row(row, consumer)
                for row in rows]

    def next_pending(self, consumer=None):
        items = self.pending(consumer, limit=1)
        return items[0] if items else None

    def _get_delivery(self, consumer, notification_id):
        return self.db.execute_sql(
            'SELECT status, attempts, last_error FROM %s '
            'WHERE consumer = ? AND notification_id = ?' %
            self._quote(self.deliveries_table),
            (consumer, notification_id)).fetchone()

    def _claim_delivery(self, consumer, notification_id):
        now = self._now()
        row = self._get_delivery(consumer, notification_id)
        if row is None:
            self.db.execute_sql(
                '''INSERT INTO %s (
                    consumer, notification_id, status, attempts,
                    claimed_at, updated_at)
                   VALUES (?, ?, ?, 1, ?, ?)''' %
                self._quote(self.deliveries_table),
                (consumer, notification_id, IN_PROGRESS, now, now))
            return 1

        status, attempts, _ = row
        attempts = (attempts or 0) + 1
        self.db.execute_sql(
            '''UPDATE %s
               SET status = ?, attempts = ?, claimed_at = ?,
                   updated_at = ?, last_error = NULL
               WHERE consumer = ? AND notification_id = ?''' %
            self._quote(self.deliveries_table),
            (IN_PROGRESS, attempts, now, now, consumer, notification_id))
        return attempts

    def _mark_delivered(self, consumer, notification_id):
        now = self._now()
        cursor = self.db.execute_sql(
            '''UPDATE %s
               SET status = ?, delivered_at = ?, updated_at = ?,
                   last_error = NULL
               WHERE consumer = ? AND notification_id = ?''' %
            self._quote(self.deliveries_table),
            (DELIVERED, now, now, consumer, notification_id))
        if cursor.rowcount:
            return
        self.db.execute_sql(
            '''INSERT INTO %s (
                consumer, notification_id, status, attempts,
                delivered_at, updated_at)
               VALUES (?, ?, ?, 1, ?, ?)''' %
            self._quote(self.deliveries_table),
            (consumer, notification_id, DELIVERED, now, now))

    def _mark_failed(self, consumer, notification_id, error):
        now = self._now()
        message = str(error)
        if len(message) > self.error_limit:
            message = message[:self.error_limit]
        cursor = self.db.execute_sql(
            '''UPDATE %s
               SET status = ?, last_error = ?, updated_at = ?
               WHERE consumer = ? AND notification_id = ?''' %
            self._quote(self.deliveries_table),
            (FAILED, message, now, consumer, notification_id))
        if not cursor.rowcount:
            self.db.execute_sql(
                '''INSERT INTO %s (
                    consumer, notification_id, status, attempts,
                    last_error, updated_at)
                   VALUES (?, ?, ?, 1, ?, ?)''' %
                self._quote(self.deliveries_table),
                (consumer, notification_id, FAILED, message, now))

    def claim(self, consumer=None, limit=1):
        consumer = consumer or self.consumer_name
        notifications = self.pending(consumer, limit=limit)
        for notification in notifications:
            notification.attempts = self._claim_delivery(
                consumer, notification.id)
            notification.consumer = consumer
            notification.delivery_status = IN_PROGRESS
        return notifications

    def ack(self, notification, consumer=None):
        notification_id = self._notification_identity(notification)
        consumer = consumer or (
            getattr(notification, 'consumer', None) or self.consumer_name)
        self._mark_delivered(consumer, notification_id)
        return True

    def nack(self, notification, error='', consumer=None):
        notification_id = self._notification_identity(notification)
        consumer = consumer or (
            getattr(notification, 'consumer', None) or self.consumer_name)
        self._mark_failed(consumer, notification_id, error)
        return True

    def _handler_allows(self, consumer, event_type):
        filters = self.handler_filters.get(consumer)
        return filters is None or event_type in filters

    def _dispatch_one(self, consumer, handler, notification):
        delivery = self._get_delivery(consumer, notification.id)
        if delivery is not None and delivery[0] == DELIVERED:
            return DeliveryOutcome(
                consumer=consumer, notification_id=notification.id,
                delivered=True, attempts=delivery[1] or 0,
                notification=notification, skipped=True)

        attempts = self._claim_delivery(consumer, notification.id)
        notification.consumer = consumer
        notification.attempts = attempts
        notification.delivery_status = IN_PROGRESS

        try:
            result = handler(notification)
        except Exception as error:
            self._mark_failed(consumer, notification.id, error)
            logger.warning(
                'durable notification %s for consumer %s failed',
                notification.id, consumer, exc_info=True)
            return DeliveryOutcome(
                consumer=consumer, notification_id=notification.id,
                delivered=False, attempts=attempts, error=str(error),
                exception=error, notification=notification)
        else:
            self._mark_delivered(consumer, notification.id)
            return DeliveryOutcome(
                consumer=consumer, notification_id=notification.id,
                delivered=True, attempts=attempts, result=result,
                notification=notification)

    def dispatch(self, *, limit=None, consumers=None,
                 raise_on_error=False, recover=True):
        if recover:
            self.recover()

        report = DispatchReport()
        if consumers is None:
            handlers = dict(self.handlers)
        elif isinstance(consumers, Mapping):
            handlers = dict(consumers)
        else:
            handlers = {name: self.handlers[name] for name in consumers}

        if not handlers:
            return report

        event_limit = -1 if limit is None else max(0, int(limit))
        for notification in self._list_events(limit=event_limit):
            for consumer, handler in handlers.items():
                if consumer in self.handlers and not self._handler_allows(
                        consumer, notification.event_type):
                    continue
                outcome = self._dispatch_one(consumer, handler, notification)
                report.outcomes.append(outcome)
                if raise_on_error and not outcome.delivered:
                    raise NotificationHandlerError(
                        consumer, notification.id, outcome.exception)
        return report

    def delivery_status(self, consumer, notification_id):
        row = self._get_delivery(consumer, notification_id)
        return None if row is None else {
            'status': row[0], 'attempts': row[1], 'last_error': row[2]}


NotificationBus = DurableNotificationBus
DurableNotificationQueue = DurableNotificationBus
NotificationOutbox = DurableNotificationBus
TransactionalNotificationBus = DurableNotificationBus


__all__ = (
    'DELIVERED',
    'DispatchReport',
    'DurableNotificationBus',
    'DurableNotificationQueue',
    'FAILED',
    'IN_PROGRESS',
    'Notification',
    'NotificationBus',
    'NotificationConsumer',
    'NotificationError',
    'NotificationHandlerError',
    'NotificationOutbox',
    'PENDING',
    'TransactionalNotificationBus',
)
