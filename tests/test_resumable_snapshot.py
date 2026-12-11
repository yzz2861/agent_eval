import pickle
import sqlite3
import unittest
from unittest.mock import patch

from sqlitedict import CorruptValueError, SqliteDict


class ResumableSnapshotTest(unittest.TestCase):

    def _shared_memory_connections(self, marker):
        real_connect = sqlite3.connect

        def connect(filename, *args, **kwargs):
            if filename == marker:
                filename = 'file:%s?mode=memory&cache=shared' % marker
                kwargs = dict(kwargs)
                kwargs['uri'] = True
            return real_connect(filename, *args, **kwargs)

        return connect

    def test_continue_after_corrupt_value_without_redecoding(self):
        marker = 'resumable-snapshot-test'
        decoded = []

        def counting_decode(raw):
            decoded.append(1)
            return pickle.loads(bytes(raw))

        connector = self._shared_memory_connections(marker)
        with patch('sqlitedict.sqlite3.connect', side_effect=connector):
            db = SqliteDict(marker, decode=counting_decode)
            writer = SqliteDict(marker)
            try:
                for value in range(1, 193):
                    db[str(value)] = value * 10
                db.commit()

                writer.conn.execute(
                    'UPDATE unnamed SET value = ? WHERE key = ?',
                    (sqlite3.Binary(b'not a pickle'), '97'))
                writer.commit()

                view = db.snapshot()
                first = []
                error = None
                try:
                    for key, value in view.items(on_error='report'):
                        first.append((key, value))
                except CorruptValueError as caught:
                    error = caught
                else:
                    self.fail('corrupt value was not reported')

                self.assertEqual(len(first), 96)
                self.assertEqual(error.key, '97')
                self.assertEqual(error.position, 97)
                self.assertEqual(error.index, 96)
                self.assertEqual(error.resume_at, 97)
                self.assertEqual(error.next_key, '98')
                self.assertEqual(len(decoded), 97)

                writer['150'] = 'new value'
                writer['193'] = 'new row'
                writer.commit()

                rest = list(view.items_from(error.resume_at))
                self.assertEqual(len(rest), 95)
                self.assertEqual([key for key, _ in rest], [str(i) for i in range(98, 193)])
                self.assertEqual(dict(rest)['150'], 1500)

                # Only the remaining 95 values plus the failed decode were
                # added; none of the 96 already-delivered values was decoded.
                self.assertEqual(len(decoded), 192)
                self.assertEqual(db['192'], 1920)
            finally:
                writer.close()
                db.close()

    def test_default_and_snapshot_traversal_stay_strict(self):
        marker = 'resumable-snapshot-strict-test'
        connector = self._shared_memory_connections(marker)
        with patch('sqlitedict.sqlite3.connect', side_effect=connector):
            db = SqliteDict(marker)
            try:
                for value in range(1, 5):
                    db[str(value)] = value
                db.commit()
                db.conn.execute(
                    'UPDATE unnamed SET value = ? WHERE key = ?',
                    (sqlite3.Binary(b'not a pickle'), '3'))
                db.commit()

                with self.assertRaises(pickle.UnpicklingError):
                    list(db.items())

                view = db.snapshot()
                with self.assertRaises(pickle.UnpicklingError):
                    list(view.items())

                skipped = list(view.items(on_error='skip'))
                self.assertEqual([key for key, _ in skipped], ['1', '2', '4'])
            finally:
                db.close()


if __name__ == '__main__':
    unittest.main()
