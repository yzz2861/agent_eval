import os
import sqlite3
import unittest

from sqlitedict import SqliteDict
from accessories import norm_file


class KeyIdentityTest(unittest.TestCase):
    def setUp(self):
        self.fname = norm_file('tests/db/key-identity-test.sqlite')
        if os.path.exists(self.fname):
            os.unlink(self.fname)

    def tearDown(self):
        if os.path.exists(self.fname):
            os.unlink(self.fname)

    def test_three_key_types_roundtrip_and_reopen(self):
        with SqliteDict(self.fname, autocommit=True) as db:
            db[17] = 'integer-key'
            db['17'] = 'text-key'
            db[b'17'] = 'bytes-key'

        with SqliteDict(self.fname) as db:
            self.assertEqual(db[17], 'integer-key')
            self.assertEqual(db['17'], 'text-key')
            self.assertEqual(db[b'17'], 'bytes-key')
            self.assertEqual(len(db), 3)

            keys = list(db.keys())
            self.assertEqual([type(key) for key in keys], [int, str, bytes])
            self.assertEqual(keys, [17, '17', b'17'])

    def test_legacy_text_keys_are_not_rewritten(self):
        legacy = {'legacy-%04d' % i: i for i in range(1024)}
        with SqliteDict(self.fname, key_identity='text') as db:
            db.update(legacy)
            db.commit()

        with sqlite3.connect(self.fname) as conn:
            before = conn.execute(
                'SELECT rowid, key, value FROM unnamed ORDER BY rowid'
            ).fetchall()

        with SqliteDict(self.fname, autocommit=True) as db:
            db[17] = 'integer-key'
            db['17'] = 'text-key'
            db[b'17'] = 'bytes-key'

        with sqlite3.connect(self.fname) as conn:
            after = conn.execute(
                'SELECT rowid, key, value FROM unnamed ORDER BY rowid'
            ).fetchall()

        self.assertEqual(len(before), 1024)
        self.assertEqual(after[:len(before)], before)
        self.assertEqual(len(after), 1027)
        self.assertEqual({type(row[1]) for row in after[len(before):]}, {str, bytes})

        with SqliteDict(self.fname) as db:
            self.assertEqual(len(db), 1027)
            self.assertEqual(db[17], 'integer-key')
            self.assertEqual(db['17'], 'text-key')
            self.assertEqual(db[b'17'], 'bytes-key')
            stored = dict(db.items())
            self.assertEqual(
                {key: value for key, value in stored.items()
                 if key in legacy},
                legacy,
            )

    def test_deleting_one_typed_key_leaves_other_two(self):
        values = {17: 'integer-key', '17': 'text-key', b'17': 'bytes-key'}
        with SqliteDict(self.fname, autocommit=True) as db:
            db.update(values)

        for target in (17, '17', b'17'):
            with SqliteDict(self.fname, autocommit=True) as db:
                del db[target]

            with SqliteDict(self.fname) as db:
                self.assertNotIn(target, db)
                remaining = [key for key in values if key != target]
                self.assertEqual(len(db), 2)
                for key in remaining:
                    self.assertEqual(db[key], values[key])
                self.assertEqual(
                    set(map(type, db.keys())), {type(k) for k in remaining}
                )

            with SqliteDict(self.fname, autocommit=True) as db:
                db[target] = values[target]

    def test_explicit_text_identity_keeps_historical_collision_semantics(self):
        with SqliteDict(self.fname, key_identity='text') as db:
            db[17] = 'integer-key'
            db['17'] = 'text-key'
            db[b'17'] = 'bytes-key'
            self.assertEqual(len(db), 2)
            self.assertEqual(db[17], 'text-key')
            self.assertEqual(db['17'], 'text-key')
            self.assertEqual(db[b'17'], 'bytes-key')


if __name__ == '__main__':
    unittest.main()
