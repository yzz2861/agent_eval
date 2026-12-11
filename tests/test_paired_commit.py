#!/usr/bin/env python
# -*- coding: utf-8 -*-
#
# This code is distributed under the terms and conditions
# from the Apache License, Version 2.0
"""Tests for SqliteDict.paired_commit: atomic paired writes across two tables."""
import os
import sqlite3
import subprocess
import sys
import unittest

from sqlitedict import SqliteDict, encode
from accessories import norm_file

UNRELATED_COUNT = 128
UNRELATED = {'unrelated-%d' % i: i for i in range(UNRELATED_COUNT)}


def seed_db(fname):
    """Create a fresh db file with a main counter table, an audit table and
    128 unrelated values living in the same file."""
    main = SqliteDict(fname, tablename='main', flag='n')
    main['counter'] = 0
    main.update(UNRELATED)
    main.commit()
    audit = SqliteDict(fname, tablename='audit')
    audit.commit()
    main.close()
    audit.close()


def read_tables(fname):
    """Read both tables through an independent connection (as another client would)."""
    with sqlite3.connect(fname) as conn:
        main = dict(conn.execute('SELECT key, value FROM "main"'))
        audit = dict(conn.execute('SELECT key, value FROM "audit"'))
    return main, audit


def count_rewritten(fname):
    """How many of the 128 pre-existing unrelated values no longer hold their
    original value.  Must always be zero."""
    main, _ = read_tables(fname)
    return sum(1 for key, value in UNRELATED.items() if main.get(key) != encode(value))


class PairedCommitTest(unittest.TestCase):

    def setUp(self):
        self.fname = norm_file('tests/db/paired-commit.sqlite')
        seed_db(self.fname)
        self.main = SqliteDict(self.fname, tablename='main')
        self.audit = SqliteDict(self.fname, tablename='audit')

    def tearDown(self):
        self.main.close()
        self.audit.close()

    def test_success_visible_to_other_connections(self):
        """A paired write commits at one boundary: afterwards, another
        connection sees the matching counter and audit record together."""
        SqliteDict.paired_commit(
            self.main, self.audit,
            {'counter': 1},
            {'audit-1': {'action': 'increment', 'by': 1}},
        )

        main, audit = read_tables(self.fname)
        self.assertEqual(main['counter'], encode(1))
        self.assertEqual(audit['audit-1'], encode({'action': 'increment', 'by': 1}))
        self.assertEqual(count_rewritten(self.fname), 0)

    def test_second_item_failure_rolls_back_both(self):
        """When the audit table rejects its record, the caller gets the failure
        and both tables keep their original state."""
        with sqlite3.connect(self.fname) as conn:
            conn.execute(
                'CREATE TRIGGER reject_audit BEFORE INSERT ON "audit"'
                " WHEN NEW.key = 'audit-1'"
                " BEGIN SELECT RAISE(ABORT, 'audit rejected'); END"
            )

        with self.assertRaises(sqlite3.IntegrityError):
            SqliteDict.paired_commit(
                self.main, self.audit,
                {'counter': 1},
                {'audit-1': 'rejected'},
            )

        # reopen and check both sides are consistent: no counter bump, no audit
        main, audit = read_tables(self.fname)
        self.assertEqual(main['counter'], encode(0))
        self.assertNotIn('audit-1', audit)
        self.assertEqual(count_rewritten(self.fname), 0)

    def test_kill_process_before_commit(self):
        """If the process dies after the writes but before the commit, the
        transaction is rolled back: reopening shows both tables unchanged."""
        child_code = '''
import os, sqlite3, sys
from sqlitedict import SqliteDict

fname = sys.argv[1]
main = SqliteDict(fname, tablename='main')
audit = SqliteDict(fname, tablename='audit')

# die right where the paired transaction would commit
class DyingConnection(sqlite3.Connection):
    def commit(self):
        os._exit(3)

real_connect = sqlite3.connect
sqlite3.connect = lambda *a, **kw: real_connect(*a, factory=DyingConnection, **kw)

SqliteDict.paired_commit(main, audit, {'counter': 1}, {'audit-1': 'lost'})
'''
        result = subprocess.run(
            [sys.executable, '-c', child_code, self.fname],
            cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        )
        self.assertEqual(result.returncode, 3)

        # reopen and check both sides are consistent
        main, audit = read_tables(self.fname)
        self.assertEqual(main['counter'], encode(0))
        self.assertNotIn('audit-1', audit)
        self.assertEqual(count_rewritten(self.fname), 0)

    def test_single_table_entry_points_unaffected(self):
        """Single-table calls keep their original meaning alongside paired commits."""
        SqliteDict.paired_commit(self.main, self.audit, {'counter': 1}, {'audit-1': 'a'})

        self.main['counter'] = 2
        self.main.commit()
        self.assertEqual(self.main['counter'], 2)
        self.assertEqual(self.audit['audit-1'], 'a')

        other = SqliteDict(self.fname, tablename='main')
        self.assertEqual(other['counter'], 2)
        other.close()
        self.assertEqual(count_rewritten(self.fname), 0)

    def test_requires_same_file(self):
        other = SqliteDict(norm_file('tests/db/paired-commit-other.sqlite'), tablename='main', flag='n')
        try:
            with self.assertRaises(ValueError):
                SqliteDict.paired_commit(self.main, other, {'a': 1}, {'b': 2})
        finally:
            other.close()

    def test_refuses_read_only(self):
        self.main.close()
        self.audit.close()
        ro_main = SqliteDict(self.fname, tablename='main', flag='r')
        rw_audit = SqliteDict(self.fname, tablename='audit')
        try:
            with self.assertRaises(RuntimeError):
                SqliteDict.paired_commit(ro_main, rw_audit, {'counter': 1}, {'audit-1': 'a'})
        finally:
            ro_main.close()
            rw_audit.close()
            self.main = SqliteDict(self.fname, tablename='main')
            self.audit = SqliteDict(self.fname, tablename='audit')


if __name__ == '__main__':
    unittest.main()
