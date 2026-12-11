"""
Tests for repeated pattern queries against a directory of a
read-only archive.

The first query on a directory builds a cached view of that
directory's members; subsequent queries inspect only those
members instead of scanning every name in the archive.
"""

import io
import itertools
import re
import unittest

from zipp.compat.overlay import zipfile
from zipp.glob import Translator


class CountingLookup(zipfile._path.FastLookup):
    """
    A FastLookup that records how many member names each
    directory query examines.
    """

    def __init__(self, *args, **kwargs):
        self.inspections = []
        super().__init__(*args, **kwargs)

    def _descendants(self, at):
        names = super()._descendants(at)
        self.inspections.append(len(names))
        return names


def build_archive(members=4096):
    """
    Build a read-only archive holding a 'target' directory with
    eight entries (mixed case and unusual spellings) plus many
    unrelated, deeply nested members.
    """
    data = io.BytesIO()
    with zipfile.ZipFile(data, 'w') as zf:
        for name in [
            'alpha.txt',
            'epsilon.txt',
            'BETA.TXT',
            'gamma.csv',
            'delta.csv',
            'notes.txt.bak',
            'noextension',
            '.hidden',
        ]:
            zf.writestr(f'target/{name}', b'')
        for index in range(members):
            zf.writestr(
                f'unrelated/Level{index % 16}/Deep{index % 7}/Item{index}.TxT',
                b'',
            )
    return data.getvalue()


def legacy_glob(path, pattern):
    """
    Evaluate a pattern with the original semantics: match against
    every name in the archive.
    """
    prefix = re.escape(path.at)
    matches = re.compile(prefix + Translator(seps='/').translate(pattern)).fullmatch
    return [
        child.at for child in map(path._next, filter(matches, path.root.namelist()))
    ]


def ats(paths):
    return {path.at for path in paths}


class TestRepeatedQueries(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.archive = build_archive()

    def make_zipfile(self):
        zf = CountingLookup(io.BytesIO(self.archive))
        zf.filename = 'big.zip'
        return zf

    def test_repeated_queries_check_only_directory_entries(self):
        """
        With 4096 unrelated members in the archive, alternating
        two patterns 48 times against one directory inspects at
        most that directory's eight entries per query once the
        view is built.
        """
        zf = self.make_zipfile()
        target = zipfile.Path(zf) / 'target'
        expected = {
            '*.txt': {'target/alpha.txt', 'target/epsilon.txt'},
            '*.csv': {'target/gamma.csv', 'target/delta.csv'},
        }
        patterns = itertools.cycle(expected)
        for _ in range(48):
            pattern = next(patterns)
            results = {path.at for path in target.glob(pattern)}
            self.assertEqual(results, expected[pattern])
        self.assertEqual(len(zf.inspections), 48)
        # the first query builds the view; afterwards each query
        # inspects at most the directory's own eight entries
        self.assertLessEqual(max(zf.inspections[1:]), 8)

    def test_repeated_iterdir_checks_only_directory_entries(self):
        zf = self.make_zipfile()
        target = zipfile.Path(zf) / 'target'
        first = [path.at for path in target.iterdir()]
        self.assertEqual(len(first), 8)
        for _ in range(48):
            self.assertEqual([path.at for path in target.iterdir()], first)
        self.assertLessEqual(max(zf.inspections[1:]), 8)

    def test_queries_match_legacy_semantics(self):
        zf = self.make_zipfile()
        root = zipfile.Path(zf)
        target = root / 'target'
        patterns = [
            '*.txt',
            '*.csv',
            '*.TXT',
            '*',
            '?.txt',
            'alpha.*',
            '*.bak',
            '[a-d]*',
            '**',
            '**/*.txt',
        ]
        for pattern in patterns:
            with self.subTest(pattern=pattern):
                expected = legacy_glob(target, pattern)
                self.assertEqual([p.at for p in target.glob(pattern)], expected)
                # a repeated query returns the same results
                self.assertEqual([p.at for p in target.glob(pattern)], expected)

    def test_case_and_spelling_preserved(self):
        zf = self.make_zipfile()
        target = zipfile.Path(zf) / 'target'
        # matching is case-sensitive
        self.assertEqual(
            ats(target.glob('*.txt')),
            {'target/alpha.txt', 'target/epsilon.txt'},
        )
        self.assertEqual(ats(target.glob('*.TXT')), {'target/BETA.TXT'})
        # unusual spellings only match their own patterns
        self.assertEqual(ats(target.glob('*.bak')), {'target/notes.txt.bak'})
        self.assertEqual(ats(target.glob('*.txt.bak')), {'target/notes.txt.bak'})
        self.assertEqual(ats(target.glob('txt')), set())
        self.assertEqual(ats(target.glob('*.tx')), set())
        # '*' matches every direct child, including dotfiles
        self.assertEqual(len(ats(target.glob('*'))), 8)

    def test_star_matches_direct_children_only(self):
        zf = self.make_zipfile()
        root = zipfile.Path(zf)
        # '*' never matches the deeply nested unrelated members
        self.assertEqual(
            {path.at for path in root.glob('*')},
            {'target/', 'unrelated/'},
        )
        self.assertEqual(
            ats(root.glob('*/*.txt')),
            {'target/alpha.txt', 'target/epsilon.txt'},
        )


if __name__ == '__main__':
    unittest.main()
