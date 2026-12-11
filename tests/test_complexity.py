import io
import itertools
import math
import re
import string
import unittest
from unittest import mock

from jaraco.functools import compose
from more_itertools import consume

from zipp.compat.overlay import zipfile

from ._support import import_or_skip

big_o = import_or_skip('big_o')
pytest = import_or_skip('pytest')


class TestComplexity(unittest.TestCase):
    @pytest.mark.flaky
    def test_implied_dirs_performance(self):
        best, _others = big_o.big_o(
            compose(consume, zipfile._path.CompleteDirs._implied_dirs),
            lambda size: [
                '/'.join(string.ascii_lowercase + str(n)) for n in range(size)
            ],
            max_n=1000,
            min_n=1,
        )
        assert best <= big_o.complexities.Linear

    def test_iterdir_incremental_append(self):
        """
        Appending to an open zipfile should only inspect new entries.
        """
        zf = self.enterContext(zipfile.ZipFile(io.BytesIO(), mode='w'))
        for index in range(2000):
            zf.writestr(f'{index}.txt', b'')
        zf.filename = 'append.zip'
        root = zipfile.Path(zf)
        list(root.iterdir())

        checked = []
        refresh = zipfile._path.CompleteDirs._refresh

        def counting(self):
            cache = getattr(self, '_name_cache', None)
            start = cache.consumed if cache else 0
            result = refresh(self)
            checked.append(len(self.filelist) - start)
            return result

        with mock.patch.object(zipfile._path.CompleteDirs, '_refresh', counting):
            for index in range(20):
                zf.writestr(f'dir{index}/', b'')
                new_dir = root / f'dir{index}'
                zf.writestr(f'dir{index}/leaf.txt', b'')
                assert [path.at for path in new_dir.iterdir()] == [
                    f'dir{index}/leaf.txt'
                ]
                assert any(path.at == f'dir{index}/' for path in root.iterdir())

        assert sum(checked) <= 240

    def make_zip_path(self, depth=1, width=1):
        """
        Construct a Path with width files at every level of depth.
        """
        zf = zipfile.ZipFile(io.BytesIO(), mode='w')
        pairs = itertools.product(self.make_deep_paths(depth), self.make_names(width))
        for path, name in pairs:
            zf.writestr(f"{path}{name}.txt", b'')
        zf.filename = "big un.zip"
        return zipfile.Path(zf)

    @classmethod
    def make_names(cls, width, letters=string.ascii_lowercase):
        """
        >>> list(TestComplexity.make_names(1))
        ['a']
        >>> list(TestComplexity.make_names(2))
        ['a', 'b']
        >>> list(TestComplexity.make_names(30))
        ['aa', 'ab', ..., 'bd']
        >>> list(TestComplexity.make_names(17124))
        ['aaa', 'aab', ..., 'zip']
        """
        # determine how many products are needed to produce width
        n_products = max(1, math.ceil(math.log(width, len(letters))))
        inputs = (letters,) * n_products
        combinations = itertools.product(*inputs)
        names = map(''.join, combinations)
        return itertools.islice(names, width)

    @classmethod
    def make_deep_paths(cls, depth):
        return map(cls.make_deep_path, range(depth))

    @classmethod
    def make_deep_path(cls, depth):
        return ''.join(('d/',) * depth)

    def test_baseline_regex_complexity(self):
        best, _others = big_o.big_o(
            lambda path: re.fullmatch(r'[^/]*\\.txt', path),
            self.make_deep_path,
            max_n=100,
            min_n=1,
        )
        assert best <= big_o.complexities.Constant

    @pytest.mark.flaky
    def test_glob_depth(self):
        best, _others = big_o.big_o(
            lambda path: consume(path.glob('*.txt')),
            self.make_zip_path,
            max_n=100,
            min_n=1,
        )
        assert best <= big_o.complexities.Linear

    @pytest.mark.flaky
    def test_glob_width(self):
        best, _others = big_o.big_o(
            lambda path: consume(path.glob('*.txt')),
            lambda size: self.make_zip_path(width=size),
            max_n=100,
            min_n=1,
        )
        assert best <= big_o.complexities.Linear

    @pytest.mark.flaky
    def test_glob_width_and_depth(self):
        best, _others = big_o.big_o(
            lambda path: consume(path.glob('*.txt')),
            lambda size: self.make_zip_path(depth=size, width=size),
            max_n=10,
            min_n=1,
        )
        assert best <= big_o.complexities.Linear
