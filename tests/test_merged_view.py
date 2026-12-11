import io
import unittest

from zipp.compat.overlay import zipfile


class TestMergedView(unittest.TestCase):
    @staticmethod
    def make_archive():
        """
        Create a zip file where one item is stored with three
        spellings that differ only in path separators.
        """
        data = io.BytesIO()
        zf = zipfile.ZipFile(data, "w")
        zf.writestr("sub/a.txt", b"forward slash")
        zf.writestr("sub\\a.txt", b"backslash")
        zf.writestr("sub/./a.txt", b"dot segment")
        zf.writestr("sub/other.txt", b"other")
        zf.filename = "merged.zip"
        return zf

    def test_merged_item_lists_spellings_and_values(self):
        view = zipfile._path.MergedView(self.make_archive(), "sub")
        items = {item.name: item for item in view.iterdir()}
        assert items['a.txt'].spellings == (
            'sub/a.txt',
            'sub\\a.txt',
            'sub/./a.txt',
        )
        assert items['a.txt'].values == (
            b"forward slash",
            b"backslash",
            b"dot segment",
        )
        assert items['other.txt'].spellings == ('sub/other.txt',)
        assert items['other.txt'].values == (b"other",)

    def test_exact_paths_read_original_members(self):
        zf = self.make_archive()
        assert zf.read('sub\\a.txt') == b"backslash"
        assert zipfile.Path(zf, 'sub/./a.txt').read_bytes() == b"dot segment"
        assert zipfile.Path(zf, 'sub/a.txt').read_bytes() == b"forward slash"

    def test_dot_directory_is_merged_away(self):
        view = zipfile._path.MergedView(self.make_archive())
        (sub,) = view.iterdir()
        assert sub.identity == 'sub/'
        assert sub.is_dir
        assert set(sub.spellings) == {'sub/', 'sub/./'}

    def test_listing_glob_and_open_share_identities(self):
        view = zipfile._path.MergedView(self.make_archive(), "sub")
        listed = {item.identity for item in view.iterdir()}
        globbed = {item.identity for item in view.glob('*')}
        opened = {
            view.open(spelling).identity
            for spelling in (
                'a.txt',
                './a.txt',
                'sub\\a.txt',
                'sub/./a.txt',
                'other.txt',
            )
        }
        assert listed == globbed == {'sub/a.txt', 'sub/other.txt'}
        assert opened == listed

    def test_open_returns_stream_per_spelling(self):
        view = zipfile._path.MergedView(self.make_archive(), "sub")
        item = view.open('a.txt')
        streams = item.open()
        try:
            contents = [stream.read() for stream in streams]
        finally:
            for stream in streams:
                stream.close()
        assert contents == [b"forward slash", b"backslash", b"dot segment"]

    def test_open_missing_raises(self):
        view = zipfile._path.MergedView(self.make_archive(), "sub")
        with self.assertRaises(FileNotFoundError):
            view.open('missing.txt')

    def test_recursive_glob_items_open_from_same_view(self):
        zf = self.make_archive()
        zf.writestr("sub/deep/x.txt", b"deep")
        view = zipfile._path.MergedView(zf)
        for item in view.rglob('*.txt'):
            assert view.open(item) == item
            assert view.open(item.identity) == item
        sub = view / 'sub'
        assert sub.open('deep/x.txt').values == (b"deep",)

    def test_views_share_one_index(self):
        view = zipfile._path.MergedView(self.make_archive())
        sub = view / 'sub'
        assert sub._index is view._index
        assert sub.at == 'sub/'

    def test_directory_queries_stay_scoped(self):
        """
        On an archive with 2,000 unrelated members, build the view
        once, then run each directory query 20 times. Each query
        compares at most the 12 candidates of its own directory and
        never reads the contents of unrelated members.
        """
        data = io.BytesIO()
        zf = zipfile.ZipFile(data, "w")
        zf.writestr("sub/a.txt", b"forward slash")
        zf.writestr("sub\\a.txt", b"backslash")
        zf.writestr("sub/./a.txt", b"dot segment")
        zf.writestr("sub/other.txt", b"other")
        for i in range(2000):
            zf.writestr(f"other/{i}.txt", b"unrelated")
        zf.filename = "big.zip"

        class ScopedView(zipfile._path.MergedView):
            comparisons = 0

            def _matcher(self, pattern):
                matches = super()._matcher(pattern)

                def counting(name):
                    self.comparisons += 1
                    return matches(name)

                return counting

            def iterdir(self):
                items = list(super().iterdir())
                self.comparisons += len(items)
                return iter(items)

        # the view (and its identity index) is built exactly once
        view = ScopedView(zf, "sub")

        scans = 0
        orig_namelist = zf.namelist

        def counting_namelist():
            nonlocal scans
            scans += 1
            return orig_namelist()

        reads = []
        orig_open = zf.open

        def counting_open(name, *args, **kwargs):
            reads.append(name)
            return orig_open(name, *args, **kwargs)

        zf.namelist = counting_namelist
        zf.open = counting_open
        try:
            for _ in range(20):
                view.comparisons = 0
                names = {item.name for item in view.iterdir()}
                assert names == {'a.txt', 'other.txt'}
                assert view.comparisons <= 12
            for _ in range(20):
                view.comparisons = 0
                assert len(list(view.glob('*.txt'))) == 2
                assert view.comparisons <= 12
            # no re-scan of the archive and no member contents read
            assert scans == 0
            assert reads == []
            # only the requested merged item reads its own members
            assert view.open('a.txt').values == (
                b"forward slash",
                b"backslash",
                b"dot segment",
            )
            assert reads == ['sub/a.txt', 'sub\\a.txt', 'sub/./a.txt']
        finally:
            # remove the instance attributes to avoid reference cycles
            del zf.namelist, zf.open
            zf.close()
