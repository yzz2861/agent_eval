import io
import unittest
import zipfile

import zipp


class CountingBytesIO(io.BytesIO):
    def __init__(self, data=b''):
        super().__init__(data)
        self.bytes_read = 0
        self.read_sizes = []

    def read(self, size=-1):
        data = super().read(size)
        self.bytes_read += len(data)
        self.read_sizes.append((size, len(data)))
        return data


def build_inner(entries=512, size=4096):
    data = io.BytesIO()
    with zipfile.ZipFile(data, 'w', compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr('README.txt', b'brief note')
        for index in range(entries):
            zf.writestr(f'data/{index:03}.bin', bytes([index % 251]) * size)
    return data.getvalue()


def build_outer(inner, compression=zipfile.ZIP_STORED, truncate=None):
    if truncate is not None:
        inner = inner[:truncate]
    data = CountingBytesIO()
    with zipfile.ZipFile(data, 'w') as zf:
        zf.writestr('index.zip', inner, compress_type=compression)
        zf.writestr('sibling.txt', b'outer sibling')
    return data


class TestNestedArchive(unittest.TestCase):
    def test_stored_and_deflated_outer_members(self):
        inner = build_inner()
        for compression in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
            with self.subTest(compression=compression):
                outer = build_outer(inner, compression)
                root = zipp.Path(zipfile.ZipFile(outer))
                member = root / 'index.zip'

                self.assertTrue(member.is_archive())
                self.assertEqual((member / 'README.txt').read_bytes(), b'brief note')
                self.assertEqual((root / 'sibling.txt').read_bytes(), b'outer sibling')

                nested = zipp.Path(member)
                self.assertEqual(
                    {child.name for child in nested.iterdir()},
                    {'README.txt', 'data'},
                )
                self.assertEqual(len(list(nested.joinpath('data').iterdir())), 512)
                self.assertEqual(
                    nested.joinpath('README.txt').read_bytes(), b'brief note'
                )

    def test_open_archive_views(self):
        outer = build_outer(build_inner(entries=1), zipfile.ZIP_STORED)
        member = zipp.Path(zipfile.ZipFile(outer)) / 'index.zip'

        self.assertEqual(
            member.open_archive().joinpath('README.txt').read_text(), 'brief note'
        )
        with member.open_zipfile() as nested:
            self.assertEqual(nested.read('README.txt'), b'brief note')

    def test_stored_member_is_read_lazily(self):
        inner = build_inner()
        outer = build_outer(inner, zipfile.ZIP_STORED)
        root = zipp.Path(zipfile.ZipFile(outer))
        list(root.iterdir())
        before = outer.bytes_read
        before_reads = len(outer.read_sizes)

        nested = zipp.Path(root / 'index.zip')
        self.assertEqual(nested.joinpath('README.txt').read_bytes(), b'brief note')

        extra = outer.bytes_read - before
        recent_reads = outer.read_sizes[before_reads:]
        self.assertLess(extra, 128 * 1024)
        self.assertTrue(all(size >= 0 for size, _ in recent_reads))
        self.assertLess(max(size for size, _ in recent_reads), len(inner))

    def test_truncated_member_reports_boundary_and_preserves_outer(self):
        inner = build_inner(entries=4)
        outer = build_outer(inner, zipfile.ZIP_STORED, truncate=len(inner) // 2)
        root = zipp.Path(zipfile.ZipFile(outer))

        with self.assertRaises(zipp.NestedArchiveError) as caught:
            zipp.Path(root / 'index.zip').joinpath('README.txt').read_bytes()

        error = caught.exception
        self.assertEqual(error.member, 'index.zip')
        self.assertLessEqual(error.start, error.offset)
        self.assertLessEqual(error.offset, error.expected_end)
        self.assertIn(str(error.offset), str(error))
        self.assertEqual((root / 'sibling.txt').read_bytes(), b'outer sibling')

    def test_raw_stream_reports_truncation(self):
        inner = build_inner(entries=4)
        outer = build_outer(inner, zipfile.ZIP_STORED, truncate=len(inner) // 2)
        root = zipp.Path(zipfile.ZipFile(outer))

        with self.assertRaises(zipfile.BadZipFile):
            with (root / 'index.zip').open('rb') as stream:
                zipfile.ZipFile(stream)

        self.assertEqual((root / 'sibling.txt').read_bytes(), b'outer sibling')


if __name__ == '__main__':
    unittest.main()
