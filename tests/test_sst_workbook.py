import os
import shutil
import tempfile
import unittest

try:
    import xlwt # noqa: F401
except ImportError:
    xlwt = None

from xlrd import open_workbook


@unittest.skipIf(xlwt is None, 'xlwt is needed to generate the fixture')
class TestSSTWorkbook(unittest.TestCase):
    def test_generated_workbook_reads_every_label(self):
        from .sst_fixture import generate_split_sst_workbook

        tempdir = tempfile.mkdtemp()
        path = os.path.join(tempdir, 'split_sst.xls')
        try:
            expected = generate_split_sst_workbook(path)
            book = open_workbook(path, formatting_info=True)
            sheet = book.sheet_by_index(0)
            for rowx, colx, value in expected:
                self.assertEqual(sheet.cell_value(rowx, colx), value)
        finally:
            shutil.rmtree(tempdir)


if __name__ == '__main__':
    unittest.main()
