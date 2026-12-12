"""Insert a range of rows and optionally die during close, for snapshot tests."""
import sys

from pydb import Database

directory, start, end = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
db = Database(directory)
for i in range(start, end + 1):
    db.insert(i, f"user{i}", f"user{i}@example.com")
    print(i, flush=True)
if "close" in sys.argv:
    db.close()
