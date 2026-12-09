"""Write-ahead log: append-only, one JSON record per line, fsync'd per record."""
import json
import os


class WAL:
    def __init__(self, filename):
        self.filename = filename
        self.file = open(filename, "a+")
        self.txn_counter = 0
        self._committed_txns = None
        self._start_offsets = None
        self._load_committed_metadata()

    def _readline(self):
        return self.file.readline()

    def _append(self, entry):
        self.file.write(json.dumps(entry) + "\n")
        self.file.flush()
        os.fsync(self.file.fileno())
        self._committed_txns = None
        self._start_offsets = None

    def log_start(self, row_id, username, email):
        self.txn_counter += 1
        self._append({"txn_id": self.txn_counter, "status": "START", "action": "INSERT",
                      "data": {"id": row_id, "user": username, "email": email}})
        return self.txn_counter

    def log_commit(self, txn_id):
        self._append({"txn_id": txn_id, "status": "COMMIT"})

    def _load_committed_metadata(self):
        """Load COMMIT order and START offsets without retaining record bodies."""
        started = set()
        committed = []
        offsets = {}
        max_txn_id = 0

        self.file.seek(0)
        while True:
            offset = self.file.tell()
            line = self._readline()
            if not line:
                break
            try:
                entry = json.loads(line)
            except ValueError:
                break

            txn_id = entry["txn_id"]
            max_txn_id = max(max_txn_id, txn_id)
            if entry["status"] == "START":
                started.add(txn_id)
                offsets[txn_id] = offset
            elif entry["status"] == "COMMIT" and txn_id in started:
                committed.append(txn_id)

        self.txn_counter = max_txn_id
        self._committed_txns = committed
        self._start_offsets = offsets

    def _require_committed_metadata(self):
        if self._committed_txns is None:
            self._load_committed_metadata()

    def _read_entry_at(self, offset):
        self.file.seek(offset)
        return json.loads(self._readline())

    def committed(self):
        """Yield committed inserts in COMMIT order without buffering uncommitted bodies."""
        self._require_committed_metadata()
        for txn_id in self._committed_txns:
            yield self._read_entry_at(self._start_offsets[txn_id])["data"]

    def committed_count(self):
        """Count committed transactions without materializing their row bodies."""
        self._require_committed_metadata()
        return len(self._committed_txns)

    def truncate(self):
        """Drop the log. Only safe right after every data file has been checkpointed."""
        self.file.truncate(0)
        self.file.flush()
        os.fsync(self.file.fileno())
        self.txn_counter = 0
        self._committed_txns = []
        self._start_offsets = {}

    def close(self):
        self.file.close()
