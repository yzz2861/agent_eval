"""Write-ahead log: append-only, one JSON record per line, fsync'd per record."""
import json
import os


class WAL:
    def __init__(self, filename, read_only=False):
        self.filename = filename
        self.read_only = read_only
        if read_only:
            self.file = open(filename, "r") if os.path.exists(filename) else None
        else:
            self.file = open(filename, "a+")
        self.txn_counter = max((e["txn_id"] for e in self._entries()), default=0)

    def _entries(self):
        """Yield well-formed records, stopping at a torn tail left by a crash mid-append."""
        if self.file is None:
            return
        self.file.seek(0)
        for line in self.file:
            try:
                yield json.loads(line)
            except ValueError:
                return

    def _append(self, entry):
        if self.read_only:
            raise RuntimeError("a read-only WAL cannot be appended")
        self.file.write(json.dumps(entry) + "\n")
        self.file.flush()
        os.fsync(self.file.fileno())

    def log_start(self, row_id, username, email):
        self.txn_counter += 1
        self._append({"txn_id": self.txn_counter, "status": "START", "action": "INSERT",
                      "data": {"id": row_id, "user": username, "email": email}})
        return self.txn_counter

    def log_commit(self, txn_id):
        self._append({"txn_id": txn_id, "status": "COMMIT"})

    def committed(self):
        """Inserts whose COMMIT record reached disk, in commit order."""
        started, done = {}, []
        for entry in self._entries():
            if entry["status"] == "START":
                started[entry["txn_id"]] = entry["data"]
            elif entry["txn_id"] in started:
                done.append(started.pop(entry["txn_id"]))
        return done

    def truncate(self):
        """Drop the log. Only safe right after every data file has been checkpointed."""
        if self.read_only:
            raise RuntimeError("a read-only WAL cannot be truncated")
        self.file.truncate(0)
        self.file.flush()
        os.fsync(self.file.fileno())
        self.txn_counter = 0

    def close(self):
        if self.file is not None:
            self.file.close()

    def size(self):
        return os.path.getsize(self.filename) if os.path.exists(self.filename) else 0
