"""Write-ahead log: append-only, one JSON record per line, fsync'd per record."""
import json
import os


class WAL:
    def __init__(self, filename):
        self.filename = filename
        self.file = open(filename, "a+")
        self.txn_counter = max((e["txn_id"] for e in self._entries()), default=0)

    def _entries(self):
        """Yield well-formed records, stopping at a torn tail left by a crash mid-append."""
        self.file.seek(0)
        for line in self.file:
            try:
                yield json.loads(line)
            except ValueError:
                return

    def _append(self, entry):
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

    def log_abort(self, txn_id):
        self._append({"txn_id": txn_id, "status": "ABORT"})

    def position(self):
        """Return the append position, used to remove a failed transaction."""
        self.file.flush()
        self.file.seek(0, os.SEEK_END)
        return self.file.tell()

    def rollback(self, start_offset, txn_id=None):
        """Remove a transaction that failed before returning success.

        Truncating back to its start also drops a COMMIT record whose fsync
        failed but whose bytes may already be visible in the file.  If the
        truncation itself fails, leave an ABORT marker so recovery can still
        distinguish the transaction from a committed one.
        """
        try:
            self.file.seek(0, os.SEEK_END)
            if self.file.tell() > start_offset:
                self.file.truncate(start_offset)
                self.file.flush()
                os.fsync(self.file.fileno())
            self.file.seek(0, os.SEEK_END)
            return
        except Exception:
            pass
        if txn_id is not None:
            try:
                self.log_abort(txn_id)
            except Exception:
                pass

    def committed(self):
        """Inserts whose COMMIT record reached disk and was not aborted."""
        state = {}
        for entry in self._entries():
            if entry["status"] == "START":
                state[entry["txn_id"]] = ("started", entry["data"])
            elif entry["txn_id"] in state:
                if entry["status"] == "COMMIT":
                    state[entry["txn_id"]] = ("committed", state[entry["txn_id"]][1])
                elif entry["status"] == "ABORT":
                    state[entry["txn_id"]] = ("aborted", None)
        return [data for status, data in state.values() if status == "committed"]

    def truncate(self):
        """Drop the log. Only safe right after every data file has been checkpointed."""
        self.file.truncate(0)
        self.file.flush()
        os.fsync(self.file.fileno())
        self.txn_counter = 0

    def close(self):
        self.file.close()
