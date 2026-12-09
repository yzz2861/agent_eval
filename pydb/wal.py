"""Write-ahead log: append-only, one JSON record per line, fsync'd per record."""
import json
import os


class WAL:
    def __init__(self, filename):
        self.filename = filename
        self.file = open(filename, "a+")
        self._cache = list(self._entries())
        self._cache_size = os.path.getsize(filename)
        self.txn_counter = max((e.get("txn_id", 0) for e in self._cache), default=0)

    def _entries(self):
        """Yield well-formed records, stopping at a torn tail left by a crash mid-append."""
        self.file.seek(0)
        for line in self.file:
            try:
                yield json.loads(line)
            except ValueError:
                return

    def _cached_entries(self):
        size = os.path.getsize(self.filename)
        if self._cache is None or size != self._cache_size:
            self._cache = list(self._entries())
            self._cache_size = size
            self.txn_counter = max((e.get("txn_id", 0) for e in self._cache), default=0)
        return self._cache

    def records(self):
        """All well-formed records, including STARTs that never committed."""
        return list(self._cached_entries())

    def _append(self, entry):
        line = json.dumps(entry) + "\n"
        self.file.write(line)
        self.file.flush()
        os.fsync(self.file.fileno())
        if self._cache is not None:
            self._cache.append(entry)
            self._cache_size += len(line.encode("utf-8"))

    def log_start(self, row_id, username, email):
        self._cached_entries()  # pick up any external append and its txn ids
        self.txn_counter += 1
        self._append({"txn_id": self.txn_counter, "status": "START", "action": "INSERT",
                      "data": {"id": row_id, "user": username, "email": email}})
        return self.txn_counter

    def log_commit(self, txn_id):
        self._append({"txn_id": txn_id, "status": "COMMIT"})

    def committed(self):
        """Inserts whose COMMIT record reached disk, in commit order."""
        started, done = {}, []
        for entry in self._cached_entries():
            if entry["status"] == "START":
                started[entry["txn_id"]] = entry["data"]
            elif entry["txn_id"] in started:
                done.append(started.pop(entry["txn_id"]))
        return done

    def committed_records(self):
        """START records paired with the COMMIT that made them durable."""
        started, done = {}, []
        for entry in self._cached_entries():
            if entry["status"] == "START":
                started[entry["txn_id"]] = entry
            elif entry["txn_id"] in started:
                done.append(started.pop(entry["txn_id"]))
        return done

    def uncommitted_records(self):
        started = {}
        for entry in self._cached_entries():
            if entry["status"] == "START":
                started[entry["txn_id"]] = entry
            elif entry["txn_id"] in started:
                started.pop(entry["txn_id"])
        return list(started.values())

    def record_for(self, row_id, *, committed_only=True):
        """Return the one START record for row_id, or None.

        The parsed records are cached when the WAL is opened, so a local
        diagnosis does not re-read the log; its result carries only this one
        corresponding record.
        """
        started = {}
        for entry in self._cached_entries():
            if entry["status"] == "START":
                started[entry["txn_id"]] = entry
            elif entry["txn_id"] in started:
                candidate = started.pop(entry["txn_id"])
                if candidate.get("action") == "INSERT" \
                        and candidate.get("data", {}).get("id") == row_id:
                    return candidate
        if not committed_only:
            for entry in started.values():
                if entry.get("action") == "INSERT" \
                        and entry.get("data", {}).get("id") == row_id:
                    return entry
        return None

    # Common spellings for callers doing a one-record lookup.
    find_committed = record_for
    find_insert = record_for

    def truncate(self):
        """Drop the log. Only safe right after every data file has been checkpointed."""
        self.file.truncate(0)
        self.file.flush()
        os.fsync(self.file.fileno())
        self.txn_counter = 0
        self._cache = []
        self._cache_size = 0

    def close(self):
        self.file.close()
