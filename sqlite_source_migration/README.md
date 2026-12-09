# SQLite WAL Source-Column Migration

This directory contains a stdlib-only, reproducible migration for adding a
non-empty source marker column to a busy SQLite WAL database. It uses a
staged complete table, trigger mirroring, durable batch progress, and one
atomic table-swap publication transaction.

## One-command verification

From the repository root:

    python3 -m sqlite_source_migration.verify

The equivalent wrapper is:

    ./verify_sqlite_wal_migration.sh

The verifier creates databases under TMPDIR, runs two scenarios, writes
verification-report.json, and exits non-zero if any invariant or the 50 ms
lock-hold limit fails. The default run uses 180 rows of exactly 2048-byte
payloads, a real SIGKILL recovery, a 300-operation old-schema writer, an old
read transaction spanning publication, schema polling, and final write
reconciliation.

A recent container run reported:

- VERIFICATION PASSED
- SIGKILL exit code -9; durable cursor was at batch 10 before resume.
- Old reader checksum was identical before and after publication.
- All 300 writer operations reconciled to the final table; 60 inserts were
  present.
- Maximum migration/publication write-lock hold: 5.884 ms.
- Maximum independent writer write-lock hold: 6.394 ms.
- Schema watcher observed no source column on canonical records while
  migration state was still copying.

These timings are environment-dependent, but the verifier enforces the
requested 50 ms ceiling instead of only printing measurements.

## Migration shape

The original table remains the public pre-release table:

    records(id INTEGER PRIMARY KEY, payload BLOB NOT NULL,
            updated_at INTEGER NOT NULL)

The complete new model is staged separately:

    records_v2(
      id INTEGER PRIMARY KEY,
      payload BLOB NOT NULL,
      updated_at INTEGER NOT NULL,
      source TEXT NOT NULL DEFAULT 'compat-writer'
          CHECK (length(source) > 0)
    )

Persistent progress is stored in migration_state:

- state is copying, ready, or published.
- cursor_id is the last copied primary key.
- swept_rows and batch_count record backfill progress.
- migration_id, release_generation, release_token, and timestamps identify
  the release.

Three triggers mirror independent writes from records into records_v2:

- records_mirror_ai for inserts.
- records_mirror_au for updates and primary-key moves.
- records_mirror_ad for deletes.

## Publication moment

Each backfill batch runs in one short BEGIN IMMEDIATE transaction:

1. Select the next batch_rows rows with id greater than cursor_id, ordered by
   id.
2. Insert them into records_v2 with source set to backfill.
3. Update cursor_id, counters, and batch count.
4. Commit. The data rows and progress cursor become durable together.

Concurrent writes after trigger installation are mirrored inside the
writer's own transaction. Small batches keep each migration write lock short.
The optional --batch-delay-ms test hook sleeps after commit and outside the
write lock; the production default is zero.

After the initial sweep reaches the current end and the state is ready,
publication uses one transaction:

1. Verify row counts, missing/orphan rows, payload and updated_at mismatches,
   and blank source values.
2. Rename records to records_v1.
3. Rename records_v2 to records.
4. Update migration_state to published, generation 2, with a token.
5. Commit.

That commit is the clear release moment. Before it, canonical records has
only the original columns and readers cannot see a partially backfilled
source column. After it, canonical records is the complete new table with
every source value non-empty.

A WAL read transaction that started before the swap continues to read its
pre-publication snapshot through the original explicit column list. The
verifier keeps such a transaction open across migration, writer traffic, and
the swap and compares a SHA-256 checksum before and after release.

Old writers using the original column list also continue after the swap:
omitted source receives the non-blank compat-writer default. New code should
supply an explicit source marker. The renamed records_v1 table remains
available for audit and old snapshots until the retention policy removes it.

## Crash recovery

The migration command is idempotent and safe to rerun:

- A crash inside a batch rolls back that batch and its cursor update.
- A crash after commit leaves the batch rows and cursor visible.
- On restart, the CREATE TABLE IF NOT EXISTS and CREATE TRIGGER IF NOT
  EXISTS statements reconcile schema objects, then copying resumes from
  cursor_id.
- A process that dies after publication sees state = published, verifies the
  swapped schema, and returns without swapping again.

Deterministic crash injection is available:

    D="$TMPDIR/sqlite-source-demo"
    mkdir -p "$D"
    python3 -m sqlite_source_migration seed --db "$D/app.db" --reset
    python3 -m sqlite_source_migration migrate +      --db "$D/app.db" --batch-rows 1 --crash-after-batches 12
    echo "crash exit code: $?"
    python3 -m sqlite_source_migration status --db "$D/app.db"
    python3 -m sqlite_source_migration migrate +      --db "$D/app.db" --batch-rows 4 +      --metrics-path "$D/migration.jsonl" +      --result-path "$D/result.json"

The --crash-after-batches option emits the durable batch event, flushes JSONL
metrics, closes the connection, and calls os._exit(7). The end-to-end
verifier additionally uses SIGKILL while paced batches are running.

## Metrics and validation

JSONL metrics include per-batch wait_ms and lock_hold_ms, plus the cutover
event. Lock hold is measured after BEGIN IMMEDIATE is acquired and until
COMMIT returns; busy-time waiting and inter-batch sleeps are not counted as
lock hold.

Focused regression tests are in tests/test_sqlite_source_migration.py:

    python3 -m pytest tests/test_sqlite_source_migration.py -q

The tests cover the 180 x 2 KiB shape, cursor resume, subprocess crash
injection, concurrent writer reconciliation, and an old read snapshot.

## Peewee integration

This module operates directly on the SQLite file and does not modify
peewee.py. Run the migration before deploying a Peewee model that selects or
writes source. Existing Peewee models with only id, payload, and updated_at
generate explicit old-column lists and remain compatible after the swap;
inserts omit source and use the safe non-blank default.

A reader that wants to pin the release generation should use one read
transaction for both the release pointer and data:

    connection.execute("BEGIN")
    generation = connection.execute(
        "SELECT release_generation FROM migration_state WHERE id = 1"
    ).fetchone()[0]
    if generation == 1:
        rows = connection.execute(
            "SELECT id, payload, updated_at FROM records ORDER BY id"
        ).fetchall()
    else:
        rows = connection.execute(
            "SELECT id, payload, updated_at, source FROM records ORDER BY id"
        ).fetchall()
    connection.execute("COMMIT")

Reading the pointer and rows in the same transaction prevents a reader from
mixing the pre-release pointer with post-release schema.
