# Implementation Plan

## Stage 1: Durable batch receipt
**Goal**: Add a batch record that is written with the same transaction as the batch's job metadata and dependency links.
**Success Criteria**: A committed batch lists its job ids and can be read without scanning unrelated queue jobs.
**Tests**: Batch status transitions and receipt contents.
**Status**: In Progress

## Stage 2: Atomic dependency batch commit
**Goal**: Stop committing ordinary jobs and dependency metadata in separate transactions.
**Success Criteria**: Interrupted submission leaves either no batch or a fully received, recoverable batch.
**Tests**: enqueue_many with ordinary and dependent jobs; status/order checks.
**Status**: Not Started

## Stage 3: Idempotent recovery and retry
**Goal**: Resolve deferred members of a committed batch and make retrying the same batch id a no-op for existing jobs.
**Success Criteria**: Recovery reads only the batch receipt and its member metadata; retry does not append duplicates or reorder the queue.
**Tests**: Recovery after a committed/unresolved boundary; repeated enqueue_many with the same batch id.
**Status**: Not Started

## Stage 4: Verification
**Goal**: Syntax checks, focused behavior checks where the environment permits, and documentation.
**Success Criteria**: No regressions in existing enqueue_many semantics.
**Tests**: Existing dependency and queue tests.
**Status**: Not Started
