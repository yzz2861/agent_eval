# Buzz plan submission receipts (蜂鸣计划提交凭证)

A customer-service console edits "buzz plans" through the synchronous
[APScheduler](https://github.com/agronholm/apscheduler) API (`apscheduler.Scheduler`).
A synchronous `add_schedule` call crosses a blocking portal into the scheduler
event loop and ends at `DataStore.add_schedule`; when that write boundary stalls,
the client deadline can fire first and the console retries the same intent
without knowing whether the first write landed.

This subpackage adds a queryable **submission receipt** layer with an explicit
four-state machine and idempotent resend semantics.

## States

| `SubmissionStatus` | 中文 | Meaning |
| --- | --- | --- |
| `QUEUED` | 还在异步队列 | Receipt recorded; intent is in the worker queue or inside the clamped datastore write boundary; schedule not guaranteed visible |
| `ACCEPTED` | 存储已受理 | `DataStore.add_schedule` returned successfully; receipt carries `schedule_id` and the schedule is verifiable via the scheduler |
| `REJECTED` | 业务拒绝 | Business rule failed (update of a missing plan, invalid schedule spec, ...); nothing was written |
| `CONFLICT` | 重发冲突 | Same submission credential reused with a different intent, or a stored schedule id clashes with a different intent |

## API

```python
from apscheduler.buzz import (
    BuzzPlanSubmissionService, BuzzPlanRequest, ScheduleIntent,
    WriteBoundaryClamp, ClampedDataStore,
)
from apscheduler.datastores.memory import MemoryDataStore

request = BuzzPlanRequest(
    name="VIP 回访蜂鸣", target="group:vip",
    schedule=ScheduleIntent.cron("0 9 * * 1-5", timezone="Asia/Shanghai"),
    plan_id="buzz-vip-001",
)
with BuzzPlanSubmissionService(data_store=MemoryDataStore()) as service:
    receipt = service.submit_create(request, submission_id="sub-001")
    receipt = service.wait_for_receipt("sub-001", timeout=5)  # terminal receipt
    service.get_receipt("sub-001")     # query the credential
    service.get_plan("buzz-vip-001")   # query the schedule
    service.reconcile("sub-001")        # receipt vs schedule cross-check
```

Retrying `submit_create` / `submit_update` with the same `submission_id` and
the same request fingerprint returns the existing receipt and never issues a
second datastore write. A different intent under the same id yields `CONFLICT`.

## Timeout-first verification seam

`WriteBoundaryClamp` blocks the `add_schedule` boundary (counting writes and
exposing an `entered` event) and `ClampedDataStore` delegates every other
`DataStore` method. The deterministic recovery sequence is encoded in
`tests/test_buzz_submissions.py::test_timeout_first_then_query_and_retry_has_single_plan`
and demonstrated by `examples/buzz_console_receipts.py`:

1. Submit; wait until `clamp.entered` (worker is inside the write boundary).
2. Wait on the receipt with a short client timeout -> still `QUEUED`.
3. Query receipt (`QUEUED`) and schedule (absent while clamped); reconcile.
4. Resend the same intent/credential while the first write is in flight ->
   coalesced, `clamp.write_count == 1`.
5. Release the clamp -> receipt `ACCEPTED`.
6. Retry again and reconcile -> exactly one schedule, `duplicate_count == 0`.

Run the checks with:

```bash
PYTHONPATH=src pytest tests/test_buzz_submissions.py \
    --noconftest --confcutdir=tests -q
PYTHONPATH=src python examples/buzz_console_receipts.py
```
