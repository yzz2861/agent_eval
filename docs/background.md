
Starlette includes a `BackgroundTask` class for in-process background tasks.

A background task should be attached to a response, and will run only once
the response has been sent.

### Background Task

Used to add a single background task to a response.

Signature: `BackgroundTask(func, *args, **kwargs)`

```python
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route
from starlette.background import BackgroundTask


...

async def signup(request):
    data = await request.json()
    username = data['username']
    email = data['email']
    task = BackgroundTask(send_welcome_email, to_address=email)
    message = {'status': 'Signup successful'}
    return JSONResponse(message, background=task)

async def send_welcome_email(to_address):
    ...


routes = [
    Route('/user/signup', endpoint=signup, methods=['POST'])
]

app = Starlette(routes=routes)
```

### BackgroundTasks

Used to add multiple background tasks to a response.

Signature: `BackgroundTasks(tasks=[])`

```python
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.background import BackgroundTasks
from starlette.routing import Route

async def signup(request):
    data = await request.json()
    username = data['username']
    email = data['email']
    tasks = BackgroundTasks()
    tasks.add_task(send_welcome_email, to_address=email)
    tasks.add_task(send_admin_notification, username=username)
    message = {'status': 'Signup successful'}
    return JSONResponse(message, background=tasks)

async def send_welcome_email(to_address):
    ...

async def send_admin_notification(username):
    ...

routes = [
    Route('/user/signup', endpoint=signup, methods=['POST'])
]

app = Starlette(routes=routes)
```

!!! important
    The tasks are executed in order. In case one of the tasks raises
    an exception, the following tasks will not get the opportunity to be executed.

### Trigger conditions

`BackgroundTask` and `BackgroundTasks.add_task()` accept a `trigger` argument so the caller can decide which response outcome should run the task. The default keeps the historical behavior: a task runs after the body was sent completely or after a detected client disconnect, but not after an unexpected send failure. Pass an explicit trigger when the task changes durable state such as an audit record, a quota reservation, or a download lease.

The accepted string values are `"always"`, `"complete"`, `"disconnect"` and `"error"`. You can also pass a `BackgroundTaskTrigger` member, a collection of triggers, or a predicate receiving the outcome.

```python
from starlette.background import BackgroundTask, BackgroundTaskTrigger

task = BackgroundTask(mark_delivered, trigger="complete")
task = BackgroundTask(reclaim_quota, trigger={"disconnect", "error"})
task = BackgroundTask(
    record_outcome,
    trigger=lambda outcome: outcome is BackgroundTaskTrigger.COMPLETE,
)
```

#### Complete body output

The `complete` trigger runs only after the final `http.response.body` message with `more_body=False` has been accepted by the ASGI server. At that point the download is delivered from the application's point of view, so commit the delivery audit row, finalize the consumed quota, and release the download lease as consumed. Do not reclaim or refund the reservation in this branch.

```python
tasks.add_task(mark_delivered, download_id, trigger="complete")
```

#### Client disconnect

The `disconnect` trigger runs when the response detects `http.disconnect`, or when an ASGI 2.4 send raises `OSError` because the peer is gone. The body was not fully delivered, so do not write a delivered audit row. Roll back the delivery, reclaim or refund the reserved quota, release the lease as aborted, and optionally record an interrupted download for diagnostics.

```python
tasks.add_task(reclaim_download, download_id, trigger="disconnect")
```

#### Send exception

The `error` trigger runs when a send fails with an unexpected exception rather than a detected disconnect. Treat it like a failed delivery: no delivered audit row, reclaim the reservation, release the lease, and record the exception so the failure can be investigated. The original exception is still re-raised after the task completes.

```python
tasks.add_task(reclaim_download, download_id, trigger="error")
```

#### Download audit example

Attach two mutually exclusive tasks when a download reserves a quota. The complete task commits the delivery, while the failure task rolls the reservation back for both a disconnect and an unexpected send error.

```python
from starlette.background import BackgroundTasks
from starlette.responses import FileResponse


async def download(request):
    tasks = BackgroundTasks()
    tasks.add_task(commit_delivery, request.path_params["download_id"], trigger="complete")
    tasks.add_task(
        rollback_delivery,
        request.path_params["download_id"],
        trigger={"disconnect", "error"},
    )
    return FileResponse(path, background=tasks)
```
