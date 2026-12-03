# Conditional Takeover and Fallback

During a path migration, a workbench can hand an old URL prefix to a new
sub-application while the legacy handler remains in place for resources the
new application does not own yet. The new application should take over a
request only when it can resolve the corresponding business object. Starlette
supports this with an opt-in pre-takeover probe and a conditional two-layer
dispatch: the probe returns a verdict, and the request is sent to the new
application, returned to the legacy application, or rejected as a method
mismatch.

The feature is entirely opt-in. Plain Route and Mount behavior is unchanged
unless you explicitly use ConditionalMount (or the underlying
ConditionalFallback ASGI application) with a decide probe.

## The takeover verdict

The probe is a callable that receives the incoming Request. It may be a
regular function or an async function. Its return value is normalized into a
TakeoverDecision and expresses one of three outcomes:

* TakeoverDecision.take_over() (or TakeoverAction.TAKE_OVER, or the boolean
  True) means the business object was found and the new sub-application should
  handle the request.
* TakeoverDecision.fall_back() (or TakeoverAction.FALL_BACK, the boolean
  False, or None) means no resource exists in the new layer; the request is
  explicitly returned to the legacy fallback application.
* TakeoverDecision.method_not_allowed(allow=["GET"]) (or
  TakeoverAction.METHOD_NOT_ALLOWED) means the resource exists but the
  requested method is not supported. Starlette answers with 405 Method Not
  Allowed and an Allow header built from the supplied methods.

A failure inside the probe is not a fallback condition. If the object store
raises, the exception propagates through the surrounding application so the
normal exception handling turns it into a 500 response (or your custom error
handler runs). The legacy handler is only reached for an explicit fall-back
verdict, never because the probe broke.

## Request body ownership

The pre-takeover determination is a routing-time decision based on scope
data: the path parameters, HTTP method, query string and headers. The probe
should not read the request body. The body is consumed only by the route that
finally takes over, which keeps a single consumer for the ASGI receive
channel.

The conditional layer still guarantees stream integrity on fallback. It
passes the original receive channel to the winning application and, as a
safety net, buffers any http.request messages a probe might have pulled and
replays them to the winner. A legacy handler that receives a fall-back verdict
can therefore call await request.body() (or iterate request.stream()) and
read the complete original stream, even when the probe peeked at the body.

## Mounting the two layers

ConditionalMount is a Mount subclass. Its app is the new sub-application,
its fallback is the legacy ASGI application (or a Router built from
fallback_routes), and decide is the probe. The mount prefix is handled exactly
like a normal Mount, including root_path rewriting and reverse URL lookups.

The following example wires a small object store in front of a new items
service and keeps an old items handler as the fallback. Requests for known
objects are served by the new app; unknown objects and their complete request
bodies are handed to the old handler.

```python
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, PlainTextResponse
from starlette.routing import ConditionalMount, Route
from starlette.takeover import TakeoverDecision


OBJECTS = {"obj-1": {"name": "Alpha", "methods": {"GET", "POST"}}}


async def new_item(request: Request) -> JSONResponse:
    item_id = request.path_params["item_id"]
    if request.method == "POST":
        body = await request.body()
        return JSONResponse({"layer": "new", "id": item_id, "body": body.decode()})
    return JSONResponse(
        {"layer": "new", "id": item_id, "name": OBJECTS[item_id]["name"]}
    )


async def old_item(request: Request) -> PlainTextResponse:
    item_id = request.path_params["item_id"]
    body = await request.body()
    return PlainTextResponse(f"old-handler:{item_id}:{body.decode()}")


new_app = Starlette(routes=[Route("/{item_id}", new_item, methods=["GET", "POST"])])
old_app = Starlette(routes=[Route("/{item_id}", old_item, methods=["GET", "POST"])])


def item_id(request: Request) -> str:
    path = request.scope["path"]
    root_path = request.scope.get("root_path", "")
    if root_path and path.startswith(root_path):
        path = path[len(root_path):]
    return path.strip("/").split("/")[-1]


async def decide(request: Request) -> TakeoverDecision:
    obj = OBJECTS.get(item_id(request))
    if obj is None:
        return TakeoverDecision.fall_back()
    if request.method not in obj["methods"]:
        return TakeoverDecision.method_not_allowed(sorted(obj["methods"]))
    return TakeoverDecision.take_over()


app = Starlette(
    routes=[
        ConditionalMount(
            "/items",
            app=new_app,
            fallback=old_app,
            decide=decide,
            name="items",
        )
    ]
)
```

With this application, GET /items/obj-1 is answered by the new app,
GET /items/unknown is answered by the old app, DELETE /items/obj-1 returns
405 with Allow: GET, POST, and a POST /items/unknown body is read in full by
the old handler. The selected action is also published on the scope as
takeover_action (take_over, fall_back or method_not_allowed) for logging or
middleware.

## Standalone two-app composition

When the conditional switch itself is the whole application, use
ConditionalFallback directly. It is the ASGI core behind ConditionalMount and
accepts the same app, fallback and decide arguments. Non-HTTP scopes such as
WebSocket and lifespan are always passed to the primary application, because
the takeover contract applies to HTTP requests.

```python
from starlette.takeover import ConditionalFallback

app = ConditionalFallback(new_app, old_app, decide=decide)
```

Inside a Starlette application, a METHOD_NOT_ALLOWED verdict raises
HTTPException(405, headers={"Allow": ...}), so your custom exception handlers
can customize the error response. When ConditionalFallback is used as a bare
ASGI application, it sends a plain 405 response directly.

## Method mismatches inside the new application

The explicit verdict is not the only way to obtain a 405. If the probe approves
a request and the new application route table matches the path but not the
method, Starlette normal routing returns 405 with the supported methods in
Allow, including HEAD for GET routes. The probe-level METHOD_NOT_ALLOWED
verdict is useful when the business object allowed methods are known from the
object store rather than from the route table.

## API reference

ConditionalMount is a Mount subclass with the same path, name, middleware and
max_body_size parameters as Mount, plus the conditional arguments. The primary
application is supplied with app (or routes), the legacy application with
fallback (or fallback_routes), and the probe with decide; check and probe are
accepted as alternative keyword names for the probe. The
Router.conditional_mount(path, app, fallback, decide, ...) method appends a
configured ConditionalMount to a router.

ConditionalFallback(app, fallback, *, decide) is the per-request ASGI switch.
It runs the probe with a Request, normalizes its return value, and dispatches
to app for TAKE_OVER, to fallback for FALL_BACK, or sends the 405 response for
METHOD_NOT_ALLOWED.

TakeoverAction is a string enum with TAKE_OVER, FALL_BACK and
METHOD_NOT_ALLOWED members (and TAKEOVER / FALLBACK aliases). TakeoverDecision
carries the action together with optional allow_methods, headers and detail,
and provides the take_over(), fall_back() and method_not_allowed()
constructors. The module-level coerce_takeover_decision() normalizes enum
members, booleans, None and mappings into a TakeoverDecision.
