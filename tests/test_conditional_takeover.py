from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any

import anyio
import pytest

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, PlainTextResponse, Response
from starlette.routing import ConditionalMount, Mount, Route, Router
from starlette.takeover import (
    ConditionalFallback,
    TakeoverAction,
    TakeoverDecision,
    coerce_takeover_decision,
)
from starlette.testclient import TestClient

OBJECTS: dict[str, dict[str, Any]] = {
    "obj-1": {"name": "Alpha", "methods": {"GET", "POST"}},
    "obj-2": {"name": "Beta", "methods": {"GET"}},
}


def item_id_from_request(request: Request) -> str:
    path = request.scope["path"]
    root_path = request.scope.get("root_path", "")
    if root_path and path.startswith(root_path):
        path = path[len(root_path) :]
    return path.strip("/").split("/")[-1]


class Ledger:
    def __init__(self) -> None:
        self.calls: list[str] = []

    def record(self, name: str) -> None:
        self.calls.append(name)


def build_new_app(ledger: Ledger) -> Starlette:
    async def new_item(request: Request) -> Response:
        item_id = request.path_params["item_id"]
        if request.method == "POST":
            body = await request.body()
            ledger.record(f"new-post:{item_id}")
            return JSONResponse(
                {
                    "layer": "new",
                    "id": item_id,
                    "body": body.decode(),
                    "bytes": len(body),
                }
            )
        ledger.record(f"new-get:{item_id}")
        return JSONResponse(
            {
                "layer": "new",
                "id": item_id,
                "name": OBJECTS[item_id]["name"],
                "decision": request.scope.get("takeover_action"),
            }
        )

    return Starlette(
        routes=[
            Route("/{item_id}", new_item, methods=["GET", "POST"]),
        ]
    )


def build_old_app(ledger: Ledger) -> Starlette:
    async def old_get(request: Request) -> Response:
        item_id = request.path_params["item_id"]
        ledger.record(f"old-get:{item_id}")
        return PlainTextResponse(f"old-get:{item_id}:{request.scope.get('takeover_action')}")

    async def old_post(request: Request) -> Response:
        item_id = request.path_params["item_id"]
        body = await request.body()
        ledger.record(f"old-post:{item_id}")
        return PlainTextResponse(f"old-post:{item_id}:{body.decode()}")

    return Starlette(
        routes=[
            Route("/{item_id}", old_get, methods=["GET"]),
            Route("/{item_id}", old_post, methods=["POST"]),
        ]
    )


Probe = Callable[[Request], Awaitable[TakeoverDecision | bool | None]]


def make_probe(
    ledger: Ledger,
    *,
    peek_body: bool = False,
    fail: bool = False,
    return_bool: bool | None = None,
) -> Probe:
    async def decide(request: Request) -> TakeoverDecision | bool | None:
        ledger.record(f"probe:{request.method}:{item_id_from_request(request)}")
        if peek_body:
            await request.body()
        if fail:
            raise RuntimeError("object store is unavailable")
        if return_bool is not None:
            return return_bool
        item_id = item_id_from_request(request)
        obj = OBJECTS.get(item_id)
        if obj is None:
            return TakeoverDecision.fall_back()
        if request.method not in obj["methods"]:
            return TakeoverDecision.method_not_allowed(sorted(obj["methods"]))
        return TakeoverDecision.take_over()

    return decide


def build_workbench(ledger: Ledger, probe: Probe | None = None) -> Starlette:
    return Starlette(
        routes=[
            ConditionalMount(
                "/items",
                app=build_new_app(ledger),
                fallback=build_old_app(ledger),
                decide=probe or make_probe(ledger),
                name="new-items",
            )
        ]
    )


def test_existing_object_is_taken_over_by_new_app() -> None:
    ledger = Ledger()
    client = TestClient(build_workbench(ledger))

    response = client.get("/items/obj-1")

    assert response.status_code == 200
    assert response.json() == {
        "layer": "new",
        "id": "obj-1",
        "name": "Alpha",
        "decision": "take_over",
    }
    assert ledger.calls == ["probe:GET:obj-1", "new-get:obj-1"]


def test_missing_object_falls_back_to_old_handler() -> None:
    ledger = Ledger()
    client = TestClient(build_workbench(ledger))

    response = client.get("/items/missing")

    assert response.status_code == 200
    assert response.text == "old-get:missing:fall_back"
    assert ledger.calls == ["probe:GET:missing", "old-get:missing"]


def test_fallback_post_delivers_complete_body_to_old_handler() -> None:
    ledger = Ledger()
    client = TestClient(build_workbench(ledger))
    payload = '{"order": "A" * 64, "note": "migration stream"}'

    response = client.post("/items/missing", content=payload, headers={"content-type": "application/json"})

    assert response.status_code == 200
    assert response.text == f"old-post:missing:{payload}"
    assert ledger.calls == ["probe:POST:missing", "old-post:missing"]


def test_takeover_post_body_is_read_only_by_new_route() -> None:
    ledger = Ledger()
    client = TestClient(build_workbench(ledger))
    payload = b'{"value": 42}'

    response = client.post("/items/obj-1", content=payload, headers={"content-type": "application/json"})

    assert response.status_code == 200
    assert response.json() == {
        "layer": "new",
        "id": "obj-1",
        "body": payload.decode(),
        "bytes": len(payload),
    }
    assert ledger.calls == ["probe:POST:obj-1", "new-post:obj-1"]


def test_probe_method_mismatch_returns_405_with_allow() -> None:
    ledger = Ledger()
    client = TestClient(build_workbench(ledger))

    response = client.delete("/items/obj-2")

    assert response.status_code == 405
    assert response.headers["allow"] == "GET"
    assert ledger.calls == ["probe:DELETE:obj-2"]


def test_new_app_routing_still_reports_method_mismatch_after_takeover() -> None:
    ledger = Ledger()
    client = TestClient(build_workbench(ledger, make_probe(ledger, return_bool=True)))

    response = client.put("/items/obj-1")

    assert response.status_code == 405
    allow = response.headers["allow"]
    assert "GET" in allow and "POST" in allow and "HEAD" in allow
    assert ledger.calls == ["probe:PUT:obj-1"]


def test_probe_failure_propagates_as_500_without_fallback() -> None:
    ledger = Ledger()
    client = TestClient(
        build_workbench(ledger, make_probe(ledger, fail=True)),
        raise_server_exceptions=False,
    )

    response = client.get("/items/obj-1")

    assert response.status_code == 500
    assert ledger.calls == ["probe:GET:obj-1"]


def test_probe_can_return_bool_and_none() -> None:
    ledger = Ledger()
    take_client = TestClient(build_workbench(ledger, make_probe(ledger, return_bool=True)))
    assert take_client.get("/items/obj-1").json()["layer"] == "new"

    ledger2 = Ledger()
    fall_client = TestClient(build_workbench(ledger2, make_probe(ledger2, return_bool=False)))
    response = fall_client.get("/items/whatever")
    assert response.text == "old-get:whatever:fall_back"

    assert coerce_takeover_decision(None).action is TakeoverAction.FALL_BACK
    assert coerce_takeover_decision(True).action is TakeoverAction.TAKE_OVER
    assert coerce_takeover_decision(False).action is TakeoverAction.FALL_BACK
    assert coerce_takeover_decision(TakeoverAction.TAKEOVER).action is TakeoverAction.TAKE_OVER


def test_peeking_probe_body_is_replayed_to_fallback() -> None:
    ledger = Ledger()
    client = TestClient(build_workbench(ledger, make_probe(ledger, peek_body=True)))
    payload = "peeked-and-replayed-body"

    response = client.post("/items/missing", content=payload)

    assert response.status_code == 200
    assert response.text == f"old-post:missing:{payload}"
    assert ledger.calls == ["probe:POST:missing", "old-post:missing"]


def _http_scope(path: str = "/items/missing") -> dict[str, Any]:
    return {
        "type": "http",
        "http_version": "1.1",
        "method": "POST",
        "path": path,
        "raw_path": path.encode(),
        "root_path": "",
        "scheme": "http",
        "query_string": b"",
        "headers": [(b"content-type", b"text/plain")],
        "client": ("testclient", 123),
        "server": ("testserver", 80),
    }


async def _legacy_echo_app(scope: dict[str, Any], receive: Any, send: Any) -> None:
    request = Request(scope, receive)
    body = await request.body()
    response = PlainTextResponse(body.decode())
    await response(scope, receive, send)


async def _collect_asgi_response(
    app: Any, scope: dict[str, Any], chunks: list[tuple[bytes, bool]]
) -> tuple[int, bytes, int]:
    sent: list[dict[str, Any]] = []
    receive_calls = 0

    async def receive() -> dict[str, Any]:
        nonlocal receive_calls
        receive_calls += 1
        if chunks:
            body, more_body = chunks.pop(0)
            return {"type": "http.request", "body": body, "more_body": more_body}
        return {"type": "http.disconnect"}

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)

    await app(scope, receive, send)
    body = b"".join(bytes(message.get("body", b"")) for message in sent if message["type"] == "http.response.body")
    start = next(message for message in sent if message["type"] == "http.response.start")
    return int(start["status"]), body, receive_calls


def test_multichunk_stream_passes_through_to_fallback_without_loss() -> None:
    async def decide(request: Request) -> TakeoverDecision:
        return TakeoverDecision.fall_back()

    app = ConditionalFallback(
        app=Starlette(routes=[Route("/items/{item_id}", lambda request: JSONResponse({}))]),
        fallback=_legacy_echo_app,
        decide=decide,
    )
    chunks = [(b"abc", True), (b"def", True), (b"ghi", False)]

    status, body, receive_calls = anyio.run(_collect_asgi_response, app, _http_scope(), chunks)

    assert status == 200
    assert body == b"abcdefghi"
    assert receive_calls == 3


def test_multichunk_stream_replayed_after_peeking_probe() -> None:
    async def decide(request: Request) -> TakeoverDecision:
        await request.body()
        return TakeoverDecision.fall_back()

    app = ConditionalFallback(
        app=Starlette(routes=[Route("/items/{item_id}", lambda request: JSONResponse({}))]),
        fallback=_legacy_echo_app,
        decide=decide,
    )
    chunks = [(b"abc", True), (b"def", True), (b"ghi", False)]

    status, body, receive_calls = anyio.run(_collect_asgi_response, app, _http_scope(), chunks)

    assert status == 200
    assert body == b"abcdefghi"
    # The probe pulled the three chunks once; the winner replays the buffer
    # instead of reading the channel a second time.
    assert receive_calls == 3


def test_router_conditional_mount_and_standalone_405() -> None:
    ledger = Ledger()
    router = Router()
    route = router.conditional_mount(
        "/items",
        app=build_new_app(ledger),
        fallback=build_old_app(ledger),
        decide=make_probe(ledger),
        name="items",
    )
    assert isinstance(route, ConditionalMount)
    client = TestClient(router)

    response = client.get("/items/obj-1")
    assert response.status_code == 200
    assert response.json()["layer"] == "new"

    mismatch = client.delete("/items/obj-2")
    assert mismatch.status_code == 405
    assert mismatch.headers["allow"] == "GET"


def test_conditional_mount_requires_fallback_and_probe() -> None:
    with pytest.raises(TypeError, match="fallback"):
        ConditionalMount("/items", app=Starlette(), decide=lambda request: TakeoverDecision.take_over())
    with pytest.raises(TypeError, match="decide"):
        ConditionalMount("/items", app=Starlette(), fallback=Starlette())


def test_non_http_scope_is_owned_by_primary_app() -> None:
    async def websocket_app(scope: dict[str, Any], receive: Any, send: Any) -> None:
        assert scope["type"] == "websocket"
        await send({"type": "websocket.accept"})
        await send({"type": "websocket.send", "text": "ws-new"})
        await send({"type": "websocket.close", "code": 1000})

    async def decide(request: Request) -> TakeoverDecision:
        raise AssertionError("probe must not run for websocket scopes")

    app = ConditionalFallback(app=websocket_app, fallback=Starlette(), decide=decide)
    client = TestClient(app)

    with client.websocket_connect("/ws") as websocket:
        assert websocket.receive_text() == "ws-new"


def test_public_aliases_fallback_module_and_factory() -> None:
    import starlette.fallback as fallback_module
    import starlette.takeover as takeover_module
    from starlette.routing import conditional_mount as conditional_mount_factory

    assert takeover_module.TakeoverVerdict is TakeoverDecision
    assert takeover_module.FallbackApp is ConditionalFallback
    assert takeover_module.TakeoverApp is ConditionalFallback
    assert fallback_module.ConditionalMount is ConditionalMount
    assert fallback_module.FallbackMount is ConditionalMount
    assert fallback_module.TakeoverMount is ConditionalMount
    assert fallback_module.PreTakeoverMount is ConditionalMount

    ledger = Ledger()
    route = conditional_mount_factory(
        "/items",
        app=build_new_app(ledger),
        fallback=build_old_app(ledger),
        decide=make_probe(ledger),
    )
    assert isinstance(route, ConditionalMount)
    client = TestClient(Starlette(routes=[route]))
    assert client.get("/items/obj-1").json()["layer"] == "new"


def test_plain_mount_supports_opt_in_conditional_arguments() -> None:
    ledger = Ledger()
    mount = Mount(
        "/items",
        app=build_new_app(ledger),
        fallback=build_old_app(ledger),
        decide=make_probe(ledger),
    )
    assert mount._takeover_conditional is not None
    client = TestClient(Starlette(routes=[mount]))

    assert client.get("/items/obj-1").json()["layer"] == "new"
    missing = client.post("/items/missing", content="mount-fallback-body")
    assert missing.status_code == 200
    assert missing.text == "old-post:missing:mount-fallback-body"
    mismatch = client.delete("/items/obj-2")
    assert mismatch.status_code == 405
    assert mismatch.headers["allow"] == "GET"


def test_mount_probe_without_fallback_raises() -> None:
    with pytest.raises(TypeError, match="fallback"):
        Mount(
            "/items",
            app=Starlette(),
            decide=lambda request: TakeoverDecision.take_over(),
        )
