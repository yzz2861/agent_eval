"""Flask application with the three preview-stream scenarios.

Routes:
- GET /go-redirect       ordinary redirect (302) to /landing
- GET /empty-stream      streaming response with an empty generator
- GET /first-chunk-fail streaming generator that fails while rendering chunk 1
- GET /landing           reads the cookie session and reports backend state
- GET /state             JSON snapshot of the server-side store
"""

from __future__ import annotations

import sys
from pathlib import Path

from flask import Flask
from flask import jsonify
from flask import redirect
from flask import Response
from flask import session

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from preview_backend import PreviewSessionInterface  # noqa: E402
from preview_backend import PreviewStore  # noqa: E402


class PreviewRenderError(RuntimeError):
    """Raised when rendering the first preview chunk fails."""


def create_app(store: PreviewStore | None = None) -> tuple[Flask, PreviewStore]:
    store = store or PreviewStore()
    app = Flask(__name__)
    app.secret_key = "preview-session-demo-secret"
    app.session_interface = PreviewSessionInterface(store)

    @app.get("/")
    def index():
        return (
            "Preview session lifecycle demo.\n"
            "Routes: /go-redirect /empty-stream /first-chunk-fail "
            "/landing /state\n"
        )

    @app.get("/go-redirect")
    def go_redirect():
        session["doc_id"] = "doc-redirect-001"
        session["scenario"] = "redirect"
        return redirect("/landing", code=302)

    @app.get("/empty-stream")
    def empty_stream():
        session["doc_id"] = "doc-empty-002"
        session["scenario"] = "empty"

        def generate():
            if False:  # pragma: no cover - marks this as a generator
                yield b""

        return Response(generate(), mimetype="text/plain; charset=utf-8")

    @app.get("/first-chunk-fail")
    def first_chunk_fail():
        session["doc_id"] = "doc-fail-003"
        session["scenario"] = "first-chunk-fail"

        def generate():
            raise PreviewRenderError("preview document first chunk render failed")
            yield b""  # pragma: no cover

        return Response(generate(), mimetype="text/plain; charset=utf-8")

    @app.get("/landing")
    def landing():
        sid = session.get("sid")
        record = store.records.get(sid) if sid else None
        return jsonify(
            {
                "landing": True,
                "sid": sid,
                "doc_id": session.get("doc_id"),
                "read_count": session.get("read_count"),
                "backend_state": record["state"] if record else None,
            }
        )

    @app.get("/state")
    def state():
        return jsonify(store.snapshot())

    return app, store


if __name__ == "__main__":
    demo_app, demo_store = create_app()
    demo_app.run(host="127.0.0.1", port=8765, debug=False)
