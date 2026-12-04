"""Dual-deployment URL generation demo.

A settlement service whose callback reports both the user-facing
download URL and the service-internal verification URL in one JSON
payload, without concatenating URL strings by hand.

Run it directly, optionally behind a proxy prefix:

.. code-block:: text

    $ PUBLIC_URL_ROOT=https://files.example.com/gateway \
        INTERNAL_URL_ROOT=http://127.0.0.1:5000 \
        PROXY_PREFIX=/gateway \
        python app.py
    $ curl -X POST -d token=abc http://127.0.0.1:5000/settlement/callback
    {
      "download_url": "https://files.example.com/gateway/api/files/download/abc",
      "verify_url": "http://127.0.0.1:5000/api/files/verify/abc"
    }
"""

from __future__ import annotations

import os

from flask import Blueprint
from flask import Flask
from flask import jsonify
from flask import request
from werkzeug.middleware.dispatcher import DispatcherMiddleware
from werkzeug.wrappers import Response


def create_app() -> Flask:
    app = Flask(__name__)

    # The address users load in their browser. The proxy in front of
    # the site forwards the "/gateway" prefix untouched, so it is part
    # of the public root.
    app.config["PUBLIC_URL_ROOT"] = os.environ.get(
        "PUBLIC_URL_ROOT", "https://files.example.com/gateway"
    )
    # The address this service is reachable at from the internal
    # network, used by the ops process that verifies settlements.
    app.config["INTERNAL_URL_ROOT"] = os.environ.get(
        "INTERNAL_URL_ROOT", "http://127.0.0.1:5000"
    )

    api = Blueprint("api", __name__, url_prefix="/api")
    files = Blueprint("files", __name__, url_prefix="/files")

    @files.get("/download/<token>")
    def download(token: str) -> str:
        return f"data for {token}\n"

    @files.get("/verify/<token>")
    def verify(token: str) -> Response:
        return jsonify(ok=True, token=token)

    # Nested registration mounts "files" at "/api/files".
    api.register_blueprint(files)
    app.register_blueprint(api)

    @app.post("/settlement/callback")
    def settlement_callback() -> Response:
        token = request.form["token"]

        return jsonify(
            download_url=app.public_url_for("api.files.download", token=token),
            verify_url=app.internal_url_for("api.files.verify", token=token),
        )

    return app


def create_site(app: Flask, proxy_prefix: str = ""):
    """Serve the app directly and, if a prefix is given, also under the
    prefix the proxy forwards, so both configured URL roots hit their
    routes.
    """
    if not proxy_prefix:
        return app

    return DispatcherMiddleware(app, {proxy_prefix: app})


app = create_app()
site = create_site(app, os.environ.get("PROXY_PREFIX", ""))

if __name__ == "__main__":
    from werkzeug.serving import run_simple

    run_simple("127.0.0.1", 5000, site)
