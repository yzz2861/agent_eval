"""Tests for response version contracts carried by blueprint registrations.

The scenario models an intranet material API whose response structure is
migrating. The same blueprint instance is mounted twice (two mount names
and URL prefixes) with independent contracts, and nested blueprints with
their own error handlers exercise the blueprint chain resolution. The
merged URL map must never route one mount's version receipt to the other.
"""

from __future__ import annotations

import json

import flask
import pytest
from flask import Blueprint
from flask import Flask
from flask import Response
from flask.contracts import CANONICAL_RECEIPT_HEADER
from flask.contracts import ContractReview
from flask.contracts import DEFAULT_RECEIPT_HEADER
from flask.contracts import KIND_ERROR
from flask.contracts import KIND_RESPONSE
from flask.contracts import KIND_RESULT
from flask.contracts import RESPONSE_KINDS
from flask.contracts import ResponseVersionContract
from flask.contracts import ResponseVersionDeclaration


def marker_transform(marker: str):
    """Build a transform that replaces the body with a version marker."""

    def transform(response: Response) -> Response:
        response.set_data(json.dumps({"marker": marker}))
        return response

    return transform


def reshape_result(response: Response) -> Response:
    """Migrate the legacy {"data": {...}} envelope to {"items": [...]}."""
    payload = json.loads(response.get_data(as_text=True))
    response.set_data(json.dumps({"items": [payload["data"]]}))
    return response


def build_dual_mount_app():
    """One shared materials blueprint mounted at /api/v1 and /api/v2."""
    app = Flask(__name__)
    bp = Blueprint("materials", __name__)

    @bp.get("/materials")
    def materials():
        return {"id": 7, "name": "router"}

    @bp.get("/explicit")
    def explicit():
        return Response("explicit-payload", headers={"X-Custom": "yes"})

    @bp.get("/tuple-response")
    def tuple_response():
        return Response("tuple-body"), 201, {"X-Tuple": "1"}

    @bp.get("/forbidden")
    def forbidden():
        flask.abort(403)

    @bp.errorhandler(403)
    def handle_forbidden(exc):
        return {"error": "forbidden"}, 403

    @bp.get("/missing")
    def missing():
        flask.abort(404)

    # Mount v1 upgraded only ordinary results in its most recent declaration;
    # the earlier all-kinds declaration is history and must not win.
    contract_v1 = ResponseVersionContract(name="materials-v1")
    contract_v1.declare("v0", marker_transform("v0"), kinds=RESPONSE_KINDS)
    contract_v1.declare("v1", marker_transform("v1"), kinds=[KIND_RESULT])

    # Mount v2 upgraded every response category in its latest declaration.
    contract_v2 = ResponseVersionContract(name="materials-v2")
    contract_v2.declare("v1", marker_transform("v1-old"), kinds=[KIND_RESULT])
    contract_v2.declare(
        "v2",
        marker_transform("v2"),
        kinds=[KIND_RESULT, KIND_RESPONSE, KIND_ERROR],
    )

    app.register_blueprint(
        bp,
        name="materials_v1",
        url_prefix="/api/v1",
        response_contract=contract_v1,
    )
    app.register_blueprint(
        bp,
        name="materials_v2",
        url_prefix="/api/v2",
        response_contract=contract_v2,
    )
    return app, bp, contract_v1, contract_v2


# ---------------------------------------------------------------------------
# Contract model
# ---------------------------------------------------------------------------


def test_latest_declaration_is_effective_and_history_is_reviewable():
    contract = ResponseVersionContract()
    contract.declare("v0", marker_transform("v0"), kinds="all")
    contract.declare("v1", marker_transform("v1"), kinds=[KIND_RESULT])

    assert len(contract.declarations) == 2
    assert contract.latest.version == "v1"
    assert contract.current is contract.latest
    assert contract.effective is contract.latest

    review = contract.review(mount="mount")
    assert isinstance(review, ContractReview)
    assert review.mount == "mount"
    assert review.version == "v1"
    assert review.effective is contract.latest
    assert review.decision(KIND_RESULT) is True
    assert review.decision(KIND_RESPONSE) is False
    assert review.decision(KIND_ERROR) is False
    assert review.kind_decisions() == {
        KIND_RESULT: True,
        KIND_RESPONSE: False,
        KIND_ERROR: False,
    }
    assert [item["version"] for item in review.as_dict()["declarations"]] == [
        "v0",
        "v1",
    ]


def test_declaration_only_transforms_selected_kinds_and_stamps_receipt():
    declaration = ResponseVersionDeclaration(
        "v9",
        marker_transform("v9"),
        kinds=[KIND_RESULT, KIND_ERROR],
    )

    response = Response("payload")
    result = declaration.apply(response, KIND_RESULT)
    assert result is response
    assert json.loads(response.get_data(as_text=True)) == {"marker": "v9"}
    assert response.headers[DEFAULT_RECEIPT_HEADER] == "v9"
    assert response.headers[CANONICAL_RECEIPT_HEADER] == "v9"
    assert response.version_receipt == "v9"

    untouched = Response("raw")
    assert declaration.apply(untouched, KIND_RESPONSE) is untouched
    assert untouched.data == b"raw"
    assert DEFAULT_RECEIPT_HEADER not in untouched.headers
    assert CANONICAL_RECEIPT_HEADER not in untouched.headers


def test_contract_coercion_and_validation():
    declaration = ResponseVersionDeclaration("v", kinds=[KIND_RESULT])
    assert flask.contracts.coerce_contract(declaration).latest is declaration

    from_mapping = flask.contracts.coerce_contract(
        {"version": "m", "kinds": [KIND_ERROR]}
    )
    assert from_mapping.latest.version == "m"
    assert from_mapping.latest.kinds == frozenset([KIND_ERROR])

    shorthand = ResponseVersionContract("v-short", marker_transform("s"))
    assert shorthand.latest.version == "v-short"
    assert callable(shorthand.latest.transform)

    with pytest.raises(TypeError):
        flask.contracts.coerce_contract(123)
    with pytest.raises(ValueError):
        ResponseVersionDeclaration("x", kinds=["unknown"])
    with pytest.raises(LookupError):
        _ = ResponseVersionContract().latest


# ---------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------


def test_register_blueprint_stores_contract_by_resolved_mount_name(app):
    bp = Blueprint("bp", __name__)
    contract = ResponseVersionContract("v1")
    app.register_blueprint(
        bp, name="mount", url_prefix="/m", response_contract=contract
    )

    assert app.response_contracts["mount"] is contract
    assert app.get_response_contract("mount") is contract
    review = app.review_response_contract(name="mount")
    assert isinstance(review, ContractReview)
    assert review.mount == "mount"
    assert review.version == "v1"
    assert app.review_response_contract("mount.view") is not None


@pytest.mark.parametrize(
    "option",
    [
        "response_version_contract",
        "response_contract",
        "version_contract",
        "contract",
    ],
)
def test_contract_option_name_aliases(app, option):
    bp = Blueprint("bp", __name__)
    contract = ResponseVersionContract("v-alias")
    app.register_blueprint(bp, name="m", url_prefix="/m", **{option: contract})
    assert app.response_contracts["m"] is contract


def test_blueprint_constructor_contract_is_default_and_registration_wins(app):
    default = ResponseVersionContract("default")
    bp = Blueprint("bp", __name__, response_contract=default)
    app.register_blueprint(bp, name="with-default", url_prefix="/a")
    assert app.response_contracts["with-default"] is default

    override = ResponseVersionContract("override")
    bp2 = Blueprint("bp2", __name__, response_version_contract=default)
    app.register_blueprint(
        bp2,
        name="with-override",
        url_prefix="/b",
        response_contract=override,
    )
    assert app.response_contracts["with-override"] is override

    bp3 = Blueprint("bp3", __name__, response_version_contract=default)
    app.register_blueprint(bp3, name="ctor-alias", url_prefix="/c")
    assert app.response_contracts["ctor-alias"] is default


def test_invalid_contract_value_raises_at_registration(app):
    bp = Blueprint("bp", __name__)
    with pytest.raises(TypeError):
        app.register_blueprint(bp, name="bad", response_contract="not-a-contract")


# ---------------------------------------------------------------------------
# Headline scenario: one blueprint, dual mounts, isolated receipts
# ---------------------------------------------------------------------------


def test_dual_mount_same_blueprint_transforms_per_latest_declaration():
    app, bp, contract_v1, contract_v2 = build_dual_mount_app()
    client = app.test_client()

    # Ordinary result on mount v1: latest declaration converts only result.
    response = client.get("/api/v1/materials")
    assert response.status_code == 200
    assert json.loads(response.get_data(as_text=True)) == {"marker": "v1"}
    assert response.headers[DEFAULT_RECEIPT_HEADER] == "v1"
    assert response.headers[CANONICAL_RECEIPT_HEADER] == "v1"

    # Ordinary result on mount v2 carries the v2 receipt.
    response = client.get("/api/v2/materials")
    assert response.status_code == 200
    assert json.loads(response.get_data(as_text=True)) == {"marker": "v2"}
    assert response.headers[DEFAULT_RECEIPT_HEADER] == "v2"
    assert response.headers[CANONICAL_RECEIPT_HEADER] == "v2"

    # Explicit Response on v1 is not converted and gets no receipt, while
    # its own headers are preserved.
    response = client.get("/api/v1/explicit")
    assert response.status_code == 200
    assert response.data == b"explicit-payload"
    assert response.headers["X-Custom"] == "yes"
    assert DEFAULT_RECEIPT_HEADER not in response.headers
    assert CANONICAL_RECEIPT_HEADER not in response.headers

    # Explicit Response on v2 is converted and receipted.
    response = client.get("/api/v2/explicit")
    assert response.status_code == 200
    assert json.loads(response.get_data(as_text=True)) == {"marker": "v2"}
    assert response.headers["X-Custom"] == "yes"
    assert response.headers[DEFAULT_RECEIPT_HEADER] == "v2"

    # Tuple returning a Response body is classified as explicit Response.
    response = client.get("/api/v1/tuple-response")
    assert response.status_code == 201
    assert response.data == b"tuple-body"
    assert response.headers["X-Tuple"] == "1"
    assert DEFAULT_RECEIPT_HEADER not in response.headers

    response = client.get("/api/v2/tuple-response")
    assert response.status_code == 201
    assert json.loads(response.get_data(as_text=True)) == {"marker": "v2"}
    assert response.headers["X-Tuple"] == "1"
    assert response.headers[DEFAULT_RECEIPT_HEADER] == "v2"

    # Blueprint error page on v1: latest declaration excludes errors, so the
    # error handler output and status pass through without a receipt.
    response = client.get("/api/v1/forbidden")
    assert response.status_code == 403
    assert response.get_json() == {"error": "forbidden"}
    assert response.headers.get(DEFAULT_RECEIPT_HEADER) is None

    # Blueprint error page on v2 is converted with the v2 receipt; the error
    # status is preserved.
    response = client.get("/api/v2/forbidden")
    assert response.status_code == 403
    assert json.loads(response.get_data(as_text=True)) == {"marker": "v2"}
    assert response.headers[DEFAULT_RECEIPT_HEADER] == "v2"

    # Default (unhandled-by-user) HTTP error pages follow the same switch.
    response = client.get("/api/v1/missing")
    assert response.status_code == 404
    assert response.headers.get(DEFAULT_RECEIPT_HEADER) is None

    response = client.get("/api/v2/missing")
    assert response.status_code == 404
    assert json.loads(response.get_data(as_text=True)) == {"marker": "v2"}
    assert response.headers[DEFAULT_RECEIPT_HEADER] == "v2"


def test_alternating_requests_never_cross_mount_receipts():
    app, _bp, _c1, _c2 = build_dual_mount_app()
    client = app.test_client()

    expectations = [
        ("/api/v1/materials", "v1"),
        ("/api/v2/materials", "v2"),
        ("/api/v1/explicit", None),
        ("/api/v2/explicit", "v2"),
        ("/api/v1/forbidden", None),
        ("/api/v2/forbidden", "v2"),
    ]
    for _ in range(4):
        for path, expected_receipt in expectations:
            response = client.get(path)
            receipt = response.headers.get(DEFAULT_RECEIPT_HEADER)
            if expected_receipt is None:
                assert receipt is None, (path, receipt)
            else:
                assert receipt == expected_receipt, (path, receipt)


def test_merged_url_map_and_url_for_review_keep_mount_identity():
    app, bp, contract_v1, contract_v2 = build_dual_mount_app()

    rules = {rule.endpoint: rule.rule for rule in app.url_map.iter_rules()}
    assert rules["materials_v1.materials"] == "/api/v1/materials"
    assert rules["materials_v2.materials"] == "/api/v2/materials"
    assert rules["materials_v1.forbidden"] == "/api/v1/forbidden"
    assert rules["materials_v2.forbidden"] == "/api/v2/forbidden"

    # URL generation inside each mount's request context resolves the
    # relative endpoint and the effective declaration of that same mount.
    with app.test_request_context("/api/v1/materials"):
        assert flask.url_for("materials_v1.materials") == "/api/v1/materials"
        assert flask.url_for("materials_v2.materials") == "/api/v2/materials"
        assert flask.url_for(".materials") == "/api/v1/materials"
        review = flask.review_response_contract()
        assert review is not None
        assert review.mount == "materials_v1"
        assert review.version == "v1"
        assert review.decision(KIND_RESULT) is True
        assert review.decision(KIND_RESPONSE) is False
        assert review.decision(KIND_ERROR) is False

    with app.test_request_context("/api/v2/explicit"):
        assert flask.url_for(".explicit") == "/api/v2/explicit"
        review = flask.review_response_contract()
        assert review is not None
        assert review.mount == "materials_v2"
        assert review.version == "v2"
        assert all(review.decision(kind) for kind in RESPONSE_KINDS)

    # Outside a request, the same shared blueprint instance can be audited
    # per mount through the app and the blueprint itself.
    with app.app_context():
        review_by_endpoint = app.review_response_contract(
            endpoint="materials_v1.materials"
        )
        assert review_by_endpoint is not None
        assert review_by_endpoint.mount == "materials_v1"
        assert review_by_endpoint.version == "v1"

        review_by_name = app.review_response_contract(name="materials_v2")
        assert review_by_name is not None
        assert review_by_name.version == "v2"

        reviews = bp.review_response_contracts(app)
        assert set(reviews) == {"materials_v1", "materials_v2"}
        assert reviews["materials_v1"].contract is contract_v1
        assert reviews["materials_v2"].contract is contract_v2
        assert app.get_response_contract("materials_v1") is contract_v1
        assert app.get_response_contract("materials_v2") is contract_v2

    # The shared blueprint object itself carries no single active contract;
    # all per-mount state lives in the app registry keyed by mount name.
    assert bp.response_contract is None
    assert (
        app.response_contracts["materials_v1"]
        is not (app.response_contracts["materials_v2"])
    )


def test_structure_transform_reshapes_json_payload(app, client):
    bp = Blueprint("materials", __name__)

    @bp.get("/item")
    def item():
        return {"data": {"id": 1, "title": "router"}}

    contract = ResponseVersionContract().declare(
        "v2", reshape_result, kinds=[KIND_RESULT]
    )
    app.register_blueprint(bp, url_prefix="/api/v2", response_contract=contract)

    response = client.get("/api/v2/item")
    assert response.status_code == 200
    assert json.loads(response.get_data(as_text=True)) == {
        "items": [{"id": 1, "title": "router"}]
    }
    assert response.headers[DEFAULT_RECEIPT_HEADER] == "v2"


def test_later_declaration_on_registered_contract_takes_effect(app, client):
    bp = Blueprint("bp", __name__)

    @bp.get("/")
    def index():
        return {}

    contract = ResponseVersionContract().declare(
        "v1", marker_transform("v1"), kinds=[KIND_RESULT]
    )
    app.register_blueprint(bp, response_contract=contract)

    assert client.get("/").headers[DEFAULT_RECEIPT_HEADER] == "v1"

    contract.declare(
        "v2",
        marker_transform("v2"),
        kinds=[KIND_RESULT, KIND_ERROR],
    )
    response = client.get("/")
    assert response.headers[DEFAULT_RECEIPT_HEADER] == "v2"
    assert app.review_response_contract(name="bp").version == "v2"


# ---------------------------------------------------------------------------
# Nested blueprints and nested error handling
# ---------------------------------------------------------------------------


def test_nested_blueprint_and_error_handler_fall_back_to_mount_contract():
    app = Flask(__name__)
    parent = Blueprint("materials", __name__)
    child = Blueprint("assets", __name__)

    @parent.get("/root")
    def root():
        return {"where": "parent"}

    @parent.get("/parent-error")
    def parent_error():
        flask.abort(403)

    @parent.errorhandler(403)
    def parent_403(exc):
        return {"handler": "parent"}, 403

    @child.get("/item")
    def item():
        return {"where": "child"}

    @child.get("/child-error")
    def child_error():
        flask.abort(404)

    @child.errorhandler(404)
    def child_404(exc):
        return {"handler": "child"}, 404

    parent.register_blueprint(child, url_prefix="/assets", name="sub")

    app.register_blueprint(
        parent,
        name="p1",
        url_prefix="/p1",
        response_contract=ResponseVersionContract().declare(
            "parent-v1",
            marker_transform("parent-1"),
            kinds=[KIND_RESULT, KIND_ERROR],
        ),
    )
    app.register_blueprint(
        parent,
        name="p2",
        url_prefix="/p2",
        response_contract=ResponseVersionContract().declare(
            "parent-v2",
            marker_transform("parent-2"),
            kinds=[KIND_RESULT, KIND_ERROR],
        ),
    )

    client = app.test_client()

    response = client.get("/p1/root")
    assert json.loads(response.get_data(as_text=True)) == {"marker": "parent-1"}
    assert response.headers[DEFAULT_RECEIPT_HEADER] == "parent-v1"

    # Nested child route has no contract of its own; the chain resolves the
    # contract of the parent mount that this dual mount was registered as.
    response = client.get("/p1/assets/item")
    assert response.status_code == 200
    assert json.loads(response.get_data(as_text=True)) == {"marker": "parent-1"}
    assert response.headers[DEFAULT_RECEIPT_HEADER] == "parent-v1"

    response = client.get("/p2/assets/item")
    assert json.loads(response.get_data(as_text=True)) == {"marker": "parent-2"}
    assert response.headers[DEFAULT_RECEIPT_HEADER] == "parent-v2"

    # The child's own 404 handler renders the error page, and the contract
    # still comes from the matching parent mount.
    response = client.get("/p1/assets/child-error")
    assert response.status_code == 404
    assert json.loads(response.get_data(as_text=True)) == {"marker": "parent-1"}
    assert response.headers[DEFAULT_RECEIPT_HEADER] == "parent-v1"

    # The parent's 403 handler on the second mount keeps that mount's receipt.
    response = client.get("/p2/parent-error")
    assert response.status_code == 403
    assert json.loads(response.get_data(as_text=True)) == {"marker": "parent-2"}
    assert response.headers[DEFAULT_RECEIPT_HEADER] == "parent-v2"

    with app.app_context():
        # No contract was registered on the nested mount itself; the dotted
        # lookup walks up to the parent mount contract.
        assert "p1.sub" not in app.response_contracts
        assert "p2.sub" not in app.response_contracts
        assert app.review_response_contract(name="p1").version == "parent-v1"
        assert app.review_response_contract(name="p2.sub").version == "parent-v2"


def test_nested_mount_contract_takes_precedence_over_parent():
    app = Flask(__name__)
    parent = Blueprint("parent", __name__)
    child = Blueprint("child", __name__)

    @parent.get("/root")
    def root():
        return {"where": "parent"}

    @child.get("/item")
    def item():
        return {"where": "child"}

    parent.register_blueprint(
        child,
        url_prefix="/child",
        response_contract=ResponseVersionContract().declare(
            "child-v", marker_transform("child"), kinds=[KIND_RESULT]
        ),
    )
    app.register_blueprint(
        parent,
        url_prefix="/parent",
        response_contract=ResponseVersionContract().declare(
            "parent-v", marker_transform("parent"), kinds=[KIND_RESULT]
        ),
    )

    client = app.test_client()

    response = client.get("/parent/root")
    assert response.headers[DEFAULT_RECEIPT_HEADER] == "parent-v"
    assert json.loads(response.get_data(as_text=True)) == {"marker": "parent"}

    response = client.get("/parent/child/item")
    assert response.headers[DEFAULT_RECEIPT_HEADER] == "child-v"
    assert json.loads(response.get_data(as_text=True)) == {"marker": "child"}

    with app.app_context():
        child_review = app.review_response_contract(name="parent.child")
        assert child_review is not None
        assert child_review.mount == "parent.child"
        assert child_review.version == "child-v"
        parent_review = app.review_response_contract(name="parent")
        assert parent_review is not None
        assert parent_review.version == "parent-v"


def test_unhandled_500_error_page_is_transformed_by_error_declaration():
    app = Flask(__name__)
    app.config["PROPAGATE_EXCEPTIONS"] = False
    bp = Blueprint("bp", __name__)

    @bp.get("/boom")
    def boom():
        raise RuntimeError("kaboom")

    contract = ResponseVersionContract().declare(
        "v5", marker_transform("v5"), kinds=[KIND_ERROR]
    )
    app.register_blueprint(bp, url_prefix="/b", response_contract=contract)

    response = app.test_client().get("/b/boom")
    assert response.status_code == 500
    assert response.headers[DEFAULT_RECEIPT_HEADER] == "v5"
    assert json.loads(response.get_data(as_text=True)) == {"marker": "v5"}


def test_blueprint_without_contract_is_completely_untouched(app, client):
    bp = Blueprint("plain", __name__)

    @bp.get("/")
    def index():
        return {"hello": "world"}

    @bp.get("/err")
    def err():
        flask.abort(418)

    app.register_blueprint(bp, url_prefix="/plain")

    response = client.get("/plain/")
    assert response.status_code == 200
    assert response.get_json() == {"hello": "world"}
    assert DEFAULT_RECEIPT_HEADER not in response.headers
    assert CANONICAL_RECEIPT_HEADER not in response.headers

    response = client.get("/plain/err")
    assert response.status_code == 418
    assert DEFAULT_RECEIPT_HEADER not in response.headers
    assert app.review_response_contract(name="plain") is None


def test_public_aliases_and_module_review_helper(app):
    assert flask.ResponseVersionContract is ResponseVersionContract
    assert flask.ResponseVersionDeclaration is ResponseVersionDeclaration
    assert flask.ContractReview is ContractReview
    assert flask.VersionContract is ResponseVersionContract
    assert flask.ResponseContract is ResponseVersionContract
    assert flask.VersionDeclaration is ResponseVersionDeclaration
    assert callable(flask.inspect_response_contract)
    assert callable(flask.review_response_contract)

    bp = Blueprint("alias", __name__)
    contract = ResponseVersionContract("alias-v")
    app.register_blueprint(bp, name="alias-mount", response_contract=contract)

    assert app.get_response_version_contract("alias-mount") is contract
    review = app.inspect_response_contract(name="alias-mount")
    assert isinstance(review, ContractReview)
    assert review.version == "alias-v"

    with app.app_context():
        review = flask.inspect_response_contract(name="alias-mount")
        assert review is not None and review.version == "alias-v"


def test_two_same_named_blueprint_instances_keep_their_own_contracts():
    app = Flask(__name__)

    def make_blueprint(version: str) -> Blueprint:
        bp = Blueprint("materials", __name__)

        @bp.get("/item")
        def item():
            return {"ok": True}

        contract = ResponseVersionContract().declare(
            version, marker_transform(version), kinds=[KIND_RESULT]
        )
        app.register_blueprint(
            bp,
            name=f"materials_{version}",
            url_prefix=f"/{version}",
            response_contract=contract,
        )
        return bp

    first = make_blueprint("v1")
    second = make_blueprint("v2")

    assert first is not second
    client = app.test_client()

    response = client.get("/v1/item")
    assert response.status_code == 200
    assert response.headers[DEFAULT_RECEIPT_HEADER] == "v1"
    assert json.loads(response.get_data(as_text=True)) == {"marker": "v1"}

    response = client.get("/v2/item")
    assert response.status_code == 200
    assert response.headers[DEFAULT_RECEIPT_HEADER] == "v2"
    assert json.loads(response.get_data(as_text=True)) == {"marker": "v2"}

    with app.app_context():
        reviews = {
            name: review.version
            for name, review in app.review_blueprint_contracts(first).items()
        }
        assert reviews == {"materials_v1": "v1"}
        reviews_second = {
            name: review.version
            for name, review in app.review_blueprint_contracts(second).items()
        }
        assert reviews_second == {"materials_v2": "v2"}
