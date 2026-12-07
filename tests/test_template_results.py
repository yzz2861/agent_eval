import flask
import pytest


def test_registers_rendered_fragment_outbound(app, client):
    blueprint = flask.Blueprint("billing", __name__)
    recorded = []

    @blueprint.route("/bill")
    def bill():
        rendered = flask.render_template_string("confirmation={{ value }}", value="A-1")
        receipt = flask.register_template_result(
            "A-1",
            blueprint=blueprint,
            rendered=rendered,
            part="A-1",
        )
        recorded.append(receipt)
        return rendered

    app.register_blueprint(blueprint)

    response = client.get("/bill")
    assert response.data == b"confirmation=A-1"
    assert recorded[0].fragment_id == "A-1"
    assert recorded[0].blueprint == "billing"
    assert recorded[0].rendered == "confirmation=A-1"
    assert recorded[0].part == "A-1"
    assert recorded[0].response_part == "A-1"
    assert recorded[0].outbound is True
    assert recorded[0].failed is False


def test_streamed_fragment_outbound(app, client):
    recorded = []

    @app.route("/stream")
    def stream():
        receipt = flask.register_template_result(
            "S-1",
            blueprint="streaming",
            part="streamed fragment",
        )
        recorded.append(receipt)
        return (part for part in ("streamed ", "fragment"))

    response = client.get("/stream", buffered=True)
    assert response.data == b"streamed fragment"
    assert recorded[0].outbound is True
    assert recorded[0].response_part == "streamed fragment"


def test_context_manager_captures_rendered_result(app, client):
    recorded = []

    @app.route("/context")
    def context():
        with flask.register_template_result("CM-1", blueprint="billing") as receipt:
            rendered = flask.render_template_string("rendered CM-1")

        recorded.append(receipt)
        return rendered

    response = client.get("/context")
    assert response.data == b"rendered CM-1"
    assert recorded[0].part == "rendered CM-1"
    assert recorded[0].outbound is True


def test_generator_failure_is_not_outbound(app, client):
    recorded = []

    def fail():
        raise RuntimeError("fragment rendering failed")

    @app.route("/fail")
    def fail_view():
        receipt = flask.register_template_result(
            "F-1",
            blueprint="billing",
            part="partial fragment",
        )
        recorded.append(receipt)
        return flask.stream_template_string(
            "{{ part }}{{ fail() }}", part="partial fragment", fail=fail
        )

    with pytest.raises(RuntimeError, match="fragment rendering failed"):
        client.get("/fail", buffered=True)

    assert recorded[0].outbound is False
    assert recorded[0].failed is True
    assert recorded[0].status == "failed"


def test_error_handler_replacement_is_not_outbound(app, client):
    recorded = []

    @app.route("/replace")
    def replace():
        receipt = flask.register_template_result(
            "OLD-1",
            blueprint="billing",
            part="OLD-1",
        )
        recorded.append(receipt)
        raise RuntimeError("page failed")

    @app.errorhandler(Exception)
    def handle_error(error):
        receipt = flask.register_template_result(
            "NEW-1",
            blueprint="billing",
            part="NEW-1",
        )
        recorded.append(receipt)
        return "fallback NEW-1"

    app.config["PROPAGATE_EXCEPTIONS"] = False
    response = client.get("/replace")

    assert response.data == b"fallback NEW-1"
    assert recorded[0].outbound is False
    assert recorded[0].not_sent is True
    assert recorded[1].outbound is True
