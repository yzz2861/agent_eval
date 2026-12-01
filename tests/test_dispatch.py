import sys

import pytest

from webob import Request
from webob.dispatch import (
    DISPATCH_CALL_ENVIRON_KEY,
    DISPATCH_MODE_ENVIRON_KEY,
    DISPATCH_SHADOW_ENVIRON_KEY,
    DispatchTree,
    current_dispatch_call,
)


class CloseTrackingIterator:
    def __init__(self):
        self.closed = False
        self.close_count = 0

    def __iter__(self):
        yield b"shadow"

    def close(self):
        self.closed = True
        self.close_count += 1


def test_get_response_marks_main_and_shadow_subcalls():
    observed = []

    def sub_application(environ, start_response):
        observed.append(
            (
                environ[DISPATCH_CALL_ENVIRON_KEY].name,
                environ[DISPATCH_MODE_ENVIRON_KEY],
                environ[DISPATCH_SHADOW_ENVIRON_KEY],
            )
        )
        start_response("201 Created", [])
        return [b"sub"]

    main_request = Request.blank("/main")
    main_response = main_request.get_response(sub_application, name="rate-primary")
    shadow_response = main_request.get_response(
        sub_application, shadow=True, name="rate-shadow"
    )

    assert main_response.status_code == 201
    assert shadow_response.status_code == 201
    assert observed == [
        ("rate-primary", "main", False),
        ("rate-shadow", "shadow", True),
    ]


def test_dispatch_name_must_be_string_or_none():
    def application(environ, start_response):
        start_response("200 OK", [])
        return []

    with pytest.raises(TypeError):
        Request.blank("/").get_response(application, name=object())

    with pytest.raises(TypeError):
        Request.blank("/").get_response(application, shadow="yes")


def test_nested_shadow_calls_build_request_tree_and_duplicate_names_are_stable():
    seen = []

    def nested(environ, start_response):
        request = Request(environ)
        seen.append((request.dispatch_call.name, request.dispatch_call.path))
        start_response("200 OK", [])
        return [b"nested"]

    def parent(environ, start_response):
        request = Request(environ)
        seen.append((request.dispatch_call.name, request.dispatch_call.path))
        request.get_response(nested, name="child")
        request.get_response(nested, shadow=True, name="child")
        request.get_response(nested, shadow=True, name="child")
        start_response("202 Accepted", [])
        return [b"parent"]

    request = Request.blank("/rates")
    response = request.get_response(parent, name="root")

    assert response.status_code == 202
    tree = request.dispatch_tree
    assert [call.path for call in tree.calls] == [
        "root",
        "root/child",
        "root/child#2",
        "root/child#3",
    ]
    assert tree.find("root/child#3").is_shadow is True
    assert seen == [
        ("root", "root"),
        ("child", "root/child"),
        ("child#2", "root/child#2"),
        ("child#3", "root/child#3"),
    ]


def test_repeated_top_level_calls_remain_siblings_without_duplicate_nodes():
    def application(environ, start_response):
        start_response("200 OK", [])
        return [b"ok"]

    request = Request.blank("/rates")
    request.get_response(application, name="first")
    request.get_response(application, shadow=True, name="second")

    assert [call.name for call in request.dispatch_tree.calls] == ["first", "second"]
    assert [root.name for root in request.dispatch_tree.roots] == ["first", "second"]


def test_nested_call_restores_parent_dispatch_markers_on_shared_environ():
    def child(environ, start_response):
        start_response("200 OK", [])
        return [b"child"]

    def parent(environ, start_response):
        request = Request(environ)
        request.get_response(child, shadow=True, name="child")
        assert request.dispatch_call.name == "parent"
        assert request.is_shadow_call is False
        start_response("200 OK", [])
        return [b"parent"]

    request = Request.blank("/rates")
    request.get_response(parent, name="parent")
    assert request.dispatch_tree.find("parent/child").is_shadow is True


def test_nested_main_and_shadow_calls_restore_modes_in_order():
    def child(environ, start_response):
        start_response("200 OK", [])
        return []

    def parent(environ, start_response):
        request = Request(environ)
        request.get_response(child, name="main-child")
        assert request.dispatch_mode == "main"
        request.get_response(child, shadow=True, name="shadow-child")
        assert request.dispatch_mode == "main"
        assert request.is_shadow_call is False
        start_response("200 OK", [])
        return []

    request = Request.blank("/rates")
    request.get_response(parent, name="parent")
    assert request.dispatch_tree.find("parent/main-child").is_shadow is False
    assert request.dispatch_tree.find("parent/shadow-child").is_shadow is True


def test_copied_nested_request_joins_the_same_dispatch_tree():
    def child(environ, start_response):
        start_response("200 OK", [])
        return [b"child"]

    def parent(environ, start_response):
        request = Request(environ).copy()
        request.get_response(child, shadow=True, name="copied-child")
        start_response("200 OK", [])
        return [b"parent"]

    request = Request.blank("/rates")
    request.get_response(parent, name="parent")

    assert request.dispatch_tree.find("parent/copied-child").is_shadow is True


def test_shadow_exception_is_recorded_but_main_response_remains_primary():
    def failing_shadow(environ, start_response):
        raise RuntimeError("shadow calculation failed")

    def primary(environ, start_response):
        start_response("200 OK", [("X-Path", "primary")])
        return [b"primary"]

    request = Request.blank("/rates")
    primary_response = request.get_response(primary, name="primary")
    shadow_response = request.get_response(failing_shadow, shadow=True, name="shadow")

    assert shadow_response is None
    assert primary_response.status_code == 200
    assert primary_response.headers["X-Path"] == "primary"

    failed_call = request.dispatch_tree.find("shadow")
    assert isinstance(failed_call.error, RuntimeError)
    assert str(failed_call.error) == "shadow calculation failed"
    assert "RuntimeError: shadow calculation failed" in request.dispatch_tree.to_tree()


def test_main_exception_still_propagates_to_its_own_call():
    def failing_main(environ, start_response):
        raise ValueError("main failed")

    request = Request.blank("/rates")

    try:
        request.get_response(failing_main, name="broken-main")
    except ValueError as exc:
        assert str(exc) == "main failed"
    else:
        raise AssertionError("main exception was suppressed")

    failed_call = request.dispatch_tree.find("broken-main")
    assert isinstance(failed_call.error, ValueError)
    assert failed_call.is_shadow is False
    assert request.dispatch_call is None
    assert request.dispatch_mode is None
    assert request.is_shadow_call is False
    assert request.dispatch_tree is not None
    assert current_dispatch_call() is None


def test_shadow_exception_from_start_response_is_attributed_to_shadow():
    def broken(environ, start_response):
        try:
            raise RuntimeError("start response failed")
        except RuntimeError:
            exc_info = sys.exc_info()
        start_response("500 Internal Server Error", [], exc_info)
        return []

    request = Request.blank("/rates")
    result = request.get_response(broken, shadow=True, name="broken-shadow")

    assert result is None
    failed_call = request.dispatch_tree.find("broken-shadow")
    assert isinstance(failed_call.error, RuntimeError)
    assert failed_call.is_shadow is True


def test_nested_shadow_error_is_recorded_at_failing_descendant():
    def failing_leaf(environ, start_response):
        raise RuntimeError("leaf failed")

    def shadow_parent(environ, start_response):
        request = Request(environ)
        request.get_response(failing_leaf, shadow=True, name="failing-leaf")
        start_response("200 OK", [])
        return [b"shadow parent"]

    def main_application(environ, start_response):
        request = Request(environ)
        request.get_response(shadow_parent, shadow=True, name="shadow-parent")
        start_response("200 OK", [("X-Path", "main")])
        return [b"main"]

    request = Request.blank("/rates")
    response = request.get_response(main_application, name="main")

    assert response.status_code == 200
    assert response.headers["X-Path"] == "main"
    failed_call = request.dispatch_tree.find("main/shadow-parent/failing-leaf")
    assert isinstance(failed_call.error, RuntimeError)
    assert request.dispatch_tree.find("main/shadow-parent").error is None
    assert request.dispatch_tree.find("main").error is None
    assert "main/shadow-parent/failing-leaf" in request.dispatch_tree.to_tree()


def test_shadow_failure_inside_main_application_does_not_change_primary_response():
    def old_rate_service(environ, start_response):
        raise RuntimeError("old rate calculation failed")

    def rate_application(environ, start_response):
        request = Request(environ)
        shadow_response = request.get_response(
            old_rate_service,
            shadow=True,
            name="old-rate-service",
        )

        assert shadow_response is None
        start_response("200 OK", [("X-Rate-Service", "new")])
        return [b"new rate"]

    request = Request.blank("/rates")
    response = request.get_response(rate_application, name="rate-request")

    assert response.status_code == 200
    assert response.headers["X-Rate-Service"] == "new"
    failed_call = request.dispatch_tree.find(
        "rate-request/old-rate-service"
    )
    assert isinstance(failed_call.error, RuntimeError)
    assert failed_call.is_shadow is True


def test_shadow_response_is_closed_automatically():
    iterator = CloseTrackingIterator()

    def shadow(environ, start_response):
        start_response("200 OK", [])
        return iterator

    request = Request.blank("/rates")
    shadow_response = request.get_response(shadow, shadow=True, name="shadow")

    assert shadow_response.status_code == 200
    assert iterator.closed is True
    assert request.dispatch_tree.find("shadow").response is shadow_response


def test_shadow_close_error_is_recorded_on_shadow_call():
    class FailingCloseIterator:
        def __iter__(self):
            yield b"shadow"

        def close(self):
            raise RuntimeError("close failed")

    def shadow(environ, start_response):
        start_response("200 OK", [])
        return FailingCloseIterator()

    request = Request.blank("/rates")
    result = request.get_response(shadow, shadow=True, name="closing-shadow")

    assert result is None
    failed_call = request.dispatch_tree.find("closing-shadow")
    assert isinstance(failed_call.error, RuntimeError)
    assert str(failed_call.error) == "close failed"


def test_tree_close_only_closes_shadow_responses():
    main_iterator = CloseTrackingIterator()
    shadow_iterator = CloseTrackingIterator()

    def main(environ, start_response):
        start_response("200 OK", [])
        return main_iterator

    def shadow(environ, start_response):
        start_response("200 OK", [])
        return shadow_iterator

    request = Request.blank("/rates")
    main_response = request.get_response(main, name="main")
    request.get_response(shadow, shadow=True, name="shadow")
    assert shadow_iterator.close_count == 1
    request.dispatch_tree.close()

    assert main_iterator.closed is False
    assert shadow_iterator.close_count == 1
    assert request.dispatch_tree.find("shadow").closed is True
    main_response.close()
    assert main_iterator.closed is True
    request.dispatch_tree.close()
    assert shadow_iterator.close_count == 1


def test_empty_dispatch_tree_supports_safe_read_and_close():
    tree = DispatchTree()

    assert tree.root is None
    assert tree.calls == []
    assert tree.find("missing") is None
    assert str(tree) == ""
    tree.close()


def test_dispatch_call_exposes_identity_and_tree_navigation():
    def application(environ, start_response):
        start_response("200 OK", [])
        return []

    request = Request.blank("/rates")
    request.get_response(application, name="root")
    call = request.dispatch_tree.root

    assert call.id > 0
    assert call.root is call
    assert call.depth == 0
    assert repr(call) == "<DispatchCall root mode=main>"


def test_dispatch_error_marker_never_overwrites_owning_call():
    class ImmutableError(RuntimeError):
        __slots__ = ()

    def broken(environ, start_response):
        raise ImmutableError("immutable")

    request = Request.blank("/rates")
    result = request.get_response(broken, shadow=True, name="immutable-error")

    assert result is None
    failed_call = request.dispatch_tree.find("immutable-error")
    assert isinstance(failed_call.error, ImmutableError)
