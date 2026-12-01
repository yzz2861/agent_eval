import requests
from requests.adapters import BaseAdapter
from requests.models import Response
from requests.structures import CaseInsensitiveDict


class Raw:
    def __init__(self):
        self.closed = False

    def read(self, *args, **kwargs):
        return b""

    def close(self):
        self.closed = True

    def release_conn(self):
        pass


class FakeAdapter(BaseAdapter):
    def __init__(self, replaceable=False):
        self.replaceable = replaceable
        self.requests = []
        self.redirect_response = None

    def send(self, request, **kwargs):
        self.requests.append(request.url)
        response = Response()
        response.request = request
        response.url = request.url
        response.headers = CaseInsensitiveDict()
        response.raw = Raw()

        if request.url.endswith("/start"):
            response.status_code = 302
            response.headers["location"] = "http://example.test/final"
            self.redirect_response = response
        else:
            response.status_code = 200
            response._content = b"ok"
            response._content_consumed = True

        return response

    def close(self):
        pass


def _session(adapter):
    session = requests.Session()
    session.mount("http://", adapter)
    return session


def test_final_response_hook_runs_once_after_redirect():
    adapter = FakeAdapter()
    calls = []

    def record(response, **kwargs):
        calls.append(response.status_code)

    response = _session(adapter).get(
        "http://example.test/start", hooks={"response": record}
    )

    assert response.status_code == 200
    assert [item.status_code for item in response.history] == [302]
    assert calls == [200]
    assert adapter.requests == [
        "http://example.test/start",
        "http://example.test/final",
    ]


def test_pre_redirect_hook_can_replace_a_302():
    adapter = FakeAdapter(replaceable=True)

    def replace(response, **kwargs):
        if response.status_code != 302:
            return response
        replacement = Response()
        replacement.status_code = 200
        replacement._content = b"ready"
        replacement._content_consumed = True
        return replacement

    response = _session(adapter).get(
        "http://example.test/start",
        hooks={"response_before_redirect": replace},
    )

    assert response.status_code == 200
    assert response.request.url == "http://example.test/start"
    assert response.history == []
    assert adapter.requests == ["http://example.test/start"]
    assert adapter.redirect_response.raw.closed


def test_normal_and_replaced_histories_differ():
    normal_adapter = FakeAdapter()
    normal = _session(normal_adapter).get("http://example.test/start")

    replaced_adapter = FakeAdapter(replaceable=True)

    def replace(response, **kwargs):
        if response.status_code == 302:
            replacement = Response()
            replacement.status_code = 200
            return replacement
        return response

    replaced = _session(replaced_adapter).get(
        "http://example.test/start",
        hooks={"response_before_redirect": replace},
    )

    assert normal.history != replaced.history
