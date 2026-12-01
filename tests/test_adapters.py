from unittest import mock

import pytest
from urllib3.util import Timeout as Urllib3Timeout

import requests.adapters
from requests.deadline import DeadlineContext


def test_request_url_handles_leading_path_separators():
    """See also https://github.com/psf/requests/issues/6643."""
    a = requests.adapters.HTTPAdapter()
    p = requests.Request(method="GET", url="http://127.0.0.1:10000//v:h").prepare()
    assert "//v:h" == a.request_url(p, {})


def test_deadline_reduces_each_adapter_timeout():
    adapter = requests.adapters.HTTPAdapter()
    connection = mock.Mock()
    connection.urlopen.return_value = mock.Mock(status=200, headers={}, reason="OK")
    request = requests.Request("GET", "http://example.test").prepare()
    deadline = DeadlineContext(deadline=1.0, started_at=0.0, clock=lambda: 0.25)

    with (
        mock.patch.object(
            adapter, "get_connection_with_tls_context", return_value=connection
        ),
        mock.patch.object(adapter, "cert_verify"),
        mock.patch.object(adapter, "add_headers"),
        mock.patch("requests.adapters.extract_cookies_to_jar"),
    ):
        adapter.send(request, timeout=(5, 6), deadline=deadline)

    timeout = connection.urlopen.call_args.kwargs["timeout"]
    assert timeout.connect_timeout == 0.75
    timeout.start_connect()
    assert timeout.read_timeout == pytest.approx(0.75, abs=1e-2)


def test_urllib3_timeout_total_is_preserved_without_deadline():
    adapter = requests.adapters.HTTPAdapter()
    connection = mock.Mock()
    connection.urlopen.return_value = mock.Mock(status=200, headers={}, reason="OK")
    request = requests.Request("GET", "http://example.test").prepare()

    with (
        mock.patch.object(
            adapter, "get_connection_with_tls_context", return_value=connection
        ),
        mock.patch.object(adapter, "cert_verify"),
        mock.patch.object(adapter, "add_headers"),
        mock.patch("requests.adapters.extract_cookies_to_jar"),
    ):
        adapter.send(request, timeout=Urllib3Timeout(total=4))

    timeout = connection.urlopen.call_args.kwargs["timeout"]
    assert timeout.total == 4
