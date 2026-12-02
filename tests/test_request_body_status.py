import pytest

import falcon
import falcon.testing as testing

BODY = b'pages=02|plate-one|plate-two'


class BodyStatusMiddleware:
    def __init__(self):
        self.before = None
        self.after = None

    def process_request(self, req, resp):
        self.before = (
            req.body_consumed,
            req.body_remaining,
            req.body_complete,
        )

    def process_response(self, req, resp, resource, req_succeeded):
        self.after = (
            req.body_consumed,
            req.body_remaining,
            req.body_complete,
            req.bounded_stream.tell(),
        )


class UploadResource:
    def __init__(self, read_size, direct=False):
        self.read_size = read_size
        self.direct = direct

    def on_post(self, req, resp):
        stream = req.stream if self.direct else req.bounded_stream
        req_body = stream.read(self.read_size)

        resp.media = {
            'read': len(req_body),
            'consumed': req.body_consumed,
            'remaining': req.body_remaining,
            'complete': req.body_complete,
        }
        resp.status = falcon.HTTP_403 if not req.body_complete else falcon.HTTP_200


@pytest.mark.parametrize('direct', [False, True])
def test_client_body_status_half_and_full_read(direct):
    middleware = BodyStatusMiddleware()
    app = falcon.App(middleware=[middleware])
    resource = UploadResource(read_size=9, direct=direct)
    app.add_route('/upload', resource)
    client = testing.TestClient(app)

    result = client.simulate_post('/upload', body=BODY)
    assert result.status_code == 403
    assert result.json == {
        'read': 9,
        'consumed': 9,
        'remaining': len(BODY) - 9,
        'complete': False,
    }
    assert middleware.before == (0, len(BODY), False)
    assert middleware.after[:3] == (9, len(BODY) - 9, False)

    resource.read_size = -1
    result = client.simulate_post('/upload', body=BODY)
    assert result.status_code == 200
    assert result.json == {
        'read': len(BODY),
        'consumed': len(BODY),
        'remaining': 0,
        'complete': True,
    }
    assert middleware.before == (0, len(BODY), False)
    assert middleware.after == (len(BODY), 0, True, len(BODY))
