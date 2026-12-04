# Dual-Deployment URLs

A settlement service needs to answer a callback with a JSON payload
containing two absolute URLs for the same service:

- `download_url`, the address a *user* loads in their browser. The site
  runs behind a proxy that forwards the optional `/gateway` prefix, so
  the public root is `https://files.example.com/gateway`.
- `verify_url`, the address an *internal* ops process calls back on,
  `http://127.0.0.1:5000`.

Instead of concatenating strings, the app sets `PUBLIC_URL_ROOT` and
`INTERNAL_URL_ROOT` and calls `app.public_url_for` /
`app.internal_url_for`. Both reuse the regular endpoint and parameter
building, know the mount root of the nested `api.files` blueprint, and
behave identically during a request and in an ops process outside one,
regardless of the host of the incoming request.

## Run

```text
$ PUBLIC_URL_ROOT=https://files.example.com/gateway \
    INTERNAL_URL_ROOT=http://127.0.0.1:5000 \
    PROXY_PREFIX=/gateway \
    python app.py
```

```text
$ curl -X POST -d token=abc http://127.0.0.1:5000/settlement/callback
{
  "download_url": "https://files.example.com/gateway/api/files/download/abc",
  "verify_url": "http://127.0.0.1:5000/api/files/verify/abc"
}
```

Both generated URLs hit their target routes: the public one through the
proxy prefix, the internal one directly:

```text
$ curl https://files.example.com/gateway/api/files/download/abc  # via proxy
$ curl http://127.0.0.1:5000/api/files/verify/abc
```


