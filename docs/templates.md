Starlette is not _strictly_ coupled to any particular templating engine, but
Jinja2 provides an excellent choice.

??? abstract "API Reference"
    ::: starlette.templating.Jinja2Templates
        options:
            parameter_headings: false
            show_root_heading: true
            heading_level: 3
            filters:
                - "__init__"

Starlette provides a simple way to get `jinja2` configured. This is probably
what you want to use by default.

```python
from starlette.applications import Starlette
from starlette.routing import Route, Mount
from starlette.templating import Jinja2Templates
from starlette.staticfiles import StaticFiles


templates = Jinja2Templates(directory='templates')

async def homepage(request):
    return templates.TemplateResponse(request, 'index.html')

routes = [
    Route('/', endpoint=homepage),
    Mount('/static', StaticFiles(directory='static'), name='static')
]

app = Starlette(debug=True, routes=routes)
```

Note that the incoming `request` instance must be included as part of the
template context.

The Jinja2 template context will automatically include a `url_for` function,
so we can correctly hyperlink to other pages within the application.

For example, we can link to static files from within our HTML templates:

```html
<link href="{{ url_for('static', path='/css/bootstrap.min.css') }}" rel="stylesheet" />
```

`url_for` returns an absolute URL built from the incoming request. Behind a proxy, that URL
can have the wrong scheme or host. For links within your site, use its `path` instead:

```html
<link href="{{ url_for('static', path='/css/bootstrap.min.css').path }}" rel="stylesheet" />
```

See [Paths for links within your site](routing.md#paths-for-links-within-your-site) and
[Absolute URLs behind a proxy](routing.md#absolute-urls-behind-a-proxy).

If you want to use [custom filters][jinja2], you will need to update the `env`
property of `Jinja2Templates`:

```python
from commonmark import commonmark
from starlette.templating import Jinja2Templates

def marked_filter(text):
    return commonmark(text)

templates = Jinja2Templates(directory='templates')
templates.env.filters['marked'] = marked_filter
```


## Using custom jinja2.Environment instance

Starlette also accepts a preconfigured [`jinja2.Environment`](https://jinja.palletsprojects.com/en/3.0.x/api/#api) instance. 


```python
import jinja2
from starlette.templating import Jinja2Templates

env = jinja2.Environment(...)
templates = Jinja2Templates(env=env)
```


## Autoescape

When using the `directory` argument, Starlette enables autoescape by default for
`.html`, `.htm`, and `.xml` templates using [`jinja2.select_autoescape()`](https://jinja.palletsprojects.com/en/stable/api/#jinja2.select_autoescape).

This protects against Cross-Site Scripting (XSS) vulnerabilities by escaping
user-provided content before rendering it in the template. For example, if a user
submits `<script>alert('XSS')</script>` as their name, it will be rendered as
`&lt;script&gt;alert('XSS')&lt;/script&gt;` instead of being executed as JavaScript.

## Context processors

A context processor is a function that returns a dictionary to be merged into a template context.
Every function takes only one argument `request` and must return a dictionary to add to the context.

A common use case of template processors is to extend the template context with shared variables.

```python
import typing
from starlette.requests import Request

def app_context(request: Request) -> typing.Dict[str, typing.Any]:
    return {'app': request.app}
```

### Registering context templates

Pass context processors to `context_processors` argument of the `Jinja2Templates` class.

```python
import typing

from starlette.requests import Request
from starlette.templating import Jinja2Templates

def app_context(request: Request) -> typing.Dict[str, typing.Any]:
    return {'app': request.app}

templates = Jinja2Templates(
    directory='templates', context_processors=[app_context]
)
```

!!! info
    Asynchronous functions as context processors are not supported.

## Testing template responses

When using the test client, template responses include `.template` and `.context`
attributes.

```python
from starlette.testclient import TestClient


def test_homepage():
    client = TestClient(app)
    response = client.get("/")
    assert response.status_code == 200
    assert response.template.name == 'index.html'
    assert "request" in response.context
```

## Asynchronous template rendering

Jinja2 supports async template rendering, however as a general rule
we'd recommend that you keep your templates free from logic that invokes
database lookups, or other I/O operations.

Instead we'd recommend that you ensure that your endpoints perform all I/O,
for example, strictly evaluate any database queries within the view and
include the final results in the context.

## Streaming template responses

The default `TemplateResponse` renders the complete template with
`template.render()` before the response is returned, so every template
error is raised while the route is still running and the application exception
handlers can return an error page. This synchronous interface is unchanged and
remains the default for most pages.

For long pages that should be delivered in chunks, pass `stream=True` to
`TemplateResponse`, or instantiate `StreamingTemplateResponse` directly (it is also
available as `Jinja2Templates.StreamingTemplateResponse`). The response renders the
template with Jinja's `template.generate()` and forwards each rendered chunk as an
ASGI body frame. Synchronous Jinja rendering runs in the threadpool, so the
event loop is not blocked.

```python
from starlette.templating import Jinja2Templates

templates = Jinja2Templates(directory="templates")


async def admin_page(request):
    return templates.TemplateResponse(
        request,
        "admin_long_page.html",
        {"rows": []},
        stream=True,
    )
```

### Errors before the first chunk

The streaming response produces the first rendered chunk before it sends the
`http.response.start` message. If rendering fails while producing that opening
chunk, the exception propagates through the normal Starlette middleware stack
and your exception handlers can still return an error page with an appropriate
status code. Once `http.response.start` and the first body chunk have been sent, a
failure in a later part of the template cannot change the status code; the
stream is aborted and the server closes the connection.

To make a whole page segment the first chunk, author the template so its first
rendered output corresponds to that segment. A convenient pattern is to wrap
each segment in a Jinja macro and call the first macro before emitting any
other output. The repository includes a runnable two-segment experiment in
`scripts/streaming_template_demo.py` backed by `tests/templates/admin_chunks.html`;
it fails the same template once in the first segment and once in the second and
records the response status and received byte counts in
`streaming_template_report.json`.

### Cancellation

Streaming follows the request lifecycle. When the client disconnects or the
response task is cancelled, iteration stops and the underlying Jinja generator
is closed deterministically, releasing template state. The response reuses
Starlette's `StreamingResponse` disconnect and cancellation handling, including the
ASGI spec version 2.4 path and the legacy disconnect task group.

::: starlette.templating.StreamingTemplateResponse
    options:
        show_root_heading: true
        heading_level: 4

[jinja2]: https://jinja.palletsprojects.com/en/3.0.x/api/?highlight=environment#writing-filters
[pathlike]: https://docs.python.org/3/library/os.html#os.PathLike
