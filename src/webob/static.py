import mimetypes
import os

from webob import exc
from webob.dec import wsgify
from webob.response import Response

__all__ = ["FileApp", "DirectoryApp"]

mimetypes._winreg = None  # do not load mimetypes from windows registry
mimetypes.add_type(
    "text/javascript", ".js"
)  # stdlib default is application/x-javascript
mimetypes.add_type("image/x-icon", ".ico")  # not among defaults

BLOCK_SIZE = 1 << 16


class FileApp:
    """An application that will send the file at the given filename.

    Adds a mime type based on `mimetypes.guess_type()`.

    Pre-compressed variants of the same resource (for example a ``.gz``
    copy kept next to the original) can be offered through the `variants`
    mapping of content-coding to filename::

        FileApp("style.css", variants={"gzip": "style.css.gz"})

    When variants are configured, the representation to serve is selected
    explicitly for every request: the request's ``Accept-Encoding`` is
    matched (per :rfc:`RFC 7231, section 5.3.4 <7231#section-5.3.4>`)
    against the representations actually available on the server, and the
    response is then bound to the *selected* representation's own entity
    tag, content length and last modification time.  Conditional requests
    (``If-None-Match``, ``If-Modified-Since``, ``If-Range``) and single
    ``Range`` requests are therefore evaluated against the representation
    that is actually served, and variants never share cache tags.  Only
    the selected representation's file is opened; alternative
    representations are probed with ``os.stat`` alone, so unselected
    variants cannot leak file handles.
    """

    def __init__(self, filename, variants=None, **kw):
        self.filename = filename
        self.variants = dict(variants) if variants else {}
        content_type, content_encoding = mimetypes.guess_type(filename)
        kw.setdefault("content_type", content_type)
        kw.setdefault("content_encoding", content_encoding)
        kw.setdefault("accept_ranges", "bytes")
        self.kw = kw
        # Used for testing purpose
        self._open = open
        self._stat = os.stat

    @wsgify
    def __call__(self, req):
        if req.method not in ("GET", "HEAD"):
            return exc.HTTPMethodNotAllowed("You cannot %s a file" % req.method)
        try:
            representations = self._available_representations()
        except OSError as e:
            msg = f"Can't open {self.filename!r}: {e}"
            return exc.HTTPNotFound(comment=msg)

        etag = None
        if self.variants:
            selected = self._select_representation(req, representations)
            if selected is None:
                return exc.HTTPNotAcceptable(
                    "No representation of this resource is acceptable " "to the client"
                )
            content_encoding, filename, stat = selected
            etag = self._make_etag(content_encoding, stat)
        else:
            content_encoding, filename, stat = representations[0]

        try:
            file = self._open(filename, "rb")
        except OSError as e:
            msg = "You are not permitted to view this file (%s)" % e
            return exc.HTTPForbidden(msg)

        if "wsgi.file_wrapper" in req.environ:
            app_iter = req.environ["wsgi.file_wrapper"](file, BLOCK_SIZE)
        else:
            app_iter = FileIter(file)

        kw = dict(self.kw)
        if content_encoding is not None:
            kw["content_encoding"] = content_encoding
        if etag is not None:
            kw["etag"] = etag

        resp = Response(
            app_iter=app_iter,
            content_length=stat.st_size,
            last_modified=stat.st_mtime,
            **kw,
        )
        if self.variants:
            # Variants of the same URL carry different entity tags, so
            # caches must key on Accept-Encoding and must not reuse a
            # cached variant for a request that selected another one.
            vary = list(resp.vary or [])
            if not any(value.lower() == "accept-encoding" for value in vary):
                vary.append("Accept-Encoding")
            resp.vary = vary

        return resp.conditional_response_app

    def _available_representations(self):
        """Return the representations of this resource available locally.

        Returns a list of ``(content_encoding, filename, stat_result)``
        tuples, starting with the identity representation (the file
        itself, ``content_encoding`` is ``None``).  Availability is
        decided by ``os.stat`` alone: nothing is opened at this stage, so
        representations that end up not being served cannot leak handles.

        Raises ``OSError`` if the identity representation is missing.
        """

        representations = [(None, self.filename, self._stat(self.filename))]
        for content_encoding, filename in self.variants.items():
            try:
                stat = self._stat(filename)
            except OSError:
                continue
            representations.append((content_encoding, filename, stat))

        return representations

    def _select_representation(self, req, representations):
        """Pick the representation best matching the request.

        Returns the ``(content_encoding, filename, stat_result)`` tuple
        with the highest ``Accept-Encoding`` qvalue, preferring encoded
        representations on ties, or ``None`` if no available
        representation is acceptable to the client.
        """

        parsed = req.accept_encoding.parsed
        best = None
        best_key = None
        for representation in representations:
            content_encoding = representation[0]
            qvalue = _accept_encoding_qvalue(parsed, content_encoding)
            if qvalue <= 0:
                continue
            key = (qvalue, content_encoding is not None)
            if best_key is None or key > best_key:
                best = representation
                best_key = key

        return best

    def _make_etag(self, content_encoding, stat):
        """Entity tag bound to a single representation of the resource.

        Derived from the representation file's own mtime and size, with
        the content-coding appended for encoded variants, so variants of
        the same resource never share a cache tag.
        """

        mtime_ns = getattr(stat, "st_mtime_ns", None)
        if mtime_ns is None:
            mtime_ns = int(stat.st_mtime * 1e9)
        tag = f"{mtime_ns:x}-{stat.st_size:x}"
        if content_encoding is not None:
            tag += f"-{content_encoding}"

        return f'"{tag}"'


def _accept_encoding_qvalue(parsed, content_encoding):
    """Qvalue of a representation per :rfc:`7231#section-5.3.4`.

    `parsed` is the parsed ``Accept-Encoding`` header (a list of
    ``(codings, qvalue)`` tuples) or ``None`` when the header is missing
    or invalid.  `content_encoding` is ``None`` for the identity
    representation.
    """

    if parsed is None:
        # Without a valid Accept-Encoding header, only the identity
        # representation is served by default.
        return 1.0 if content_encoding is None else 0.0
    star = None
    for token, qvalue in parsed:
        token = token.lower()
        if content_encoding is None and token == "identity":
            return qvalue
        if content_encoding is not None and token == content_encoding:
            return qvalue
        if token == "*":
            star = qvalue
    if content_encoding is None:
        # identity is acceptable unless explicitly excluded
        return star if star is not None else 1.0

    return star if star is not None else 0.0


class FileIter:
    def __init__(self, file):
        self.file = file

    def close(self):
        # Called when the response finishes without consuming the
        # iterator (e.g. a 304 or 416 conditional response), so the
        # file handle is not leaked.
        self.file.close()

    def app_iter_range(self, seek=None, limit=None, block_size=None):
        """Iter over the content of the file.

        You can set the `seek` parameter to read the file starting from a
        specific position.

        You can set the `limit` parameter to read the file up to specific
        position.

        Finally, you can change the number of bytes read at once by setting the
        `block_size` parameter.
        """

        if block_size is None:
            block_size = BLOCK_SIZE

        if seek:
            self.file.seek(seek)
            if limit is not None:
                limit -= seek
        try:
            while True:
                data = self.file.read(
                    min(block_size, limit) if limit is not None else block_size
                )
                if not data:
                    return
                yield data
                if limit is not None:
                    limit -= len(data)
                    if limit <= 0:
                        return
        finally:
            self.file.close()

    __iter__ = app_iter_range


class DirectoryApp:
    """An application that serves up the files in a given directory.

    This will serve index files (by default ``index.html``), or set
    ``index_page=None`` to disable this.  If you set
    ``hide_index_with_redirect=True`` (it defaults to False) then
    requests to, e.g., ``/index.html`` will be redirected to ``/``.

    To customize `FileApp` instances creation (which is what actually
    serves the responses), override the `make_fileapp` method.
    """

    def __init__(
        self, path, index_page="index.html", hide_index_with_redirect=False, **kw
    ):
        self.path = os.path.abspath(path)
        if not self.path.endswith(os.path.sep):
            self.path += os.path.sep
        if not os.path.isdir(self.path):
            raise OSError("Path does not exist or is not directory: %r" % self.path)
        self.index_page = index_page
        self.hide_index_with_redirect = hide_index_with_redirect
        self.fileapp_kw = kw

    def make_fileapp(self, path):
        return FileApp(path, **self.fileapp_kw)

    @wsgify
    def __call__(self, req):
        path = os.path.abspath(os.path.join(self.path, req.path_info.lstrip("/")))
        if os.path.isdir(path) and self.index_page:
            return self.index(req, path)
        if (
            self.index_page
            and self.hide_index_with_redirect
            and path.endswith(os.path.sep + self.index_page)
        ):
            new_url = req.path_url.rsplit("/", 1)[0]
            new_url += "/"
            if req.query_string:
                new_url += "?" + req.query_string
            return Response(status=301, location=new_url)
        if not path.startswith(self.path):
            return exc.HTTPForbidden()
        elif not os.path.isfile(path):
            return exc.HTTPNotFound(comment=path)
        else:
            return self.make_fileapp(path)

    def index(self, req, path):
        index_path = os.path.join(path, self.index_page)
        if not os.path.isfile(index_path):
            return exc.HTTPNotFound(comment=index_path)
        if not req.path_info.endswith("/"):
            url = req.path_url + "/"
            if req.query_string:
                url += "?" + req.query_string
            return Response(status=301, location=url)
        return self.make_fileapp(index_path)
