from io import BytesIO
import os
from os.path import getmtime
import shutil
import tempfile
from time import gmtime
from email.utils import formatdate
from types import SimpleNamespace
import gzip

import pytest

from webob import static
from webob.request import Request, environ_from_url
from webob.response import Response
from webob.util import bytes_


def get_response(app, path="/", **req_kw):
    """Convenient function to query an application"""
    req = Request(environ_from_url(path), **req_kw)

    return req.get_response(app)


def create_file(content, *paths):
    """Convenient function to create a new file with some content"""
    path = os.path.join(*paths)
    with open(path, "wb") as fp:
        fp.write(bytes_(content))

    return path


class TestFileApp:
    def setup_method(self, method):
        fp = tempfile.NamedTemporaryFile(suffix=".py", delete=False)
        self.tempfile = fp.name
        fp.write(b"import this\n")
        fp.close()

    def tearDown(self):
        os.unlink(self.tempfile)

    def test_fileapp(self):
        app = static.FileApp(self.tempfile)
        resp1 = get_response(app)
        assert resp1.content_type in ("text/x-python", "text/plain")
        assert resp1.charset == "UTF-8"
        assert resp1.last_modified.timetuple() == gmtime(getmtime(self.tempfile))
        assert resp1.body == b"import this\n"

        resp2 = get_response(app)
        assert resp2.content_type in ("text/x-python", "text/plain")
        assert resp2.last_modified.timetuple() == gmtime(getmtime(self.tempfile))
        assert resp2.body == b"import this\n"

        resp3 = get_response(app, range=(7, 11))
        assert resp3.status_code == 206
        assert tuple(resp3.content_range)[:2] == (7, 11)
        assert resp3.last_modified.timetuple() == gmtime(getmtime(self.tempfile))
        assert resp3.body == bytes_("this")

    def test_unexisting_file(self):
        app = static.FileApp("/tmp/this/doesnt/exist")
        assert 404 == get_response(app).status_code

    def test_allowed_methods(self):
        app = static.FileApp(self.tempfile)

        # Alias
        def resp(method):
            return get_response(app, method=method)

        assert 200 == resp(method="GET").status_code
        assert 200 == resp(method="HEAD").status_code
        assert 405 == resp(method="POST").status_code
        # Actually any other method is not allowed
        assert 405 == resp(method="xxx").status_code

    def test_exception_while_opening_file(self):
        # Mock the built-in ``open()`` function to allow finner control about
        # what we are testing.
        def open_ioerror(*args, **kwargs):
            raise OSError()

        def open_oserror(*args, **kwargs):
            raise OSError()

        app = static.FileApp(self.tempfile)

        app._open = open_ioerror
        assert 403 == get_response(app).status_code

        app._open = open_oserror
        assert 403 == get_response(app).status_code

    def test_use_wsgi_filewrapper(self):
        class TestWrapper:
            __slots__ = ("file", "block_size")

            def __init__(self, file, block_size):
                self.file = file
                self.block_size = block_size

        environ = environ_from_url("/")
        environ["wsgi.file_wrapper"] = TestWrapper
        app = static.FileApp(self.tempfile)
        app_iter = Request(environ).get_response(app).app_iter

        assert isinstance(app_iter, TestWrapper)
        assert bytes_("import this\n") == app_iter.file.read()
        assert static.BLOCK_SIZE == app_iter.block_size


class InMemoryFiles:
    """In-memory stand-in for a small inventory of files.

    Every open() is tracked, so tests can prove that representations
    which are not selected are never opened and cannot leak handles.
    """

    def __init__(self, contents, mtimes=None):
        self.contents = dict(contents)
        self.mtimes = dict(mtimes or {})
        self.opened = []
        self.handles = []

    def stat(self, path):
        if path not in self.contents:
            raise FileNotFoundError(path)
        mtime = self.mtimes.get(path, 1600000000)
        return SimpleNamespace(
            st_size=len(self.contents[path]),
            st_mtime=mtime,
            st_mtime_ns=int(mtime * 1e9),
        )

    def open(self, path, mode="rb"):
        self.stat(path)  # fail like a real open() when the file is missing
        handle = BytesIO(self.contents[path])
        self.opened.append(path)
        self.handles.append(handle)
        return handle


class TestFileAppVariants:
    """Acceptance tests for explicit representation selection.

    The resource exists in two in-memory representations: a short ASCII
    original and its pre-compressed (gzip) copy.
    """

    def setup_method(self, method):
        self.original = b"hello world\n"
        self.compressed = gzip.compress(self.original)
        self.files = InMemoryFiles(
            {
                "data.txt": self.original,
                "data.txt.gz": self.compressed,
            },
            mtimes={"data.txt": 1600000000, "data.txt.gz": 1600000060},
        )
        self.app = static.FileApp("data.txt", variants={"gzip": "data.txt.gz"})
        self.app._stat = self.files.stat
        self.app._open = self.files.open

    def get(self, headers=None, **req_kw):
        return get_response(self.app, headers=headers or {}, **req_kw)

    def test_identity_served_without_accept_encoding(self):
        resp = self.get()
        assert resp.status_code == 200
        assert resp.body == self.original
        assert resp.content_encoding is None
        assert resp.content_length == len(self.original)
        assert resp.etag is not None
        assert list(resp.vary) == ["Accept-Encoding"]
        assert resp.last_modified.timetuple() == gmtime(1600000000)
        # the gzip variant was never opened
        assert self.files.opened == ["data.txt"]

    def test_gzip_served_when_accepted(self):
        resp = self.get({"Accept-Encoding": "gzip"})
        assert resp.status_code == 200
        assert resp.content_encoding == "gzip"
        assert resp.body == self.compressed
        assert resp.content_length == len(self.compressed)
        assert resp.etag is not None
        assert resp.last_modified.timetuple() == gmtime(1600000060)
        # the identity representation was never opened
        assert self.files.opened == ["data.txt.gz"]

    def test_variants_do_not_share_cache_tags(self):
        identity = self.get()
        gzipped = self.get({"Accept-Encoding": "gzip"})
        assert identity.etag != gzipped.etag

    def test_same_if_none_match_explains_200_and_304(self):
        identity_etag = self.get().etag
        gzip_etag = self.get({"Accept-Encoding": "gzip"}).etag

        # The same If-None-Match header is evaluated against the
        # representation selected for each request: a tag only matches
        # the representation it was issued for.
        resp = self.get(
            {"Accept-Encoding": "gzip", "If-None-Match": gzip_etag},
        )
        assert resp.status_code == 304
        assert resp.etag == gzip_etag
        resp = self.get(
            {"Accept-Encoding": "identity", "If-None-Match": gzip_etag},
        )
        assert resp.status_code == 200
        assert resp.body == self.original

        resp = self.get(
            {"Accept-Encoding": "identity", "If-None-Match": identity_etag},
        )
        assert resp.status_code == 304
        assert resp.etag == identity_etag
        resp = self.get(
            {"Accept-Encoding": "gzip", "If-None-Match": identity_etag},
        )
        assert resp.status_code == 200
        assert resp.body == self.compressed

    def test_if_modified_since_uses_selected_representations_mtime(self):
        # The gzip copy is newer than the original; the same
        # If-Modified-Since header therefore validates one representation
        # but not the other.
        since = formatdate(1600000030, usegmt=True)
        resp = self.get({"Accept-Encoding": "gzip", "If-Modified-Since": since})
        assert resp.status_code == 200
        resp = self.get(
            {"Accept-Encoding": "identity", "If-Modified-Since": since},
        )
        assert resp.status_code == 304

    def test_range_applies_to_selected_representation(self):
        resp = self.get({"Accept-Encoding": "gzip"}, range=(0, 4))
        assert resp.status_code == 206
        assert tuple(resp.content_range)[:2] == (0, 4)
        assert resp.content_range.length == len(self.compressed)
        assert resp.body == self.compressed[:4]

        resp = self.get(range=(0, 5))
        assert resp.status_code == 206
        assert resp.content_range.length == len(self.original)
        assert resp.body == self.original[:5]

    def test_if_range_checked_against_selected_representation(self):
        gzip_etag = self.get({"Accept-Encoding": "gzip"}).etag
        identity_etag = self.get().etag

        # If-Range carries the gzip variant's tag: the range applies to
        # the gzip representation only.
        resp = self.get(
            {"Accept-Encoding": "gzip", "If-Range": gzip_etag},
            range=(0, 4),
        )
        assert resp.status_code == 206
        assert resp.body == self.compressed[:4]

        # A tag from another variant does not match: the full selected
        # representation is sent instead of a partial one computed
        # against stale bytes.
        resp = self.get(
            {"Accept-Encoding": "gzip", "If-Range": identity_etag},
            range=(0, 4),
        )
        assert resp.status_code == 200
        assert resp.body == self.compressed

    def test_unavailable_variant_falls_back_to_identity(self):
        del self.files.contents["data.txt.gz"]
        resp = self.get({"Accept-Encoding": "gzip"})
        assert resp.status_code == 200
        assert resp.content_encoding is None
        assert resp.body == self.original
        assert self.files.opened == ["data.txt"]

    def test_identity_refused_selects_variant(self):
        resp = self.get({"Accept-Encoding": "identity;q=0, gzip"})
        assert resp.status_code == 200
        assert resp.content_encoding == "gzip"
        assert resp.body == self.compressed

    def test_no_acceptable_representation_is_406(self):
        resp = self.get({"Accept-Encoding": "identity;q=0, gzip;q=0"})
        assert resp.status_code == 406
        # nothing was opened
        assert self.files.opened == []

    def test_conditional_response_does_not_leak_file_handle(self):
        gzip_etag = self.get({"Accept-Encoding": "gzip"}).etag
        handle_count = len(self.files.handles)

        environ = environ_from_url("/")
        environ["HTTP_ACCEPT_ENCODING"] = "gzip"
        environ["HTTP_IF_NONE_MATCH"] = gzip_etag
        statuses = []

        def start_response(status, headers, exc_info=None):
            statuses.append(status)

        app_iter = self.app(environ, start_response)
        assert statuses == ["304 Not Modified"]
        # A compliant WSGI server closes the app_iter...
        app_iter.close()
        # ...which must release the selected representation's handle.
        new_handles = self.files.handles[handle_count:]
        assert len(new_handles) == 1
        assert new_handles[0].closed


class TestFileIter:
    def test_empty_file(self):
        fp = BytesIO()
        fi = static.FileIter(fp)
        pytest.raises(StopIteration, next, iter(fi))

    def test_seek(self):
        fp = BytesIO(bytes_("0123456789"))
        i = static.FileIter(fp).app_iter_range(seek=4)

        assert bytes_("456789") == next(i)
        pytest.raises(StopIteration, next, i)

    def test_limit(self):
        fp = BytesIO(bytes_("0123456789"))
        i = static.FileIter(fp).app_iter_range(limit=4)

        assert bytes_("0123") == next(i)
        pytest.raises(StopIteration, next, i)

    def test_limit_and_seek(self):
        fp = BytesIO(bytes_("0123456789"))
        i = static.FileIter(fp).app_iter_range(limit=4, seek=1)

        assert bytes_("123") == next(i)
        pytest.raises(StopIteration, next, i)

    def test_multiple_reads(self):
        fp = BytesIO(bytes_("012"))
        i = static.FileIter(fp).app_iter_range(block_size=1)

        assert bytes_("0") == next(i)
        assert bytes_("1") == next(i)
        assert bytes_("2") == next(i)
        pytest.raises(StopIteration, next, i)

    def test_seek_bigger_than_limit(self):
        fp = BytesIO(bytes_("0123456789"))
        i = static.FileIter(fp).app_iter_range(limit=1, seek=2)

        # XXX: this should not return anything actually, since we are starting
        # to read after the place we wanted to stop.
        assert bytes_("23456789") == next(i)
        pytest.raises(StopIteration, next, i)

    def test_limit_is_zero(self):
        fp = BytesIO(bytes_("0123456789"))
        i = static.FileIter(fp).app_iter_range(limit=0)

        pytest.raises(StopIteration, next, i)


class TestDirectoryApp:
    def setup_method(self, method):
        self.test_dir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.test_dir)

    def test_empty_directory(self):
        app = static.DirectoryApp(self.test_dir)
        assert 404 == get_response(app).status_code
        assert 404 == get_response(app, "/foo").status_code

    def test_serve_file(self):
        app = static.DirectoryApp(self.test_dir)
        create_file("abcde", self.test_dir, "bar")
        assert 404 == get_response(app).status_code
        assert 404 == get_response(app, "/foo").status_code

        resp = get_response(app, "/bar")
        assert 200 == resp.status_code
        assert bytes_("abcde") == resp.body

    def test_dont_serve_file_in_parent_directory(self):
        # We'll have:
        #   /TEST_DIR/
        #   /TEST_DIR/bar
        #   /TEST_DIR/foo/   <- serve this directory
        create_file("abcde", self.test_dir, "bar")
        serve_path = os.path.join(self.test_dir, "foo")
        os.mkdir(serve_path)
        app = static.DirectoryApp(serve_path)

        # The file exists, but is outside the served dir.
        assert 403 == get_response(app, "/../bar").status_code

    def test_dont_leak_parent_directory_file_existance(self):
        # We'll have:
        #   /TEST_DIR/
        #   /TEST_DIR/foo/   <- serve this directory
        serve_path = os.path.join(self.test_dir, "foo")
        os.mkdir(serve_path)
        app = static.DirectoryApp(serve_path)

        # The file exists, but is outside the served dir.
        assert 403 == get_response(app, "/../bar2").status_code

    def test_file_app_arguments(self):
        app = static.DirectoryApp(self.test_dir, content_type="xxx/yyy")
        create_file("abcde", self.test_dir, "bar")

        resp = get_response(app, "/bar")
        assert 200 == resp.status_code
        assert "xxx/yyy" == resp.content_type

    def test_file_app_factory(self):
        def make_fileapp(*args, **kwargs):
            make_fileapp.called = True

            return Response()

        make_fileapp.called = False

        app = static.DirectoryApp(self.test_dir)
        app.make_fileapp = make_fileapp
        create_file("abcde", self.test_dir, "bar")

        get_response(app, "/bar")
        assert make_fileapp.called

    def test_must_serve_directory(self):
        serve_path = create_file("abcde", self.test_dir, "bar")
        pytest.raises(IOError, static.DirectoryApp, serve_path)

    def test_index_page(self):
        os.mkdir(os.path.join(self.test_dir, "index-test"))
        create_file(bytes_("index"), self.test_dir, "index-test", "index.html")
        app = static.DirectoryApp(self.test_dir)
        resp = get_response(app, "/index-test")
        assert resp.status_code == 301
        assert resp.location.endswith("/index-test/")
        resp = get_response(app, "/index-test?test")
        assert resp.location.endswith("/index-test/?test")
        resp = get_response(app, "/index-test/")
        assert resp.status_code == 200
        assert resp.body == bytes_("index")
        assert resp.content_type == "text/html"
        resp = get_response(app, "/index-test/index.html")
        assert resp.status_code == 200
        assert resp.body == bytes_("index")
        redir_app = static.DirectoryApp(self.test_dir, hide_index_with_redirect=True)
        resp = get_response(redir_app, "/index-test/index.html")
        assert resp.status_code == 301
        assert resp.location.endswith("/index-test/")
        resp = get_response(redir_app, "/index-test/index.html?test")
        assert resp.location.endswith("/index-test/?test")
        page_app = static.DirectoryApp(self.test_dir, index_page="something-else.html")
        assert get_response(page_app, "/index-test/").status_code == 404
