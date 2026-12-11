"""
A Path-like interface for zipfiles.

This codebase is shared between zipfile.Path in the stdlib
and zipp in PyPI. See
https://github.com/python/importlib_metadata/wiki/Development-Methodology
for more detail.
"""

import functools
import io
import itertools
import os
import pathlib
import posixpath
import re
import stat
import struct
import zipfile

from ._functools import none_as, save_method_args
from .glob import Translator

__all__ = ['Path']


def _parents(path):
    """
    Given a path with elements separated by
    posixpath.sep, generate all parents of that path.

    >>> list(_parents('b/d'))
    ['b']
    >>> list(_parents('/b/d/'))
    ['/b']
    >>> list(_parents('b/d/f/'))
    ['b/d', 'b']
    >>> list(_parents('b'))
    []
    >>> list(_parents(''))
    []
    """
    return itertools.islice(_ancestry(path), 1, None)


def _ancestry(path):
    """
    Given a path with elements separated by
    posixpath.sep, generate all elements of that path.

    >>> list(_ancestry('b/d'))
    ['b/d', 'b']
    >>> list(_ancestry('/b/d/'))
    ['/b/d', '/b']
    >>> list(_ancestry('b/d/f/'))
    ['b/d/f', 'b/d', 'b']
    >>> list(_ancestry('b'))
    ['b']
    >>> list(_ancestry(''))
    []

    Multiple separators are treated like a single.

    >>> list(_ancestry('//b//d///f//'))
    ['//b//d///f', '//b//d', '//b']
    """
    path = path.rstrip(posixpath.sep)
    while path.rstrip(posixpath.sep):
        yield path
        path, _tail = posixpath.split(path)


_dedupe = dict.fromkeys
"""Deduplicate an iterable in original order"""


def _difference(minuend, subtrahend):
    """
    Return items in minuend not in subtrahend, retaining order
    with O(1) lookup.
    """
    return itertools.filterfalse(set(subtrahend).__contains__, minuend)


class InitializedState:
    """
    Mix-in to save the initialization state for pickling.
    """

    @save_method_args
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)

    def __getstate__(self):
        return self._saved___init__.args, self._saved___init__.kwargs

    def __setstate__(self, state):
        args, kwargs = state
        super().__init__(*args, **kwargs)


class CompleteDirs(InitializedState, zipfile.ZipFile):
    """
    A ZipFile subclass that ensures that implied directories
    are always included in the namelist.

    >>> list(CompleteDirs._implied_dirs(['foo/bar.txt', 'foo/bar/baz.txt']))
    ['foo/', 'foo/bar/']
    >>> list(CompleteDirs._implied_dirs(['foo/bar.txt', 'foo/bar/baz.txt', 'foo/bar/']))
    ['foo/']
    """

    @staticmethod
    def _implied_dirs(names):
        parents = itertools.chain.from_iterable(map(_parents, names))
        as_dirs = (p + posixpath.sep for p in parents)
        return _dedupe(_difference(as_dirs, names))

    def namelist(self):
        names = super().namelist()
        return names + list(self._implied_dirs(names))

    def _name_set(self):
        return set(self.namelist())

    def resolve_dir(self, name):
        """
        If the name represents a directory, return that name
        as a directory (with the trailing slash).
        """
        names = self._name_set()
        dirname = name + '/'
        dir_match = name not in names and dirname in names
        return dirname if dir_match else name

    def getinfo(self, name):
        """
        Supplement getinfo for implied dirs.
        """
        try:
            return super().getinfo(name)
        except KeyError:
            if not name.endswith('/') or name not in self._name_set():
                raise
            return zipfile.ZipInfo(filename=name)

    @classmethod
    def make(cls, source):
        """
        Given a source (filename or zipfile), return an
        appropriate CompleteDirs subclass.
        """
        if isinstance(source, CompleteDirs):
            return source

        if not isinstance(source, zipfile.ZipFile):
            return cls(source)

        # Only allow for FastLookup when supplied zipfile is read-only
        source.__class__ = cls if 'r' in source.mode else CompleteDirs
        return source

    @classmethod
    def inject(cls, zf: zipfile.ZipFile) -> zipfile.ZipFile:
        """
        Given a writable zip file zf, inject directory entries for
        any directories implied by the presence of children.
        """
        for name in cls._implied_dirs(zf.namelist()):
            zf.writestr(name, b"")
        return zf


class FastLookup(CompleteDirs):
    """
    ZipFile subclass to ensure implicit
    dirs exist and are resolved rapidly.
    """

    def namelist(self):
        return self._namelist

    @functools.cached_property
    def _namelist(self):
        return super().namelist()

    def _name_set(self):
        return self._name_set_prop

    @functools.cached_property
    def _name_set_prop(self):
        return super()._name_set()


def _extract_text_encoding(encoding=None, *args, **kwargs):
    stack_level = 3
    return io.text_encoding(encoding, stack_level), args, kwargs


class NestedArchiveError(zipfile.BadZipFile, EOFError):
    """Raised when a ZIP member cannot be read as a complete archive.

    The extra attributes locate the member and the boundary at which the
    archive could not be read.  ``offset`` is the outer-file offset closest
    to the failure, ``start`` and ``end`` describe the member's data range,
    and ``expected_end`` is the end implied by the outer central directory.
    """

    member = None
    offset = None
    start = None
    end = None
    expected_end = None


_zip_signatures = (
    b'PK\x03\x04',  # local file header
    b'PK\x05\x06',  # empty archive
    b'PK\x06\x06',  # ZIP64 end of central directory
    b'PK\x07\x08',  # spanning marker
)

_max_read = 64 * 1024

_missing = object()


class _MemberBounds:
    """The byte range occupied by a member's data in its outer file."""

    __slots__ = ('start', 'expected_end', 'outer_end')

    def __init__(self, start, expected_end, outer_end):
        self.start = start
        self.expected_end = expected_end
        self.outer_end = outer_end


def _member_bounds(path):
    """
    Determine where *path*'s member data starts and where it should end.

    The local header is inspected rather than the central directory alone,
    because the name and extra field lengths contribute to the data offset.
    """
    info = path.root.getinfo(path.at)
    fp = path.root.fp
    if fp is None:
        return _MemberBounds(info.header_offset, info.header_offset, info.header_offset)

    try:
        previous = fp.tell()
    except (AttributeError, OSError):
        previous = None

    try:
        fp.seek(info.header_offset)
        header = fp.read(zipfile.sizeFileHeader)
        if len(header) == zipfile.sizeFileHeader:
            fields = struct.unpack(zipfile.structFileHeader, header)
            name_len, extra_len = fields[10], fields[11]
            start = info.header_offset + zipfile.sizeFileHeader + name_len + extra_len
        else:
            start = info.header_offset + zipfile.sizeFileHeader

        expected_end = start + info.compress_size
        fp.seek(0, os.SEEK_END)
        outer_end = fp.tell()
    except (AttributeError, OSError, EOFError, struct.error):
        start = info.header_offset
        expected_end = info.header_offset + info.compress_size
        outer_end = expected_end
    finally:
        if previous is not None:
            try:
                fp.seek(previous)
            except (AttributeError, OSError):
                pass

    return _MemberBounds(start, expected_end, outer_end)


def _archive_error(path, bounds, offset, cause):
    """Build a locatable error for a member that cannot be a ZIP archive."""
    if offset is None or offset < 0 or offset > bounds.expected_end:
        offset = min(bounds.outer_end, bounds.expected_end)
    exc = NestedArchiveError(
        f"truncated or invalid ZIP member {path.at!r}: "
        f"data starts at offset {bounds.start}, expected to end at "
        f"offset {bounds.expected_end}, outer file ends at "
        f"offset {bounds.outer_end}; failed at offset {offset}"
    )
    exc.member = path.at
    exc.offset = offset
    exc.start = bounds.start
    exc.end = bounds.outer_end
    exc.expected_end = bounds.expected_end
    return exc


class _MemberStream(io.IOBase):
    """
    A bounded, seekable stream over a ZIP member.

    The stream deliberately delegates reads to the zipfile member stream.
    For stored members that means seeks are translated into reads at the
    corresponding outer offsets and the entire member is never materialized.
    """

    def __init__(self, stream, path, bounds, zip_like=False):
        self._stream = stream
        self._path = path
        self._bounds = bounds
        self._zip_like = zip_like
        self._validated = not zip_like

    def read(self, size=-1):
        if size is None or size < 0:
            chunks = []
            while True:
                chunk = self._read(_max_read)
                if not chunk:
                    break
                chunks.append(chunk)
            return b''.join(chunks)
        return self._read(size)

    def _read(self, size):
        try:
            return self._stream.read(size)
        except NestedArchiveError:
            raise
        except zipfile.BadZipFile as exc:
            offset = self._bounds.start + self.tell()
            raise _archive_error(self._path, self._bounds, offset, exc) from exc
        except EOFError as exc:
            offset = self._bounds.start + self.tell()
            raise _archive_error(self._path, self._bounds, offset, exc) from exc

    def read1(self, size=-1):
        return self.read(size)

    def readinto(self, buffer):
        data = self.read(len(buffer))
        buffer[: len(data)] = data
        return len(data)

    def seek(self, offset, whence=os.SEEK_SET):
        if whence == os.SEEK_END and not self._validated:
            self._validate_end()
        try:
            return self._stream.seek(offset, whence)
        except NestedArchiveError:
            raise
        except zipfile.BadZipFile as exc:
            offset = self._bounds.start + self.tell()
            raise _archive_error(self._path, self._bounds, offset, exc) from exc
        except EOFError as exc:
            offset = self._bounds.start + self.tell()
            raise _archive_error(self._path, self._bounds, offset, exc) from exc

    def _validate_end(self):
        """Ensure a zip-like member contains an end-of-central-directory."""
        try:
            size = self._stream.seek(0, os.SEEK_END)
            window = min(size, zipfile.sizeEndCentDir + 0xFFFF)
            self._stream.seek(size - window)
            tail = self._stream.read(window)
        except NestedArchiveError:
            raise
        except (zipfile.BadZipFile, EOFError) as exc:
            offset = self._bounds.start + self.tell()
            raise _archive_error(self._path, self._bounds, offset, exc) from exc
        pos = tail.rfind(b'PK\x05\x06')
        complete = False
        if pos >= 0 and len(tail) - pos >= zipfile.sizeEndCentDir:
            comment_len = struct.unpack_from('<H', tail, pos + 20)[0]
            complete = pos + zipfile.sizeEndCentDir + comment_len <= len(tail)
        if not complete:
            offset = min(self._bounds.outer_end, self._bounds.expected_end)
            raise _archive_error(self._path, self._bounds, offset, None)
        self._validated = True

    def tell(self):
        return self._stream.tell()

    def readable(self):
        return True

    def writable(self):
        return False

    def seekable(self):
        return True

    def close(self):
        if not self.closed:
            self._stream.close()
        super().close()

    def __getattr__(self, name):
        return getattr(self._stream, name)


def _looks_like_zip(path, pwd=None):
    """Return whether *path* starts with a ZIP signature."""
    try:
        stream = path.root.open(path.at, 'r', pwd=pwd)
    except KeyError:
        return False
    except NestedArchiveError:
        raise
    except (zipfile.BadZipFile, EOFError) as exc:
        bounds = _member_bounds(path)
        raise _archive_error(path, bounds, bounds.start, exc) from exc
    with stream:
        try:
            data = stream.read(max(map(len, _zip_signatures)))
        except NestedArchiveError:
            raise
        except zipfile.BadZipFile as exc:
            bounds = _member_bounds(path)
            raise _archive_error(path, bounds, bounds.start, exc) from exc
        except EOFError as exc:
            bounds = _member_bounds(path)
            raise _archive_error(path, bounds, bounds.start, exc) from exc
    return data in _zip_signatures


def _open_nested(path):
    """Open the member at *path* as a ZIP archive."""
    bounds = _member_bounds(path)
    try:
        member = path.root.open(path.at, 'r')
    except NestedArchiveError:
        raise
    except (zipfile.BadZipFile, EOFError) as exc:
        raise _archive_error(path, bounds, bounds.start, exc) from exc
    stream = _MemberStream(member, path, bounds)
    try:
        nested = zipfile.ZipFile(stream)
    except NestedArchiveError:
        stream.close()
        raise
    except (zipfile.BadZipFile, EOFError) as exc:
        offset = bounds.start + stream.tell()
        stream.close()
        raise _archive_error(path, bounds, offset, exc) from exc
    except BaseException:
        stream.close()
        raise
    nested.filename = str(path)
    return nested


class Path:
    """
    A :class:`importlib.resources.abc.Traversable` interface for zip files.

    Implements many of the features users enjoy from
    :class:`pathlib.Path`.

    Consider a zip file with this structure::

        .
        ├── a.txt
        └── b
            ├── c.txt
            └── d
                └── e.txt

    >>> data = io.BytesIO()
    >>> zf = zipfile.ZipFile(data, 'w')
    >>> zf.writestr('a.txt', 'content of a')
    >>> zf.writestr('b/c.txt', 'content of c')
    >>> zf.writestr('b/d/e.txt', 'content of e')
    >>> zf.filename = 'mem/abcde.zip'

    Path accepts the zipfile object itself or a filename

    >>> path = Path(zf)

    From there, several path operations are available.

    Directory iteration (including the zip file itself):

    >>> a, b = path.iterdir()
    >>> a
    Path('mem/abcde.zip', 'a.txt')
    >>> b
    Path('mem/abcde.zip', 'b/')

    name property:

    >>> b.name
    'b'

    join with divide operator:

    >>> c = b / 'c.txt'
    >>> c
    Path('mem/abcde.zip', 'b/c.txt')
    >>> c.name
    'c.txt'

    Read text:

    >>> c.read_text(encoding='utf-8')
    'content of c'

    existence:

    >>> c.exists()
    True
    >>> (b / 'missing.txt').exists()
    False

    Coercion to string:

    >>> import os
    >>> str(c).replace(os.sep, posixpath.sep)
    'mem/abcde.zip/b/c.txt'

    At the root, ``name``, ``filename``, and ``parent``
    resolve to the zipfile.

    >>> str(path)
    'mem/abcde.zip'
    >>> path.name
    'abcde.zip'
    >>> path.filename == pathlib.Path('mem/abcde.zip')
    True
    >>> str(path.parent)
    'mem'

    If the zipfile has no filename, such attributes are not
    valid and accessing them will raise an Exception.

    >>> zf.filename = None
    >>> path.name
    Traceback (most recent call last):
    ...
    TypeError: ...

    >>> path.filename
    Traceback (most recent call last):
    ...
    TypeError: ...

    >>> path.parent
    Traceback (most recent call last):
    ...
    TypeError: ...

    # workaround python/cpython#106763
    >>> pass
    """

    __repr = "{self.__class__.__name__}({self.root.filename!r}, {self.at!r})"

    def __init__(self, root, at=""):
        """
        Construct a Path from a ZipFile or filename.

        Note: When the source is an existing ZipFile object,
        its type (__class__) will be mutated to a
        specialized type. If the caller wishes to retain the
        original type, the caller should either create a
        separate ZipFile object or pass a filename.
        """
        if isinstance(root, Path):
            root = root._archive_root()
        self.root = FastLookup.make(root)
        self.at = at

    @staticmethod
    def _no_nested(required, at=''):
        if required:
            raise zipfile.BadZipFile(f"{at!r} is not a ZIP archive")
        return None

    def _nested_cache(self):
        """Return the nested-archive cache and key for this member."""
        try:
            info = self.root.getinfo(self.at)
        except KeyError:
            return None, None

        cache = getattr(self.root, '_zipp_nested_archives', None)
        if cache is None:
            cache = {}
            try:
                self.root._zipp_nested_archives = cache
            except AttributeError:
                cache = None

        key = (
            self.at,
            info.header_offset,
            info.compress_size,
            info.file_size,
            info.CRC,
        )
        return cache, key

    def _nested_archive(self, *, required=False):
        """
        Return this member opened as a ZIP archive, if it is one.

        Results are cached on the outer archive so that repeated path
        navigation does not repeatedly read and parse the same member.
        """
        if not self.at or self.at.endswith('/'):
            return self._no_nested(required, self.at)

        cache, key = self._nested_cache()
        if key is None:
            return self._no_nested(required, self.at)

        cached = cache.get(key, _missing) if cache is not None else _missing
        if cached is not _missing and cached is not None:
            if getattr(cached, 'fp', None) is not None:
                return cached

        nested = _open_nested(self) if _looks_like_zip(self) else None
        if cache is not None:
            cache[key] = nested
        if nested is not None:
            return nested
        if required:
            bounds = _member_bounds(self)
            offset = min(bounds.outer_end, bounds.expected_end)
            raise _archive_error(self, bounds, offset, None)
        return None

    def _archive_root(self):
        """Resolve this path to a ZipFile suitable as a Path root."""
        if not self.at:
            return self.root
        return self._nested_archive(required=True)

    def open_archive(self):
        """
        Return a Path rooted at this member's nested ZIP archive.

        Raises :class:`zipfile.BadZipFile` when the member is not a ZIP
        archive.
        """
        return self.__class__(self._nested_archive(required=True))

    as_archive = open_archive

    def is_archive(self):
        """Return whether this member is a readable nested ZIP archive."""
        return self._nested_archive() is not None

    def open_zipfile(self):
        """Return this member's nested archive as a :class:`zipfile.ZipFile`."""
        return self._nested_archive(required=True)

    as_zipfile = open_zipfile

    def __getattr__(self, name):
        """Expose ZipFile methods on a path that is an archive root."""
        if name.startswith('_'):
            raise AttributeError(name)
        root = self.__dict__.get('root')
        if root is None:
            raise AttributeError(name)
        if not self.__dict__.get('at'):
            return getattr(root, name)
        nested = self._nested_archive()
        if nested is not None:
            return getattr(nested, name)
        raise AttributeError(name)

    def __eq__(self, other):
        """
        >>> Path(zipfile.ZipFile(io.BytesIO(), 'w')) == 'foo'
        False
        """
        if self.__class__ is not other.__class__:
            return NotImplemented
        return (self.root, self.at) == (other.root, other.at)

    def __hash__(self):
        return hash((self.root, self.at))

    def open(self, mode='r', *args, pwd=None, **kwargs):
        """
        Open this entry as text or binary following the semantics
        of ``pathlib.Path.open()`` by passing arguments through
        to io.TextIOWrapper().
        """
        if self.is_dir():
            raise IsADirectoryError(self)
        zip_mode = mode[0]
        if zip_mode == 'r' and not self.exists():
            raise FileNotFoundError(self)
        zip_like = zip_mode == 'r' and _looks_like_zip(self, pwd)
        bounds = _member_bounds(self) if zip_mode == 'r' else None
        stream = self.root.open(self.at, zip_mode, pwd=pwd)
        if bounds is not None:
            stream = _MemberStream(stream, self, bounds, zip_like=zip_like)
        if 'b' in mode:
            if args or kwargs:
                raise ValueError("encoding args invalid for binary operation")
            return stream
        # Text mode:
        encoding, args, kwargs = _extract_text_encoding(*args, **kwargs)
        return io.TextIOWrapper(stream, encoding, *args, **kwargs)

    def _base(self):
        return pathlib.PurePosixPath(self.at) if self.at else self.filename

    @property
    def name(self):
        return self._base().name

    @property
    def suffix(self):
        return self._base().suffix

    @property
    def suffixes(self):
        return self._base().suffixes

    @property
    def stem(self):
        return self._base().stem

    @property
    def filename(self):
        return pathlib.Path(self.root.filename).joinpath(self.at)

    def read_text(self, *args, **kwargs):
        encoding, args, kwargs = _extract_text_encoding(*args, **kwargs)
        with self.open('r', encoding, *args, **kwargs) as strm:
            return strm.read()

    def read_bytes(self):
        with self.open('rb') as strm:
            return strm.read()

    def _is_child(self, path):
        return posixpath.dirname(path.at.rstrip("/")) == self.at.rstrip("/")

    def _next(self, at):
        return self.__class__(self.root, at)

    def is_dir(self):
        return not self.at or self.at.endswith("/")

    def is_file(self):
        return self.exists() and not self.is_dir()

    def exists(self):
        return self.at in self.root._name_set()

    def iterdir(self):
        nested = self._nested_archive()
        if nested is not None:
            return self.__class__(nested).iterdir()
        if not self.is_dir():
            raise NotADirectoryError("Can't listdir a file")
        subs = map(self._next, self.root.namelist())
        return filter(self._is_child, subs)

    def match(self, path_pattern):
        return pathlib.PurePosixPath(self.at).match(path_pattern)

    def is_symlink(self):
        """
        Return whether this path is a symlink.
        """
        info = self.root.getinfo(self.at)
        mode = info.external_attr >> 16
        return stat.S_ISLNK(mode)

    def glob(self, pattern):
        if not pattern:
            raise ValueError(f"Unacceptable pattern: {pattern!r}")

        nested = self._nested_archive()
        if nested is not None:
            return self.__class__(nested).glob(pattern)

        prefix = re.escape(self.at)
        tr = Translator(seps='/')
        matches = re.compile(prefix + tr.translate(pattern)).fullmatch
        return map(self._next, filter(matches, self.root.namelist()))

    def rglob(self, pattern):
        return self.glob(f'**/{pattern}')

    def relative_to(self, other, *extra):
        return posixpath.relpath(str(self), str(other.joinpath(*extra)))

    def __str__(self):
        root = none_as(self.root.filename, ':zipfile:')
        return posixpath.join(root, self.at) if self.at else root

    def __repr__(self):
        return self.__repr.format(self=self)

    def joinpath(self, *other):
        if not other:
            return self._next(self.root.resolve_dir(self.at))
        nested = self._nested_archive()
        if nested is not None:
            return self.__class__(nested).joinpath(*other)
        first, *rest = other
        next = posixpath.join(self.at, first)
        path = self._next(self.root.resolve_dir(next))
        return path.joinpath(*rest) if rest else path

    __truediv__ = joinpath

    @property
    def parent(self):
        if not self.at:
            return self.filename.parent
        parent_at = posixpath.dirname(self.at.rstrip('/'))
        if parent_at:
            parent_at += '/'
        return self._next(parent_at)
