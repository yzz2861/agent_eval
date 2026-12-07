"""Self-contained, read-only retention collections for cache migration."""

from collections.abc import Mapping
import copy
import hashlib
import importlib
import json
import math
import os
from pathlib import Path
import pickle
import shutil
import time
import uuid

from .core import ENOVAL, Cache

MANIFEST_NAME = 'retention-manifest.json'
SOURCE_MANIFEST_NAME = 'source-manifest.json'
FILES_MANIFEST_NAME = 'files-manifest.json'
FORMAT = 'diskcache-retention-collection/1'
DEFAULT_PAGE_SIZE = 100


class RetentionError(Exception):
    """Raised when a retention collection cannot be created or opened."""


class RetentionClosedError(RetentionError):
    """Raised when a collection is used after its backend is closed."""


def _as_tuple(value):
    if value is None:
        return ()
    if isinstance(value, (str, bytes, bytearray, memoryview)):
        return (value,)
    try:
        return tuple(value)
    except TypeError:
        return (value,)


def _sha256_file(path):
    digest = hashlib.sha256()
    with open(path, 'rb') as reader:
        while True:
            chunk = reader.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _copy_file_hashed(source, destination):
    digest = hashlib.sha256()
    size = 0
    with open(source, 'rb') as reader, open(destination, 'wb') as writer:
        while True:
            chunk = reader.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
            size += len(chunk)
            writer.write(chunk)
    return size, digest.hexdigest()


def _inline_digest(mode, value):
    if isinstance(value, (bytes, bytearray, memoryview)):
        payload = bytes(value)
    else:
        try:
            payload = pickle.dumps((mode, value),
                                   protocol=pickle.HIGHEST_PROTOCOL)
        except Exception:
            payload = repr((mode, value)).encode('utf-8')
    return hashlib.sha256(payload).hexdigest()


def _version(rowid, store_time, digest):
    timestamp = '{:.6f}'.format(float(store_time or 0.0)).replace('.', '')
    return 'ret-{:012d}-{}-{}'.format(int(rowid), timestamp, digest[:16])


def _disk_settings(cache):
    rows = cache._sql(
        'SELECT key, value FROM Settings WHERE key LIKE ?', ('disk_%',)
    ).fetchall()
    return {key: value for key, value in rows}


def _resolve_disk_class(class_path):
    module_name, _, class_name = class_path.rpartition('.')
    if not module_name:
        raise RetentionError('invalid Disk class path: %s' % class_path)
    module = importlib.import_module(module_name)
    disk_class = module
    for part in class_name.split('.'):
        disk_class = getattr(disk_class, part)
    return disk_class


def _write_json_atomic(path, data):
    temporary = path.with_name(path.name + '.tmp')
    with temporary.open('w', encoding='utf-8') as writer:
        json.dump(
            data, writer, ensure_ascii=False, indent=2,
            sort_keys=True, default=str,
        )
    os.replace(temporary, path)


def build_file_manifest(directory, include_manifest=False):
    """Return sorted file records with path, size, and SHA-256."""
    root = Path(directory)
    records = []
    for path in sorted(item for item in root.rglob('*') if item.is_file()):
        relative = path.relative_to(root).as_posix()
        if not include_manifest and relative == MANIFEST_NAME:
            continue
        records.append({
            'path': relative,
            'size': path.stat().st_size,
            'sha256': _sha256_file(path),
        })
    return records


def reconcile_manifests(source_files, retained_files):
    """Compare source and retained file lists keyed by source rowid."""
    source_by_rowid = {item['rowid']: item for item in source_files}
    retained_by_rowid = {item['rowid']: item for item in retained_files}
    matched = []
    missing = []
    mismatched = []
    for rowid, source in source_by_rowid.items():
        retained = retained_by_rowid.get(rowid)
        if retained is None:
            missing.append(rowid)
        elif (source.get('sha256') != retained.get('sha256')
              or source.get('size') != retained.get('size')):
            mismatched.append({'rowid': rowid, 'source': source,
                               'retained': retained})
        else:
            matched.append(rowid)
    extra = sorted(set(retained_by_rowid) - set(source_by_rowid))
    return {
        'ok': not missing and not mismatched,
        'matched': sorted(matched),
        'missing': sorted(missing),
        'mismatched': mismatched,
        'extra': extra,
    }


class RetentionEntry(Mapping):
    """One immutable snapshot entry and its migration version."""

    __slots__ = ('_collection', '_row', '_metadata')

    def __init__(self, collection, row, metadata):
        self._collection = collection
        self._row = row
        self._metadata = metadata

    @property
    def rowid(self):
        return self._row[0]

    @property
    def key(self):
        return self._collection.backend.disk.get(self._row[1], self._row[2])

    @property
    def version(self):
        return self._metadata['version']

    @property
    def tag(self):
        return self._metadata.get('tag')

    @property
    def store_time(self):
        return self._metadata.get('store_time')

    @property
    def source_expire_time(self):
        return self._metadata.get('source_expire_time')

    @property
    def mode(self):
        return self._metadata.get('mode')

    @property
    def filename(self):
        return self._metadata.get('filename')

    @property
    def size(self):
        return self._metadata.get('size')

    @property
    def sha256(self):
        return self._metadata.get('sha256')

    @property
    def revision(self):
        return self.rowid, self.store_time, self.sha256

    @property
    def value(self):
        return self._collection.get(self.key)

    def read(self):
        """Open the retained value as a binary file when stored on disk."""
        return self._collection.read(self.key)

    def as_dict(self):
        return {
            'rowid': self.rowid,
            'key': self.key,
            'version': self.version,
            'tag': self.tag,
            'store_time': self.store_time,
            'source_expire_time': self.source_expire_time,
            'mode': self.mode,
            'filename': self.filename,
            'size': self.size,
            'sha256': self.sha256,
        }

    def __getitem__(self, name):
        if name == 'key':
            return self.key
        if name == 'value':
            return self.value
        if name in self._metadata:
            return self._metadata[name]
        return self.as_dict()[name]

    def __iter__(self):
        return iter(('rowid', 'key', 'version', 'tag', 'store_time',
                     'source_expire_time', 'mode', 'filename', 'size',
                     'sha256'))

    def __len__(self):
        return 10

    def __repr__(self):
        return 'RetentionEntry(version={!r}, key={!r})'.format(
            self.version, self.key)


class RetentionPage:
    """A page of retention entries and a stable rowid cursor."""

    def __init__(self, entries, cursor, next_cursor):
        self.entries = list(entries)
        self.cursor = cursor
        self.next_cursor = next_cursor

    def __iter__(self):
        return iter(self.entries)

    def __len__(self):
        return len(self.entries)

    def __getitem__(self, index):
        return self.entries[index]

    def __repr__(self):
        return 'RetentionPage(count={}, next_cursor={!r})'.format(
            len(self.entries), self.next_cursor)


class RetentionCollection:
    """Read-only, independently retained snapshot of selected cache rows."""

    def __init__(self, directory, backend=None, manifest=None):
        self._directory = Path(directory)
        self._manifest_path = self._directory / MANIFEST_NAME
        if manifest is None:
            manifest = json.loads(
                self._manifest_path.read_text(encoding='utf-8'))
        self._manifest = manifest
        self._backend = backend
        self._closed = False
        self._entries_by_rowid = {
            item['rowid']: item for item in self._manifest.get('entries', [])
        }

    @classmethod
    def open(cls, directory):
        """Open a previously created retention collection."""
        root = Path(directory)
        manifest = json.loads(
            (root / MANIFEST_NAME).read_text(encoding='utf-8'))
        backend = cls._backend_from_manifest(root, manifest)
        return cls(root, backend=backend, manifest=manifest)

    @staticmethod
    def _backend_from_manifest(root, manifest):
        disk_profile = manifest.get('disk') or {}
        disk_class = _resolve_disk_class(
            disk_profile.get('class', 'diskcache.core.Disk'))
        settings = dict(disk_profile.get('settings') or {})
        return Cache(str(root), disk=disk_class, eviction_policy='none',
                     statistics=0, **settings)

    @property
    def directory(self):
        return os.fspath(self._directory)

    @property
    def backend(self):
        if self._backend is None:
            if self._closed:
                raise RetentionClosedError('retention collection is closed')
            self._backend = self._backend_from_manifest(
                self._directory, self._manifest)
        return self._backend

    @property
    def manifest(self):
        return copy.deepcopy(self._manifest)

    @property
    def collection_id(self):
        return self._manifest.get('collection_id')

    @property
    def name(self):
        return self._manifest.get('name')

    @property
    def created_at(self):
        return self._manifest.get('created_at')

    @property
    def ttl_seconds(self):
        return self._manifest.get('ttl_seconds')

    @property
    def retain_until(self):
        return self._manifest.get('retain_until')

    @property
    def closed(self):
        return self._closed

    def is_expired(self, now=None):
        retain_until = self.retain_until
        if retain_until is None:
            return False
        current = time.time() if now is None else now
        return current >= float(retain_until)

    def __len__(self):
        return len(self._entries_by_rowid)

    def _ensure_open(self):
        if self._closed:
            raise RetentionClosedError('retention collection is closed')

    def get(self, key, default=None, read=False, tag=False,
            expire_time=False):
        """Return a retained value without touching the source cache."""
        self._ensure_open()
        backend = self.backend
        db_key, raw = backend.disk.put(key)
        row = backend._sql(
            'SELECT rowid, tag FROM Cache WHERE key = ? AND raw = ?',
            (db_key, raw),
        ).fetchone()
        if row is None:
            value = default
            db_tag = None
            source_expire_time = None
            metadata = {}
        else:
            rowid, db_tag = row
            metadata = self._entries_by_rowid.get(rowid, {})
            value = backend.get(key, default=ENOVAL, read=read)
            if value is ENOVAL:
                value = default
            source_expire_time = metadata.get('source_expire_time')
            db_tag = metadata.get('tag', db_tag)

        if expire_time and tag:
            return value, source_expire_time, db_tag
        if expire_time:
            return value, source_expire_time
        if tag:
            return value, db_tag
        return value

    def read(self, key):
        """Return a binary file handle for a retained large value."""
        self._ensure_open()
        handle = self.get(key, default=ENOVAL, read=True)
        if handle is ENOVAL:
            raise KeyError(key)
        return handle

    def __getitem__(self, key):
        value = self.get(key, default=ENOVAL)
        if value is ENOVAL:
            raise KeyError(key)
        return value

    def __contains__(self, key):
        self._ensure_open()
        return key in self.backend

    def iterkeys(self, reverse=False):
        """Iterate retained keys in database rowid order."""
        self._ensure_open()
        return self.backend.iterkeys(reverse=reverse)

    def keys(self):
        return list(self.iterkeys())

    def version_for(self, key):
        """Return the retained version token for key or None."""
        self._ensure_open()
        backend = self.backend
        db_key, raw = backend.disk.put(key)
        row = backend._sql(
            'SELECT rowid FROM Cache WHERE key = ? AND raw = ?',
            (db_key, raw),
        ).fetchone()
        if row is None:
            return None
        return self._entries_by_rowid.get(row[0], {}).get('version')

    def items(self):
        for key in self.iterkeys():
            yield key, self[key]

    def page(self, cursor=None, limit=None):
        """Return one stable rowid-ordered page of retention entries."""
        self._ensure_open()
        if limit is None:
            limit = int(self._manifest.get('page_size', DEFAULT_PAGE_SIZE))
        if (isinstance(limit, bool) or not isinstance(limit, int)
                or limit < 1):
            raise ValueError('page limit must be a positive integer')
        if cursor is None:
            cursor = 0
        cursor = int(cursor)
        rows = self.backend._sql(
            'SELECT rowid, key, raw, store_time, expire_time, tag, size, '
            'mode, filename, value FROM Cache '
            'WHERE rowid > ? ORDER BY rowid ASC LIMIT ?',
            (cursor, limit),
        ).fetchall()
        entries = [
            RetentionEntry(self, row, self._entries_by_rowid.get(row[0], {}))
            for row in rows
        ]
        next_cursor = rows[-1][0] if len(rows) == limit else None
        return RetentionPage(entries, cursor, next_cursor)

    def iter_pages(self, page_size=None):
        """Yield pages until all entries are read."""
        if page_size is None:
            page_size = int(self._manifest.get('page_size',
                                               DEFAULT_PAGE_SIZE))
        cursor = None
        while True:
            page = self.page(cursor=cursor, limit=page_size)
            if not page.entries:
                return
            yield page
            if page.next_cursor is None:
                return
            cursor = page.next_cursor

    def entries(self, page_size=None):
        """Yield all retention entries."""
        for page in self.iter_pages(page_size=page_size):
            for entry in page.entries:
                yield entry

    def file_manifest(self):
        return copy.deepcopy(self._manifest.get('files', []))

    def source_manifest(self):
        return copy.deepcopy(self._manifest.get('source_files', []))

    def reconcile(self):
        """Compare captured source and retained file hashes."""
        return reconcile_manifests(self.source_manifest(),
                                    self.file_manifest())

    def verify(self):
        """Verify retained files and return a list of problems."""
        problems = []
        for record in self.file_manifest():
            path = self._directory / record['path']
            if not path.is_file():
                problems.append('missing retained file: %s' % record['path'])
                continue
            if path.stat().st_size != record['size']:
                problems.append('wrong size: %s' % record['path'])
            if _sha256_file(path) != record['sha256']:
                problems.append('wrong sha256: %s' % record['path'])
        count = self.backend._sql('SELECT COUNT(*) FROM Cache').fetchone()[0]
        if count != len(self):
            problems.append('entry count mismatch: %d != %d'
                            % (count, len(self)))
        return problems

    def close(self):
        """Close the collection database while retaining its files."""
        if self._backend is not None:
            self._backend.close()
            self._backend = None
        self._closed = True

    def end(self):
        """End browsing and close handles while retaining files."""
        self.close()

    def release(self):
        """Close and delete the complete retention directory."""
        self.close()
        if self._directory.exists():
            shutil.rmtree(self._directory)
            return True
        return False

    def reclaim(self):
        """End the collection and reclaim its retained files."""
        return self.release()

    delete = release

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.close()

    def __repr__(self):
        return 'RetentionCollection(directory={!r}, count={})'.format(
            self.directory, len(self))


def create_retention_collection(
    cache, tags=None, keys=None, tag=None, key=None, *,
    ttl=None, directory=None, name=None, page_size=DEFAULT_PAGE_SIZE,
    include_expired=False, progress=None,
):
    """Create a retention collection from selected cache rows.

    Selection is the union of tag selectors and key selectors.  With neither
    selector, every live row is selected.  Each encoded value is copied into
    the collection directory and recorded with a version and digest.
    """
    if (isinstance(page_size, bool) or not isinstance(page_size, int)
            or page_size < 1):
        raise ValueError('page_size must be a positive integer')
    if ttl is not None:
        ttl = float(ttl)
        if not math.isfinite(ttl) or ttl <= 0:
            raise ValueError('ttl must be a positive number of seconds')

    selected_tags = _as_tuple(tags) + _as_tuple(tag)
    selected_keys = _as_tuple(keys) + _as_tuple(key)

    if directory is None:
        source_root = Path(cache.directory)
        source_name = source_root.name or 'diskcache'
        directory = source_root.parent / (
            '{}-retention-{}'.format(source_name, uuid.uuid4().hex[:10])
        )
    root = Path(directory).expanduser()
    root.mkdir(parents=True, exist_ok=True)
    manifest_path = root / MANIFEST_NAME
    if manifest_path.exists():
        raise RetentionError('retention manifest already exists: %s'
                             % manifest_path)

    now = time.time()
    retain_until = None if ttl is None else now + ttl

    selectors = []
    selector_params = []
    if selected_tags:
        selectors.append('tag IN (%s)'
                         % ', '.join('?' for _ in selected_tags))
        selector_params.extend(selected_tags)
    for selected_key in selected_keys:
        db_key, raw = cache.disk.put(selected_key)
        selectors.append('(key = ? AND raw = ?)')
        selector_params.extend((db_key, raw))

    conditions = []
    query_params = []
    if selectors:
        conditions.append('(' + ' OR '.join(selectors) + ')')
        query_params.extend(selector_params)
    if not include_expired:
        conditions.append('(expire_time IS NULL OR expire_time > ?)')
        query_params.append(now)

    where = ' AND '.join(conditions) if conditions else '1=1'
    select_sql = (
        'SELECT rowid, key, raw, store_time, expire_time, tag, size, '
        'mode, filename, value FROM Cache WHERE {where} '
        'AND rowid > ? ORDER BY rowid ASC LIMIT ?'
    ).format(where=where)

    disk_settings = _disk_settings(cache)
    disk_class = type(cache.disk)
    disk_class_path = '{}.{}'.format(disk_class.__module__,
                                     disk_class.__qualname__)
    backend = Cache(
        str(root), disk=disk_class, eviction_policy='none', statistics=0,
        **disk_settings
    )

    entries = []
    retained_files = []
    source_files = []
    cursor = 0
    count = 0
    total_file_size = 0
    page_number = 0

    try:
        while True:
            rows = cache._sql(
                select_sql, (*query_params, cursor, page_size)
            ).fetchall()
            if not rows:
                break
            page_number += 1
            page_entries = []

            for row in rows:
                (rowid, db_key, raw, store_time, source_expire_time, tag,
                 stored_size, mode, source_filename, db_value) = row
                original_key = cache.disk.get(db_key, raw)
                new_filename = None
                digest = _inline_digest(mode, db_value)
                file_size = 0

                if source_filename is not None:
                    source_path = Path(cache.directory) / source_filename
                    new_filename, new_full_path = backend.disk.filename(
                        key=original_key, value=db_value)
                    destination = Path(new_full_path)
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    file_size, digest = _copy_file_hashed(
                        source_path, destination)
                    source_files.append({
                        'rowid': rowid,
                        'path': source_filename,
                        'size': (stored_size if stored_size is not None
                                 else file_size),
                        'sha256': digest,
                    })
                    retained_files.append({
                        'rowid': rowid,
                        'path': new_filename,
                        'size': file_size,
                        'sha256': digest,
                    })
                    total_file_size += file_size

                version = _version(rowid, store_time, digest)
                backend._sql(
                    'INSERT INTO Cache ('
                    'rowid, key, raw, store_time, expire_time, access_time, '
                    'access_count, tag, size, mode, filename, value) '
                    'VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                    (rowid, db_key, raw, store_time, None, store_time, 0,
                     tag, file_size or (stored_size or 0), mode,
                     new_filename, db_value),
                )

                metadata = {
                    'rowid': rowid,
                    'version': version,
                    'key_repr': repr(original_key),
                    'tag': tag,
                    'store_time': store_time,
                    'source_expire_time': source_expire_time,
                    'mode': mode,
                    'filename': new_filename,
                    'source_filename': source_filename,
                    'size': file_size or (stored_size or 0),
                    'sha256': digest,
                }
                entries.append(metadata)
                page_entries.append(metadata)
                count += 1

            cursor = rows[-1][0]
            if progress is not None:
                progress(page_number, page_entries)

        manifest = {
            'format': FORMAT,
            'collection_id': uuid.uuid4().hex,
            'name': name or 'retention-{}'.format(int(now)),
            'created_at': now,
            'ttl_seconds': ttl,
            'retain_until': retain_until,
            'source_directory': os.fspath(cache.directory),
            'selection': {
                'tags': list(selected_tags),
                'keys': [repr(key) for key in selected_keys],
                'combine': 'union',
                'include_expired': include_expired,
                'page_size': page_size,
            },
            'page_size': page_size,
            'count': count,
            'total_file_size': total_file_size,
            'disk': {'class': disk_class_path, 'settings': disk_settings},
            'entries': entries,
            'files': retained_files,
            'source_files': source_files,
        }
        temporary_manifest = root / (MANIFEST_NAME + '.tmp')
        with temporary_manifest.open('w', encoding='utf-8') as writer:
            json.dump(manifest, writer, ensure_ascii=False, indent=2,
                      sort_keys=True, default=str)
        os.replace(temporary_manifest, manifest_path)
        _write_json_atomic(root / SOURCE_MANIFEST_NAME, {
            'format': FORMAT,
            'generated_at': now,
            'source_directory': manifest['source_directory'],
            'files': source_files,
        })
        _write_json_atomic(root / FILES_MANIFEST_NAME, {
            'format': FORMAT,
            'generated_at': now,
            'collection_id': manifest['collection_id'],
            'files': retained_files,
        })
        return RetentionCollection(root, backend=backend, manifest=manifest)
    except BaseException:
        backend.close()
        shutil.rmtree(root, ignore_errors=True)
        raise


RetentionSet = RetentionCollection
create_retention_set = create_retention_collection
