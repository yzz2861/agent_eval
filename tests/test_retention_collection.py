"""Tests for self-contained DiskCache retention collections."""

import hashlib
import json
import time
from pathlib import Path

import pytest

import diskcache as dc

pytestmark = pytest.mark.filterwarnings(
    'ignore', category=dc.EmptyDirWarning)


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, 'rb') as reader:
        for chunk in iter(lambda: reader.read(1 << 20), b''):
            digest.update(chunk)
    return digest.hexdigest()


def value_file_paths(directory):
    root = Path(directory)
    return sorted(
        path.relative_to(root).as_posix()
        for path in root.rglob('*.val')
        if path.is_file()
    )


def test_retention_collection_survives_interleaved_mutations(tmp_path):
    source_dir = tmp_path / 'source'
    collection_dir = tmp_path / 'retention'
    cache = dc.Cache(source_dir, disk_min_file_size=4096)
    cache.stats(enable=True)
    cache.stats(reset=True)

    expected = {}
    for index in range(6):
        key = 'image-{:02d}'.format(index)
        value = bytes((index + 1,)) * 20000
        cache.set(key, value, tag='image')
        expected[key] = value

    manual_values = {
        'manual-a': bytes((10,)) * 30000,
        'manual-b': bytes((11,)) * 30000,
    }
    for key, value in manual_values.items():
        cache.set(key, value, tag='review')
        expected[key] = value

    cache.set('outside', b'outside' * 10000, tag='other')

    source_files_before = value_file_paths(source_dir)
    assert len(source_files_before) == 9

    collection = cache.create_retention_collection(
        tags=['image'],
        keys=['manual-a', 'manual-b'],
        ttl=3600,
        directory=collection_dir,
        name='image-migration',
        page_size=3,
    )

    try:
        assert len(collection) == 8
        assert collection.manifest['selection']['combine'] == 'union'
        assert collection.reconcile()['ok'] is True
        assert collection.verify() == []
        assert cache.stats() == (0, 0)

        pages = list(collection.iter_pages())
        assert [len(page) for page in pages] == [3, 3, 2]
        first_page = pages[0]
        assert [entry.key for entry in first_page.entries] == [
            'image-00', 'image-01', 'image-02']

        for entry in first_page.entries:
            assert entry.version.startswith('ret-')
            assert entry.sha256
            assert entry.value == expected[entry.key]
            with entry.read() as handle:
                assert handle.read() == expected[entry.key]

        replaced_image = b'replaced-image-payload' * 1000
        cache.set('image-03', replaced_image, tag='image')
        assert cache.evict('image') == 6
        assert cache.evict('image') == 0

        replaced_manual = b'replaced-manual-payload' * 1000
        cache.set('manual-a', replaced_manual, tag='review')

        source_files_after = value_file_paths(source_dir)
        assert len(source_files_after) == 3
        assert len(set(source_files_before) & set(source_files_after)) == 2

        retained_paths = [record['path']
                          for record in collection.file_manifest()]
        assert value_file_paths(collection_dir) == sorted(retained_paths)
        for record in collection.file_manifest():
            actual_sha256 = sha256_file(collection_dir / record['path'])
            assert actual_sha256 == record['sha256']

        with (collection_dir / 'source-manifest.json').open(
                encoding='utf-8') as handle:
            source_manifest_files = json.load(handle)['files']
        with (collection_dir / 'files-manifest.json').open(
                encoding='utf-8') as handle:
            files_manifest_files = json.load(handle)['files']
        assert source_manifest_files == collection.source_manifest()
        assert files_manifest_files == collection.file_manifest()

        for page in pages[1:]:
            for entry in page.entries:
                assert entry.version
                assert entry.value == expected[entry.key]
                with entry.read() as handle:
                    assert handle.read() == expected[entry.key]

        first_page_again = collection.page(limit=3)
        for entry in first_page_again.entries:
            assert entry.value == expected[entry.key]

        assert cache.stats() == (0, 0)
        assert cache.get('manual-a') == replaced_manual
        assert 'image-00' not in cache
        assert 'image-03' not in cache

        ephemeral_key = 'ephemeral-ttl'
        cache.set(
            ephemeral_key, b'ephemeral-payload' * 1000,
            tag='ttl', expire=0.02,
        )
        ephemeral_filename = cache._sql(
            'SELECT filename FROM Cache WHERE key = ?',
            (ephemeral_key,),
        ).fetchone()[0]
        time.sleep(0.05)

        assert cache.expire() == 1
        assert not (source_dir / ephemeral_filename).exists()
        assert ephemeral_key not in cache

        assert collection['image-00'] == expected['image-00']
        assert collection['manual-a'] == manual_values['manual-a']
        assert collection.version_for('manual-a') is not None
        assert collection.verify() == []
        assert collection.reconcile()['ok'] is True
    finally:
        collection.close()
        cache.close()

    assert collection_dir.exists()
    assert collection.reclaim() is True
    assert not collection_dir.exists()
    assert collection.release() is False


def test_retention_collection_open_ttl_and_progress(tmp_path):
    source_dir = tmp_path / 'source'
    collection_dir = tmp_path / 'collection'
    cache = dc.Cache(source_dir, disk_min_file_size=4096)
    cache.set('small', {'answer': 42}, tag='demo')
    cache.set('large', b'x' * 50000, tag='demo')

    progress_pages = []
    collection = cache.create_retention_collection(
        tags=['demo'],
        ttl=30,
        directory=collection_dir,
        page_size=1,
        progress=lambda page_number, entries:
        progress_pages.append((page_number, len(entries))),
    )

    assert progress_pages == [(1, 1), (2, 1)]
    assert len(collection) == 2
    assert not collection.is_expired()
    assert collection.is_expired(now=time.time() + 100)
    collection.close()
    cache.close()

    reopened = dc.RetentionCollection.open(collection_dir)
    try:
        assert reopened['small'] == {'answer': 42}
        assert reopened['large'] == b'x' * 50000
        page = reopened.page(limit=1)
        assert len(page) == 1
        assert page.next_cursor is not None
        reopened_keys = list(reopened.iterkeys())
        assert reopened_keys in (['small', 'large'], ['large', 'small'])
        assert reopened.verify() == []
    finally:
        assert reopened.reclaim() is True

    assert not collection_dir.exists()


def test_retention_selection_union_complex_key_and_json_disk(tmp_path):
    cache = dc.Cache(tmp_path / 'source', disk=dc.JSONDisk)
    key = ('image', 1)
    value = {'pixels': [1, 2, 3], 'format': 'png'}
    cache.set(key, value, tag='image')
    cache.set('other', {'ignored': True}, tag='other')

    collection = dc.create_retention_collection(
        cache,
        tags=['image'],
        keys=[key],
        directory=tmp_path / 'collection',
    )
    try:
        assert len(collection) == 1
        assert collection[key] == value
        entry = next(collection.entries())
        assert entry.key == ['image', 1]
        assert entry['version'] == entry.version
        assert entry.as_dict()['key'] == ['image', 1]
        assert collection.verify() == []
    finally:
        collection.release()
        cache.close()


def test_retention_collection_rejects_invalid_options(tmp_path):
    cache = dc.Cache(tmp_path / 'source')
    try:
        with pytest.raises(ValueError):
            cache.create_retention_collection(page_size=0)
        with pytest.raises(ValueError):
            cache.create_retention_collection(ttl=0)
        with pytest.raises(ValueError):
            cache.create_retention_collection(ttl=-1)
    finally:
        cache.close()


def test_manifest_reconcile_detects_changed_hash():
    source_files = [{'rowid': 1, 'path': 'a.val', 'size': 3,
                     'sha256': 'abc'}]
    retained_files = [{'rowid': 1, 'path': 'b.val', 'size': 3,
                       'sha256': 'different'}]
    report = dc.reconcile_manifests(source_files, retained_files)
    assert report['ok'] is False
    assert report['mismatched'][0]['rowid'] == 1

    retained_files[0]['sha256'] = 'abc'
    assert dc.reconcile_manifests(source_files, retained_files)['ok'] is True
