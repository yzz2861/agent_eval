"""Versioned intermediate artifacts and chain lineage for Huey.

This module is storage-backend agnostic. Artifact metadata and values are
stored through the normal Huey key/value storage APIs, so the same workflow
works with memory, file, SQLite and Redis storages.
"""

from __future__ import annotations

import hashlib
import time
import uuid
from dataclasses import asdict
from dataclasses import dataclass
from dataclasses import field
from dataclasses import replace
from typing import Any
from typing import Dict
from typing import List
from typing import Mapping
from typing import Optional
from typing import Sequence
from typing import Union

from huey.constants import EmptyData
from huey.exceptions import HueyException


DEFAULT_NAMESPACE = 'default'
ARTIFACT_KEY_PREFIX = 'huey.artifact'

Version = Union[int, str]
SourceLike = Union['ArtifactRef', 'ArtifactRecord', Mapping[str, Any], str]

_MISSING = object()

_NAME_KEYS = (
    'name', 'artifact_name', 'artifact', 'artifact_id', 'artifact_no',
    'output_name', 'product_name', 'product',
)
_VERSION_KEYS = (
    'version', 'artifact_version', 'artifact_number', 'version_number',
    'revision', 'rev', 'number',
)


class ArtifactError(HueyException):
    """Base class for artifact store errors."""


class ArtifactNotFound(ArtifactError):
    """The requested artifact version does not exist."""


class ArtifactVersionExists(ArtifactError):
    """An explicit artifact version already exists and replacement is disabled."""


def _first_mapping_value(data: Mapping[str, Any], keys: Sequence[str],
                         default: Any = None) -> Any:
    for key in keys:
        if key in data and data[key] is not None:
            return data[key]
    return default


def coerce_version(value: Any) -> Optional[Version]:
    if value is None:
        return None
    if isinstance(value, bool):
        raise TypeError('artifact version must not be a boolean')
    if isinstance(value, int):
        return value
    text = str(value).strip()
    if text.isdigit():
        return int(text)
    return text


@dataclass
class RetentionPolicy:
    """Declarative retention rules for one artifact name.

    keep_versions retains the newest N versions plus pinned and referenced
    versions when protect_referenced is enabled. max_age removes versions
    older than the supplied number of seconds.
    """

    keep_versions: Optional[int] = None
    max_age: Optional[float] = None
    keep_latest: Optional[int] = None
    pinned: bool = False
    protect_referenced: bool = True
    ttl: Optional[float] = None

    @classmethod
    def coerce(cls, policy: Any) -> Optional['RetentionPolicy']:
        if policy is None or isinstance(policy, RetentionPolicy):
            return policy
        if isinstance(policy, bool):
            return cls(pinned=policy)
        if isinstance(policy, int):
            return cls(keep_versions=policy, keep_latest=policy)
        if isinstance(policy, float):
            return cls(max_age=policy)
        if isinstance(policy, str):
            return cls._parse_string(policy)
        if isinstance(policy, Mapping):
            return cls.from_mapping(policy)
        raise TypeError('unsupported retention policy: %r' % (policy,))

    @classmethod
    def _parse_string(cls, text: str) -> 'RetentionPolicy':
        raw = text.strip().lower().replace('-', '_')
        for separator in (':', '=', ' '):
            if separator in raw:
                key, value = raw.split(separator, 1)
                key = key.strip()
                value = value.strip()
                if key in ('keep', 'keep_versions', 'versions',
                           'max_versions'):
                    count = int(value)
                    return cls(keep_versions=count, keep_latest=count)
                if key in ('latest', 'keep_latest'):
                    return cls(keep_latest=int(value))
                if key in ('age', 'max_age', 'max_age_seconds', 'ttl'):
                    return cls(max_age=float(value))
                if key in ('days', 'retention_days'):
                    return cls(max_age=float(value) * 86400)
        if raw.isdigit():
            count = int(raw)
            return cls(keep_versions=count, keep_latest=count)
        raise ValueError('invalid retention policy: %r' % (text,))

    @classmethod
    def from_mapping(cls, data: Mapping[str, Any]) -> 'RetentionPolicy':
        keep = _first_mapping_value(
            data, ('keep_versions', 'keep', 'versions', 'max_versions'))
        latest = _first_mapping_value(
            data, ('keep_latest', 'latest'), default=keep)
        age = _first_mapping_value(
            data, ('max_age', 'max_age_seconds', 'age', 'ttl',
                   'ttl_seconds'))
        days = _first_mapping_value(data, ('retention_days', 'days'))
        if days is not None:
            age = float(days) * 86400
        pinned = _first_mapping_value(data, ('pinned', 'pin', 'retain'),
                                      default=False)
        protect = data.get('protect_referenced', True)
        return cls(
            keep_versions=None if keep is None else int(keep),
            max_age=None if age is None else float(age),
            keep_latest=None if latest is None else int(latest),
            pinned=bool(pinned),
            protect_referenced=bool(protect),
            ttl=None if age is None else float(age),
        )

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ArtifactRef:
    """A concrete or version-selecting pointer to an artifact."""

    name: str
    version: Optional[Version] = None
    namespace: str = DEFAULT_NAMESPACE
    task_id: Optional[str] = None
    digest: Optional[str] = None

    @classmethod
    def coerce(cls, source: SourceLike,
               namespace: Optional[str] = None) -> 'ArtifactRef':
        if source is None:
            raise ArtifactError('an artifact source is required')
        if isinstance(source, ArtifactRef):
            if namespace and source.namespace == DEFAULT_NAMESPACE:
                return replace(source, namespace=namespace)
            return source
        if isinstance(source, ArtifactRecord):
            return source.ref()
        if isinstance(source, Mapping):
            name = _first_mapping_value(source, _NAME_KEYS)
            if name is None:
                raise ArtifactError('artifact source mapping requires a name')
            version = _first_mapping_value(source, _VERSION_KEYS)
            return cls(
                name=str(name),
                version=coerce_version(version),
                namespace=str(source.get('namespace') or namespace
                             or DEFAULT_NAMESPACE),
                task_id=source.get('task_id') or source.get('task'),
                digest=source.get('digest') or source.get('content_digest'),
            )
        if isinstance(source, str):
            return cls(source, namespace=namespace or DEFAULT_NAMESPACE)
        if hasattr(source, 'huey') and hasattr(source, 'id'):
            return cls(
                name=str(getattr(source, 'artifact_name', None) or 'task'),
                task_id=source.id,
                namespace=namespace or DEFAULT_NAMESPACE,
            )
        if hasattr(source, 'ref') and callable(source.ref):
            return source.ref()
        raise TypeError('unsupported artifact source: %r' % (source,))

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ArtifactRecord:
    """Stored artifact version plus the lineage used to produce it."""

    namespace: str
    name: str
    version: Version
    value: Any = None
    task_id: Optional[str] = None
    chain_id: Optional[str] = None
    run_id: Optional[str] = None
    sources: List[ArtifactRef] = field(default_factory=list)
    created_at: float = 0.0
    digest: str = ''
    status: str = 'active'
    pinned: bool = False
    retention: Optional[Dict[str, Any]] = None
    reason: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)

    @property
    def inputs(self) -> List[ArtifactRef]:
        """Alias for the consumed source artifacts."""
        return self.sources

    @property
    def consumed_sources(self) -> List[ArtifactRef]:
        return self.sources

    def ref(self) -> ArtifactRef:
        return ArtifactRef(
            name=self.name,
            version=self.version,
            namespace=self.namespace,
            task_id=self.task_id,
            digest=self.digest,
        )

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data['sources'] = [source.to_dict() for source in self.sources]
        return data

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> 'ArtifactRecord':
        sources = [ArtifactRef.coerce(item)
                   for item in data.get('sources', [])]
        return cls(
            namespace=data['namespace'],
            name=data['name'],
            version=coerce_version(data['version']),
            value=data.get('value'),
            task_id=data.get('task_id'),
            chain_id=data.get('chain_id'),
            run_id=data.get('run_id'),
            sources=sources,
            created_at=float(data.get('created_at') or 0.0),
            digest=data.get('digest') or '',
            status=data.get('status') or 'active',
            pinned=bool(data.get('pinned', False)),
            retention=data.get('retention'),
            reason=data.get('reason'),
            metadata=dict(data.get('metadata') or {}),
        )


class ArtifactStore:
    """Versioned artifact registry backed by a Huey storage instance."""

    def __init__(self, huey: Any, namespace: str = DEFAULT_NAMESPACE,
                 default_retention: Any = None, clock: Any = time.time):
        self.huey = huey
        self.namespace = namespace or DEFAULT_NAMESPACE
        self.default_retention = RetentionPolicy.coerce(default_retention)
        self._clock = clock

    def _namespace(self, namespace: Optional[str]) -> str:
        return namespace or self.namespace or DEFAULT_NAMESPACE

    def _key(self, namespace: str, name: str, *parts: Any) -> str:
        suffix = ':'.join(str(part) for part in parts)
        key = ':'.join((ARTIFACT_KEY_PREFIX, str(namespace), str(name)))
        return '%s:%s' % (key, suffix) if suffix else key

    def _catalog_key(self) -> str:
        return '%s:catalog' % ARTIFACT_KEY_PREFIX

    def _meta_key(self, namespace: str, name: str) -> str:
        return self._key(namespace, name, 'meta')

    def _record_key(self, namespace: str, name: str,
                    version: Version) -> str:
        return self._key(namespace, name, 'version', version, 'record')

    def _task_key(self, task_id: str) -> str:
        return '%s:task:%s' % (ARTIFACT_KEY_PREFIX, task_id)

    def _consumers_key(self, ref: ArtifactRef) -> str:
        return self._key(ref.namespace, ref.name, 'version', ref.version,
                         'consumers')

    def _read(self, key: str) -> Any:
        data = self.huey.get(key, peek=True)
        return None if data is EmptyData else data

    def _write(self, key: str, value: Any) -> None:
        self.huey.put(key, value)

    def digest_value(self, value: Any) -> str:
        try:
            payload = self.huey.serializer.serialize(value)
        except Exception:
            payload = repr(value).encode('utf-8')
        return hashlib.sha256(payload).hexdigest()

    @staticmethod
    def _sort_versions(versions: Sequence[Version]) -> List[Version]:
        return sorted(versions, key=lambda value: (
            isinstance(value, str),
            value if isinstance(value, int) else str(value)))

    def _next_version(self, versions: Sequence[Version]) -> int:
        numeric = [value for value in versions
                   if isinstance(value, int) and not isinstance(value, bool)]
        return (max(numeric) + 1) if numeric else len(versions) + 1

    def _read_meta(self, namespace: str, name: str) -> Optional[Dict[str, Any]]:
        meta = self._read(self._meta_key(namespace, name))
        return dict(meta) if isinstance(meta, Mapping) else None

    def _add_catalog(self, namespace: str, name: str) -> None:
        catalog = self._read(self._catalog_key()) or []
        if not isinstance(catalog, list):
            catalog = []
        entry = {'namespace': namespace, 'name': name}
        if entry not in catalog:
            catalog.append(entry)
            self._write(self._catalog_key(), catalog)

    def _resolve_sources(self, sources: Any,
                         namespace: str) -> List[ArtifactRef]:
        if not sources:
            return []
        if isinstance(sources, (str, Mapping, ArtifactRef, ArtifactRecord)):
            sources = [sources]
        resolved = []
        for source in sources:
            ref = ArtifactRef.coerce(source, namespace)
            resolved.append(self.resolve_ref(ref, required=True))
        return resolved

    def resolve_ref(self, ref: ArtifactRef,
                    required: bool = True) -> ArtifactRef:
        namespace = self._namespace(ref.namespace)
        version = ref.version
        if version is None and ref.task_id:
            task_index = self._read(self._task_key(ref.task_id))
            if isinstance(task_index, Mapping):
                return ArtifactRef(
                    name=task_index['name'],
                    version=coerce_version(task_index['version']),
                    namespace=task_index.get('namespace') or namespace,
                    task_id=ref.task_id,
                    digest=task_index.get('digest'),
                )
        if version is None:
            meta = self._read_meta(namespace, ref.name)
            if meta and meta.get('latest') is not None:
                version = coerce_version(meta['latest'])
        record = self.get_record(ref.name, version, namespace)
        if record is None:
            if required:
                raise ArtifactNotFound(
                    'artifact %r version %r in namespace %r was not found'
                    % (ref.name, version, namespace))
            return replace(ref, namespace=namespace, version=version)
        return record.ref()

    def publish(self, name: Any, value: Any = _MISSING, *,
                version: Any = None, namespace: Optional[str] = None,
                task_id: Optional[str] = None, chain_id: Optional[str] = None,
                run_id: Optional[str] = None, sources: Any = None,
                consumes: Any = None, retention: Any = None,
                policy: Any = None, pinned: bool = False,
                reason: Optional[str] = None, status: str = 'active',
                metadata: Optional[Mapping[str, Any]] = None,
                replace_existing: bool = False) -> ArtifactRecord:
        if isinstance(name, ArtifactRecord):
            return self.put_record(name, replace_existing=replace_existing)
        if value is _MISSING:
            raise TypeError('publish() missing required argument: value')

        namespace = self._namespace(namespace)
        if isinstance(name, ArtifactRef):
            artifact_name = name.name
            if version is None:
                version = name.version
            if namespace == DEFAULT_NAMESPACE and name.namespace:
                namespace = name.namespace
        elif isinstance(name, Mapping):
            ref = ArtifactRef.coerce(name, namespace)
            artifact_name = ref.name
            if version is None:
                version = ref.version
            namespace = ref.namespace
        else:
            artifact_name = str(name)

        retention_policy = RetentionPolicy.coerce(
            retention if retention is not None else policy)
        meta = self._read_meta(namespace, artifact_name) or {
            'versions': [], 'latest': None}
        versions = [coerce_version(item)
                    for item in meta.get('versions', [])]

        if version is None:
            version = self._next_version(versions)
        else:
            version = coerce_version(version)

        record_key = self._record_key(namespace, artifact_name, version)
        already_exists = version in versions or \
            self.huey.storage.has_data_for_key(record_key)
        if already_exists and not replace_existing:
            raise ArtifactVersionExists(
                'artifact %r version %r already exists'
                % (artifact_name, version))

        source_refs = self._resolve_sources(
            sources if sources is not None else consumes, namespace)
        now = self._clock()
        record = ArtifactRecord(
            namespace=namespace,
            name=artifact_name,
            version=version,
            value=value,
            task_id=task_id,
            chain_id=chain_id,
            run_id=run_id,
            sources=source_refs,
            created_at=now,
            digest=self.digest_value(value),
            status=status,
            pinned=bool(pinned or (retention_policy is not None
                                  and retention_policy.pinned)),
            retention=retention_policy.to_dict() if retention_policy else None,
            reason=reason,
            metadata=dict(metadata or {}),
        )

        self._write(record_key, record.to_dict())
        if version not in versions:
            versions.append(version)
        versions = self._sort_versions(versions)
        meta['versions'] = versions
        meta['latest'] = version
        meta['updated_at'] = now
        self._write(self._meta_key(namespace, artifact_name), meta)
        self._add_catalog(namespace, artifact_name)

        if task_id:
            self._write(self._task_key(task_id), {
                'namespace': namespace,
                'name': artifact_name,
                'version': version,
                'digest': record.digest,
            })

        self._link_consumers(record, source_refs)
        if retention_policy is not None:
            self.apply_retention(
                artifact_name, policy=retention_policy,
                namespace=namespace, now=now)
        return record

    def put_record(self, record: ArtifactRecord,
                   replace_existing: bool = False) -> ArtifactRecord:
        key = self._record_key(record.namespace, record.name, record.version)
        exists = self.huey.storage.has_data_for_key(key)
        if exists and not replace_existing:
            raise ArtifactVersionExists(
                'artifact %r version %r already exists'
                % (record.name, record.version))
        self._write(key, record.to_dict())
        meta = self._read_meta(record.namespace, record.name) or {
            'versions': [], 'latest': None}
        versions = [coerce_version(v) for v in meta.get('versions', [])]
        if record.version not in versions:
            versions.append(record.version)
        meta['versions'] = self._sort_versions(versions)
        if meta.get('latest') is None:
            meta['latest'] = record.version
        self._write(self._meta_key(record.namespace, record.name), meta)
        self._add_catalog(record.namespace, record.name)
        if record.task_id:
            self._write(self._task_key(record.task_id), {
                'namespace': record.namespace,
                'name': record.name,
                'version': record.version,
                'digest': record.digest,
            })
        return record

    def get_record(self, name: Any, version: Any = None,
                   namespace: Optional[str] = None
                   ) -> Optional[ArtifactRecord]:
        if isinstance(name, ArtifactRef):
            ref = name
            namespace = ref.namespace
            if version is None:
                version = ref.version
            name = ref.name
        elif isinstance(name, ArtifactRecord):
            return name
        namespace = self._namespace(namespace)
        if version is None:
            meta = self._read_meta(namespace, str(name))
            if not meta or meta.get('latest') is None:
                return None
            version = coerce_version(meta['latest'])
        data = self._read(
            self._record_key(namespace, str(name), coerce_version(version)))
        if isinstance(data, Mapping):
            return ArtifactRecord.from_dict(data)
        return None

    def get(self, name: Any, version: Any = None,
            namespace: Optional[str] = None) -> Any:
        record = self.get_record(name, version, namespace)
        if record is None:
            ref = ArtifactRef.coerce(name, namespace)
            raise ArtifactNotFound(
                'artifact %r version %r in namespace %r was not found'
                % (ref.name, version, self._namespace(namespace)))
        return record.value

    def history(self, name: Optional[str] = None,
                namespace: Optional[str] = None,
                limit: Optional[int] = None) -> List[ArtifactRecord]:
        if name is not None:
            records = self._history_for_name(str(name), namespace)
        else:
            records = []
            for entry in self.list_artifacts():
                records.extend(self._history_for_name(
                    entry['name'], entry.get('namespace')))
            records.sort(key=lambda record: (
                record.created_at, record.namespace, record.name,
                self._sort_versions([record.version])[0]))
        if limit is not None:
            records = records[-int(limit):]
        return records

    def _history_for_name(self, name: str,
                          namespace: Optional[str]) -> List[ArtifactRecord]:
        namespace = self._namespace(namespace)
        meta = self._read_meta(namespace, name)
        if not meta:
            return []
        records = []
        for version in self._sort_versions(meta.get('versions', [])):
            record = self.get_record(name, version, namespace)
            if record is not None:
                records.append(record)
        return records

    def list_artifacts(self,
                       namespace: Optional[str] = None
                       ) -> List[Dict[str, Any]]:
        catalog = self._read(self._catalog_key()) or []
        entries = []
        for entry in catalog if isinstance(catalog, list) else []:
            if not isinstance(entry, Mapping):
                continue
            entry_namespace = entry.get('namespace') or DEFAULT_NAMESPACE
            if namespace is not None and entry_namespace != \
                    self._namespace(namespace):
                continue
            item = dict(entry)
            latest = self.get_record(entry['name'],
                                     namespace=entry_namespace)
            meta = self._read_meta(entry_namespace, entry['name'])
            item['latest_version'] = latest.version if latest else None
            item['version_count'] = len(meta.get('versions', [])) if meta else 0
            entries.append(item)
        return entries

    def list_versions(self, name: str,
                      namespace: Optional[str] = None) -> List[Version]:
        meta = self._read_meta(self._namespace(namespace), name)
        if not meta:
            return []
        return self._sort_versions(meta.get('versions', []))

    def for_task(self, task_id: str) -> Optional[ArtifactRecord]:
        index = self._read(self._task_key(task_id))
        if not isinstance(index, Mapping):
            return None
        return self.get_record(
            index['name'], index.get('version'), index.get('namespace'))

    def chain_history(self, chain_id: str) -> List[ArtifactRecord]:
        return [record for record in self.history()
                if record.chain_id == chain_id]

    def replace(self, name: str, value: Any, *,
                version: Any = None,
                reason: str = 'Replaced artifact',
                namespace: Optional[str] = None,
                metadata: Optional[Mapping[str, Any]] = None,
                **publish_kwargs: Any) -> ArtifactRecord:
        namespace = self._namespace(namespace)
        target_version = version
        if target_version is None:
            meta = self._read_meta(namespace, name)
            target_version = meta.get('latest') if meta else None
        extra_metadata = dict(metadata or {})
        extra_metadata['replacement_for'] = target_version
        record = self.publish(
            name, value, namespace=namespace, reason=reason,
            metadata=extra_metadata, **publish_kwargs)
        if target_version is not None and target_version != record.version:
            old = self.get_record(name, target_version, namespace)
            if old is not None and old.status == 'active':
                self.set_status(name, target_version, 'replaced',
                                reason=reason, namespace=namespace)
        return record

    def mark_bad(self, name: str, version: Any = None,
                 reason: str = 'Marked as bad',
                 namespace: Optional[str] = None) -> ArtifactRecord:
        return self.set_status(name, version, 'bad', reason=reason,
                               namespace=namespace)

    def set_status(self, name: str, version: Any = None,
                   status: str = 'active', reason: Optional[str] = None,
                   namespace: Optional[str] = None) -> ArtifactRecord:
        record = self.get_record(name, version, namespace)
        if record is None:
            raise ArtifactNotFound('artifact %r was not found' % (name,))
        record.status = status
        if reason is not None:
            record.reason = reason
        self._write(self._record_key(record.namespace, record.name,
                                     record.version), record.to_dict())
        return record

    def delete_version(self, name: str, version: Any,
                       namespace: Optional[str] = None) -> bool:
        namespace = self._namespace(namespace)
        version = coerce_version(version)
        record = self.get_record(name, version, namespace)
        if record is None:
            return False
        self.huey.delete(self._record_key(namespace, name, version))
        meta = self._read_meta(namespace, name) or {}
        versions = [item for item in meta.get('versions', [])
                    if coerce_version(item) != version]
        meta['versions'] = self._sort_versions(versions)
        if meta.get('latest') == version:
            meta['latest'] = meta['versions'][-1] if meta['versions'] else None
        self._write(self._meta_key(namespace, name), meta)
        if record.task_id:
            task_index = self._read(self._task_key(record.task_id))
            if (isinstance(task_index, Mapping) and
                    task_index.get('version') == version and
                    task_index.get('name') == name):
                self.huey.delete(self._task_key(record.task_id))
        return True

    def delete_artifact(self, name: str,
                        namespace: Optional[str] = None) -> bool:
        namespace = self._namespace(namespace)
        versions = self.list_versions(name, namespace)
        for version in versions:
            self.delete_version(name, version, namespace)
        self.huey.delete(self._meta_key(namespace, name))
        catalog = self._read(self._catalog_key()) or []
        if isinstance(catalog, list):
            catalog = [entry for entry in catalog
                       if not (isinstance(entry, Mapping)
                               and entry.get('name') == name
                               and entry.get('namespace') == namespace)]
            self._write(self._catalog_key(), catalog)
        return True

    def _has_consumers(self, ref: ArtifactRef) -> bool:
        consumers = self._read(self._consumers_key(ref))
        return bool(consumers)

    def _link_consumers(self, consumer: ArtifactRecord,
                        sources: List[ArtifactRef]) -> None:
        entry = consumer.ref().to_dict()
        for source in sources:
            key = self._consumers_key(source)
            consumers = self._read(key)
            if not isinstance(consumers, list):
                consumers = []
            exists = any(
                isinstance(item, Mapping)
                and item.get('task_id') == entry.get('task_id')
                and item.get('name') == entry.get('name')
                and item.get('version') == entry.get('version')
                for item in consumers)
            if not exists:
                consumers.append(entry)
                self._write(key, consumers)

    def apply_retention(self, name: str, policy: Any = None,
                         namespace: Optional[str] = None,
                         now: Optional[float] = None
                         ) -> List[ArtifactRef]:
        retention = RetentionPolicy.coerce(policy) or self.default_retention
        if retention is None:
            return []
        namespace = self._namespace(namespace)
        records = self._history_for_name(name, namespace)
        if not records:
            return []
        current_time = self._clock() if now is None else now
        protected = set()
        for record in records:
            if record.pinned or record.metadata.get('pinned'):
                protected.add(record.version)
            if retention.protect_referenced and self._has_consumers(record.ref()):
                protected.add(record.version)
        if retention.keep_versions is not None:
            for record in records[-int(retention.keep_versions):]:
                protected.add(record.version)
        if retention.keep_latest is not None:
            for record in records[-int(retention.keep_latest):]:
                protected.add(record.version)

        deleted = []
        count_limit = retention.keep_versions is not None or \
            retention.keep_latest is not None
        limits = [int(value) for value in (retention.keep_versions,
                                           retention.keep_latest)
                  if value is not None]
        newest_limit = max(limits) if limits else 0
        if count_limit:
            for record in records[-newest_limit:]:
                protected.add(record.version)

        for record in records:
            if record.version in protected:
                continue
            expired = (
                retention.max_age is not None and
                record.created_at and
                current_time - record.created_at >= float(retention.max_age))
            if count_limit or expired:
                if self.delete_version(name, record.version, namespace):
                    deleted.append(record.ref())
        return deleted


class ArtifactStage:
    """A named stage in a declarative ArtifactChain."""

    def __init__(self, name: str, task: Any, artifact: Optional[str] = None,
                 consumes: Any = None, retention: Any = None,
                 namespace: Optional[str] = None, **metadata: Any):
        self.name = name
        self.task = task
        self.artifact = artifact or name
        self.consumes = list(consumes or [])
        self.retention = retention
        self.namespace = namespace
        self.metadata = metadata


class ArtifactChain:
    """Declarative chain helper with named artifacts and pinned reruns."""

    def __init__(self, huey: Any,
                 stages: Optional[Sequence[ArtifactStage]] = None,
                 namespace: str = DEFAULT_NAMESPACE,
                 chain_id: Optional[str] = None):
        self.huey = huey
        self.namespace = namespace or DEFAULT_NAMESPACE
        self.chain_id = chain_id or uuid.uuid4().hex
        self.stages: List[ArtifactStage] = []
        self._by_name: Dict[str, ArtifactStage] = {}
        self.last_result = None
        self.last_run_id = None
        for stage in stages or []:
            self.add_stage(stage)

    def add_stage(self, name: Any, task: Any = None,
                  artifact: Optional[str] = None, consumes: Any = None,
                  retention: Any = None,
                  namespace: Optional[str] = None,
                  **metadata: Any) -> ArtifactStage:
        if isinstance(name, ArtifactStage):
            stage = name
        else:
            stage = ArtifactStage(
                name, task, artifact=artifact, consumes=consumes,
                retention=retention, namespace=namespace, **metadata)
        self.stages.append(stage)
        self._by_name[stage.name] = stage
        return stage

    def stage(self, name: str) -> ArtifactStage:
        if name not in self._by_name:
            raise KeyError('unknown artifact chain stage: %s' % name)
        return self._by_name[name]

    def _context(self, stage: ArtifactStage, run_id: Optional[str] = None,
                 consumes: Any = None) -> Dict[str, Any]:
        return {
            'artifact': stage.artifact,
            'namespace': stage.namespace or self.namespace,
            'consumes': list(stage.consumes if consumes is None else consumes),
            'retention': stage.retention,
            'chain_id': self.chain_id,
            'run_id': run_id,
            'chain_stage': stage.name,
            **stage.metadata,
        }

    def build(self, *args: Any, run_id: Optional[str] = None,
              **kwargs: Any) -> Any:
        tasks = []
        for index, stage in enumerate(self.stages):
            if index == 0:
                task = stage.task.s(*args, **kwargs)
            else:
                task = stage.task.s()
            task.artifact_context.update(self._context(stage, run_id))
            tasks.append(task)
        for previous, following in zip(tasks, tasks[1:]):
            previous.then(following)
        return tasks[0]

    def run(self, *args: Any, run_id: Optional[str] = None,
            **kwargs: Any) -> Any:
        head = self.build(*args, run_id=run_id, **kwargs)
        result = self.huey.enqueue(head)
        self.last_result = result
        self.last_run_id = run_id or head.artifact_context.get('run_id')
        return result

    def record(self, stage_name: str,
              version: Any = None) -> Optional[ArtifactRecord]:
        stage = self.stage(stage_name)
        return self.huey.artifacts.get_record(
            stage.artifact, version, stage.namespace or self.namespace)

    def latest(self, stage_name: str) -> Any:
        record = self.record(stage_name)
        return None if record is None else record.value

    def history(self, stage_name: Optional[str] = None) -> List[ArtifactRecord]:
        if stage_name is None:
            stage_name = self.stages[-1].name
        stage = self.stage(stage_name)
        return self.huey.artifacts.history(
            stage.artifact, namespace=stage.namespace or self.namespace)

    def replace(self, stage_name: str, value: Any, *,
                version: Any = None,
                reason: str = 'Replaced chain artifact') -> ArtifactRecord:
        stage = self.stage(stage_name)
        return self.huey.artifacts.replace(
            stage.artifact, value, version=version, reason=reason,
            namespace=stage.namespace or self.namespace)

    def rerun(self, stage_name: str, *args: Any,
              source_versions: Optional[Mapping[str, Version]] = None,
              input_values: Any = None, run_id: Optional[str] = None,
              **kwargs: Any) -> Any:
        stage = self.stage(stage_name)
        source_versions = dict(source_versions or {})
        consumes = []
        for item in stage.consumes:
            ref = ArtifactRef.coerce(item, stage.namespace or self.namespace)
            pinned_version = source_versions.get(ref.name)
            if pinned_version is None:
                for candidate in self.stages:
                    artifact_name = candidate.artifact or candidate.name
                    if (artifact_name == ref.name and
                            candidate.name in source_versions):
                        pinned_version = source_versions[candidate.name]
                        break
            if pinned_version is not None:
                ref = replace(ref, version=coerce_version(pinned_version))
            consumes.append(ref)

        if not args and input_values is not None:
            if isinstance(input_values, (list, tuple)):
                args = tuple(input_values)
            else:
                args = (input_values,)
        elif not args and source_versions and consumes:
            values = []
            for ref in consumes:
                resolved = self.huey.artifacts.resolve_ref(ref)
                values.append(self.huey.artifacts.get_record(
                    resolved.name, resolved.version,
                    resolved.namespace).value)
            if len(values) == 1:
                args = (values[0],)
            elif values:
                args = tuple(values)

        task = stage.task.s(*args, **kwargs)
        task.artifact_context.update(self._context(
            stage, run_id or 'rerun-%s' % uuid.uuid4().hex[:8],
            consumes=consumes))
        return self.huey.enqueue(task)


ArtifactPipeline = ArtifactChain


# Convenience aliases for callers that prefer registry/version terminology.
ArtifactRegistry = ArtifactStore
ArtifactManager = ArtifactStore
ArtifactVersion = ArtifactRecord
