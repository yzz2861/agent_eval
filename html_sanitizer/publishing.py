from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from hashlib import sha256
from urllib.parse import urlparse

from .manifest import SanitizationManifest, content_digest


@dataclass(frozen=True)
class PermissionSnapshot:
    tags: frozenset[str]
    attributes: Mapping[str, frozenset[str]]
    embedded_hosts: frozenset[str]
    drop_disallowed_contents: bool
    allow_empty: frozenset[str]

    @classmethod
    def from_manifest(cls, manifest: SanitizationManifest):
        return cls(
            tags=manifest.allowed_tags,
            attributes=manifest.allowed_attributes,
            embedded_hosts=manifest.embedded_hosts,
            drop_disallowed_contents=manifest.drop_disallowed_contents,
            allow_empty=frozenset(manifest.allowed_empty),
        )

    def digest(self) -> str:
        attributes = {
            tag: sorted(values)
            for tag, values in sorted(self.attributes.items())
        }
        payload = repr(
            (
                sorted(self.tags),
                attributes,
                sorted(self.embedded_hosts),
                self.drop_disallowed_contents,
                sorted(self.allow_empty),
            )
        )
        return sha256(payload.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class OfflinePublishingCredential:
    credential_id: str
    source_sha256: str
    sanitized_html: str
    manifest: SanitizationManifest
    permissions: PermissionSnapshot
    permission_digest: str


@dataclass(frozen=True)
class ArtifactManifest:
    artifact_type: str
    cache_key: str
    placeholder: str
    consumed_source_ids: tuple[str, ...]
    credential_id: str
    source_sha256: str
    permission_digest: str


@dataclass(frozen=True)
class CleanupRequest:
    request_id: str
    credential_id: str
    permission_digest: str
    affected_artifact_types: tuple[str, ...]
    status: str
    reason: str = ""


@dataclass(frozen=True)
class CleanupEvidence:
    request_id: str
    artifact_type: str
    old_cache_key: str
    new_cache_key: str
    permission_digest: str
    cleaned_source_ids: tuple[str, ...]
    recorded_at: str


@dataclass(frozen=True)
class UnprovenArtifact:
    artifact_type: str
    cache_key: str
    credential_id: str
    permission_digest: str
    consumed_source_ids: tuple[str, ...]
    affected_source_ids: tuple[str, ...]


class MockCache:
    def __init__(self):
        self.entries: dict[str, str] = {}
        self.placeholders: dict[str, str] = {}

    def put(self, html, *, placeholder):
        cache_key = self._cache_key(html, placeholder)
        self.entries[cache_key] = html
        self.placeholders[cache_key] = placeholder
        return cache_key

    def get(self, cache_key):
        return self.entries.get(cache_key)

    def get_placeholder(self, cache_key):
        return self.placeholders.get(cache_key)

    def replace_placeholder(self, old_cache_key, html, *, placeholder):
        new_cache_key = self._cache_key(html, placeholder)
        self.entries[new_cache_key] = html
        self.placeholders[new_cache_key] = placeholder
        if old_cache_key in self.entries:
            del self.entries[old_cache_key]
            self.placeholders.pop(old_cache_key, None)
        return new_cache_key

    def contains(self, cache_key):
        return cache_key in self.entries

    @staticmethod
    def _cache_key(html, placeholder):
        return content_digest(f"{placeholder}\0{html}")


@dataclass
class OfflinePublishingService:
    sanitizer: object
    cache: MockCache
    clock: Callable[[], str] = lambda: "1970-01-01T00:00:00+00:00"
    _sources: dict[str, str] = field(default_factory=dict, init=False)
    _credentials: dict[str, OfflinePublishingCredential] = field(
        default_factory=dict, init=False
    )
    _artifacts: dict[tuple[str, str], ArtifactManifest] = field(
        default_factory=dict, init=False
    )
    _requests: dict[str, CleanupRequest] = field(default_factory=dict, init=False)
    _evidence: dict[tuple[str, str], CleanupEvidence] = field(
        default_factory=dict, init=False
    )
    _credential_counter: int = field(default=0, init=False)
    _request_counter: int = field(default=0, init=False)

    def issue_credential(self, source_html):
        result = self.sanitizer.sanitize_with_manifest(source_html)
        source_sha256 = content_digest(source_html)
        self._credential_counter += 1
        credential_id = f"credential-{self._credential_counter}"
        permissions = PermissionSnapshot.from_manifest(result.manifest)
        credential = OfflinePublishingCredential(
            credential_id=credential_id,
            source_sha256=source_sha256,
            sanitized_html=result.html,
            manifest=result.manifest,
            permissions=permissions,
            permission_digest=permissions.digest(),
        )
        self._sources[source_sha256] = source_html
        self._credentials[credential_id] = credential
        return credential

    def publish_artifact(
        self,
        credential,
        *,
        artifact_type,
        placeholder,
        consumed_source_ids=None,
    ):
        if consumed_source_ids is None:
            consumed_source_ids = credential.manifest.consumed
        consumed = tuple(consumed_source_ids)
        unknown = set(consumed) - set(credential.manifest.consumed)
        if unknown:
            raise ValueError(f"Unknown consumed source elements: {sorted(unknown)!r}")

        cache_key = self.cache.put(
            credential.sanitized_html,
            placeholder=placeholder,
        )
        artifact = ArtifactManifest(
            artifact_type=artifact_type,
            cache_key=cache_key,
            placeholder=placeholder,
            consumed_source_ids=consumed,
            credential_id=credential.credential_id,
            source_sha256=credential.source_sha256,
            permission_digest=credential.permission_digest,
        )
        self._artifacts[(credential.credential_id, artifact_type)] = artifact
        return artifact

    def affected_source_ids(self, credential, tightened_sanitizer):
        tightened = tightened_sanitizer.sanitize_with_manifest(
            self._sources[credential.source_sha256]
        )
        new_permissions = PermissionSnapshot.from_manifest(tightened.manifest)
        new_retained = {
            element.element_id for element in tightened.manifest.retained
        }
        retained_index = dict(
            zip(
                [element.element_id for element in credential.manifest.retained],
                credential.manifest.retained,
                strict=True,
            )
        )
        affected = set()
        for element_id in retained_index:
            if element_id not in new_retained:
                affected.add(element_id)
        for retained in tightened.manifest.retained:
            previous = retained_index.get(retained.element_id)
            if previous is None:
                continue
            removed_attributes = set(previous.attributes) - set(retained.attributes)
            if removed_attributes:
                affected.add(previous.element_id)
            if self._embedded_host_removed(previous, new_permissions):
                affected.add(previous.element_id)
            if (
                previous.is_empty
                and previous.tag not in new_permissions.allow_empty
            ):
                affected.add(previous.element_id)
        return frozenset(affected), new_permissions.digest(), tightened

    def request_permission_cleanup(self, credential, tightened_sanitizer):
        affected, new_digest, _result = self.affected_source_ids(
            credential, tightened_sanitizer
        )
        affected_artifacts = tuple(
            artifact.artifact_type
            for artifact in self._artifacts_for_credential(credential.credential_id)
            if affected.intersection(artifact.consumed_source_ids)
        )
        self._request_counter += 1
        request = CleanupRequest(
            request_id=f"cleanup-{self._request_counter}",
            credential_id=credential.credential_id,
            permission_digest=new_digest,
            affected_artifact_types=affected_artifacts,
            status="pending",
        )
        self._requests[request.request_id] = request
        return request

    def apply_cleanup(self, request, tightened_sanitizer):
        if request.status != "pending":
            raise ValueError("Only pending cleanup requests can be applied")

        credential = self._credentials[request.credential_id]
        affected, _digest, result = self.affected_source_ids(
            credential, tightened_sanitizer
        )
        evidence = []
        for artifact_type in request.affected_artifact_types:
            artifact = self._artifacts[(credential.credential_id, artifact_type)]
            cleaned_ids = tuple(
                source_id
                for source_id in artifact.consumed_source_ids
                if source_id in affected
            )
            new_cache_key = self.cache.replace_placeholder(
                artifact.cache_key,
                result.html,
                placeholder=artifact.placeholder,
            )
            record = CleanupEvidence(
                request_id=request.request_id,
                artifact_type=artifact_type,
                old_cache_key=artifact.cache_key,
                new_cache_key=new_cache_key,
                permission_digest=request.permission_digest,
                cleaned_source_ids=cleaned_ids,
                recorded_at=self.clock(),
            )
            evidence.append(record)
            self._evidence[
                (credential.credential_id, artifact_type)
            ] = record
            self._artifacts[(credential.credential_id, artifact_type)] = replace(
                artifact,
                cache_key=new_cache_key,
                permission_digest=request.permission_digest,
            )

        completed = replace(request, status="completed")
        self._requests[request.request_id] = completed
        return completed, tuple(evidence)

    def cancel_cleanup(self, request, *, reason):
        if request.status != "pending":
            raise ValueError("Only pending cleanup requests can be cancelled")
        cancelled = replace(request, status="cancelled", reason=reason)
        self._requests[request.request_id] = cancelled
        return cancelled

    def cleanup_evidence(self, credential, artifact_type):
        return self._evidence.get((credential.credential_id, artifact_type))

    def unproven_artifacts(self, tightened_sanitizer):
        unproven = []
        for credential in self._credentials.values():
            affected, new_digest, _result = self.affected_source_ids(
                credential, tightened_sanitizer
            )
            for artifact in self._artifacts_for_credential(credential.credential_id):
                artifact_affected = tuple(
                    source_id
                    for source_id in artifact.consumed_source_ids
                    if source_id in affected
                )
                if not artifact_affected:
                    continue
                evidence = self.cleanup_evidence(credential, artifact.artifact_type)
                if evidence is not None and evidence.permission_digest == new_digest:
                    continue
                unproven.append(
                    UnprovenArtifact(
                        artifact_type=artifact.artifact_type,
                        cache_key=artifact.cache_key,
                        credential_id=credential.credential_id,
                        permission_digest=artifact.permission_digest,
                        consumed_source_ids=artifact.consumed_source_ids,
                        affected_source_ids=artifact_affected,
                    )
                )
        return tuple(unproven)

    def _artifacts_for_credential(self, credential_id):
        return [
            artifact
            for (
                artifact_credential_id,
                _artifact_type,
            ), artifact in sorted(self._artifacts.items())
            if artifact_credential_id == credential_id
        ]

    @staticmethod
    def _embedded_host_removed(retained, permissions):
        source = retained.attributes.get("src")
        if not source:
            return False
        host = urlparse(source).hostname
        return bool(host and host not in permissions.embedded_hosts)
