from copy import deepcopy
from enum import IntEnum
from typing import Any
from typing import Dict
from typing import Hashable
from typing import Iterable
from typing import List
from typing import Mapping
from typing import Optional
from typing import Sequence
from typing import Set
from typing import Tuple


class DisclosureLevel(IntEnum):
    NONE = 0
    HIT = 1
    METADATA = 2
    FULL = 3


class DisclosurePolicy:
    def __init__(self, default_level: DisclosureLevel = DisclosureLevel.NONE) -> None:
        self.default_level = DisclosureLevel(default_level)
        self._levels: Dict[Hashable, DisclosureLevel] = {}
        self._snapshots: List[Dict[Hashable, DisclosureLevel]] = [dict()]

    @property
    def revision(self) -> int:
        return len(self._snapshots) - 1

    def grant(
        self,
        object_id: Hashable,
        level: DisclosureLevel,
    ) -> 'DisclosurePolicy':
        level = DisclosureLevel(level)
        current = self.effective_level(object_id)
        if level > current:
            self._levels[object_id] = level
            self._snapshots.append(dict(self._levels))

        return self

    def revoke(self, object_id: Hashable) -> 'DisclosurePolicy':
        if object_id not in self._levels:
            return self

        del self._levels[object_id]
        self._snapshots.append(dict(self._levels))
        return self

    def tighten(
        self,
        object_id: Hashable,
        level: DisclosureLevel,
    ) -> 'DisclosurePolicy':
        level = DisclosureLevel(level)
        current = self.effective_level(object_id)
        if level < current:
            if level == self.default_level:
                self._levels.pop(object_id, None)
            else:
                self._levels[object_id] = level
            self._snapshots.append(dict(self._levels))

        return self

    def effective_level(self, object_id: Hashable) -> DisclosureLevel:
        return self._levels.get(object_id, self.default_level)

    def project(self, report: Mapping[str, Any]) -> Dict[str, Any]:
        return self._project(report, self._levels, self.revision)

    def project_revisions(self, report: Mapping[str, Any]) -> List[Dict[str, Any]]:
        return [
            self.project_at(revision, report)
            for revision in range(self.revision + 1)
        ]

    def project_at(self, revision: int, report: Mapping[str, Any]) -> Dict[str, Any]:
        if revision < 0 or revision > self.revision:
            raise ValueError(f'Unknown policy revision: {revision}')

        return self._project(report, self._snapshots[revision], revision)

    def _project(
        self,
        report: Mapping[str, Any],
        levels: Mapping[Hashable, DisclosureLevel],
        revision: int,
    ) -> Dict[str, Any]:
        objects = report.get('objects', [])
        dependencies = self._normalize_dependencies(report.get('dependencies', []))
        object_ids = {self._object_id(item) for item in objects}
        effective_levels = self._calculate_levels(object_ids, dependencies, levels)
        projected_objects = [
            projected
            for item in objects
            for projected in [self._project_object(item, effective_levels)]
            if projected is not None
        ]

        output = {
            key: deepcopy(value)
            for key, value in report.items()
            if key not in {'objects', 'dependencies'}
            and (
                DisclosureLevel(max(effective_levels.values(), default=self.default_level))
                == DisclosureLevel.FULL
                or key in self._as_string_set(report.get('public_fields'))
            )
        }
        output['disclosure'] = {
            'revision': revision,
            'default_level': self.default_level.name,
            'levels': {
                str(object_id): level.name
                for object_id, level in effective_levels.items()
                if level > DisclosureLevel.NONE
            },
        }
        output['objects'] = projected_objects
        output['dependencies'] = self._project_dependencies(dependencies, effective_levels)
        return output

    def _calculate_levels(
        self,
        object_ids: Set[Hashable],
        dependencies: Mapping[Hashable, Set[Hashable]],
        levels: Mapping[Hashable, DisclosureLevel],
    ) -> Dict[Hashable, DisclosureLevel]:
        effective = {
            object_id: levels.get(object_id, self.default_level)
            for object_id in object_ids
        }
        resolved: Set[Hashable] = set()

        for object_id in object_ids:
            self._resolve_level(object_id, dependencies, effective, set(), resolved)

        return effective

    def _resolve_level(
        self,
        object_id: Hashable,
        dependencies: Mapping[Hashable, Set[Hashable]],
        effective: Dict[Hashable, DisclosureLevel],
        visiting: Set[Hashable],
        resolved: Set[Hashable],
    ) -> DisclosureLevel:
        if object_id in resolved:
            return effective[object_id]

        if object_id in visiting:
            return effective.get(object_id, self.default_level)

        visiting.add(object_id)
        level = effective.get(object_id, self.default_level)
        for dependency_id in dependencies.get(object_id, set()):
            if dependency_id in resolved:
                dependency_level = effective[dependency_id]
            else:
                dependency_level = self._resolve_level(
                    dependency_id,
                    dependencies,
                    effective,
                    visiting,
                    resolved,
                )
            level = DisclosureLevel(min(level, dependency_level))

        visiting.remove(object_id)
        resolved.add(object_id)
        effective[object_id] = level
        return level

    def _project_object(
        self,
        item: Any,
        effective_levels: Mapping[Hashable, DisclosureLevel],
    ) -> Optional[Dict[str, Any]]:
        if not isinstance(item, Mapping):
            return deepcopy(item)

        object_id = self._object_id(item)
        level = effective_levels.get(object_id, self.default_level)
        if level == DisclosureLevel.NONE:
            return None

        output = {
            'id': object_id,
            'hit': True,
            'disclosure_level': level.name,
        }
        if level == DisclosureLevel.HIT:
            return output

        public_fields = self._as_string_set(item.get('public_fields'))
        context_fields = self._context_fields(item.get('context_fields'))
        for key, value in item.items():
            if key in {'id', 'public_fields', 'context_fields'}:
                continue
            if key not in public_fields and level != DisclosureLevel.FULL:
                continue
            if key in context_fields and not self._can_disclose_context(
                context_fields[key],
                effective_levels,
            ):
                continue
            output[key] = deepcopy(value)

        return output

    def _can_disclose_context(
        self,
        targets: Sequence[Hashable],
        effective_levels: Mapping[Hashable, DisclosureLevel],
    ) -> bool:
        return all(
            effective_levels.get(target, self.default_level) > DisclosureLevel.HIT
            for target in targets
        )

    def _project_dependencies(
        self,
        dependencies: Mapping[Hashable, Set[Hashable]],
        effective_levels: Mapping[Hashable, DisclosureLevel],
    ) -> List[Dict[str, Hashable]]:
        projected = []
        for object_id, dependency_ids in dependencies.items():
            object_level = effective_levels.get(object_id, self.default_level)
            if object_level <= DisclosureLevel.HIT:
                continue
            for dependency_id in sorted(dependency_ids, key=str):
                dependency_level = effective_levels.get(dependency_id, self.default_level)
                if dependency_level <= DisclosureLevel.HIT:
                    continue
                projected.append({
                    'object_id': object_id,
                    'depends_on': dependency_id,
                })
        return projected

    @staticmethod
    def _object_id(item: Any) -> Hashable:
        if isinstance(item, Mapping) and 'id' in item:
            return item['id']
        return id(item)

    @staticmethod
    def _normalize_dependencies(
        dependencies: Iterable[Any],
    ) -> Dict[Hashable, Set[Hashable]]:
        normalized: Dict[Hashable, Set[Hashable]] = {}
        for dependency in dependencies:
            if isinstance(dependency, Mapping):
                object_id = dependency['object_id']
                dependency_id = dependency['depends_on']
            else:
                object_id, dependency_id = dependency
            normalized.setdefault(object_id, set()).add(dependency_id)
        return normalized

    @staticmethod
    def _as_string_set(value: Any) -> Set[str]:
        if value is None:
            return set()
        if isinstance(value, str):
            return {value}
        return {str(item) for item in value}

    @staticmethod
    def _context_fields(value: Any) -> Dict[str, Tuple[Hashable, ...]]:
        if not isinstance(value, Mapping):
            return {}

        context_fields = {}
        for key, targets in value.items():
            if isinstance(targets, (str, int)):
                context_fields[key] = (targets,)
            else:
                context_fields[key] = tuple(targets)
        return context_fields


class AuditDisclosurePolicy:
    def __init__(self, default_level: DisclosureLevel = DisclosureLevel.NONE) -> None:
        self.policy = DisclosurePolicy(default_level)

    @property
    def revision(self) -> int:
        return self.policy.revision

    def grant(
        self,
        object_id: Hashable,
        level: DisclosureLevel,
    ) -> 'AuditDisclosurePolicy':
        self.policy.grant(object_id, level)
        return self

    def tighten(
        self,
        object_id: Hashable,
        level: DisclosureLevel,
    ) -> 'AuditDisclosurePolicy':
        self.policy.tighten(object_id, level)
        return self

    def revoke(self, object_id: Hashable) -> 'AuditDisclosurePolicy':
        self.policy.revoke(object_id)
        return self

    def project_audit_report(self, report: Mapping[str, Any]) -> Dict[str, Any]:
        normalized = self._normalize_audit_report(report)
        projection = self.policy.project(normalized)
        return self._restore_audit_report(report, projection)

    def project_audit_report_at(
        self,
        revision: int,
        report: Mapping[str, Any],
    ) -> Dict[str, Any]:
        normalized = self._normalize_audit_report(report)
        projection = self.policy.project_at(revision, normalized)
        return self._restore_audit_report(report, projection)

    def _normalize_audit_report(self, report: Mapping[str, Any]) -> Dict[str, Any]:
        results = report.get('results', [])
        if isinstance(results, Mapping):
            objects = self._objects_from_baseline_results(results)
        else:
            objects = self._objects_from_audit_results(results)

        return {
            'objects': objects,
            'dependencies': report.get('dependencies', []),
        }

    @staticmethod
    def _objects_from_audit_results(results: Iterable[Any]) -> List[Dict[str, Any]]:
        objects = []
        for index, result in enumerate(results):
            if not isinstance(result, Mapping):
                continue
            objects.append({
                'id': f'finding-{index}',
                'category': result.get('category'),
                'types': result.get('types', []),
                'filename': result.get('filename'),
                'secrets': result.get('secrets'),
                'lines': result.get('lines', {}),
                'public_fields': ['category', 'types'],
                'context_fields': {
                    'filename': f'finding-{index}',
                    'secrets': f'finding-{index}',
                    'lines': f'finding-{index}',
                },
            })
        return objects

    @staticmethod
    def _objects_from_baseline_results(
        results: Mapping[Any, Any],
    ) -> List[Dict[str, Any]]:
        objects = []
        index = 0
        for filename, findings in results.items():
            for finding in findings:
                if not isinstance(finding, Mapping):
                    continue
                objects.append({
                    'id': f'finding-{index}',
                    'type': finding.get('type'),
                    'filename': filename,
                    'hashed_secret': finding.get('hashed_secret'),
                    'line_number': finding.get('line_number'),
                    **{
                        key: finding[key]
                        for key in ('is_verified', 'is_secret')
                        if finding.get(key) is not None
                    },
                    'public_fields': ['type', 'is_verified', 'is_secret'],
                    'context_fields': {
                        'filename': f'finding-{index}',
                        'hashed_secret': f'finding-{index}',
                        'line_number': f'finding-{index}',
                    },
                })
                index += 1
        return objects

    @staticmethod
    def _restore_audit_report(
        original: Mapping[str, Any],
        projection: Mapping[str, Any],
    ) -> Dict[str, Any]:
        projected_objects = projection['objects']
        output = {
            key: deepcopy(value)
            for key, value in original.items()
            if key not in {'results', 'dependencies'}
            and key in DisclosurePolicy._as_string_set(original.get('public_fields'))
        }
        output['disclosure'] = projection['disclosure']

        if isinstance(original.get('results'), Mapping):
            output['results'] = AuditDisclosurePolicy._restore_baseline_results(
                original['results'],
                projected_objects,
            )
        else:
            output['results'] = projected_objects

        output['dependencies'] = projection['dependencies']
        return output

    @staticmethod
    def _restore_baseline_results(
        original: Mapping[Any, Any],
        projected_objects: Sequence[Mapping[str, Any]],
    ) -> Dict[Any, List[Dict[str, Any]]]:
        projected_findings: List[Dict[str, Any]] = []
        projected_ids = {
            str(item.get('id'))
            for item in projected_objects
        }
        index = 0
        for filename, findings in original.items():
            for finding in findings:
                object_id = f'finding-{index}'
                if object_id in projected_ids:
                    projected = next(
                        item
                        for item in projected_objects
                        if item.get('id') == object_id
                    )
                    projected_findings.append({
                        key: value
                        for key, value in projected.items()
                        if key not in {'id', 'hit', 'disclosure_level'}
                    })
                index += 1
        return {'findings': projected_findings} if projected_findings else {}
