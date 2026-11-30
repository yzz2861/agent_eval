"""Verify that historical Unfurl exports still mean what they used to mean.

Unfurl's parsers change shape. When one node type is split into two, a review tool
that reads an old local export must be able to answer three separate questions:

* was the old fact carried into the new graph without loss of evidence?
* can it only be checked by obtaining something the old export did not record?
* or did the new parse genuinely reach a different conclusion?

This module deliberately does not "upgrade" an old row by filling in fields that were
never there. Missing fields are evidence gaps. They are reported, and the old fact is
left exactly as it was observed, so a count of migrated facts cannot be made to look
complete by inventing data_type, value or a parent link.

The export format produced by Unfurl.generate_local_export is the versioned contract.
Older generate_full_json output and vis.js JSON are also read; the latter is often
missing the fields needed to prove a migration, which is exactly what the report calls
out.
"""

from __future__ import annotations

import argparse
import ast
import base64
import json
import os
import sys
from collections import defaultdict
from dataclasses import dataclass
from enum import Enum
from typing import Any, Mapping, Sequence


CONTRACT_NAME = 'unfurl.local-export'
CONTRACT_VERSION = 1
LEGACY_CONTRACT_VERSION = 0
LOCAL_EXPORT_CONTRACT = {'name': CONTRACT_NAME, 'version': CONTRACT_VERSION}
EXPORT_CONTRACT = LOCAL_EXPORT_CONTRACT


class ExportContractError(ValueError):
    """An export cannot be read as any known local export shape."""


class ReplayError(ValueError):
    """The old export does not carry enough source information to replay it."""


class SourceChainError(ValueError):
    """The stored parent links do not form one replayable chain."""


class FactStatus(str, Enum):
    LOSSLESS = 'lossless'
    NEEDS_EVIDENCE = 'needs_evidence'
    JUDGMENT_CHANGED = 'judgment_changed'

    @property
    def label(self) -> str:
        return {
            FactStatus.LOSSLESS: 'lossless migration',
            FactStatus.NEEDS_EVIDENCE: 'needs additional evidence',
            FactStatus.JUDGMENT_CHANGED: 'judgment changed',
        }[self]


# Concise aliases for callers that treat the statuses as strings.
LOSSLESS = FactStatus.LOSSLESS.value
NEEDS_EVIDENCE = FactStatus.NEEDS_EVIDENCE.value
JUDGMENT_CHANGED = FactStatus.JUDGMENT_CHANGED.value
STATUSES = (LOSSLESS, NEEDS_EVIDENCE, JUDGMENT_CHANGED)

MigrationStatus = FactStatus


# The split this contract was introduced for, plus the other same-parent split that
# exists in the tree. Callers can add their own without changing the verifier.
DEFAULT_SPLITS = {
    'url.query.pair': ('url.query.key', 'url.query.value'),
    'proto': ('proto.dict', 'proto.list'),
}
SPLITS = DEFAULT_SPLITS
NODE_SPLITS = DEFAULT_SPLITS

_MISSING = ('<missing>',)
_FACT_FIELDS = ('data_type', 'key', 'value', 'label', 'hover', 'title',
                'extra_options', 'parent_id')


def _canonical(value: Any) -> Any:
    """Return a hashable representation that preserves value distinctions."""
    if isinstance(value, Mapping):
        return ('dict', tuple(sorted(
            ((str(k), _canonical(v)) for k, v in value.items()),
            key=lambda item: item[0])))
    if isinstance(value, (list, tuple)):
        return ('seq', tuple(_canonical(v) for v in value))
    if isinstance(value, (bytes, bytearray)):
        return ('bytes', base64.b64encode(bytes(value)).decode('ascii'))
    if isinstance(value, (str, int, float, bool, type(None))):
        return ('atom', value)
    if hasattr(value, 'to_dict'):
        return _canonical(value.to_dict())
    return ('repr', repr(value))


def _jsonable(value: Any) -> Any:
    """Convert node values to something the report can serialize losslessly."""
    if isinstance(value, Mapping):
        return {str(k): _jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(v) for v in value]
    if isinstance(value, (bytes, bytearray)):
        return {'type': 'bytes', 'base64': base64.b64encode(bytes(value)).decode('ascii')}
    if isinstance(value, (str, int, float, bool, type(None))):
        return value
    if hasattr(value, 'to_dict'):
        return _jsonable(value.to_dict())
    return repr(value)


def _node_id(raw: Mapping) -> Any:
    if 'node_id' in raw:
        return raw['node_id']
    if 'id' in raw:
        return raw['id']
    raise ExportContractError('node has neither node_id nor id')


def _id_from_edge_value(value: Any) -> Any:
    if isinstance(value, Mapping):
        return _node_id(value)
    return value


@dataclass
class Fact:
    """One node's observed claim, with presence tracked per field."""

    node_id: Any
    raw: Mapping

    @property
    def data_type(self) -> Any:
        return self.raw.get('data_type')

    @property
    def key(self) -> Any:
        return self.raw.get('key')

    @property
    def value(self) -> Any:
        return self.raw.get('value')

    @property
    def label(self) -> Any:
        return self.raw.get('label')

    @property
    def title(self) -> Any:
        return self.raw.get('title', self.raw.get('hover'))

    @property
    def parent_id(self) -> Any:
        return self.raw.get('parent_id')

    def has(self, field: str) -> bool:
        return field in self.raw

    @property
    def observed_fields(self) -> tuple[str, ...]:
        return tuple(field for field in _FACT_FIELDS if field in self.raw)

    def observed(self) -> dict:
        """Return only what the export actually said; never fill absent fields."""
        return {field: _jsonable(self.raw[field])
                for field in _FACT_FIELDS if field in self.raw}

    @property
    def signature(self) -> tuple:
        return (
            _canonical(self.data_type) if self.has('data_type') else _MISSING,
            _canonical(self.key) if self.has('key') else _MISSING,
            _canonical(self.value) if self.has('value') else _MISSING,
        )

    def __repr__(self) -> str:
        return f'Fact({self.node_id!r}, {self.observed()!r})'


@dataclass
class NormalizedExport:
    nodes: dict[Any, Fact]
    edges: list[tuple[Any, Any]]
    contract_name: str | None = None
    contract_version: int | str | None = None
    source: Mapping | None = None
    raw: Mapping | None = None

    @property
    def facts(self) -> list[Fact]:
        return list(self.nodes.values())

    def parent_ids(self, node_id: Any) -> list[Any]:
        fact = self.nodes[node_id]
        if fact.has('parent_id'):
            parent = fact.parent_id
            if parent in (None, [], ()):
                return []
            if isinstance(parent, (list, tuple)):
                return list(parent)
            return [parent]

        return [source for source, target in self.edges if target == node_id]

    def edge_parent_ids(self, node_id: Any) -> list[Any]:
        return [source for source, target in self.edges if target == node_id]

    def parent_chain(self, node_id: Any) -> tuple[Any, ...]:
        """Replay the stored upward link from a node to its root.

        Only links actually present in the export are used. A missing parent, a cycle,
        or a disagreement between parent_id and edges is an error rather than an
        invitation to infer a path from labels.
        """
        if node_id not in self.nodes:
            raise SourceChainError(f'node {node_id!r} is not in the export')

        chain = [node_id]
        seen = {node_id}
        current = node_id

        while True:
            fact = self.nodes[current]
            parents = self.parent_ids(current)
            edge_parents = self.edge_parent_ids(current)
            if fact.has('parent_id') and edge_parents and set(parents) != set(edge_parents):
                raise SourceChainError(
                    f'node {current!r} has parent_id {parents!r} but edges point to '
                    f'{edge_parents!r}')

            if not parents:
                break
            if len(parents) > 1:
                raise SourceChainError(
                    f'node {current!r} has multiple parents {parents!r}; no single '
                    f'source chain can be replayed')

            parent = parents[0]
            if parent not in self.nodes:
                raise SourceChainError(
                    f'node {current!r} points at missing parent {parent!r}')
            if parent in seen:
                raise SourceChainError(f'parent chain cycles at node {parent!r}')

            chain.append(parent)
            seen.add(parent)
            current = parent

        chain.reverse()
        return tuple(chain)

    def root_ids(self) -> list[Any]:
        incoming = {target for _, target in self.edges}
        roots = []
        for node_id, fact in self.nodes.items():
            if fact.has('parent_id'):
                if fact.parent_id in (None, [], ()):
                    roots.append(node_id)
            elif node_id not in incoming:
                roots.append(node_id)
        return roots


def _edge_ids(edge: Any) -> tuple[Any, Any] | None:
    if isinstance(edge, Mapping):
        if 'from' in edge and 'to' in edge:
            return edge['from'], edge['to']
        if 'source' in edge and 'target' in edge:
            return edge['source'], edge['target']
        return None
    if isinstance(edge, (list, tuple)) and len(edge) == 2:
        return _id_from_edge_value(edge[0]), _id_from_edge_value(edge[1])
    return None


def normalize_export(export: Any) -> NormalizedExport:
    """Normalize a contract, a legacy full export, or a vis.js export."""
    if isinstance(export, NormalizedExport):
        return export

    export = load_export(export)
    if not isinstance(export, Mapping):
        raise ExportContractError('export must be a mapping with nodes and edges')

    nodes_raw = export.get('nodes', [])
    if isinstance(nodes_raw, Mapping):
        node_items = []
        for node_id, node in nodes_raw.items():
            if not isinstance(node, Mapping):
                raise ExportContractError(f'node {node_id!r} is not a mapping')
            node = dict(node)
            node.setdefault('node_id', node_id)
            node_items.append(node)
    elif isinstance(nodes_raw, (list, tuple)):
        node_items = list(nodes_raw)
    else:
        raise ExportContractError('nodes must be a list or mapping')

    nodes: dict[Any, Fact] = {}
    for node in node_items:
        if not isinstance(node, Mapping):
            raise ExportContractError('every node must be a mapping')
        node = dict(node)
        # Known export aliases are observations in another spelling, not inferred
        # values. If none of the aliases is present the field stays missing.
        for field, aliases in (
                ('data_type', ('dataType',)),
                ('parent_id', ('parentId', 'parent')),
                ('key', ('query_key',))):
            if field not in node:
                for alias in aliases:
                    if alias in node:
                        node[field] = node[alias]
                        break
        node_id = _node_id(node)
        if node_id in nodes:
            raise ExportContractError(f'duplicate node id {node_id!r}')
        nodes[node_id] = Fact(node_id=node_id, raw=node)

    edges = []
    for edge in export.get('edges', []):
        ids = _edge_ids(edge)
        if ids is not None:
            edges.append(ids)

    contract = export.get('contract')
    contract_name = contract_version = None
    if isinstance(contract, Mapping):
        contract_name = contract.get('name')
        contract_version = contract.get('version')
    elif isinstance(contract, str):
        contract_name = contract

    if contract_name is None:
        contract_name = CONTRACT_NAME
        contract_version = LEGACY_CONTRACT_VERSION

    return NormalizedExport(
        nodes=nodes,
        edges=edges,
        contract_name=contract_name,
        contract_version=contract_version,
        source=export.get('source'),
        raw=export,
    )


def _coerce_splits(splits: Any) -> dict[str, tuple[str, ...]]:
    result = dict(DEFAULT_SPLITS)
    if not splits:
        return result
    if isinstance(splits, Mapping):
        for old_type, new_types in splits.items():
            if isinstance(new_types, str):
                new_types = (new_types,)
            result[str(old_type)] = tuple(str(t) for t in new_types)
        return result

    for spec in splits:
        if isinstance(spec, Mapping):
            result[str(spec['old_type'])] = tuple(str(t) for t in spec['new_types'])
        else:
            result[str(spec.old_type)] = tuple(str(t) for t in spec.new_types)
    return result


def _parent_signature(fact: Fact, export: NormalizedExport) -> tuple:
    try:
        parents = export.parent_ids(fact.node_id)
    except KeyError:
        return ('unknown',)
    if not parents:
        return ('root',)
    if len(parents) > 1:
        return ('multiple', tuple(sorted(repr(p) for p in parents)))
    parent = export.nodes.get(parents[0])
    if parent is None:
        return ('missing-parent', repr(parents[0]))
    return (
        _canonical(parent.data_type) if parent.has('data_type') else _MISSING,
        _canonical(parent.key) if parent.has('key') else _MISSING,
        _canonical(parent.value) if parent.has('value') else _MISSING,
    )


def _chain_distance(left: Fact, left_export: NormalizedExport,
                    right: Fact, right_export: NormalizedExport) -> int:
    """A cheap tie-breaker when the same fact occurs under several parents."""
    score = 0
    if _parent_signature(left, left_export) != _parent_signature(right, right_export):
        score += 10
    if left.has('label') and right.has('label') and \
            _canonical(left.label) != _canonical(right.label):
        score += 1
    return score


def _contains(container: Any, part: Any) -> bool:
    if _canonical(container) == _canonical(part):
        return True
    if isinstance(container, Mapping):
        return any(_contains(value, part) for value in container.values())
    if isinstance(container, (list, tuple)):
        return any(_contains(value, part) for value in container)
    return False


def _missing_evidence(fact: Fact, chain_ok: bool) -> list[str]:
    missing = []
    if not fact.has('data_type'):
        missing.append('data_type')
    if not fact.has('key'):
        missing.append('key')
    if not fact.has('value'):
        missing.append('value')
    if not chain_ok:
        missing.append('source_chain')
    return missing


@dataclass
class MigrationFinding:
    old: Fact
    status: FactStatus
    reason: str
    source_chain: tuple[Any, ...] | None
    source_chain_replayable: bool
    missing_evidence: list[str]
    new: list[Fact]

    def to_dict(self) -> dict:
        return {
            'old_node_id': self.old.node_id,
            'old': self.old.observed(),
            'status': self.status.value,
            'status_label': self.status.label,
            'reason': self.reason,
            'source_chain': list(self.source_chain) if self.source_chain else None,
            'source_chain_replayable': self.source_chain_replayable,
            'missing_evidence': list(self.missing_evidence),
            'new_node_ids': [fact.node_id for fact in self.new],
            'new': [fact.observed() for fact in self.new],
        }


@dataclass
class MigrationReport:
    findings: list[MigrationFinding]
    introduced: list[Fact]
    old_contract: dict
    new_contract: dict
    source_chain: dict

    @property
    def counts(self) -> dict[str, int]:
        counts = {status: 0 for status in STATUSES}
        for finding in self.findings:
            counts[finding.status.value] += 1
        counts['old_facts'] = len(self.findings)
        counts['introduced_facts'] = len(self.introduced)
        return counts

    @property
    def lossless(self) -> list[MigrationFinding]:
        return [f for f in self.findings if f.status is FactStatus.LOSSLESS]

    @property
    def needs_evidence(self) -> list[MigrationFinding]:
        return [f for f in self.findings if f.status is FactStatus.NEEDS_EVIDENCE]

    @property
    def judgment_changed(self) -> list[MigrationFinding]:
        return [f for f in self.findings if f.status is FactStatus.JUDGMENT_CHANGED]

    @property
    def complete(self) -> bool:
        return not self.needs_evidence and not self.judgment_changed

    def to_dict(self) -> dict:
        findings = [finding.to_dict() for finding in self.findings]
        return {
            'contract': {
                'name': CONTRACT_NAME,
                'version': CONTRACT_VERSION,
                'old': self.old_contract,
                'new': self.new_contract,
            },
            'source_chain': self.source_chain,
            'counts': self.counts,
            'findings': findings,
            'lossless': [f.to_dict() for f in self.lossless],
            'needs_evidence': [f.to_dict() for f in self.needs_evidence],
            'judgment_changed': [f.to_dict() for f in self.judgment_changed],
            'introduced': [fact.observed() | {'node_id': fact.node_id}
                           for fact in self.introduced],
        }

    def as_dict(self) -> dict:
        return self.to_dict()

    def json(self, **kwargs) -> str:
        return json.dumps(self.to_dict(), **kwargs)

    def __getitem__(self, key: str) -> Any:
        return self.to_dict()[key]


class MigrationVerifier:
    """Compare an old local export with a replayed or supplied new export."""

    def __init__(self, splits: Any = None):
        self.splits = _coerce_splits(splits)

    def replay_source_chain(self, export: Any, node_id: Any) -> list[dict]:
        normalized = normalize_export(export)
        chain = normalized.parent_chain(node_id)
        return [normalized.nodes[item].observed() for item in chain]

    def _contract_info(self, export: NormalizedExport) -> dict:
        return {
            'name': export.contract_name,
            'version': export.contract_version,
            'node_count': len(export.nodes),
            'edge_count': len(export.edges),
        }

    def _new_index(self, new_export: NormalizedExport):
        index = defaultdict(list)
        for fact in new_export.facts:
            index[fact.signature].append(fact)
        return index

    def _take_exact(self, old_fact: Fact, old_export: NormalizedExport,
                    candidates: list[Fact], new_export: NormalizedExport) -> Fact | None:
        if not candidates:
            return None
        candidates.sort(key=lambda fact: _chain_distance(
            old_fact, old_export, fact, new_export))
        return candidates.pop(0)

    def _split_candidates(self, old_fact: Fact, old_export: NormalizedExport,
                          new_export: NormalizedExport, explicit_types: tuple[str, ...]
                          ) -> tuple[list[Fact], tuple[str, ...]]:
        old_type = str(old_fact.data_type) if old_fact.has('data_type') else None
        if not old_type:
            return [], explicit_types

        types = list(explicit_types)
        for fact in new_export.facts:
            new_type = str(fact.data_type) if fact.has('data_type') else None
            if new_type and new_type.startswith(f'{old_type}.'):
                types.append(new_type)

        types = tuple(dict.fromkeys(types))
        if not types:
            old_parent = _parent_signature(old_fact, old_export)
            same_parent = [fact for fact in new_export.facts
                           if fact.has('data_type')
                           and _parent_signature(fact, new_export) == old_parent
                           and str(fact.data_type) != old_type]
            if old_fact.has('value'):
                value_matches = [fact for fact in same_parent
                                 if fact.has('value') and (
                                     _canonical(fact.value) == _canonical(old_fact.value)
                                     or _contains(fact.value, old_fact.value))]
                if value_matches:
                    return value_matches, tuple(
                        dict.fromkeys(str(fact.data_type) for fact in value_matches))
            return [], ()

        old_parent = _parent_signature(old_fact, old_export)
        candidates = [fact for fact in new_export.facts
                      if fact.has('data_type') and str(fact.data_type) in types]
        same_parent = [fact for fact in candidates
                       if _parent_signature(fact, new_export) == old_parent]
        return (same_parent or candidates), types

    def _project_split(self, old_fact: Fact, candidates: list[Fact], types: tuple[str, ...]
                       ) -> tuple[FactStatus, list[Fact], list[str], str]:
        """Check whether the new sibling nodes carry every part of the old fact.

        A split is only lossless when the old node actually recorded each part. For a
        query pair that means the key and the value both have to be present; a value
        cannot be recovered from a key alone, and it must not be guessed.
        """
        suffixes = {str(t).rsplit('.', 1)[-1] for t in types}
        old_type = str(old_fact.data_type) if old_fact.has('data_type') else ''
        expects_key = 'key' in suffixes or old_type.endswith('.pair')
        expects_value = 'value' in suffixes or old_type.endswith('.pair')

        matched: list[Fact] = []
        missing: list[str] = []
        conflicts: list[str] = []

        def part_matches(part_name: str, expected: Any, suffix: str) -> None:
            pool = [fact for fact in candidates
                    if str(fact.data_type).rsplit('.', 1)[-1] == suffix]
            if not pool:
                pool = candidates

            hits = [fact for fact in pool
                    if fact.has('value') and (
                        _canonical(fact.value) == _canonical(expected)
                        or _contains(fact.value, expected))]
            if hits:
                matched.extend(fact for fact in hits if fact not in matched)
                return

            if pool:
                values = [fact.value for fact in pool if fact.has('value')]
                if not values:
                    missing.append(part_name)
                else:
                    matched.extend(fact for fact in pool if fact not in matched)
                    conflicts.append(
                        f'{part_name} was {expected!r} in the old export but '
                        f'{values!r} in the new one')
            else:
                missing.append(part_name)

        if expects_key:
            if old_fact.has('key'):
                part_matches('key', old_fact.key, 'key')
            else:
                missing.append('key')

        if expects_value:
            if old_fact.has('value'):
                part_matches('value', old_fact.value, 'value')
            else:
                missing.append('value')

        if not expects_key and not expects_value:
            if old_fact.has('value'):
                part_matches('value', old_fact.value, 'value')
            else:
                missing.append('value')

        if missing:
            return FactStatus.NEEDS_EVIDENCE, matched, missing, \
                f'split is missing {", ".join(missing)}'
        if conflicts:
            return FactStatus.JUDGMENT_CHANGED, matched, missing, '; '.join(conflicts)
        if not matched:
            return FactStatus.NEEDS_EVIDENCE, matched, ['new_export_match'], \
                'no new node carries this fact'
        return FactStatus.LOSSLESS, matched, missing, \
            f'old {old_type} fact is carried by {len(matched)} new node(s)'

    def _judgment_change(self, old_fact: Fact, old_export: NormalizedExport,
                         new_export: NormalizedExport) -> tuple[FactStatus, list[Fact], str]:
        old_parent = _parent_signature(old_fact, old_export)
        same_place = [fact for fact in new_export.facts
                      if _parent_signature(fact, new_export) == old_parent]

        if not old_fact.has('value'):
            return (FactStatus.NEEDS_EVIDENCE, same_place,
                    'the old export has no value to compare')

        if old_fact.has('key'):
            same_place = [fact for fact in same_place
                          if fact.has('key') and _canonical(fact.key) == _canonical(old_fact.key)]

        if old_fact.has('data_type'):
            same_type = [fact for fact in same_place if fact.has('data_type') and
                         _canonical(fact.data_type) == _canonical(old_fact.data_type)]
            if same_type:
                if old_fact.has('value'):
                    new_values = [fact.value for fact in same_type if fact.has('value')]
                    if not new_values:
                        return (FactStatus.NEEDS_EVIDENCE, same_type,
                                'the new export has no value to compare')
                    return (
                        FactStatus.JUDGMENT_CHANGED,
                        same_type,
                        f'old value {old_fact.value!r} was replaced by '
                        f'{new_values!r}',
                    )
                return (FactStatus.NEEDS_EVIDENCE, same_type,
                        'the old export has no value to compare')

        if same_place:
            old_value = old_fact.value if old_fact.has('value') else _MISSING
            new_values = [fact.value for fact in same_place if fact.has('value')]
            if not new_values:
                return (FactStatus.NEEDS_EVIDENCE, same_place,
                        'the new export has no value to compare')
            return (
                FactStatus.JUDGMENT_CHANGED,
                same_place,
                f'old value {old_value!r} is now represented as {new_values!r}',
            )

        return (FactStatus.NEEDS_EVIDENCE, [],
                'no node at the same place carries this fact')

    def _classify(self, old_fact: Fact, old_export: NormalizedExport,
                  new_export: NormalizedExport, index: dict,
                  consumed: set[Any]) -> MigrationFinding:
        chain = None
        chain_ok = False
        chain_reason = ''
        try:
            chain = old_export.parent_chain(old_fact.node_id)
            chain_ok = True
        except SourceChainError as error:
            chain_reason = str(error)

        missing = _missing_evidence(old_fact, chain_ok)
        exact = self._take_exact(
            old_fact, old_export, index.get(old_fact.signature, []), new_export)
        if exact is not None:
            consumed.add(exact.node_id)
            if missing:
                return MigrationFinding(
                    old=old_fact, status=FactStatus.NEEDS_EVIDENCE,
                    reason=f'exact match, but old export lacks {", ".join(missing)}',
                    source_chain=chain, source_chain_replayable=chain_ok,
                    missing_evidence=missing, new=[exact])
            return MigrationFinding(
                old=old_fact, status=FactStatus.LOSSLESS,
                reason='same data_type, key and value in the new export',
                source_chain=chain, source_chain_replayable=chain_ok,
                missing_evidence=[], new=[exact])

        old_type = str(old_fact.data_type) if old_fact.has('data_type') else None
        split_types = self.splits.get(old_type, ()) if old_type else ()
        candidates, types = self._split_candidates(
            old_fact, old_export, new_export, split_types)
        if candidates:
            status, matched, split_missing, reason = self._project_split(
                old_fact, candidates, types)
            for fact in matched:
                consumed.add(fact.node_id)

            if status is FactStatus.LOSSLESS and missing:
                return MigrationFinding(
                    old=old_fact, status=FactStatus.NEEDS_EVIDENCE,
                    reason=f'{reason}, but old export lacks {", ".join(missing)}',
                    source_chain=chain, source_chain_replayable=chain_ok,
                    missing_evidence=missing, new=matched)
            if status is FactStatus.NEEDS_EVIDENCE:
                return MigrationFinding(
                    old=old_fact, status=FactStatus.NEEDS_EVIDENCE,
                    reason=reason,
                    source_chain=chain, source_chain_replayable=chain_ok,
                    missing_evidence=list(dict.fromkeys(missing + split_missing)),
                    new=matched)
            return MigrationFinding(
                old=old_fact, status=status, reason=reason,
                source_chain=chain, source_chain_replayable=chain_ok,
                missing_evidence=missing, new=matched)

        status, new_facts, reason = self._judgment_change(
            old_fact, old_export, new_export)
        for fact in new_facts:
            consumed.add(fact.node_id)

        if status is FactStatus.NEEDS_EVIDENCE:
            if not chain_ok and 'source_chain' not in missing:
                missing.append('source_chain')
            if chain_reason:
                reason = f'{reason}; source chain: {chain_reason}'
            return MigrationFinding(
                old=old_fact, status=FactStatus.NEEDS_EVIDENCE, reason=reason,
                source_chain=chain, source_chain_replayable=chain_ok,
                missing_evidence=list(dict.fromkeys(missing + ['new_export_match'])),
                new=new_facts)

        return MigrationFinding(
            old=old_fact, status=FactStatus.JUDGMENT_CHANGED, reason=reason,
            source_chain=chain, source_chain_replayable=chain_ok,
            missing_evidence=missing, new=new_facts)

    def verify(self, old_export: Any, new_export: Any = None,
               replay: bool = True) -> MigrationReport:
        old = normalize_export(old_export)
        replay_error = None

        if new_export is None:
            if not replay:
                replay_error = 'new export not supplied and replay disabled'
                new = None
            else:
                try:
                    new = normalize_export(replay_export(old))
                except (ReplayError, ExportContractError, SourceChainError) as error:
                    replay_error = str(error)
                    new = None
        else:
            new = normalize_export(new_export)

        if new is None:
            findings = []
            for old_fact in old.facts:
                try:
                    chain = old.parent_chain(old_fact.node_id)
                    chain_ok = True
                except SourceChainError:
                    chain = None
                    chain_ok = False
                missing = _missing_evidence(old_fact, chain_ok)
                missing.append('new_export')
                findings.append(MigrationFinding(
                    old=old_fact, status=FactStatus.NEEDS_EVIDENCE,
                    reason=f'cannot compare without a replayed export: {replay_error}',
                    source_chain=chain, source_chain_replayable=chain_ok,
                    missing_evidence=list(dict.fromkeys(missing)), new=[]))
            return MigrationReport(
                findings=findings, introduced=[],
                old_contract=self._contract_info(old),
                new_contract={'name': None, 'version': None,
                              'node_count': 0, 'edge_count': 0},
                source_chain={'replayable': False, 'reason': replay_error})

        index = self._new_index(new)
        consumed: set[Any] = set()
        findings = [self._classify(old_fact, old, new, index, consumed)
                    for old_fact in old.facts]
        introduced = [fact for fact in new.facts if fact.node_id not in consumed]

        chain_errors = [finding for finding in findings
                        if not finding.source_chain_replayable]
        return MigrationReport(
            findings=findings, introduced=introduced,
            old_contract=self._contract_info(old),
            new_contract=self._contract_info(new),
            source_chain={
                'replayable': not chain_errors,
                'unreplayable_node_ids': [finding.old.node_id for finding in chain_errors],
            })


def _read_text(source: Any) -> str | None:
    if isinstance(source, os.PathLike):
        with open(source, 'r', encoding='utf-8') as handle:
            return handle.read()
    if isinstance(source, str):
        if os.path.exists(source):
            with open(source, 'r', encoding='utf-8') as handle:
                return handle.read()
        return source
    return None


def load_export(source: Any) -> Any:
    """Load a path, a JSON document, or the Python representation printed by the CLI."""
    if isinstance(source, NormalizedExport):
        return source
    if hasattr(source, 'generate_local_export'):
        return source.generate_local_export()
    if hasattr(source, 'nodes') and hasattr(source, 'graph'):
        return export_from_unfurl(source)

    text = _read_text(source)
    if text is None:
        return source

    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass

    try:
        return ast.literal_eval(text)
    except (SyntaxError, ValueError) as error:
        raise ExportContractError(f'could not parse export: {error}') from error


def export_from_unfurl(unfurl_instance: Any) -> dict:
    """Build the versioned contract from a live Unfurl instance."""
    if hasattr(unfurl_instance, 'generate_local_export'):
        return unfurl_instance.generate_local_export()

    nodes = []
    for node in unfurl_instance.nodes.values():
        nodes.append(node.to_dict().copy())
    edges = [{'from': source.node_id, 'to': target.node_id}
             for source, target in unfurl_instance.graph.edges()]
    roots = [node for node in nodes if node.get('parent_id') in (None, [], ())]
    source = None
    if len(roots) == 1:
        source = {'node_id': roots[0]['node_id']}
        for field in ('data_type', 'key', 'value'):
            if field in roots[0]:
                source[field] = roots[0][field]
    return {
        'contract': {'name': CONTRACT_NAME, 'version': CONTRACT_VERSION},
        'source': source,
        'nodes': nodes,
        'edges': edges,
    }


def replay_export(old_export: Any, remote_lookups: bool = False) -> dict:
    """Re-run the old export's own source input through the current parsers.

    This is a replay of the recorded source, not a reconstruction from labels. If the
    export has no single root with a data type and value, replay refuses rather than
    guessing what the input was.
    """
    old = normalize_export(old_export)

    source = old.source
    if not isinstance(source, Mapping):
        roots = old.root_ids()
        if len(roots) != 1:
            raise ReplayError(
                f'export has {len(roots)} roots; one source input is required to replay')
        root = old.nodes[roots[0]]
        source = {'node_id': root.node_id, **root.observed()}

    if not source.get('data_type') or 'value' not in source:
        raise ReplayError('source is missing data_type or value')

    from unfurl.core import Unfurl

    instance = Unfurl(remote_lookups=remote_lookups)
    instance.add_to_queue(
        data_type=source['data_type'], key=source.get('key'), value=source['value'])
    instance.parse_queue()
    return instance.generate_local_export()


def verify_migration(old_export: Any, new_export: Any = None, *, splits: Any = None,
                     replay: bool = True) -> MigrationReport:
    """Return the lossless / needs-evidence / changed-judgment report."""
    return MigrationVerifier(splits=splits).verify(
        old_export, new_export=new_export, replay=replay)


def check_migration(old_export: Any, new_export: Any = None, *, splits: Any = None,
                    replay: bool = True) -> MigrationReport:
    return verify_migration(old_export, new_export, splits=splits, replay=replay)


def verify_export_migration(old_export: Any, new_export: Any = None, *, splits: Any = None,
                            replay: bool = True) -> MigrationReport:
    return verify_migration(old_export, new_export, splits=splits, replay=replay)


def check_export_migration(old_export: Any, new_export: Any = None, *, splits: Any = None,
                           replay: bool = True) -> MigrationReport:
    return verify_migration(old_export, new_export, splits=splits, replay=replay)


verify_local_export = verify_export_migration
validate_migration = verify_export_migration
migrate_export = verify_export_migration


def source_chain(export: Any, node_id: Any) -> tuple[Any, ...]:
    """Return the root-to-node parent chain that the export actually recorded."""
    return normalize_export(export).parent_chain(node_id)


def replay_source_chain(export: Any, node_id: Any) -> list[dict]:
    """Return the observed facts along a recorded root-to-node chain."""
    return MigrationVerifier().replay_source_chain(export, node_id)


def migration_report(old_export: Any, new_export: Any = None, *, splits: Any = None,
                     replay: bool = True) -> dict:
    return verify_migration(old_export, new_export, splits=splits, replay=replay).to_dict()


def classify_fact(old_fact: Any, new_export: Any, *, old_export: Any = None,
                  splits: Any = None) -> MigrationFinding:
    """Classify one old node against a new export.

    old_fact may be a node mapping, a Fact, or an (old_export, node_id) pair. The
    latter is the only form that can prove a source chain.
    """
    verifier = MigrationVerifier(splits=splits)
    if isinstance(old_fact, tuple) and len(old_fact) == 2 and old_export is None:
        old_export, node_id = old_fact
    else:
        node_id = None

    if old_export is None:
        old_export = {'contract': {'name': CONTRACT_NAME, 'version': CONTRACT_VERSION},
                      'nodes': [], 'edges': []}
        if isinstance(old_fact, Fact):
            raw = dict(old_fact.raw)
        else:
            raw = dict(old_fact)
        raw.setdefault('node_id', raw.get('id', 1))
        old_export['nodes'] = [raw]
        node_id = raw['node_id']

    old = normalize_export(old_export)
    new = normalize_export(new_export)
    if node_id is None:
        if isinstance(old_fact, Fact):
            node_id = old_fact.node_id
        elif isinstance(old_fact, Mapping):
            node_id = _node_id(old_fact)
        else:
            raise ExportContractError('old_fact must identify a node')

    index = verifier._new_index(new)
    return verifier._classify(old.nodes[node_id], old, new, index, set())


classify_historical_fact = classify_fact


def _print_text(report: MigrationReport, stream=sys.stdout) -> None:
    counts = report.counts
    print(f"contract: {report.old_contract.get('name')} "
          f"v{report.old_contract.get('version')} -> "
          f"{report.new_contract.get('name')} v{report.new_contract.get('version')}",
          file=stream)
    print(f"source chain replayable: {report.source_chain.get('replayable')}", file=stream)
    print(f"old facts: {counts['old_facts']}; lossless: {counts[LOSSLESS]}; "
          f"needs evidence: {counts[NEEDS_EVIDENCE]}; "
          f"judgment changed: {counts[JUDGMENT_CHANGED]}; "
          f"introduced: {counts['introduced_facts']}", file=stream)
    for finding in report.findings:
        print(f"[{finding.status.value}] node {finding.old.node_id}: {finding.reason}",
              file=stream)


def command_line_interface(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description='Verify a saved Unfurl export against the current parser output.')
    parser.add_argument('old_export', help='old local export (JSON or CLI Python repr)')
    parser.add_argument('new_export', nargs='?',
                        help='new local export; omitted to replay the old source input')
    parser.add_argument('--json', action='store_true', help='emit the full report as JSON')
    parser.add_argument('--strict', action='store_true',
                        help='exit non-zero unless every old fact is lossless')
    parser.add_argument('--remote-lookups', action='store_true',
                        help='allow remote lookups while replaying the old source')
    args = parser.parse_args(argv)

    try:
        old = load_export(args.old_export)
        new = load_export(args.new_export) if args.new_export else None
        report = verify_migration(old, new, replay=True)
    except (ExportContractError, ReplayError, SourceChainError) as error:
        print(f'error: {error}', file=sys.stderr)
        return 2

    if args.json:
        print(report.json(indent=2, default=str))
    else:
        _print_text(report)

    if args.strict and not report.complete:
        return 1
    return 0


main = command_line_interface


if __name__ == '__main__':
    raise SystemExit(command_line_interface())
