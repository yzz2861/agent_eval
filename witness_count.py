# Copyright 2026 The vt-py authors. All Rights Reserved.
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Independent witness counting for local investigation packages.

Several VT relationship exports may all report the same conclusion while
only some of them are independent observations: exports derived from a
shared ancestor observation must count as a single witness vote. This
module loads a local investigation package (a directory of per-source
JSON exports, or a single JSON manifest with a "sources" list), merges
derived sources into witness groups and computes an independent witness
score per (sample, hypothesis) item, separately for the supporting and
the opposing side.

When source declarations are not fully trustworthy the exact score
cannot be determined and a [lower, upper] bound is reported instead:

* circular derivation declarations (a derives from b, b derives from a):
  the sources involved may collapse into one witness (lower bound) or be
  independent from each other (upper bound).
* mutually exclusive declarations ("conflicts_with"): at most one of the
  sources can stand, so they contribute [1, k] instead of a clean k.
* missing pages (an export declares more pages than are present) or
  derivation references to unknown sources: the claims of the source are
  unverifiable and contribute [0, 1].

Sources flagged by any of the anomalies above are reported as
"unmergeable" per sample, alongside the clean supporting and opposing
sources.

A source vote can be retracted with WitnessCounter.retract(); only the
(sample, hypothesis) items the retracted source voted on are recomputed.

Package format (one JSON file per source)::

  {
    "id": "export-1",
    "derived_from": ["export-0"],
    "conflicts_with": ["export-2"],
    "pages": {"expected": 3, "present": 2},
    "claims": [
      {"sample": "<sha256>",
       "hypothesis": "contacted_domain:evil.example",
       "stance": "support"}
    ]
  }

CLI usage::

  python witness_count.py PACKAGE_DIR [--retract SOURCE_ID] [--out FILE]
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections import defaultdict
from dataclasses import dataclass

SUPPORT = 'support'
OPPOSE = 'oppose'
STANCES = (SUPPORT, OPPOSE)


@dataclass(frozen=True)
class Claim:
  """A single vote cast by a source on a (sample, hypothesis) item."""
  sample: str
  hypothesis: str
  stance: str

  def __post_init__(self):
    if self.stance not in STANCES:
      raise ValueError(
          f'invalid stance {self.stance!r}, expected one of {STANCES}')


@dataclass
class Source:
  """One export of the investigation package."""
  id: str
  claims: tuple = ()
  derived_from: frozenset = frozenset()
  conflicts_with: frozenset = frozenset()
  pages_expected: int = None
  pages_present: int = None

  @property
  def incomplete(self):
    """True when the export declares pages that are not present."""
    return (self.pages_expected is not None and
            (self.pages_present or 0) < self.pages_expected)


class _UnionFind:
  """Union-find over source ids."""

  def __init__(self, items):
    self._parent = {item: item for item in items}

  def find(self, item):
    root = item
    while self._parent[root] != root:
      root = self._parent[root]
    while self._parent[item] != root:
      self._parent[item], item = root, self._parent[item]
    return root

  def union(self, a, b):
    ra, rb = self.find(a), self.find(b)
    if ra != rb:
      self._parent[rb] = ra


def _parse_source(raw, origin):
  """Builds a Source from a decoded JSON object."""
  try:
    source_id = raw['id']
  except KeyError:
    raise ValueError(f'{origin}: source is missing its "id"') from None
  claims = tuple(
      Claim(sample=c['sample'], hypothesis=c['hypothesis'],
            stance=c['stance'])
      for c in raw.get('claims', []))
  pages = raw.get('pages') or {}
  return Source(
      id=source_id,
      claims=claims,
      derived_from=frozenset(raw.get('derived_from', [])),
      conflicts_with=frozenset(raw.get('conflicts_with', [])),
      pages_expected=pages.get('expected'),
      pages_present=pages.get('present'))


def load_package(path):
  """Loads an investigation package from a directory or a manifest file.

  A directory package keeps one JSON document per source, either directly
  inside the directory or inside a "sources" subdirectory. A manifest
  package is a single JSON file with a top-level "sources" list.
  """
  sources = []
  if os.path.isdir(path):
    package_dir = os.path.join(path, 'sources')
    if not os.path.isdir(package_dir):
      package_dir = path
    for name in sorted(os.listdir(package_dir)):
      if name.endswith('.json'):
        file_path = os.path.join(package_dir, name)
        with open(file_path, encoding='utf-8') as fh:
          sources.append(_parse_source(json.load(fh), file_path))
  else:
    with open(path, encoding='utf-8') as fh:
      manifest = json.load(fh)
    for raw in manifest.get('sources', []):
      sources.append(_parse_source(raw, path))
  if not sources:
    raise ValueError(f'no sources found in package {path!r}')
  return sources

class WitnessCounter:
  """Counts independent witnesses for every item of a package.

  Scores are computed eagerly at construction time; retract() then
  recomputes only the items the retracted source voted on. The number of
  item recomputations triggered by retractions is tracked in
  `recomputations`.
  """

  def __init__(self, sources):
    sources = list(sources)
    self._sources = {}
    for source in sources:
      if source.id in self._sources:
        raise ValueError(f'duplicate source id {source.id!r}')
      self._sources[source.id] = source

    self._closure = self._build_closures()
    self._cycle_groups = self._find_cycle_groups()
    self._conflict_pairs = self._find_conflict_pairs()
    self._unverifiable = {
        sid for sid, source in self._sources.items()
        if source.derived_from - self._sources.keys()}
    self._incomplete = {
        sid for sid, source in self._sources.items() if source.incomplete}

    self._reasons = self._build_reasons()
    self._flagged = frozenset(self._reasons)
    self._components = self._build_components()
    self._anomaly_groups = self._build_anomaly_groups()

    self._index = defaultdict(lambda: defaultdict(set))
    for source in self._sources.values():
      for claim in source.claims:
        key = (claim.sample, claim.hypothesis)
        self._index[key][claim.stance].add(source.id)

    self._scores = {key: self._compute(key) for key in self._index}
    self.recomputations = 0

  # ------------------------------------------------------------------
  # Declaration analysis.
  # ------------------------------------------------------------------

  def _build_closures(self):
    """Transitive closure of derived_from, restricted to known sources."""
    closure = {
        sid: set(source.derived_from) & self._sources.keys()
        for sid, source in self._sources.items()}
    changed = True
    while changed:
      changed = False
      for sid, ancestors in closure.items():
        merged = set(ancestors)
        for ancestor in ancestors:
          merged |= closure[ancestor]
        if merged != ancestors:
          closure[sid] = merged
          changed = True
    return closure

  def _find_cycle_groups(self):
    """Groups of sources whose derivation declarations form a cycle."""
    reach = {}
    for sid in self._sources:
      seen = set()
      stack = list(self._closure[sid])
      while stack:
        node = stack.pop()
        if node not in seen:
          seen.add(node)
          stack.extend(self._closure[node] - seen)
      reach[sid] = seen
    groups = []
    assigned = set()
    for sid in self._sources:
      if sid in assigned:
        continue
      mates = {other for other in self._sources
               if other != sid and other in reach[sid]
               and sid in reach[other]}
      if mates:
        group = mates | {sid}
        groups.append(frozenset(group))
        assigned |= group
    return groups

  def _find_conflict_pairs(self):
    """Mutual-exclusion pairs; a declaration by either side suffices."""
    pairs = set()
    for sid, source in self._sources.items():
      for other in source.conflicts_with & self._sources.keys():
        if other != sid:
          pairs.add(frozenset((sid, other)))
    return pairs

  def _build_reasons(self):
    """Human-readable unmergeable reasons per flagged source id."""
    reasons = defaultdict(list)
    for group in self._cycle_groups:
      for sid in group:
        others = ', '.join(sorted(group - {sid}))
        reasons[sid].append(f'circular derivation with {others}')
    for pair in self._conflict_pairs:
      first, second = sorted(pair)
      reasons[first].append(f'mutually exclusive with {second}')
      reasons[second].append(f'mutually exclusive with {first}')
    for sid in sorted(self._incomplete):
      source = self._sources[sid]
      reasons[sid].append(
          f'missing pages ({source.pages_present or 0}'
          f'/{source.pages_expected})')
    for sid in sorted(self._unverifiable):
      unknown = sorted(self._sources[sid].derived_from - self._sources.keys())
      reasons[sid].append('unknown ancestor ' + ', '.join(unknown))
    return dict(reasons)

  def _build_components(self):
    """Witness groups: sources sharing any ancestor are one witness."""
    components = _UnionFind(self._sources.keys())
    by_token = defaultdict(list)
    for sid in self._sources:
      for token in self._closure[sid] | {sid}:
        by_token[token].append(sid)
    for sids in by_token.values():
      for other in sids[1:]:
        components.union(sids[0], other)
    return components

  def _build_anomaly_groups(self):
    """Clusters of flagged sources whose ambiguity must be bounded.

    Flagged sources are clustered when they are mutually exclusive, sit
    in the same derivation cycle, or share an ancestor, because their
    independence cannot be decided separately.
    """
    groups = _UnionFind(self._flagged)
    for pair in self._conflict_pairs:
      first, second = sorted(pair)
      groups.union(first, second)
    for cycle in self._cycle_groups:
      members = sorted(cycle)
      for other in members[1:]:
        groups.union(members[0], other)
    by_token = defaultdict(list)
    for sid in self._flagged:
      for token in self._closure[sid] | {sid}:
        by_token[token].append(sid)
    for sids in by_token.values():
      for other in sids[1:]:
        groups.union(sids[0], other)
    clustered = defaultdict(set)
    for sid in self._flagged:
      clustered[groups.find(sid)].add(sid)
    return [frozenset(members) for members in clustered.values()]

  # ------------------------------------------------------------------
  # Scoring.
  # ------------------------------------------------------------------

  def _is_uncertain(self, sid):
    return sid in self._incomplete or sid in self._unverifiable

  def _compute(self, key):
    """Score bounds for one (sample, hypothesis) item."""
    result = {}
    for stance in STANCES:
      voters = self._index[key][stance]
      clean = [sid for sid in voters if sid not in self._flagged]
      witnesses = {self._components.find(sid) for sid in clean}
      lower = upper = len(witnesses)
      clean_lineage = set()
      for sid in clean:
        clean_lineage |= self._closure[sid] | {sid}
      for group in self._anomaly_groups:
        members = group & voters
        if not members:
          continue
        lineage = set()
        for sid in members:
          lineage |= self._closure[sid] | {sid}
        if lineage & clean_lineage:
          # A clean voter already covers this lineage: the ambiguous
          # sources cannot add an independent witness.
          continue
        certain = [sid for sid in members if not self._is_uncertain(sid)]
        uncertain = [sid for sid in members if self._is_uncertain(sid)]
        lower += 1 if certain else 0
        upper += len(certain) + len(uncertain)
      result[stance] = (lower, upper)
    return result

  def score(self, sample, hypothesis):
    """Returns {'support': (lo, hi), 'oppose': (lo, hi)} for an item."""
    return self._scores.get(
        (sample, hypothesis), {stance: (0, 0) for stance in STANCES})

  @property
  def items(self):
    """All scored (sample, hypothesis) items."""
    return sorted(self._scores)

  # ------------------------------------------------------------------
  # Retraction.
  # ------------------------------------------------------------------

  def retract(self, source_id):
    """Withdraws one source vote, recomputing only the affected items.

    Returns the set of (sample, hypothesis) items that were recomputed.
    Derivation declarations of the remaining sources are left untouched,
    so witness groups and anomaly clusters do not change.
    """
    if source_id not in self._sources:
      raise KeyError(f'unknown source {source_id!r}')
    source = self._sources.pop(source_id)
    affected = set()
    for claim in source.claims:
      key = (claim.sample, claim.hypothesis)
      self._index[key][claim.stance].discard(source_id)
      affected.add(key)
    for key in affected:
      self._scores[key] = self._compute(key)
      self.recomputations += 1
    return affected

  # ------------------------------------------------------------------
  # Reporting.
  # ------------------------------------------------------------------

  def _format_bound(self, bound):
    lower, upper = bound
    return str(lower) if lower == upper else f'[{lower}, {upper}]'

  def _voters_by_kind(self, key):
    """Splits voters of an item into clean and unmergeable per stance."""
    clean, unmergeable = {}, {}
    for stance in STANCES:
      voters = self._index[key][stance]
      clean[stance] = sorted(sid for sid in voters
                             if sid not in self._flagged)
      unmergeable[stance] = sorted(sid for sid in voters
                                   if sid in self._flagged)
    return clean, unmergeable

  def report(self):
    """Renders the per-sample witness report."""
    lines = []
    samples = defaultdict(list)
    for sample, hypothesis in self._scores:
      samples[sample].append(hypothesis)
    for sample in sorted(samples):
      lines.append(f'sample: {sample}')
      for hypothesis in sorted(samples[sample]):
        key = (sample, hypothesis)
        score = self._scores[key]
        clean, unmergeable = self._voters_by_kind(key)
        lines.append(f'  hypothesis: {hypothesis}')
        lines.append(f'    support: {self._format_bound(score[SUPPORT])}')
        lines.append(f'    oppose: {self._format_bound(score[OPPOSE])}')
        for stance, label in ((SUPPORT, 'supporting'),
                              (OPPOSE, 'opposing')):
          lines.append(f'    {label} sources:')
          if clean[stance]:
            for sid in clean[stance]:
              group = self._components.find(sid)
              lines.append(f'      - {sid} (witness group: {group})')
          else:
            lines.append('      - (none)')
        lines.append('    unmergeable sources:')
        flagged = [(sid, stance) for stance in STANCES
                   for sid in unmergeable[stance]]
        if flagged:
          for sid, stance in sorted(flagged):
            reasons = '; '.join(self._reasons[sid])
            lines.append(f'      - {sid} ({stance}; {reasons})')
        else:
          lines.append('      - (none)')
    return '\n'.join(lines)


def main(argv=None):
  parser = argparse.ArgumentParser(
      description='Independent witness counting for a local investigation '
                  'package.')
  parser.add_argument('package',
                      help='package directory or JSON manifest file')
  parser.add_argument('--retract', action='append', default=[],
                      metavar='SOURCE_ID',
                      help='withdraw a source vote and recompute affected '
                           'items; may be given multiple times')
  parser.add_argument('--out', metavar='FILE',
                      help='write the report to FILE instead of stdout')
  args = parser.parse_args(argv)

  counter = WitnessCounter(load_package(args.package))
  for source_id in args.retract:
    try:
      affected = counter.retract(source_id)
    except KeyError as exc:
      print(f'error: {exc}', file=sys.stderr)
      return 1
    print(f'retracted {source_id}: '
          f'recomputed {len(affected)} affected item(s)')

  report = counter.report()
  if args.out:
    with open(args.out, 'w', encoding='utf-8') as fh:
      fh.write(report + '\n')
    print(f'report written to {args.out}')
  else:
    print(report)
  return 0


if __name__ == '__main__':
  sys.exit(main())

