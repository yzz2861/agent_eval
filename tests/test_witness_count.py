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

"""Tests features defined in witness_count.py."""

import json

import pytest

import witness_count
from witness_count import Claim
from witness_count import Source
from witness_count import WitnessCounter

SAMPLE = "a" * 64
HYP = "contacted_domain:evil.example"


def make_source(source_id, claims=None, derived_from=(), conflicts_with=(),
                pages_expected=None, pages_present=None):
  return Source(
      id=source_id,
      claims=tuple(claims or ()),
      derived_from=frozenset(derived_from),
      conflicts_with=frozenset(conflicts_with),
      pages_expected=pages_expected,
      pages_present=pages_present)


def support_claim(sample=SAMPLE, hypothesis=HYP):
  return Claim(sample=sample, hypothesis=hypothesis, stance="support")


def test_shared_ancestor_counts_as_one_vote():
  """Five exports report the same conclusion, four share one observation."""
  sources = [make_source("export-0", [support_claim()])]
  for i in range(1, 4):
    sources.append(
        make_source(f"export-{i}", [support_claim()],
                    derived_from=["export-0"]))
  sources.append(make_source("export-4", [support_claim()]))

  counter = WitnessCounter(sources)

  assert counter.score(SAMPLE, HYP)["support"] == (2, 2)
  assert counter.score(SAMPLE, HYP)["oppose"] == (0, 0)


def test_transitive_derivation_chain_counts_as_one_vote():
  sources = [
      make_source("a", [support_claim()]),
      make_source("b", [support_claim()], derived_from=["a"]),
      make_source("c", [support_claim()], derived_from=["b"]),
  ]
  counter = WitnessCounter(sources)
  assert counter.score(SAMPLE, HYP)["support"] == (1, 1)


def test_opposing_sources_are_counted_separately():
  sources = [
      make_source("a", [support_claim()]),
      make_source("b", [Claim(sample=SAMPLE, hypothesis=HYP,
                              stance="oppose")]),
  ]
  counter = WitnessCounter(sources)
  score = counter.score(SAMPLE, HYP)
  assert score["support"] == (1, 1)
  assert score["oppose"] == (1, 1)


def test_circular_derivation_yields_bounds():
  sources = [
      make_source("a", [support_claim()], derived_from=["b"]),
      make_source("b", [support_claim()], derived_from=["a"]),
      make_source("c", [support_claim()]),
  ]
  counter = WitnessCounter(sources)
  # The clean source is one exact witness; the cycle adds [1, 2].
  assert counter.score(SAMPLE, HYP)["support"] == (2, 3)


def test_mutual_exclusion_yields_bounds():
  sources = [
      make_source("a", [support_claim()], conflicts_with=["b"]),
      make_source("b", [support_claim()]),
  ]
  counter = WitnessCounter(sources)
  assert counter.score(SAMPLE, HYP)["support"] == (1, 2)


def test_missing_pages_yield_bounds():
  sources = [
      make_source("a", [support_claim()]),
      make_source("b", [support_claim()],
                  pages_expected=3, pages_present=2),
  ]
  counter = WitnessCounter(sources)
  assert counter.score(SAMPLE, HYP)["support"] == (1, 2)


def test_unknown_ancestor_yields_bounds():
  sources = [
      make_source("a", [support_claim()]),
      make_source("b", [support_claim()], derived_from=["ghost"]),
  ]
  counter = WitnessCounter(sources)
  assert counter.score(SAMPLE, HYP)["support"] == (1, 2)


def test_flagged_source_covered_by_clean_lineage_adds_nothing():
  sources = [
      make_source("a", [support_claim()]),
      make_source("b", [support_claim()], derived_from=["a"],
                  pages_expected=2, pages_present=1),
  ]
  counter = WitnessCounter(sources)
  # b derives from a, so it can never be an independent witness.
  assert counter.score(SAMPLE, HYP)["support"] == (1, 1)


def test_retract_recomputes_only_affected_items():
  other_hyp = "resolves_to:10.0.0.1"
  sources = [
      make_source("a", [support_claim()]),
      make_source("b", [support_claim()], derived_from=["a"]),
      make_source("c", [support_claim(hypothesis=other_hyp)]),
  ]
  counter = WitnessCounter(sources)
  untouched_before = counter.score(SAMPLE, other_hyp)

  affected = counter.retract("b")

  assert affected == {(SAMPLE, HYP)}
  assert counter.recomputations == 1
  assert counter.score(SAMPLE, HYP)["support"] == (1, 1)
  assert counter.score(SAMPLE, other_hyp) == untouched_before


def test_retract_unknown_source_raises():
  counter = WitnessCounter([make_source("a", [support_claim()])])
  with pytest.raises(KeyError):
    counter.retract("nope")


def test_report_lists_supporting_opposing_and_unmergeable():
  sources = [
      make_source("root", [support_claim()]),
      make_source("copy", [support_claim()], derived_from=["root"]),
      make_source("skeptic", [Claim(sample=SAMPLE, hypothesis=HYP,
                                    stance="oppose")]),
      make_source("broken", [support_claim()],
                  pages_expected=2, pages_present=1),
  ]
  report = WitnessCounter(sources).report()

  assert f"sample: {SAMPLE}" in report
  assert f"hypothesis: {HYP}" in report
  assert "support: [1, 2]" in report
  assert "oppose: 1" in report
  assert "supporting sources:" in report
  assert "- root (witness group: root)" in report
  assert "- copy (witness group: root)" in report
  assert "opposing sources:" in report
  assert "- skeptic (witness group: skeptic)" in report
  assert "unmergeable sources:" in report
  assert "- broken (support; missing pages (1/2))" in report


def test_report_marks_cycle_members_unmergeable():
  sources = [
      make_source("a", [support_claim()], derived_from=["b"]),
      make_source("b", [support_claim()], derived_from=["a"]),
  ]
  report = WitnessCounter(sources).report()
  assert "circular derivation with" in report
  assert "unmergeable sources:" in report


def test_load_package_from_directory(tmp_path):
  package_dir = tmp_path / "case"
  sources_dir = package_dir / "sources"
  sources_dir.mkdir(parents=True)
  (sources_dir / "a.json").write_text(json.dumps({
      "id": "a",
      "claims": [{"sample": SAMPLE, "hypothesis": HYP,
                  "stance": "support"}],
  }))
  (sources_dir / "b.json").write_text(json.dumps({
      "id": "b",
      "derived_from": ["a"],
      "pages": {"expected": 2, "present": 2},
      "claims": [{"sample": SAMPLE, "hypothesis": HYP,
                  "stance": "support"}],
  }))

  counter = WitnessCounter(witness_count.load_package(str(package_dir)))

  assert counter.score(SAMPLE, HYP)["support"] == (1, 1)


def test_load_package_from_manifest(tmp_path):
  manifest = tmp_path / "package.json"
  manifest.write_text(json.dumps({"sources": [
      {"id": "a", "claims": [
          {"sample": SAMPLE, "hypothesis": HYP, "stance": "support"}]},
      {"id": "b", "claims": [
          {"sample": SAMPLE, "hypothesis": HYP, "stance": "oppose"}]},
  ]}))

  counter = WitnessCounter(witness_count.load_package(str(manifest)))

  score = counter.score(SAMPLE, HYP)
  assert score["support"] == (1, 1)
  assert score["oppose"] == (1, 1)


def test_invalid_stance_rejected():
  with pytest.raises(ValueError):
    Claim(sample=SAMPLE, hypothesis=HYP, stance="maybe")


def test_duplicate_source_id_rejected():
  with pytest.raises(ValueError):
    WitnessCounter([make_source("a"), make_source("a")])
