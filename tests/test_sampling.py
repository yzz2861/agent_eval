# Copyright © 2026 The vt-py authors. All Rights Reserved.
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

"""Tests for deterministic stratified sampling."""

import json

import pytest

import vt
from vt.sampling import stratified_sample


def make_items():
  return [
      {"id": "file-1", "evidence_type": "file", "authorized_channel": "api"},
      {"id": "file-2", "evidence_type": "file", "authorized_channel": "api"},
      {"id": "file-3", "evidence_type": "file", "authorized_channel": "api"},
      {"id": "file-4", "evidence_type": "file", "authorized_channel": "api"},
      {"id": "url-1", "evidence_type": "url", "authorized_channel": "api"},
      {"id": "url-2", "evidence_type": "url", "authorized_channel": "api"},
      {"id": "file-5", "evidence_type": "file", "authorized_channel": "ui"},
      {"id": "file-6", "evidence_type": "file", "authorized_channel": "ui"},
  ]


def without_indices(sample):
  return [
      {
          "item": entry["item"],
          "stratum": entry["stratum"],
          "inclusion_probability": entry["inclusion_probability"],
          "selection_score": entry["selection_score"],
      }
      for entry in sample["selected"]
  ]


def test_reproduces_sample_when_input_order_changes():
  items = make_items()
  first = stratified_sample(items, sample_size=6, seed="audit-2026")
  reordered = list(reversed(items))
  second = stratified_sample(reordered, sample_size=6, seed="audit-2026")

  assert without_indices(first) == without_indices(second)
  assert [entry["item"]["id"] for entry in first["selected"]] == [
      entry["item"]["id"] for entry in second["selected"]
  ]
  for entry in second["selected"]:
    assert entry["item"] == reordered[entry["index"]]


def test_keeps_stratum_probabilities_and_allocation():
  sample = stratified_sample(make_items(), sample_size=4, seed="audit-2026")

  assert sample["sample_size"] == 4
  assert {entry["sample_size"] for entry in sample["strata"]} == {1, 2}
  assert {
      (entry["evidence_type"], entry["authorized_channel"]): (
          entry["sample_size"],
          entry["inclusion_probability"],
      )
      for entry in sample["strata"]
  } == {
      ("file", "api"): (2, 0.5),
      ("url", "api"): (1, 0.5),
      ("file", "ui"): (1, 0.5),
  }

  for entry in sample["selected"]:
    stratum = (
        entry["stratum"]["evidence_type"],
        entry["stratum"]["authorized_channel"],
    )
    report = next(
        item for item in sample["strata"]
        if (
            item["evidence_type"], item["authorized_channel"]
        ) == stratum
    )
    assert entry["inclusion_probability"] == report["inclusion_probability"]


def test_records_empty_stratum_and_minimum_coverage_shortfall():
  sample = stratified_sample(
      make_items(),
      sample_size=12,
      minimum_coverage={
          ("file", "api"): 5,
          ("domain", "webhook"): 2,
      },
      seed="audit-2026",
  )

  assert sample["sample_size"] == 8
  assert sample["unmet_minimum_coverage"] == [
      {
          "evidence_type": "domain",
          "authorized_channel": "webhook",
          "requested": 2,
          "available": 0,
          "shortfall": 2,
      },
      {
          "evidence_type": "file",
          "authorized_channel": "api",
          "requested": 5,
          "available": 4,
          "shortfall": 1,
      },
  ]
  empty_stratum = next(
      entry for entry in sample["strata"]
      if entry["evidence_type"] == "domain"
  )
  assert empty_stratum == {
      "evidence_type": "domain",
      "authorized_channel": "webhook",
      "population": 0,
      "sample_size": 0,
      "inclusion_probability": 0.0,
      "unmet_minimum_coverage": 2,
  }


def test_accepts_callable_stratum_fields():
  items = [
      {"evidence": {"kind": "file"}, "authorization": {"channel": "api"}},
      {"evidence": {"kind": "url"}, "authorization": {"channel": "ui"}},
  ]

  sample = stratified_sample(
      items,
      evidence_type=lambda item: item["evidence"]["kind"],
      authorized_channel=lambda item: item["authorization"]["channel"],
      seed="audit-2026",
  )

  assert sample["sample_size"] == 2
  assert [entry["stratum"] for entry in sample["selected"]] == [
      {"evidence_type": "file", "authorized_channel": "api"},
      {"evidence_type": "url", "authorized_channel": "ui"},
  ]


def test_exports_stratified_sample_from_vt_package():
  assert vt.stratified_sample is stratified_sample


def test_report_is_json_serializable():
  sample = stratified_sample(
      make_items(),
      minimum_coverage={("domain", "webhook"): 1},
      seed="audit-2026",
  )

  assert json.loads(json.dumps(sample)) == sample


def test_rejects_invalid_sample_size():
  with pytest.raises(ValueError, match="sample_size"):
    stratified_sample([], sample_size=-1)


def test_empty_items_returns_empty_report():
  sample = stratified_sample([])

  assert sample["sample_size"] == 0
  assert sample["selected"] == []
  assert sample["strata"] == []
  assert sample["unmet_minimum_coverage"] == []


def test_does_not_exceed_population_when_sample_size_is_large():
  sample = stratified_sample(make_items(), sample_size=20, seed="audit-2026")

  assert sample["sample_size"] == 8
  assert sum(entry["sample_size"] for entry in sample["strata"]) == 8
  assert all(
      entry["sample_size"] <= entry["population"]
      for entry in sample["strata"]
  )


def test_handles_identical_items_deterministically():
  items = [
      {"evidence_type": "file", "authorized_channel": "api"}
      for _ in range(4)
  ]

  first = stratified_sample(items, sample_size=2, seed="audit-2026")
  second = stratified_sample(
      list(reversed(items)), sample_size=2, seed="audit-2026"
  )

  assert [entry["item"] for entry in first["selected"]] == [
      entry["item"] for entry in second["selected"]
  ]
  assert [entry["selection_score"] for entry in first["selected"]] == [
      entry["selection_score"] for entry in second["selected"]
  ]
