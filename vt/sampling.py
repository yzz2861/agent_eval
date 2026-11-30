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

"""Deterministic stratified sampling for offline audit reports."""

import hashlib
import hmac
import math
import typing

__all__ = ["stratified_sample"]


def _stable_value(value):
  if isinstance(value, dict):
    return tuple(
        (str(key), _stable_value(value[key]))
        for key in sorted(value, key=lambda item: str(item))
    )
  if isinstance(value, (list, tuple)):
    return tuple(_stable_value(item) for item in value)
  if value is None or isinstance(value, (bool, int, float, str)):
    return value
  return str(value)


def _stable_key(value):
  try:
    hash_value = hashlib.sha256(repr(_stable_value(value)).encode("utf-8"))
  except TypeError:
    hash_value = hashlib.sha256(str(value).encode("utf-8"))
  return hash_value.digest()


def _stratum_key(
    item: typing.Any,
    evidence_type: typing.Union[str, typing.Callable],
    authorized_channel: typing.Union[str, typing.Callable],
):
  if callable(evidence_type):
    evidence_value = evidence_type(item)
  else:
    evidence_value = item[evidence_type]

  if callable(authorized_channel):
    channel_value = authorized_channel(item)
  else:
    channel_value = item[authorized_channel]

  return (str(evidence_value), str(channel_value))


def _largest_remainder_allocation(
    strata: typing.Dict[typing.Tuple[str, str], list],
    sample_size: int,
) -> typing.Dict[typing.Tuple[str, str], int]:
  population_size = sum(len(items) for items in strata.values())
  if population_size == 0:
    return {key: 0 for key in strata}

  quotas = {}
  remainders = []
  for key, items in strata.items():
    exact_quota = sample_size * len(items) / population_size
    quotas[key] = int(math.floor(exact_quota))
    remainders.append((exact_quota - math.floor(exact_quota), key))

  remaining = sample_size - sum(quotas.values())
  for _, key in sorted(remainders, reverse=True):
    if remaining <= 0:
      break
    if quotas[key] < len(strata[key]):
      quotas[key] += 1
      remaining -= 1

  return quotas


def _apply_minimum_coverage(
    strata: typing.Dict[typing.Tuple[str, str], list],
    quotas: typing.Dict[typing.Tuple[str, str], int],
    minimum_coverage: typing.Optional[
        typing.Mapping[typing.Tuple[str, str], int]
    ],
) -> typing.Tuple[
    typing.Dict[typing.Tuple[str, str], int],
    typing.Dict[typing.Tuple[str, str], int],
]:
  if not minimum_coverage:
    return quotas, {}

  quotas = dict(quotas)
  unmet_coverage = {}

  for key, minimum in sorted(minimum_coverage.items()):
    if not isinstance(minimum, int) or minimum < 0:
      raise ValueError("Minimum coverage must be a non-negative integer")

    available = len(strata.get(key, ()))
    required = min(minimum, available)
    if required > quotas.get(key, 0):
      quotas[key] = required

    shortfall = minimum - available
    if shortfall > 0:
      unmet_coverage[key] = shortfall

  return quotas, unmet_coverage


def _deterministic_score(
    seed: str,
    stratum: typing.Tuple[str, str],
    item: typing.Any,
) -> float:
  message = b"|".join([
      str(seed).encode("utf-8"),
      _stable_key(stratum),
      _stable_key(item),
  ])
  digest = hmac.new(
      str(seed).encode("utf-8"), message, hashlib.sha256
  ).digest()
  return int.from_bytes(digest[:8], byteorder="big") / float(1 << 64)


def stratified_sample(
    items: typing.Sequence,
    sample_size: int = 12,
    *,
    evidence_type: typing.Union[str, typing.Callable] = "evidence_type",
    authorized_channel: typing.Union[str, typing.Callable] = (
        "authorized_channel"
    ),
    minimum_coverage: typing.Optional[
        typing.Mapping[typing.Tuple[str, str], int]
    ] = None,
    seed: typing.Union[int, str] = "vt-py-offline-report",
) -> typing.Dict[str, typing.Any]:
  """Returns a deterministic stratified sample for an offline report.

  Strata are the pair formed by each item's evidence type and authorized
  channel. The same seed and report contents produce the same result even if
  the input items are supplied in a different order. Every selected item
  includes its stratum-specific inclusion probability and the deterministic
  score that caused it to be selected.
  """
  if not isinstance(sample_size, int) or sample_size < 0:
    raise ValueError("sample_size must be a non-negative integer")

  strata: typing.Dict[typing.Tuple[str, str], list] = {}
  for index, item in enumerate(items):
    key = _stratum_key(item, evidence_type, authorized_channel)
    strata.setdefault(key, []).append((index, item))

  quotas = _largest_remainder_allocation(strata, sample_size)
  quotas, unmet_coverage = _apply_minimum_coverage(
      strata, quotas, minimum_coverage
  )

  selected = []
  strata_report = {}

  for key in sorted(strata):
    stratum_items = strata[key]
    quota = min(quotas.get(key, 0), len(stratum_items))
    inclusion_probability = quota / len(stratum_items)
    scored_items = [
        {
            "index": index,
            "item": item,
            "item_key": _stable_key(item),
            "score": _deterministic_score(str(seed), key, item),
        }
        for index, item in stratum_items
    ]
    chosen = sorted(
        scored_items,
        key=lambda entry: (
            entry["score"], entry["item_key"], entry["index"]
        ),
    )[:quota]

    for entry in chosen:
      selected.append({
          "index": entry["index"],
          "item": entry["item"],
          "stratum": {"evidence_type": key[0], "authorized_channel": key[1]},
          "inclusion_probability": inclusion_probability,
          "selection_score": entry["score"],
      })

    strata_report["%s|%s" % key] = {
        "evidence_type": key[0],
        "authorized_channel": key[1],
        "population": len(stratum_items),
        "sample_size": quota,
        "inclusion_probability": inclusion_probability,
        "unmet_minimum_coverage": unmet_coverage.get(key, 0),
    }

  for key, shortfall in sorted(unmet_coverage.items()):
    if key not in strata:
      strata_report["%s|%s" % key] = {
          "evidence_type": key[0],
          "authorized_channel": key[1],
          "population": 0,
          "sample_size": 0,
          "inclusion_probability": 0.0,
          "unmet_minimum_coverage": shortfall,
      }

  return {
      "seed": str(seed),
      "requested_sample_size": sample_size,
      "sample_size": len(selected),
      "selected": selected,
      "strata": [strata_report[key] for key in sorted(strata_report)],
      "unmet_minimum_coverage": [
        {
            "evidence_type": key[0],
            "authorized_channel": key[1],
            "requested": minimum_coverage[key],
            "available": len(strata.get(key, ())),
            "shortfall": unmet_coverage[key],
        }
        for key in sorted(unmet_coverage)
      ],
  }
