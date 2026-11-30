#!/usr/bin/python
# -*- coding: utf-8 -*-
from Registry import Registry
from Registry import RegistryParse
from Registry.EvidenceExport import export_partial_evidence

from test_evidence_export import FakeKey
from test_evidence_export import FakeRegistry


class UnreadableTypeVKRecord(object):
    def data_type(self):
        raise RegistryParse.ParseException("value type unavailable")

    def data_type_str(self):
        raise AssertionError("type string must not be read after type failure")

    def data(self, overrun=0):
        raise AssertionError("value data must not be read")

    def raw_data(self, overrun=0):
        raise AssertionError("value data must not be read")


class ValuesList(object):
    def values(self):
        yield UnreadableTypeVKRecord()


class CountFailureKey(FakeKey):
    def subkeys_number(self):
        raise RegistryParse.ParseException("subkey count unavailable")

    def values_number(self):
        raise RegistryParse.ParseException("value count unavailable")


def test_unreadable_value_type_is_reported_without_value_data():
    root = FakeKey("ROOT", "ROOT", values_number=1, values_list=ValuesList())
    evidence = export_partial_evidence(FakeRegistry(root))
    key = evidence["keys"][0]

    assert key["values"]["status"] == "incomplete"
    assert key["values"]["declared"] == 1
    assert key["values"]["observed"] == 0
    assert evidence["coverage"]["unreadable_references"] == [{
        "parent_path": "ROOT",
        "index": 0,
        "effect": "value_not_read",
        "error": {
            "type": "ParseException",
            "message": "Registry Parse Exception (value type unavailable)",
        },
    }]


def test_unreadable_declared_counts_are_not_reported_as_empty():
    root = CountFailureKey("ROOT", "ROOT")
    evidence = export_partial_evidence(FakeRegistry(root))
    key = evidence["keys"][0]

    assert key["subkeys"]["status"] == "incomplete"
    assert key["subkeys"]["declared"] is None
    assert key["subkeys"]["observed"] == 0
    assert key["values"]["status"] == "incomplete"
    assert key["values"]["declared"] is None
    assert key["values"]["observed"] == 0
    effects = {
        reference["effect"]
        for reference in evidence["coverage"]["unreadable_references"]
    }
    assert "subkey_count_not_read" in effects
    assert "value_count_not_read" in effects
