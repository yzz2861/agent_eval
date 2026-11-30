#!/usr/bin/python
# -*- coding: utf-8 -*-
import pytest

from Registry import Registry
from Registry import RegistryParse
from Registry.EvidenceExport import export_partial_evidence


class FakeVKRecord(object):
    def __init__(self, value_type, value_type_str):
        self._type = value_type
        self._type_str = value_type_str

    def data_type(self):
        return self._type

    def data_type_str(self):
        return self._type_str

    def data(self, overrun=0):
        raise AssertionError("value data must not be read")

    def raw_data(self, overrun=0):
        raise AssertionError("value data must not be read")


class BrokenValueList(object):
    def values(self):
        raise RegistryParse.ParseException("broken value list")


class BrokenSubkeyList(object):
    def keys(self):
        raise RegistryParse.ParseException("broken subkey list")


class FakeNKRecord(object):
    def __init__(self, name="", path="", values_number=0, subkeys_number=0,
                 values_list=None, subkey_list=None, parent=None):
        self._name = name
        self._path = path
        self._parent = parent
        self._values_number = values_number
        self._subkeys_number = subkeys_number
        self._values_list = values_list
        self._subkey_list = subkey_list

    def values_number(self):
        return self._values_number

    def subkey_number(self):
        return self._subkeys_number

    def name(self):
        return self._name

    def path(self):
        return self._path

    def parent_key(self):
        if self._parent is None:
            raise RegistryParse.ParseException("no parent")
        return self._parent

    def values_list(self):
        if self._values_list is None:
            raise RegistryParse.RegistryStructureDoesNotExist("no values")
        return self._values_list

    def subkey_list(self):
        if self._subkey_list is None:
            raise RegistryParse.RegistryStructureDoesNotExist("no subkeys")
        return self._subkey_list


class FakeKey(object):
    def __init__(self, name, path, values=None, children=None,
                 values_number=None, subkeys_number=None,
                 values_list=None, subkey_list=None, parent=None):
        self._name = name
        self._path = path
        self._values = values or []
        self._children = children or []
        self._parent = parent
        children = self._children

        class SubkeyList(object):
            def keys(self):
                return [child._nkrecord for child in children]

        self._nkrecord = FakeNKRecord(
            name=name,
            path=path,
            values_number=self._values.__len__() if values_number is None else values_number,
            subkeys_number=self._children.__len__() if subkeys_number is None else subkeys_number,
            values_list=values_list,
            subkey_list=subkey_list if subkey_list is not None else SubkeyList(),
            parent=parent._nkrecord if parent else None)

    def name(self):
        return self._name

    def path(self):
        return self._path

    def parent(self):
        if self._parent is None:
            raise Registry.RegistryKeyHasNoParentException(self._name)
        return self._parent

    def subkeys_number(self):
        return self._nkrecord.subkey_number()

    def values_number(self):
        return self._nkrecord.values_number()


class FakeRegistry(object):
    def __init__(self, root):
        self._root = root

    def root(self):
        return self._root

    def open(self, path):
        if path != "Child":
            raise Registry.RegistryKeyNotFoundException(path)
        return self._root._children[0]

    def hive_name(self):
        return "\\??\\C:\\Windows\\System32\\config\\SOFTWARE"

    def hive_type(self):
        return Registry.HiveType.SOFTWARE


def test_empty_key_is_distinct_from_read_failure():
    root = FakeKey("ROOT", "ROOT")
    evidence = export_partial_evidence(FakeRegistry(root))

    key = evidence["keys"][0]
    assert key["subkeys"]["status"] == "empty"
    assert key["values"]["status"] == "empty"
    assert evidence["coverage"]["unreadable_references"] == []
    assert evidence["coverage"]["hidden_subtrees"] == []


def test_exports_only_value_types_and_reports_unreadable_references(monkeypatch):
    value = FakeVKRecord(Registry.RegDWord, "RegDWord")

    class ValuesList(object):
        def values(self):
            yield value

    root = FakeKey(
        "ROOT", "ROOT", values=[value], values_list=ValuesList(),
        subkeys_number=1, subkey_list=BrokenSubkeyList())
    evidence = export_partial_evidence(FakeRegistry(root))
    key = evidence["keys"][0]

    assert evidence["disclosure"] == {
        "key_names": True,
        "value_names": False,
        "value_data": False,
        "value_types": True,
    }
    assert key["values"]["items"] == [{
        "index": 0,
        "type_id": Registry.RegDWord,
        "type": "RegDWord",
    }]
    assert key["subkeys"]["status"] == "incomplete"
    assert key["subkeys"]["observed"] == 0
    assert key["subkeys"]["declared"] == 1
    effects = [reference["effect"]
               for reference in evidence["coverage"]["unreadable_references"]]
    assert "subkey_list_interrupted" in effects
    assert evidence["coverage"]["hidden_subtrees"] == [{
        "parent_path": "ROOT",
        "reason": "subkey_enumeration_incomplete",
    }]


def test_depth_boundary_marks_hidden_subtree_without_treating_it_as_failure():
    root = FakeKey("ROOT", "ROOT")
    child = FakeKey("Child", "ROOT\\Child", parent=root)
    root = FakeKey("ROOT", "ROOT", children=[child])
    evidence = export_partial_evidence(FakeRegistry(root), max_depth=0)
    key = evidence["keys"][0]

    assert len(evidence["keys"]) == 1
    assert key["subkeys"]["status"] == "bounded"
    assert key["subkeys"]["names"] == ["Child"]
    assert evidence["scope"]["boundary_reasons"] == ["root", "max_depth"]
    assert evidence["coverage"]["unreadable_references"] == []
    assert evidence["coverage"]["hidden_subtrees"] == [{
        "parent_path": "ROOT",
        "reason": "max_depth",
        "declared": 1,
    }]


def test_value_list_failure_is_reported_and_not_confused_with_empty():
    class UnreadableNKRecord(FakeNKRecord):
        def values_list(self):
            raise RegistryParse.ParseException("value list unavailable")

    root = FakeKey(
        "ROOT", "ROOT", values_number=2)
    root._nkrecord = UnreadableNKRecord(
        name="ROOT", path="ROOT", values_number=2)
    evidence = export_partial_evidence(FakeRegistry(root))
    key = evidence["keys"][0]

    assert key["values"]["status"] == "incomplete"
    assert key["values"]["declared"] == 2
    assert key["values"]["observed"] == 0
    assert evidence["coverage"]["unreadable_references"][0]["effect"] == "value_list_not_read"


def test_subkey_list_failure_is_reported_as_hidden_subtree():
    class UnreadableNKRecord(FakeNKRecord):
        def subkey_list(self):
            raise RegistryParse.ParseException("subkey list unavailable")

    root = FakeKey("ROOT", "ROOT", subkeys_number=3)
    root._nkrecord = UnreadableNKRecord(
        name="ROOT", path="ROOT", subkeys_number=3)
    evidence = export_partial_evidence(FakeRegistry(root))
    key = evidence["keys"][0]

    assert key["subkeys"]["status"] == "incomplete"
    assert key["subkeys"]["declared"] == 3
    assert key["subkeys"]["observed"] == 0
    assert evidence["coverage"]["unreadable_references"][0]["effect"] == "subkey_list_not_read"
    assert evidence["coverage"]["hidden_subtrees"] == [{
        "parent_path": "ROOT",
        "reason": "subkey_enumeration_incomplete",
    }]


def test_scope_records_common_parent():
    root = FakeKey("ROOT", "ROOT")
    child = FakeKey("Child", "ROOT\\Child", parent=root)
    root = FakeKey("ROOT", "ROOT", children=[child])
    evidence = export_partial_evidence(FakeRegistry(root), root_path="Child")

    assert evidence["scope"]["root_path"] == "ROOT\\Child"
    assert evidence["scope"]["common_parent_path"] == "ROOT"


def test_negative_max_depth_is_rejected():
    registry = FakeRegistry(FakeKey("ROOT", "ROOT"))
    with pytest.raises(ValueError):
        export_partial_evidence(registry, max_depth=-1)
