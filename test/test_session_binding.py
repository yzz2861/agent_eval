# volatility3 tests

import json
from pathlib import Path

import pytest

from volatility3.framework import contexts, exceptions, session
from volatility3.framework.configuration import requirements
from volatility3.framework.layers import physical
from volatility3.framework.symbols import intermed


class FakeLayer:
    def __init__(self, name="kernel", location="memory.raw"):
        self.name = name
        self.config = {"location": location}
        self.metadata = {"os": "test", "architecture": "test"}
        self.minimum_address = 0
        self.maximum_address = 0x1000
        self.dependencies = []


class FakeTypesMetadata:
    def get_types_sources(self):
        return [{"name": "types.json", "sha256": "types"}]

    def get_symbols_sources(self):
        return [{"name": "symbols.json", "sha256": "symbols"}]


class FakeTypeSource:
    def __init__(self, name="kernel", digest="type-source-1"):
        self.name = name
        self.source_digest = digest
        self.source_url = f"file:///symbols/{name}.json"
        self.metadata = FakeTypesMetadata()
        self.config = {"isf_url": self.source_url}
        self.types = ["task_struct"]
        self.symbols = ["linux_banner"]
        self.enumerations = []


class FakeRenderer:
    name = "quick"


def build_session():
    result = session.AnalysisSession(name="test")
    result.bind_layer(FakeLayer())
    result.bind_type_source(FakeTypeSource())
    result.bind_renderer(
        FakeRenderer,
        options={"width": 80},
        filters=["+Column,value"],
        column_hide_list=["offset"],
    )
    return result


def test_receipt_recomputes_identically_in_two_load_orders():
    analysis = build_session()
    receipt = analysis.freeze()

    resources = {
        "layer:kernel": FakeLayer(),
        "type_source:kernel": FakeTypeSource(),
        "renderer:quick": FakeRenderer,
    }
    forward = receipt.recompute(resources, order=list(resources))
    reverse = receipt.recompute(resources, order=list(reversed(list(resources))))

    assert forward == reverse == receipt
    assert forward.digest == reverse.digest == receipt.digest
    assert set(receipt.entries) == {
        "layer:kernel",
        "type_source:kernel",
        "renderer:quick",
    }


def test_relocated_type_source_with_same_bytes_recomputes():
    analysis = session.AnalysisSession(name="relocated")
    analysis.bind_type_source("kernel", FakeTypeSource())
    receipt = analysis.freeze()

    relocated = FakeTypeSource()
    relocated.source_url = "file:///new/symbols/kernel.json"
    relocated.config["isf_url"] = relocated.source_url

    assert receipt.recompute({"type_source:kernel": relocated}) == receipt


def test_late_binding_is_recorded_only_on_first_use():
    analysis = session.AnalysisSession(name="late")
    calls = []

    def load_late_layer():
        calls.append("load")
        return FakeLayer(name="late")

    handle = analysis.late_bind(session.ResourceKind.LAYER, "late", load_late_layer)
    assert "layer:late" not in analysis.receipt

    assert handle.resolve() is handle.resolve()
    assert calls == ["load"]
    assert analysis.receipt["layer:late"].late is True


def test_replacing_a_pinned_type_source_is_rejected(tmp_path):
    source = Path(intermed.__file__).parent / "generic" / "qemu.json"
    first_path = tmp_path / "first.json"
    second_path = tmp_path / "second.json"
    first_path.write_bytes(source.read_bytes())

    value = json.loads(source.read_text(encoding="utf-8"))
    value["symbols"]["qemu_probe"] = {"address": 1}
    second_path.write_text(json.dumps(value), encoding="utf-8")

    context = contexts.Context()
    context.add_layer(
        physical.BufferDataLayer(context, "layers/test", "test", b"\x00" * 0x100)
    )
    old_table = intermed.IntermediateSymbolTable(
        context,
        "symbols/old",
        "kernel",
        first_path.as_uri(),
        validate=False,
    )
    context.symbol_space.append(old_table)

    analysis = session.AnalysisSession(name="pinned")
    analysis.bind_type_source("kernel", old_table)
    context.bind_session(analysis)

    replacement = intermed.IntermediateSymbolTable(
        context,
        "symbols/new",
        "kernel",
        second_path.as_uri(),
        validate=False,
    )
    context.symbol_space.append(replacement)

    with pytest.raises(exceptions.BindingConflictError):
        context.object("kernel!qevm_header", "test", 0)


def test_plugin_entry_pins_declared_layers_and_type_sources():
    source = Path(intermed.__file__).parent / "generic" / "qemu.json"
    context = contexts.Context()
    context.add_layer(
        physical.BufferDataLayer(context, "layers/test", "test", b"\x00" * 0x100)
    )
    table = intermed.IntermediateSymbolTable(
        context, "symbols/kernel", "kernel", source.as_uri(), validate=False
    )
    context.symbol_space.append(table)

    class ExamplePlugin:
        __module__ = "test.plugins"
        __name__ = "ExamplePlugin"
        _version = (1, 0, 0)

        @classmethod
        def get_requirements(cls):
            return [
                requirements.TranslationLayerRequirement("kernel_layer"),
                requirements.SymbolTableRequirement("kernel_symbols"),
            ]

    context.config["plugins.ExamplePlugin.kernel_layer"] = "test"
    context.config["plugins.ExamplePlugin.kernel_symbols"] = "kernel"

    analysis = session.AnalysisSession(name="entry")
    receipt = analysis.bind_plugin_entry(
        ExamplePlugin, context, "plugins.ExamplePlugin"
    )

    assert set(receipt.entries) == {"layer:test", "type_source:kernel"}
    assert context.analysis_session is analysis
    assert analysis.recompute(receipt).digest == receipt.digest


def test_parallel_missing_resource_does_not_block_other_seals():
    analysis = build_session()
    analysis.freeze()

    def good_task(child):
        return [child.row(["ok"])]

    def missing_task(child):
        child.late_bind(
            session.ResourceKind.TYPE_SOURCE,
            "missing",
            lambda: (_ for _ in ()).throw(FileNotFoundError("gone")),
        ).resolve()

    result = analysis.seal_parallel(
        {"good": good_task, "missing": missing_task}, max_workers=2
    )

    assert list(result) == ["good"]
    assert list(result.missing) == ["missing"]
    assert result["good"].rows[0].version == result["good"].receipt.digest
    assert result.partial is True


def test_rows_cannot_be_sealed_across_revisions():
    analysis = build_session()
    analysis.freeze()
    old = analysis.seal([["old"]], task="old")

    analysis.bind_type_source("extra", FakeTypeSource(name="extra", digest="two"))
    with pytest.raises(exceptions.RowVersionError):
        analysis.seal([old.rows[0]], task="old")

    resealed = analysis.seal([old.rows[0]], task="old", version=old.version)
    assert resealed.version == old.version


def test_treegrid_row_cannot_bind_resources_halfway_through():
    analysis = build_session()
    analysis.freeze()

    def rows():
        yield 0, ("first",)
        analysis.bind_type_source("late", FakeTypeSource(name="late", digest="2"))
        yield 0, ("second",)

    class Grid:
        _generator = rows()

    guarded = analysis.guard_treegrid(Grid())
    assert next(guarded._generator) == (0, ("first",))
    with pytest.raises(exceptions.RowVersionError):
        next(guarded._generator)


def test_receipt_round_trip_is_recomputable(tmp_path):
    analysis = build_session()
    receipt = analysis.freeze()
    output = tmp_path / "receipt.json"
    receipt.write(str(output))

    loaded = session.Receipt.read(str(output))
    assert loaded == receipt
    assert loaded.recompute().digest == receipt.digest
