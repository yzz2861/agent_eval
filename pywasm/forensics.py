"""Controlled linear-memory sharing forensics for pywasm.

The key rule implemented here is simple: an import name is not an identity.
Two instances share a linear memory only when the memory instance actually
used by both modules is the same store slot (the same ``MemInst`` object).
The records below therefore bind an instance label to the concrete ``Extern``
that was supplied at instantiation time and to the memory address read from the
module instance.  Name-only questions deliberately return ``indeterminate``.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import pathlib
import random
import time
import typing
import weakref
from dataclasses import dataclass

from . import core


PAGE_SIZE = 64 * 1024
SCHEMA = 'pywasm.memory-forensics/v1'
SHARED = 'shared'
ISOLATED = 'isolated'
INDETERMINATE = 'indeterminate'

__all__ = [
    'PAGE_SIZE', 'SCHEMA', 'SHARED', 'ISOLATED', 'INDETERMINATE',
    'MemorySnapshot', 'ImportBinding', 'MemoryEvent', 'ShareDiagnosis',
    'MemoryAudit', 'PairResult', 'PreparedModule',
    'memory_digest', 'prepare_module', 'same_linear_memory', 'diagnose_memories',
    'diagnose_bindings', 'diagnose_import_names', 'run_pair', 'run_plan',
    'build_report', 'run_matrix', 'compare_execution_modes', 'check_relabel_stability',
    'compare_relabeled_executions',
    'build_probe_wasm', 'main',
]


def _token(obj: typing.Any) -> str:
    return f'{id(obj):x}'


def memory_digest(memory: core.MemInst, *, full: bool = False) -> str:
    h = hashlib.blake2b(digest_size=16)
    view = memoryview(memory.data)
    if full:
        h.update(view)
        return h.hexdigest()
    size = len(view)
    windows = {(0, min(size, 256)), (max(0, size - 256), size)}
    for i in range(1, 5):
        begin = (size * i) // 5
        windows.add((begin, min(size, begin + 64)))
    for begin, end in sorted(windows):
        h.update(begin.to_bytes(8, 'little'))
        h.update((end - begin).to_bytes(8, 'little'))
        h.update(view[begin:end])
    return h.hexdigest()


def _memory_digest(memory: core.MemInst) -> str:
    return memory_digest(memory)


def _read_wasm(wasm: str | pathlib.Path | bytes | bytearray) -> tuple[bytes, str, str | None]:
    if isinstance(wasm, (bytes, bytearray)):
        data = bytes(wasm)
        return data, hashlib.sha256(data).hexdigest(), None
    path = pathlib.Path(wasm)
    data = path.read_bytes()
    return data, hashlib.sha256(data).hexdigest(), str(path)


def _module_memory_type(data: bytes) -> core.MemType:
    module = core.ModuleDesc.from_reader(io.BytesIO(data))
    imports = [e for e in module.imps if e.kind == 0x02]
    if not imports:
        raise ValueError('the module does not import a linear memory')
    return imports[0].desc


@dataclass(frozen=True)
class PreparedModule:
    data: bytes
    digest: str
    path: str | None
    desc: core.ModuleDesc
    memory_type: core.MemType


def prepare_module(wasm: str | pathlib.Path | bytes | bytearray) -> PreparedModule:
    data, digest, path = _read_wasm(wasm)
    desc = core.ModuleDesc.from_reader(io.BytesIO(data))
    imports = [e for e in desc.imps if e.kind == 0x02]
    if not imports:
        raise ValueError('the module does not import a linear memory')
    return PreparedModule(data, digest, path, desc, imports[0].desc)


@dataclass(frozen=True)
class MemorySnapshot:
    store: str
    address: int
    object: str
    pages: int
    byte_length: int
    digest: str

    def as_dict(self) -> dict:
        return {
            'store': self.store,
            'address': self.address,
            'object': self.object,
            'pages': self.pages,
            'byte_length': self.byte_length,
            'digest': self.digest,
        }


@dataclass(frozen=True)
class ImportBinding:
    instance: str
    import_module: str
    import_name: str
    kind: int
    store: str
    address: int
    object: str
    extern: str
    pages: int
    byte_length: int
    digest: str

    @property
    def key(self) -> tuple[str, int]:
        return self.store, self.address

    def as_dict(self) -> dict:
        return {
            'instance': self.instance,
            'import': {'module': self.import_module, 'name': self.import_name},
            'actual_import': {
                'kind': self.kind,
                'store': self.store,
                'address': self.address,
                'object': self.object,
                'extern': self.extern,
            },
            'snapshot': {
                'pages': self.pages,
                'byte_length': self.byte_length,
                'digest': self.digest,
            },
        }


@dataclass(frozen=True)
class MemoryEvent:
    seq: int
    operation: str
    instance: str | None
    import_module: str | None
    import_name: str | None
    extern: str | None
    kind: int | None
    store: str
    address: int
    memory: str
    begin: int
    end: int
    before_pages: int | None = None
    after_pages: int | None = None
    requested_pages: int | None = None
    pages: int | None = None
    ok: bool = True

    def as_dict(self) -> dict:
        out = {
            'seq': self.seq,
            'operation': self.operation,
            'current_instance': self.instance,
            'instance_known': self.instance is not None,
            'import': None if self.import_module is None else {
                'module': self.import_module,
                'name': self.import_name,
            },
            'actual_import': {
                'kind': self.kind,
                'extern': self.extern,
                'store': self.store,
                'address': self.address,
                'object': self.memory,
            },
            'interval': [self.begin, self.end],
            'length': self.end - self.begin,
            'ok': self.ok,
        }
        if self.before_pages is not None:
            out['before_pages'] = self.before_pages
        if self.after_pages is not None:
            out['after_pages'] = self.after_pages
        if self.requested_pages is not None:
            out['requested_pages'] = self.requested_pages
        if self.pages is not None:
            out['pages'] = self.pages
        return out


@dataclass(frozen=True)
class ShareDiagnosis:
    verdict: str
    basis: str
    reason: str
    same_store: bool | None = None
    same_address: bool | None = None
    same_object: bool | None = None
    via: str | None = None

    def as_dict(self) -> dict:
        return {
            'verdict': self.verdict,
            'basis': self.basis,
            'same_store': self.same_store,
            'same_address': self.same_address,
            'same_object': self.same_object,
            'via': self.via,
            'reason': self.reason,
        }


def diagnose_bindings(a: ImportBinding | None, b: ImportBinding | None) -> ShareDiagnosis:
    if a is None or b is None:
        return ShareDiagnosis(
            INDETERMINATE,
            'missing_actual_import',
            'at least one instance has no recorded concrete import; a name is not sufficient',
        )
    same_store = a.store == b.store
    same_address = a.address == b.address
    same_object = a.object == b.object
    if same_store and same_address:
        same_path = (a.import_module, a.import_name, a.extern) == (b.import_module, b.import_name, b.extern)
        return ShareDiagnosis(
            SHARED,
            'actual_import_object',
            'both module instances resolve to the same store slot and MemInst object',
            same_store,
            same_address,
            same_object,
            'same_binding' if same_path else 'duplicate_binding',
        )
    return ShareDiagnosis(
        ISOLATED,
        'actual_import_object',
        'the module instances resolve to different memory store slots',
        same_store,
        same_address,
        same_object,
        None,
    )


def same_linear_memory(a: core.MemInst, b: core.MemInst) -> bool:
    return a is b


def diagnose_memories(a: core.MemInst, b: core.MemInst) -> ShareDiagnosis:
    shared = same_linear_memory(a, b)
    return ShareDiagnosis(
        SHARED if shared else ISOLATED,
        'memory_object_identity',
        'the two module instances use the same MemInst object' if shared else 'the MemInst objects are different',
        None,
        None,
        shared,
        'same_object' if shared else None,
    )


def diagnose_import_names(
    module_a: str,
    name_a: str,
    module_b: str,
    name_b: str,
) -> ShareDiagnosis:
    same_name = (module_a, name_a) == (module_b, name_b)
    reason = (
        'the same import name can be bound to one shared memory or to two isolated memories; '
        'the actual Extern objects are required'
        if same_name else
        'different import names can still be bound to the same memory; the actual Extern objects are required'
    )
    return ShareDiagnosis(INDETERMINATE, 'import_name_only', reason)


class MemoryAudit:
    """Binds instance labels to concrete imports and records memory intervals."""

    def __init__(self, max_events: int = 128) -> None:
        self.max_events = max_events
        self.events: list[MemoryEvent] = []
        self.bindings: dict[str, ImportBinding] = {}
        self.dropped_events = 0
        self._seq = 0
        self._scope = _token(self)
        self._labels: dict[int, str] = {}
        self._current: list[str] = []
        self._memory_index: dict[str, tuple[str, int]] = {}
        self._memory_bindings: dict[str, list[str]] = {}
        self._memory_refs: dict[str, weakref.ReferenceType[core.MemInst]] = {}

    def _local_token(self, obj: typing.Any) -> str:
        return f'{self._scope}:{id(obj):x}'

    def bind_instance(
        self,
        instance: str,
        module: core.ModuleInst,
        runtime: core.Runtime,
        import_module: str,
        import_name: str,
        extern: core.Extern | None = None,
    ) -> ImportBinding:
        store = runtime.machine.store
        if not module.mems:
            raise ValueError(f'instance {instance!r} has no memory')
        address = module.mems[0]
        memory = store.mems[address]
        if extern is None:
            extern = runtime.imports[import_module][import_name]
        if extern.kind != 0x02:
            raise ValueError(f'{import_module}.{import_name} is not a memory import')
        if extern.data != address:
            raise ValueError(
                f'instance {instance!r} uses memory slot {address}, '
                f'but {import_module}.{import_name} points to slot {extern.data}'
            )
        snapshot = MemorySnapshot(
            self._local_token(store),
            address,
            self._local_token(memory),
            memory.size,
            len(memory.data),
            _memory_digest(memory),
        )
        binding = ImportBinding(
            instance,
            import_module,
            import_name,
            extern.kind,
            snapshot.store,
            snapshot.address,
            snapshot.object,
            self._local_token(extern),
            snapshot.pages,
            snapshot.byte_length,
            snapshot.digest,
        )
        self.bindings[instance] = binding
        self._labels[id(module)] = instance
        memory_key = self._local_token(memory)
        self._memory_index[memory_key] = (binding.store, binding.address)
        memory_labels = self._memory_bindings.setdefault(memory_key, [])
        if instance not in memory_labels:
            memory_labels.append(instance)
        self._memory_refs[memory_key] = weakref.ref(memory)
        if self not in memory.observers:
            memory.observers.append(self)
        return binding

    @contextlib.contextmanager
    def current(self, instance: str):
        self._current.append(instance)
        try:
            yield
        finally:
            self._current.pop()

    def on_memory_event(
        self,
        memory: core.MemInst,
        operation: str,
        begin: int,
        end: int,
        module: core.ModuleInst | None,
        extra: dict,
    ) -> None:
        if len(self.events) >= self.max_events and operation != 'grow':
            self.dropped_events += 1
            return
        instance = self._labels.get(id(module)) if module is not None else None
        if instance is None and self._current:
            instance = self._current[-1]
        memory_key = self._local_token(memory)
        if instance is None:
            candidates = self._memory_bindings.get(memory_key, [])
            if len(candidates) == 1:
                instance = candidates[0]
        binding = self.bindings.get(instance) if instance is not None else None
        store, address = self._memory_index.get(memory_key, ('', -1))
        if binding is not None and (binding.store, binding.address) != (store, address):
            binding = None
        self._seq += 1
        self.events.append(MemoryEvent(
            self._seq,
            operation,
            instance,
            binding.import_module if binding is not None else None,
            binding.import_name if binding is not None else None,
            binding.extern if binding is not None else None,
            binding.kind if binding is not None else None,
            store,
            address,
            memory_key,
            begin,
            end,
            extra.get('before_pages'),
            extra.get('after_pages'),
            extra.get('requested_pages'),
            extra.get('pages'),
            extra.get('ok', True),
        ))

    def snapshot(self, instance: str) -> MemorySnapshot:
        binding = self.bindings[instance]
        memory_key = binding.object
        ref = self._memory_refs.get(memory_key)
        memory = ref() if ref is not None else None
        if memory is None:
            raise RuntimeError(f'memory for instance {instance!r} is no longer alive')
        return MemorySnapshot(
            binding.store,
            binding.address,
            binding.object,
            memory.size,
            len(memory.data),
            _memory_digest(memory),
        )

    def last_event(
        self,
        *,
        instance: str | None = None,
        operation: str | None = None,
        begin: int | None = None,
        end: int | None = None,
    ) -> MemoryEvent | None:
        for event in reversed(self.events):
            if instance is not None and event.instance != instance:
                continue
            if operation is not None and event.operation != operation:
                continue
            if begin is not None and event.begin != begin:
                continue
            if end is not None and event.end != end:
                continue
            return event
        return None


@dataclass
class PairResult:
    pair_id: int
    scenario: str
    file_digest: str
    labels: dict[str, str]
    load_ids: dict[str, int]
    audit: MemoryAudit
    a: ImportBinding
    b: ImportBinding
    diagnosis: ShareDiagnosis
    marker: dict
    growth: dict
    snapshots: dict[str, MemorySnapshot]

    def as_dict(self) -> dict:
        return {
            'pair': self.pair_id,
            'scenario': self.scenario,
            'file_sha256': self.file_digest,
            'labels': dict(self.labels),
            'load_ids': dict(self.load_ids),
            'a': self.a.as_dict(),
            'b': self.b.as_dict(),
            'relation': self.diagnosis.as_dict(),
            'marker': dict(self.marker),
            'growth': dict(self.growth),
            'snapshots': {name: value.as_dict() for name, value in self.snapshots.items()},
            'events': [event.as_dict() for event in self.audit.events],
            'dropped_events': self.audit.dropped_events,
        }


def _summarize(result: PairResult) -> dict:
    return {
        'relation': result.diagnosis.verdict,
        'via': result.diagnosis.via,
        'marker_in_b': result.marker['found_in_b'],
        'b_pages_before': result.growth['b_pages_before'],
        'b_pages_after': result.growth['b_pages_after'],
        'extra_page_in_b': result.growth['observed_in_b'],
    }


def _plan(count: int, seed: int, scenarios: tuple[str, ...]) -> list[dict]:
    rng = random.Random(seed)
    plan = []
    for i in range(count):
        scenario = scenarios[i % len(scenarios)]
        order = ('A', 'B') if rng.randrange(2) == 0 else ('B', 'A')
        label_suffix = rng.getrandbits(24)
        plan.append({
            'pair_id': i,
            'scenario': scenario,
            'labels': {'A': f'A#{label_suffix:x}', 'B': f'B#{label_suffix:x}'},
            'load_ids': {
                'A': rng.randrange(1, 1 << 20),
                'B': rng.randrange(1, 1 << 20),
            },
            'load_order': order,
            'marker_addr': 0x100 + (i % 128) * 8,
            'marker_value': 0x5A5A0000 + (i & 0xffff),
            'grow_pages': 1,
        })
    rng.shuffle(plan)
    return plan


def _normalize_pair(values: dict[str, typing.Any] | tuple[typing.Any, typing.Any] | list[typing.Any]) -> dict:
    if isinstance(values, dict):
        return dict(values)
    if len(values) != 2:
        raise ValueError('expected a two-item sequence for A and B')
    return {'A': values[0], 'B': values[1]}


def _instantiate(runtime: core.Runtime, prepared: PreparedModule) -> core.ModuleInst:
    if prepared.desc.data:
        return runtime.instance_from_reader(io.BytesIO(prepared.data))
    return runtime.instance(prepared.desc)


def run_pair(
    wasm: str | pathlib.Path | bytes | bytearray,
    scenario: str = SHARED,
    *,
    import_module: str = 'host',
    import_name: str = 'buf',
    pair_id: int = 0,
    labels: dict[str, str] | tuple[str, str] | list[str] | None = None,
    load_ids: dict[str, int] | tuple[int, int] | list[int] | None = None,
    load_order: tuple[str, str] = ('A', 'B'),
    marker_addr: int = 0x100,
    marker_value: int = 0x5A5A1234,
    grow_pages: int = 1,
    api: dict[str, str] | None = None,
    _prepared: PreparedModule | None = None,
) -> PairResult:
    prepared = _prepared if _prepared is not None else prepare_module(wasm)
    digest = prepared.digest
    memory_type = prepared.memory_type
    labels = _normalize_pair(labels) if labels is not None else {'A': 'A', 'B': 'B'}
    load_ids = _normalize_pair(load_ids) if load_ids is not None else {'A': 1, 'B': 2}
    api = api or {'write': 'poke32', 'read': 'peek32', 'grow': 'grow', 'size': 'size'}
    audit = MemoryAudit()
    runtimes: dict[str, core.Runtime] = {}
    modules: dict[str, core.ModuleInst] = {}
    externs: dict[str, core.Extern] = {}

    if scenario in (SHARED, 'duplicate_binding'):
        runtime = core.Runtime()
        extern = runtime.allocate_memory(core.MemType(core.Limits(memory_type.limits.n, memory_type.limits.m)))
        runtime.imports[import_module] = {import_name: extern}
        for label in load_order:
            if scenario == 'duplicate_binding' and label != load_order[0]:
                extern = core.Extern(0x02, extern.data)
                runtime.imports[import_module][import_name] = extern
            module = _instantiate(runtime, prepared)
            runtimes[label] = runtime
            modules[label] = module
            externs[label] = extern
    elif scenario == ISOLATED:
        for label in load_order:
            runtime = core.Runtime()
            extern = runtime.allocate_memory(core.MemType(core.Limits(memory_type.limits.n, memory_type.limits.m)))
            runtime.imports[import_module] = {import_name: extern}
            module = _instantiate(runtime, prepared)
            runtimes[label] = runtime
            modules[label] = module
            externs[label] = extern
    else:
        raise ValueError(f'unknown scenario {scenario!r}')

    for label in ('A', 'B'):
        audit.bind_instance(label, modules[label], runtimes[label], import_module, import_name, externs[label])

    marker_arg = marker_value & 0xFFFFFFFF
    if marker_arg >= 1 << 31:
        marker_arg -= 1 << 32
    b_before = runtimes['B'].invocate(modules['B'], api['size'], [])[0]
    runtimes['A'].invocate(modules['A'], api['write'], [marker_addr, marker_arg])
    read_before = runtimes['B'].invocate(modules['B'], api['read'], [marker_addr])[0]
    grow_ret = runtimes['A'].invocate(modules['A'], api['grow'], [grow_pages])[0]
    b_after = runtimes['B'].invocate(modules['B'], api['size'], [])[0]
    read_after = runtimes['B'].invocate(modules['B'], api['read'], [marker_addr])[0]

    snapshot_a = audit.snapshot('A')
    snapshot_b = audit.snapshot('B')
    diagnosis = diagnose_bindings(audit.bindings['A'], audit.bindings['B'])
    write_event = audit.last_event(instance='A', operation='write', begin=marker_addr, end=marker_addr + 4)
    read_event = audit.last_event(instance='B', operation='read', begin=marker_addr, end=marker_addr + 4)
    grow_event = audit.last_event(instance='A', operation='grow')
    marker = {
        'address': marker_addr,
        'width': 4,
        'value': marker_value,
        'a_write_event': None if write_event is None else write_event.seq,
        'b_read_event': None if read_event is None else read_event.seq,
        'b_read_before_grow': read_before,
        'b_read_after_grow': read_after,
        'found_in_b': (read_after & 0xFFFFFFFF) == (marker_value & 0xFFFFFFFF),
    }
    growth = {
        'requested_pages': grow_pages,
        'grow_return': grow_ret,
        'ok': grow_ret != -1 and (grow_event is None or grow_event.ok),
        'a_before_pages': audit.bindings['A'].pages if grow_event is None else grow_event.before_pages,
        'a_after_pages': audit.bindings['A'].pages if grow_event is None else grow_event.after_pages,
        'b_pages_before': b_before,
        'b_pages_after': b_after,
        'extra_region': None if grow_event is None else [grow_event.begin, grow_event.end],
        'observed_in_b': b_after == (audit.bindings['A'].pages if grow_event is None else grow_event.after_pages) and b_after > b_before,
    }
    return PairResult(
        pair_id,
        scenario,
        digest,
        dict(labels),
        dict(load_ids),
        audit,
        audit.bindings['A'],
        audit.bindings['B'],
        diagnosis,
        marker,
        growth,
        {'A': snapshot_a, 'B': snapshot_b},
    )


def run_plan(
    wasm: str | pathlib.Path | bytes | bytearray,
    plan: list[dict],
    *,
    mode: str | None = None,
    import_module: str = 'host',
    import_name: str = 'buf',
) -> list[PairResult]:
    prepared = prepare_module(wasm)
    results = []
    for item in plan:
        scenario = item['scenario'] if mode is None else mode
        results.append(run_pair(
            wasm,
            scenario,
            import_module=import_module,
            import_name=import_name,
            pair_id=item['pair_id'],
            labels=item['labels'],
            load_ids=item['load_ids'],
            load_order=item['load_order'],
            marker_addr=item['marker_addr'],
            marker_value=item['marker_value'],
            grow_pages=item['grow_pages'],
            _prepared=prepared,
        ))
    return results


def build_report(
    results: list[PairResult],
    *,
    wasm: str | pathlib.Path | bytes | bytearray | None = None,
    elapsed_ms: float | None = None,
) -> dict:
    started = time.perf_counter()
    pairs = [result.as_dict() for result in results]
    verdicts = {SHARED: 0, ISOLATED: 0, INDETERMINATE: 0}
    scenarios: dict[str, int] = {}
    for result in results:
        verdicts[result.diagnosis.verdict] += 1
        scenarios[result.scenario] = scenarios.get(result.scenario, 0) + 1
    file_info = None
    if wasm is not None:
        data, digest, path = _read_wasm(wasm)
        file_info = {'path': path, 'sha256': digest, 'bytes': len(data)}
    report_ms = (time.perf_counter() - started) * 1000.0
    return {
        'schema': SCHEMA,
        'interpretation': (
            'shared only when the actual import binding resolves to the same store slot and MemInst; '
            'the same import name alone is indeterminate'
        ),
        'method': {
            'identity': 'store object identity + memory store slot + MemInst object identity',
            'name_only': INDETERMINATE,
            'payload': 'metadata, bounded intervals and bounded-window blake2b-128 digests only; no linear-memory copy',
            'memory_digest': 'bounded windows (head, tail and four interior samples); use full=True explicitly for a whole-memory hash',
        },
        'file': file_info,
        'summary': {
            'pairs': len(results),
            'verdicts': verdicts,
            'scenarios': scenarios,
            'events': sum(len(result.audit.events) for result in results),
            'dropped_events': sum(result.audit.dropped_events for result in results),
            'report_ms': report_ms,
            'execution_ms': elapsed_ms,
        },
        'pairs': pairs,
        'name_only': diagnose_import_names('host', 'buf', 'host', 'buf').as_dict(),
        'name_only_example': diagnose_import_names('host', 'buf', 'host', 'buf').as_dict(),
    }


def run_matrix(
    wasm: str | pathlib.Path | bytes | bytearray,
    *,
    count: int = 256,
    seed: int = 0,
    scenarios: tuple[str, ...] = (ISOLATED, SHARED, 'duplicate_binding'),
    import_module: str = 'host',
    import_name: str = 'buf',
) -> dict:
    started = time.perf_counter()
    plan = _plan(count, seed, scenarios)
    results = run_plan(wasm, plan, import_module=import_module, import_name=import_name)
    elapsed_ms = (time.perf_counter() - started) * 1000.0
    return build_report(results, wasm=wasm, elapsed_ms=elapsed_ms)


def compare_execution_modes(
    wasm: str | pathlib.Path | bytes | bytearray,
    *,
    count: int = 256,
    seed: int = 0,
    import_module: str = 'host',
    import_name: str = 'buf',
) -> dict:
    started = time.perf_counter()
    plan = _plan(count, seed, (ISOLATED, SHARED, 'duplicate_binding'))
    mixed = run_plan(wasm, plan, import_module=import_module, import_name=import_name)
    isolated = run_plan(
        wasm,
        plan,
        mode=ISOLATED,
        import_module=import_module,
        import_name=import_name,
    )
    report_started = time.perf_counter()
    items = []
    for left, right in zip(mixed, isolated):
        expected_shared = left.diagnosis.verdict == SHARED
        items.append({
            'pair': left.pair_id,
            'file_sha256': left.file_digest,
            'mixed_file_sha256': left.file_digest,
            'isolated_file_sha256': right.file_digest,
            'mixed': _summarize(left),
            'isolated': _summarize(right),
            'checks': {
                'same_digest': left.file_digest == right.file_digest,
                'marker_only_when_shared': left.marker['found_in_b'] == expected_shared,
                'extra_page_only_when_shared': left.growth['observed_in_b'] == expected_shared,
                'isolated_never_sees_marker': not right.marker['found_in_b'],
                'isolated_never_sees_extra_page': not right.growth['observed_in_b'],
            },
        })
    report_ms = (time.perf_counter() - report_started) * 1000.0
    elapsed_ms = (time.perf_counter() - started) * 1000.0
    return {
        'schema': SCHEMA,
        'file_sha256': mixed[0].file_digest if mixed else None,
        'same_file_digest': all(item['file_sha256'] == mixed[0].file_digest for item in items) if mixed else True,
        'pairs': len(items),
        'items': items,
        'summary': {
            'all_checks': all(all(item['checks'].values()) for item in items),
            'mixed_shared_pairs': sum(item['mixed']['relation'] == SHARED for item in items),
            'mixed_isolated_pairs': sum(item['mixed']['relation'] == ISOLATED for item in items),
            'execution_ms': elapsed_ms,
            'report_ms': report_ms,
        },
    }


def check_relabel_stability(
    wasm: str | pathlib.Path | bytes | bytearray,
    scenario: str = SHARED,
    *,
    import_module: str = 'host',
    import_name: str = 'buf',
) -> dict:
    first = run_pair(
        wasm,
        scenario,
        import_module=import_module,
        import_name=import_name,
        labels={'A': 'A', 'B': 'B'},
        load_ids={'A': 1, 'B': 2},
        load_order=('A', 'B'),
        marker_addr=0x100,
        marker_value=0x5A5A1111,
    )
    second = run_pair(
        wasm,
        scenario,
        import_module=import_module,
        import_name=import_name,
        labels={'A': 'node-900', 'B': 'node-3'},
        load_ids={'A': 900, 'B': 3},
        load_order=('B', 'A'),
        marker_addr=0x100,
        marker_value=0x5A5A1111,
    )
    return {
        'scenario': scenario,
        'first': _summarize(first),
        'second': _summarize(second),
        'relation_stable': first.diagnosis.as_dict() == second.diagnosis.as_dict(),
        'marker_stable': first.marker['found_in_b'] == second.marker['found_in_b'],
        'growth_stable': first.growth['observed_in_b'] == second.growth['observed_in_b'],
    }


def compare_relabeled_executions(
    wasm: str | pathlib.Path | bytes | bytearray,
    *,
    count: int = 256,
    seed: int = 0,
    import_module: str = 'host',
    import_name: str = 'buf',
) -> dict:
    started = time.perf_counter()
    plan_a = _plan(count, seed, (ISOLATED, SHARED, 'duplicate_binding'))
    rng = random.Random(seed ^ 0x5EED)
    plan_b = []
    for item in plan_a:
        changed = dict(item)
        changed['labels'] = {
            'A': f'loaded-A-{rng.getrandbits(28):x}',
            'B': f'loaded-B-{rng.getrandbits(28):x}',
        }
        changed['load_ids'] = {
            'A': rng.randrange(1, 1 << 28),
            'B': rng.randrange(1, 1 << 28),
        }
        changed['load_order'] = tuple(reversed(item['load_order']))
        plan_b.append(changed)
    first = run_plan(wasm, plan_a, import_module=import_module, import_name=import_name)
    second = run_plan(wasm, plan_b, import_module=import_module, import_name=import_name)
    report_started = time.perf_counter()
    items = []
    for left, right in zip(first, second):
        expected_shared = left.diagnosis.verdict == SHARED
        items.append({
            'pair': left.pair_id,
            'same_digest': left.file_digest == right.file_digest,
            'first_labels': dict(left.labels),
            'second_labels': dict(right.labels),
            'first_load_ids': dict(left.load_ids),
            'second_load_ids': dict(right.load_ids),
            'first': _summarize(left),
            'second': _summarize(right),
            'first_relation': left.diagnosis.as_dict(),
            'second_relation': right.diagnosis.as_dict(),
            'relation_same': (
                left.diagnosis.verdict == right.diagnosis.verdict
                and left.diagnosis.via == right.diagnosis.via
            ),
            'marker_same': left.marker['found_in_b'] == right.marker['found_in_b'],
            'growth_same': left.growth['observed_in_b'] == right.growth['observed_in_b'],
            'marker_only_when_shared': (
                left.marker['found_in_b'] == expected_shared
                and right.marker['found_in_b'] == expected_shared
            ),
            'extra_page_only_when_shared': (
                left.growth['observed_in_b'] == expected_shared
                and right.growth['observed_in_b'] == expected_shared
            ),
        })
    report_ms = (time.perf_counter() - report_started) * 1000.0
    elapsed_ms = (time.perf_counter() - started) * 1000.0
    return {
        'schema': SCHEMA,
        'file_sha256': first[0].file_digest if first else None,
        'pairs': len(items),
        'items': items,
        'summary': {
            'all_checks': all(
                item['same_digest']
                and item['relation_same']
                and item['marker_same']
                and item['growth_same']
                and item['marker_only_when_shared']
                and item['extra_page_only_when_shared']
                for item in items
            ),
            'execution_ms': elapsed_ms,
            'report_ms': report_ms,
        },
    }


def build_probe_wasm() -> bytes:
    def u(n: int) -> bytes:
        out = bytearray()
        while True:
            b = n & 0x7f
            n >>= 7
            if n:
                out.append(b | 0x80)
            else:
                out.append(b)
                return bytes(out)

    def vec(items: list[bytes]) -> bytes:
        return u(len(items)) + b''.join(items)

    def name(value: str) -> bytes:
        raw = value.encode()
        return u(len(raw)) + raw

    def section(section_id: int, payload: bytes) -> bytes:
        return bytes([section_id]) + u(len(payload)) + payload

    types = []
    for args, rets in [([0x7f, 0x7f], []), ([0x7f], [0x7f]), ([0x7f], [0x7f]), ([], [0x7f])]:
        types.append(b'\x60' + vec([bytes([a]) for a in args]) + vec([bytes([r]) for r in rets]))
    imports = name('host') + name('buf') + b'\x02\x01' + u(1) + u(16)
    exports = [
        name('poke32') + b'\x00' + u(0),
        name('peek32') + b'\x00' + u(1),
        name('grow') + b'\x00' + u(2),
        name('size') + b'\x00' + u(3),
    ]
    bodies = []
    for code in [
        b'\x20\x00\x20\x01\x36\x02\x00',
        b'\x20\x00\x28\x02\x00',
        b'\x20\x00\x40\x00',
        b'\x3f\x00',
    ]:
        body = b'\x00' + code + b'\x0b'
        bodies.append(u(len(body)) + body)
    return (
        b'\x00asm\x01\x00\x00\x00'
        + section(1, vec(types))
        + section(2, vec([imports]))
        + section(3, vec([u(t) for t in [0, 1, 2, 3]]))
        + section(7, vec(exports))
        + section(10, vec(bodies))
    )


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description='Run controlled pywasm linear-memory sharing forensics')
    parser.add_argument('--wasm', help='module that imports host.buf and exports poke32/peek32/grow/size')
    parser.add_argument('--pairs', type=int, default=256)
    parser.add_argument('--seed', type=int, default=0)
    parser.add_argument('--out', help='write the JSON report to this path')
    parser.add_argument('--compare-modes', action='store_true')
    parser.add_argument('--compare-relabel', action='store_true')
    args = parser.parse_args(argv)

    wasm: bytes | str = build_probe_wasm() if args.wasm is None else args.wasm
    report = run_matrix(wasm, count=args.pairs, seed=args.seed)
    if args.compare_modes:
        report['mode_comparison'] = compare_execution_modes(wasm, count=args.pairs, seed=args.seed)
    if args.compare_relabel:
        report['relabel_comparison'] = compare_relabeled_executions(wasm, count=args.pairs, seed=args.seed)
    text = json.dumps(report, ensure_ascii=False, separators=(',', ':'))
    if args.out:
        pathlib.Path(args.out).write_text(text, encoding='utf-8')
    print(json.dumps(report['summary'], ensure_ascii=False, indent=2))
    if args.out:
        print(args.out)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
