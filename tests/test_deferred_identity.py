'''Tests for optional deferred object-identity attachment.

These tests are plain functions without pytest fixtures, so the file can be
executed directly with python tests/test_deferred_identity.py as well as
under pytest. The src/ layout is bootstrapped here so no PYTHONPATH or
installed ijson is required for the direct run.
'''

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from io import BytesIO
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / 'src'
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import ijson  # noqa: E402
from ijson import deferred_identity as di  # noqa: E402
import ijson.correlation as correlation_api  # noqa: E402

EXAMPLE_DIR = REPO_ROOT / 'examples' / 'archive_identity'
TRANSFER_PATH = EXAMPLE_DIR / 'archive_transfer.json'
GOLDEN_SEQUENCE = EXAMPLE_DIR / 'recorded_sequence.json'
BUDGET_PATH = EXAMPLE_DIR / 'budget_case.json'
BUDGET_GOLDEN = EXAMPLE_DIR / 'budget_sequence.json'
ROOT_CLI = REPO_ROOT / 'archive_identity.py'

TRANSFER_CONFIG = {
    'identity_key': 'archive_no',
    'object_prefix': 'item',
    'budget': 64,
    'verify_trailing': True,
}
BUDGET_CONFIG = {
    'identity_key': 'archive_no',
    'object_prefix': lambda prefix: prefix in ('item', 'item.child'),
    'budget': 1,
}


class _Raises:
    def __init__(self, expected):
        self.expected = expected

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, _tb):
        if exc_type is None:
            raise AssertionError('expected %s to be raised' % self.expected.__name__)
        return issubclass(exc_type, self.expected)


def _raises(expected):
    return _Raises(expected)


def _record_transfer(**overrides):
    config = dict(TRANSFER_CONFIG)
    config.update(overrides)
    return di.record_correlation(BytesIO(TRANSFER_PATH.read_bytes()), **config)


def _record_budget(**overrides):
    config = dict(BUDGET_CONFIG)
    config.update(overrides)
    return di.record_correlation(BytesIO(BUDGET_PATH.read_bytes()), **config)


def _direct_keys(trace, object_seq):
    return [
        event.value
        for event in trace.events
        if event.event == 'map_key'
        and event.object_seq == object_seq
        and event.prefix == 'item'
    ]


def _skeleton(trace, object_seq):
    return [
        (event.prefix, event.event)
        for event in trace.events
        if event.object_seq == object_seq
    ]


def test_fixture_is_two_same_shaped_objects_with_trailing_business_number():
    data = json.loads(TRANSFER_PATH.read_text(encoding='utf-8'))
    assert len(data) == 2
    first, second = data
    assert list(first) == list(second)
    assert list(first['payload']) == list(second['payload'])
    assert list(first['manifest']) == list(second['manifest'])
    assert [list(page.keys()) for page in first['payload']['pages']] == [
        list(page.keys()) for page in second['payload']['pages']
    ]
    assert list(first)[-1] == 'archive_no'
    assert list(second)[-1] == 'archive_no'
    assert first['archive_no'] == 'DA-2026-0001'
    assert second['archive_no'] == 'DA-2026-0002'


def test_two_same_shaped_objects_bind_late_ids_and_keep_early_events_correlated():
    trace = _record_transfer()

    assert [record.object_seq for record in trace.objects] == [1, 2]
    assert trace.identities() == ['DA-2026-0001', 'DA-2026-0002']
    assert all(record.status == 'bound' for record in trace.objects)

    assert _direct_keys(trace, 1) == _direct_keys(trace, 2)
    assert _direct_keys(trace, 1)[-1] == 'archive_no'
    assert _skeleton(trace, 1) == _skeleton(trace, 2)

    for record, expected_id in zip(trace.objects, ('DA-2026-0001', 'DA-2026-0002')):
        position = record.position
        assert position is not None
        assert position.key == 'archive_no'
        assert position.prefix == 'item'
        assert position.path == ('item',)
        assert position.member_index == 7
        assert position.member_count == 8
        assert position.is_last_member is True
        assert position.verified is True

        identity_value_seq = position.value_event_index + 1
        early_events = [
            event for event in trace.events
            if event.object_seq == record.object_seq and event.seq < identity_value_seq
        ]
        assert len(early_events) == 83
        assert all(event.identity == expected_id for event in early_events)
        assert all(
            event.ref == {'type': 'correlation_ref', 'object_seq': record.object_seq}
            for event in early_events
        )

        first_start = next(
            event for event in trace.events
            if event.object_seq == record.object_seq
            and event.event == 'start_map'
            and event.prefix == 'item'
        )
        assert first_start.seq < identity_value_seq
        assert first_start.identity == expected_id

    assert trace.stats['bound'] == 2
    assert trace.stats['missing'] == 0
    assert trace.stats['budget_rejections'] == 0
    assert trace.stats['position_violations'] == 0
    assert trace.stats['active_slots'] == 0


def test_checked_in_golden_sequences_match_fresh_recordings():
    golden = json.loads(GOLDEN_SEQUENCE.read_text(encoding='utf-8'))
    assert _record_transfer().to_jsonable() == golden

    budget_golden = json.loads(BUDGET_GOLDEN.read_text(encoding='utf-8'))
    assert _record_budget().to_jsonable() == budget_golden


def test_position_policy_can_detect_non_trailing_identity():
    trailing = di.record_correlation(
        BytesIO(b'[{"a": 1, "id": "X", "after": 2}]'),
        identity_key='id', object_prefix='item', verify_trailing=True,
    )
    position = trailing.objects[0].position
    assert position.is_last_member is False
    assert position.verified is False
    assert trailing.stats['position_violations'] == 1

    with _raises(di.IdentityPositionError):
        di.record_correlation(
            BytesIO(b'[{"a": 1, "id": "X", "after": 2}]'),
            identity_key='id', object_prefix='item',
            verify_trailing=True, on_violation='raise',
        )

    recorded_only = di.record_correlation(
        BytesIO(b'[{"a": 1, "id": "X", "after": 2}]'),
        identity_key='id', object_prefix='item', verify_trailing=False,
    )
    assert recorded_only.objects[0].position.is_last_member is False
    assert recorded_only.objects[0].position.verified is True
    assert recorded_only.objects[0].identity == 'X'


def test_budget_overflow_returns_recognizable_missing_marker():
    trace = _record_budget()

    assert trace.stats['budget'] == 1
    assert trace.stats['budget_rejections'] == 1
    assert trace.stats['missing'] == 1

    degraded = trace.objects[1]
    assert degraded.object_seq == 2
    assert degraded.prefix == 'item.child'
    assert degraded.status == 'budget_exceeded'
    assert degraded.degraded is True
    assert di.is_identity_missing(degraded.identity)
    assert degraded.identity.reason == 'budget_exceeded'
    assert degraded.identity.object_seq == 2
    assert degraded.identity.limit == 1
    assert bool(degraded.identity) is False
    assert degraded.identity.to_dict() == {
        'type': 'identity_missing',
        'reason': 'budget_exceeded',
        'object_seq': 2,
        'budget': 1,
    }
    assert degraded.observed_identity == 'DA-CHILD-1'

    degraded_events = [event for event in trace.events if event.object_seq == 2]
    assert len(degraded_events) == 30
    assert all(di.is_identity_missing(event.identity) for event in degraded_events)
    assert all(event.ref['type'] == 'identity_missing' for event in degraded_events)

    assert [(record.object_seq, record.status, record.identity) for record in trace.objects] == [
        (1, 'bound', 'DA-PARENT-1'),
        (2, 'budget_exceeded', degraded.identity),
        (3, 'bound', 'DA-PARENT-2'),
    ]

    marker_rows = [
        event for event in json.loads(BUDGET_GOLDEN.read_text(encoding='utf-8'))['events']
        if isinstance(event['identity'], dict)
        and event['identity'].get('reason') == 'budget_exceeded'
    ]
    assert len(marker_rows) == 30


def test_two_sequential_objects_still_correlate_with_minimal_budget():
    trace = _record_transfer(budget=1)
    assert trace.identities() == ['DA-2026-0001', 'DA-2026-0002']
    assert trace.stats['budget_rejections'] == 0
    assert trace.stats['missing'] == 0
    assert all(record.status == 'bound' for record in trace.objects)


def test_absent_identity_is_missing_only_when_required():
    required = di.record_correlation(
        BytesIO(b'[{"transfer_no": "T1", "payload": {"pages": []}}]'),
        identity_key='archive_no', object_prefix='item', require_identity=True
    )
    record = required.objects[0]
    assert record.status == 'identity_absent'
    assert di.is_identity_missing(record.identity)
    assert record.identity.reason == 'identity_absent'

    optional = di.record_correlation(
        BytesIO(b'[{"transfer_no": "T1", "payload": {"pages": []}}]'),
        identity_key='archive_no', object_prefix='item',
    )
    assert optional.objects[0].status == 'unbound'
    assert optional.objects[0].identity is None


def test_chunked_feed_recording_matches_whole_feed():
    data = TRANSFER_PATH.read_bytes()
    whole = _record_transfer()
    for chunk_size in (1, 7, 64, 4096):
        chunks = [data[index:index + chunk_size] for index in range(0, len(data), chunk_size)]
        reader = ijson.from_iter(iter(chunks))
        chunked = di.record_correlation(reader, **TRANSFER_CONFIG)
        assert chunked.to_jsonable() == whole.to_jsonable(), chunk_size


def test_live_correlate_events_with_shared_binder_resolves_after_late_id():
    data = TRANSFER_PATH.read_bytes()
    binder = di.DeferredIdentityBinder(**TRANSFER_CONFIG)
    events = list(di.correlate_events(ijson.parse(BytesIO(data)), binder))

    assert len(events) == _record_transfer().stats['events_processed']

    first_start = next(
        event for event in events
        if event.event == 'start_map' and event.prefix == 'item' and event.object_seq == 1
    )
    assert first_start.identity is None
    assert isinstance(first_start.ref, di.CorrelationRef)
    assert binder.identity_of(first_start.ref) == 'DA-2026-0001'
    assert [record.identity for record in binder.records] == [
        'DA-2026-0001', 'DA-2026-0002'
    ]

    live = list(di.correlated_parse(BytesIO(data), **TRANSFER_CONFIG))
    id_value_events = [
        event for event in live
        if event.event == 'string' and event.prefix == 'item.archive_no'
    ]
    assert [event.identity for event in id_value_events] == [
        'DA-2026-0001', 'DA-2026-0002'
    ]


def test_public_aliases_and_validation():
    assert di.MISSING is di.MISSING_IDENTITY
    assert di.IdentityMissing is di.MissingIdentity
    assert di.CorrelationToken is di.CorrelationRef
    assert di.CorrelationEvent is di.CorrelatedEvent
    assert di.IdentityCorrelator is di.DeferredIdentityBinder
    assert di.DeferredIdentityTracker is di.DeferredIdentityBinder
    assert di.parse_correlated is di.correlated_parse
    assert di.record_sequence is di.record_correlation
    assert di.capture_sequence is di.record_correlation

    assert correlation_api.DeferredIdentityBinder is di.DeferredIdentityBinder
    assert correlation_api.record_correlation is di.record_correlation
    assert correlation_api.IdentityMissing is di.IdentityMissing
    assert correlation_api.CorrelationRef is di.CorrelationRef

    with _raises(ValueError):
        di.DeferredIdentityBinder(budget=-1)
    with _raises(ValueError):
        di.DeferredIdentityBinder(on_violation='bogus')
    with _raises(TypeError):
        di.DeferredIdentityBinder(object_prefix=123)
    with _raises(ValueError):
        di.record_correlation()


def test_module_cli_and_root_domain_cli_work_subprocess():
    with tempfile.TemporaryDirectory(prefix='deferred-identity-') as tmp:
        out_path = Path(tmp) / 'sequence.json'
        env = dict(os.environ)
        env['PYTHONPATH'] = str(SRC_DIR)
        result = subprocess.run(
            [
                sys.executable, '-m', 'ijson.deferred_identity',
                '--input', str(TRANSFER_PATH),
                '--identity-key', 'archive_no',
                '--object-prefix', 'item',
                '--verify-trailing',
                '--out', str(out_path),
            ],
            cwd=str(REPO_ROOT), env=env, capture_output=True, text=True, timeout=120,
        )
        assert result.returncode == 0, result.stderr
        assert out_path.is_file()
        payload = json.loads(out_path.read_text(encoding='utf-8'))
        assert [obj['identity'] for obj in payload['objects']] == [
            'DA-2026-0001', 'DA-2026-0002'
        ]

        root_out = Path(tmp) / 'root-sequence.json'
        root_env = {key: value for key, value in os.environ.items() if key != 'PYTHONPATH'}
        root_run = subprocess.run(
            [sys.executable, str(ROOT_CLI), 'record', '--out', str(root_out)],
            cwd=str(REPO_ROOT), env=root_env, capture_output=True, text=True, timeout=120,
        )
        assert root_run.returncode == 0, root_run.stderr
        assert root_out.is_file()

        check_run = subprocess.run(
            [sys.executable, str(ROOT_CLI), 'check'],
            cwd=str(REPO_ROOT), env=root_env, capture_output=True, text=True, timeout=120,
        )
        assert check_run.returncode == 0, check_run.stdout + check_run.stderr
        assert 'all recorded sequences match' in check_run.stdout


def test_correlation_matches_every_available_backend():
    data = TRANSFER_PATH.read_bytes()
    expected = _record_transfer()
    available = []
    for backend_name in ijson.ALL_BACKENDS:
        try:
            backend = ijson.get_backend(backend_name)
        except ImportError:
            continue
        available.append((backend_name, backend))
    assert available, 'at least the pure-python backend should be available'

    for backend_name, backend in available:
        trace = di.record_correlation(
            events=backend.parse(BytesIO(data)), **TRANSFER_CONFIG
        )
        assert trace.identities() == expected.identities(), backend_name
        assert trace.to_jsonable()['events'] == expected.to_jsonable()['events'], backend_name


def _run_all_standalone() -> int:
    failures = 0
    total = 0
    for name, function in sorted(globals().items()):
        if name.startswith('test_') and callable(function):
            total += 1
            try:
                function()
            except Exception:  # noqa: BLE001 - standalone runner reports every failure
                failures += 1
                import traceback

                traceback.print_exc()
                print('FAIL %s' % name)
            else:
                print('PASS %s' % name)
    print('%d/%d tests passed' % (total - failures, total))
    return 1 if failures else 0


if __name__ == '__main__':
    raise SystemExit(_run_all_standalone())
