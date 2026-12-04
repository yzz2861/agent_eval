"""
Periodic expansion plan: daily work orders for parks with crash-safe
 补发 (re-dispatch).

Scenario
--------
A daily periodic task expands the current park/campus configuration into one
work-order task per park.  The park list is mutable and the expansion can be
interrupted (process restart) after the first park has been confirmed.  The
``ExpansionPlan`` persists, per trigger:

* the configuration identity used for the firing (``config_id`` + fingerprint);
* the frozen set of parks captured at trigger time; and
* the ownership of each derived task (park key -> task id).

Recovery (``resume`` / ``redispatch`` / ``Huey.resume_expansion``) walks the
frozen set only: the confirmed first park is reported as a duplicate and is
not enqueued again, while the remaining frozen parks are dispatched even if
the live configuration list has since changed.

Run it from the repository root (uses a file-backed store under the system
temp directory):

    PYTHONPATH=. .venv/bin/python examples/periodic_expansion_plan.py
"""

import os
import shutil
import tempfile

from huey import FileHuey


TRIGGER = '2026-12-05'  # In production: trigger_key_for(huey._get_timestamp())
STORE_DIR = os.path.join(tempfile.gettempdir(),
                        'huey-periodic-expansion-example')

PARK_CONFIG_V1 = {
    'version': 'park-config-2026-12-05-v1',
    'parks': [
        {'park_id': 'park-alpha', 'name': 'Alpha Campus'},
        {'park_id': 'park-beta', 'name': 'Beta Campus'},
        {'park_id': 'park-gamma', 'name': 'Gamma Campus'},
    ],
}

# Edited after the fault point: Alpha is renamed, Gamma is removed and Delta
# is added.  Recovery must ignore this new live set and use the frozen one.
PARK_CONFIG_V2 = {
    'version': 'park-config-2026-12-05-v2',
    'parks': [
        {'park_id': 'park-alpha', 'name': 'Alpha Campus (renamed)'},
        {'park_id': 'park-delta', 'name': 'Delta Campus'},
    ],
}


def generate_park_work_order(park):
    """Derived job: produce the daily work order for one park."""
    return 'work-order for %s (%s)' % (park['name'], park['park_id'])


def build_huey():
    # FileHuey is durable and dependency-free; a fresh instance over the same
    # directory models a process restart.  RedisHuey/SqliteHuey work alike.
    return FileHuey('park-work-orders', path=STORE_DIR)


def register_work_order(huey):
    # Explicit stable name so serialized messages resolve after restart.
    return huey.task(name='generate_park_work_order')(generate_park_work_order)


def crash_after_first_confirmation(plan, key, member, task):
    # Invoked after the first park's ownership record is durable; raising
    # here models the process dying at the required fault point.
    if key == PARK_CONFIG_V1['parks'][0]['park_id']:
        raise RuntimeError('simulated crash after %s was confirmed' % key)


def phase_one_trigger_and_crash():
    shutil.rmtree(STORE_DIR, ignore_errors=True)
    huey = build_huey()
    work_order = register_work_order(huey)

    plan = huey.expansion_plan(
        name='daily_park_work_orders',
        trigger=TRIGGER,
        items=PARK_CONFIG_V1['parks'],        # frozen at trigger time
        config_id=PARK_CONFIG_V1['version'],  # configuration identity
        task=work_order,
    )
    try:
        plan.dispatch(on_confirmed=crash_after_first_confirmation)
    except RuntimeError as exc:
        print('[phase 1] fault injected: %s' % exc)

    print('[phase 1] frozen parks: %s' % plan.item_keys)
    print('[phase 1] confirmed ownership: %s' % sorted(plan.members))
    print('[phase 1] queued work-order tasks: %d' % huey.pending_count())
    assert huey.pending_count() == 1
    assert plan.is_duplicate('park-alpha')
    huey.storage.close()


def phase_two_change_list_and_recover():
    huey = build_huey()  # restarted process, same durable store
    work_order = register_work_order(huey)

    # The restarted daily entrypoint reads the NEW live configuration...
    reopened = huey.expansion_plan(
        name='daily_park_work_orders',
        trigger=TRIGGER,
        items=PARK_CONFIG_V2['parks'],
        config_id=PARK_CONFIG_V2['version'],
        task=work_order,
    )
    print('[phase 2] config_changed=%s; frozen parks: %s' %
          (reopened.config_changed, reopened.item_keys))
    assert reopened.config_changed is True
    assert reopened.item_keys == ['park-alpha', 'park-beta', 'park-gamma']
    assert reopened.config_id == PARK_CONFIG_V1['version']

    # Explicit 补发 with built-in duplicate determination.
    result = huey.resume_expansion(
        'daily_park_work_orders', trigger=TRIGGER, task=work_order)
    print('[phase 2] newly dispatched: %s' % result.dispatched_keys)
    print('[phase 2] duplicates skipped: %s' % result.duplicate_keys)
    assert result.dispatched_keys == ['park-beta', 'park-gamma']
    assert result.duplicate_keys == ['park-alpha']
    assert huey.pending_count() == 3

    produced = []
    while huey.pending_count():
        produced.append(huey.execute(huey.dequeue()))
    for value in sorted(produced):
        print('[phase 2] executed: %s' % value)
    assert sorted(produced) == sorted([
        'work-order for Alpha Campus (park-alpha)',
        'work-order for Beta Campus (park-beta)',
        'work-order for Gamma Campus (park-gamma)',
    ])
    huey.storage.close()
    print('OK: recovery used the frozen park set; Alpha was not duplicated.')


def main():
    phase_one_trigger_and_crash()
    phase_two_change_list_and_recover()


if __name__ == '__main__':
    main()
