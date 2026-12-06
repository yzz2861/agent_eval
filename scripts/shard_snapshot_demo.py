#!/usr/bin/env python3
"""Two-process simulation for controllable per-shard statistics snapshots.

Scenario (the mapping/charting interface samples one minute per day to
record hot objects):

1. A controller opens a FanoutCache with 4 shards and starts a shard
   snapshot window (sampling start).
2. Two independent worker processes alternately hit the same hot keys in
   the shared cache directory; a couple of missing keys produce misses.
3. One writer process floods the single shard 3 with ten 40 KiB values.
   The per-shard size limit is calibrated so exactly CAPACITY items fit
   and cull_limit=1, so the FIFO eviction count is W-CAPACITY and every
   eviction is attributed to shard 3 by the snapshot counter.
4. The controller reads a live snapshot, then calls reset() (zeroing):
   segment 0 (sampling start -> zero) is closed with the full table.
5. Two fresh worker processes run a small post-zero hit round; the
   controller stops the window (segment 1: zero -> stop).
6. Reads after stop return the frozen stale window; snapshot reads are
   verified to be side-effect free and normal gets keep working.

The script keeps an independent hand ledger (simple routing + FIFO model),
compares every expected count with the snapshot's measured per-shard
deltas, and writes a hand-checkable table to
reports/shard_snapshot_counts.md and reports/shard_snapshot_counts.csv.

Run:  .venv/bin/python scripts/shard_snapshot_demo.py
"""

from __future__ import annotations

import csv
import json
import multiprocessing as mp
import os
import shutil
import sys
import tempfile
import time
import zlib
from collections import OrderedDict

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import diskcache as dc  # noqa: E402
from diskcache.snapshot import COUNTER_KEYS  # noqa: E402

SHARDS = 4
TARGET_SHARD = 3
VALUE_SIZE = 40960  # bytes; above disk_min_file_size so size is counted exactly
CAPACITY = 4  # file-sized items that fit the calibrated target-shard limit
FILL_EXTRA = 6  # writes beyond capacity -> exactly six FIFO evictions
FILL_COUNT = CAPACITY + FILL_EXTRA  # 10 fill writes

# Hot objects pre-warmed before the window opens (their writes are in the
# start baseline and therefore excluded from window deltas).
HOT_VALUE = 'hot-object'
HOT_KEYS = [
    'tile:hot:02',  # adler32 route -> shard 0
    'tile:hot:03',  # -> shard 1
    'tile:hot:00',  # -> shard 2
    'tile:hot:04',  # -> shard 2
]
MISS_KEY_A = 'tile:miss:a'  # -> shard 0
MISS_KEY_B = 'tile:miss:b'  # -> shard 1
MISS_KEY_C = 'tile:miss:c'  # -> shard 2

# Deterministic keys selected by shard_of(key) == TARGET_SHARD, in FIFO
# insertion order. The first FILL_EXTRA are evicted; the last CAPACITY
# survive.
FILL_KEYS = [
    'fill:window:003',
    'fill:window:007',
    'fill:window:012',
    'fill:window:016',
    'fill:window:021',
    'fill:window:025',
    'fill:window:029',
    'fill:window:030',
    'fill:window:034',
    'fill:window:038',
]

# Alternating hit schedules (rounds over HOT_KEYS per process).
P1_ROUNDS_FIRST = 4
P2_ROUNDS_FIRST = 3
P1_ROUNDS_AFTER_RESET = 2
P2_ROUNDS_AFTER_RESET = 1

REPORT_MD = os.path.join(ROOT, 'reports', 'shard_snapshot_counts.md')
REPORT_CSV = os.path.join(ROOT, 'reports', 'shard_snapshot_counts.csv')
REPORT_JSON = os.path.join(ROOT, 'reports', 'shard_snapshot_counts.json')


def shard_of(key, shards=SHARDS):
    """Routing rule identical to diskcache.Disk.hash for str keys."""
    return (zlib.adler32(key.encode('utf-8')) & 0xFFFFFFFF) % shards


def empty_ledger():
    return {metric: {shard: 0 for shard in range(SHARDS)} for metric in COUNTER_KEYS}


def add_hits(ledger, keys, hits_per_key):
    for key in keys:
        ledger['hits'][shard_of(key)] += hits_per_key


def add_miss(ledger, key):
    ledger['misses'][shard_of(key)] += 1


def expected_segment_zero():
    """Hand calculation for window 1: sampling start -> reset to zero."""
    ledger = empty_ledger()
    rounds_per_key = P1_ROUNDS_FIRST + P2_ROUNDS_FIRST  # 7 hits per hot key
    add_hits(ledger, HOT_KEYS, rounds_per_key)
    add_miss(ledger, MISS_KEY_A)
    add_miss(ledger, MISS_KEY_B)
    for key in FILL_KEYS:
        assert shard_of(key) == TARGET_SHARD
        ledger['writes'][TARGET_SHARD] += 1
    ledger['evictions'][TARGET_SHARD] = FILL_EXTRA
    return ledger


def expected_segment_one():
    """Hand calculation for window 2: zero -> stop (stale afterwards)."""
    ledger = empty_ledger()
    rounds_per_key = P1_ROUNDS_AFTER_RESET + P2_ROUNDS_AFTER_RESET  # 3
    add_hits(ledger, HOT_KEYS, rounds_per_key)
    add_miss(ledger, MISS_KEY_C)
    return ledger


def hit_worker(directory, shards, rounds, hot_keys, miss_key, label, queue):
    """One simulated service process doing alternating hot reads."""
    fanout = dc.FanoutCache(directory, shards=shards, timeout=15)
    try:
        hits = 0
        misses = 0
        for _ in range(rounds):
            for key in hot_keys:
                value = fanout.get(key, retry=True)
                if value is None:
                    misses += 1
                else:
                    hits += 1
        if miss_key is not None:
            if fanout.get(miss_key, retry=True) is None:
                misses += 1
        queue.put(
            {
                'label': label,
                'pid': os.getpid(),
                'hits': hits,
                'misses': misses,
                'error': None,
            }
        )
    except BaseException as exc:  # report any failure through the queue
        queue.put(
            {
                'label': label,
                'pid': os.getpid(),
                'hits': 0,
                'misses': 0,
                'error': repr(exc),
            }
        )
    finally:
        fanout.close()


def fill_worker(directory, shards, limit_per_shard, cull_limit, keys, queue):
    """One writer process flooding the calibrated target shard."""
    fanout = dc.FanoutCache(
        directory,
        shards=shards,
        timeout=15,
        cull_limit=cull_limit,
        size_limit=limit_per_shard * shards,
    )
    try:
        for key in keys:
            fanout.set(key, b'x' * VALUE_SIZE, retry=True)
        queue.put(
            {
                'label': 'fill-writer',
                'pid': os.getpid(),
                'writes': len(keys),
                'error': None,
            }
        )
    except BaseException as exc:  # report any failure through the queue
        queue.put(
            {
                'label': 'fill-writer',
                'pid': os.getpid(),
                'writes': 0,
                'error': repr(exc),
            }
        )
    finally:
        fanout.close()


def run_processes(context, jobs):
    """Start [(target, args), ...], join, and return queue receipts."""
    queue = context.Queue()
    processes = []
    for target, args in jobs:
        process = context.Process(target=target, args=args + (queue,))
        process.start()
        processes.append(process)
    for process in processes:
        process.join(120)
    alive = [process.pid for process in processes if process.is_alive()]
    receipts = []
    for _ in jobs:
        receipts.append(queue.get(timeout=30))
    for process in processes:
        if process.is_alive():
            process.terminate()
    return receipts, alive


def fifo_ledger(keys, capacity):
    """Independent FIFO model matching cull_limit=1 with calibrated limit."""
    rows = []
    queue = []
    for index, key in enumerate(keys, start=1):
        queue.append(key)
        evicted = None
        if index > capacity:
            evicted = queue.pop(0)
        rows.append(
            {
                'write_index': index,
                'key': key,
                'evicted': evicted,
                'queue_after': list(queue),
            }
        )
    return rows


def actual_segment(final_snapshot, segment_index):
    deltas = final_snapshot.segments[segment_index].deltas
    return {
        metric: {
            shard: int(deltas[shard].get(metric, 0))
            for shard in range(SHARDS)
        }
        for metric in COUNTER_KEYS
    }


def compare_ledgers(expected, actual):
    rows = []
    all_match = True
    for metric in COUNTER_KEYS:
        for shard in range(SHARDS):
            expected_value = expected[metric][shard]
            actual_value = actual[metric][shard]
            match = expected_value == actual_value
            all_match = all_match and match
            rows.append(
                {
                    'metric': metric,
                    'shard': shard,
                    'expected': expected_value,
                    'actual': actual_value,
                    'match': match,
                }
            )
    return rows, all_match


def write_outputs(payload):
    os.makedirs(os.path.dirname(REPORT_MD), exist_ok=True)

    with open(REPORT_CSV, 'w', newline='', encoding='utf-8') as handle:
        writer = csv.writer(handle, lineterminator=chr(10))
        writer.writerow(
            [
                'segment',
                'window',
                'boundary',
                'shard',
                'metric',
                'expected_hand_calc',
                'measured_snapshot',
                'match',
            ]
        )
        for segment in payload['segments']:
            for row in segment['rows']:
                writer.writerow(
                    [
                        segment['index'],
                        segment['name'],
                        segment['boundary'],
                        row['shard'],
                        row['metric'],
                        row['expected'],
                        row['actual'],
                        'yes' if row['match'] else 'NO',
                    ]
                )
        for row in payload['cumulative_rows']:
            writer.writerow(
                [
                    'post-reset',
                    'zero-boundary',
                    'db-raw-after-stop-vs-segment1',
                    row['shard'],
                    row['metric'],
                    row['expected'],
                    row['actual'],
                    'yes' if row['match'] else 'NO',
                ]
            )
        for row in payload['session_total_rows']:
            writer.writerow(
                [
                    'session-total',
                    'seg0-plus-seg1',
                    'hand-ledger-vs-snapshot-sum',
                    row['shard'],
                    row['metric'],
                    row['expected'],
                    row['actual'],
                    'yes' if row['match'] else 'NO',
                ]
            )

    with open(REPORT_JSON, 'w', encoding='utf-8') as handle:
        json.dump(payload, handle, ensure_ascii=False, indent=2, sort_keys=True)

    with open(REPORT_MD, 'w', encoding='utf-8') as handle:
        handle.write(payload['markdown'])


def markdown_table(headers, rows):
    lines = [
        '| ' + ' | '.join(headers) + ' |',
        '|' + '---|' * len(headers),
    ]
    for row in rows:
        lines.append('| ' + ' | '.join(str(cell) for cell in row) + ' |')
    return chr(10).join(lines)


def build_markdown(payload):
    nl = chr(10)
    lines = []
    add = lines.append

    add('# 分片统计快照计数表（可手算核对）')
    add('')
    add('- 生成时间: %s' % payload['generated_at'])
    add('- 缓存目录: %s' % payload['cache_dir'])
    add('- 复现命令: .venv/bin/python scripts/shard_snapshot_demo.py')
    add(
        '- 参数: shards=%d, 目标分片=%d, 单值=%d 字节, 容量 CAPACITY=%d, '
        'cull_limit=1, 填充写入=%d, 手算淘汰=%d'
        % (
            SHARDS,
            TARGET_SHARD,
            VALUE_SIZE,
            CAPACITY,
            FILL_COUNT,
            FILL_EXTRA,
        )
    )
    add(
        '- 路由规则（与 diskcache.Disk.hash 对 str 键一致）: '
        'shard = (adler32(key.encode("utf-8")) & 0xffffffff) mod %d'
        % SHARDS
    )
    add('')

    add('## 1. 键到分片的路由')
    add('')
    route_rows = []
    for key, role in payload['key_routing']:
        route_rows.append([key, shard_of(key), role])
    add(markdown_table(['key', 'shard', 'role'], route_rows))
    add('')

    add('## 2. 模拟脚本（两个进程交替命中 + 写爆一片 + 归零）')
    add('')
    schedule_rows = [
        ['窗口① 开始', 'controller', 'start_shard_snapshot()：记录基线、打开采样段 0'],
        [
            '窗口① 命中',
            '进程 P1',
            '%d 轮 x %d 热键 = %d 次命中，外加 1 次缺失 %s'
            % (P1_ROUNDS_FIRST, len(HOT_KEYS),
               P1_ROUNDS_FIRST * len(HOT_KEYS), MISS_KEY_A),
        ],
        [
            '窗口① 命中',
            '进程 P2',
            '%d 轮 x %d 热键 = %d 次命中，外加 1 次缺失 %s'
            % (P2_ROUNDS_FIRST, len(HOT_KEYS),
               P2_ROUNDS_FIRST * len(HOT_KEYS), MISS_KEY_B),
        ],
        [
            '窗口① 写爆',
            '进程 fill-writer',
            '向 shard %d 顺序写入 %d 个 %d 字节键（FIFO，容量 %d）'
            % (TARGET_SHARD, FILL_COUNT, VALUE_SIZE, CAPACITY),
        ],
        ['归零', 'controller', 'reset_shard_snapshot()：封闭段 0 并把全部计数清零，打开零基线段 1'],
        [
            '窗口② 命中',
            '进程 P1-B',
            '%d 轮 x %d 热键 = %d 次命中'
            % (P1_ROUNDS_AFTER_RESET, len(HOT_KEYS),
               P1_ROUNDS_AFTER_RESET * len(HOT_KEYS)),
        ],
        [
            '窗口② 命中',
            '进程 P2-B',
            '%d 轮 x %d 热键 = %d 次命中，外加 1 次缺失 %s'
            % (P2_ROUNDS_AFTER_RESET, len(HOT_KEYS),
               P2_ROUNDS_AFTER_RESET * len(HOT_KEYS), MISS_KEY_C),
        ],
        ['停止/陈旧', 'controller', 'stop_shard_snapshot() 冻结段 1；之后读取均为 stale 冻结快照'],
    ]
    add(markdown_table(['阶段', '进程', '操作'], schedule_rows))
    add('')

    for segment in payload['segments']:
        add('## 3.%d 计数表：%s（%s）' % (
            segment['index'] + 1, segment['name'], segment['boundary']
        ))
        add('')
        header = ['shard']
        for metric in COUNTER_KEYS:
            header.append('%s 期望' % metric)
            header.append('%s 实测' % metric)
            header.append('核对')
        table_rows = []
        for shard in range(SHARDS):
            row = [str(shard)]
            for metric in COUNTER_KEYS:
                entry = next(
                    item for item in segment['rows']
                    if item['shard'] == shard and item['metric'] == metric
                )
                row.extend(
                    [
                        entry['expected'],
                        entry['actual'],
                        'OK' if entry['match'] else 'MISMATCH',
                    ]
                )
            table_rows.append(row)
        add(markdown_table(header, table_rows))
        add('')
        totals = segment['totals']
        add(
            '合计（跨分片）: hits=%s, misses=%s, writes=%s, '
            'evictions=%s, expirations=%s；全部 %d 项核对: %s'
            % (
                totals['hits'],
                totals['misses'],
                totals['writes'],
                totals['evictions'],
                totals['expirations'],
                len(segment['rows']),
                '一致' if segment['all_match'] else '存在不一致',
            )
        )
        add('')

    add('## 4. 归零边界与 SQLite 原始累计核对')
    add('')
    add(
        'reset() 在封闭段 0 后把每分片 Settings 计数器写 0，因此 stop 后'
        ' DB 原始计数应等于零基线段 1 的增量；段 0 的计数由快照段保留。'
    )
    add('')
    cumulative_rows = [
        [row['shard'], row['metric'], row['expected'], row['actual'],
         'OK' if row['match'] else 'MISMATCH']
        for row in payload['cumulative_rows']
    ]
    add(markdown_table(['shard', 'metric', '段1(归零后)手算', 'stop 后 DB 原始值', '核对'],
                       cumulative_rows))
    add('')
    add('整个采样会话（段0 + 段1，跨越归零边界）的合计核对：')
    add('')
    session_total_rows = [
        [row['shard'], row['metric'], row['expected'], row['actual'],
         'OK' if row['match'] else 'MISMATCH']
        for row in payload['session_total_rows']
    ]
    add(markdown_table(['shard', 'metric', '手算合计', '快照两段实测合计', '核对'],
                       session_total_rows))
    add('')

    add('## 5. shard %d 的 FIFO 淘汰手算队列' % TARGET_SHARD)
    add('')
    fifo_rows = []
    for item in payload['fifo']:
        fifo_rows.append(
            [
                item['write_index'],
                item['key'],
                ', '.join(item['queue_after']),
                item['evicted'] or '-',
            ]
        )
    add(
        markdown_table(
            ['写入序号', '写入键', '写入后分片内队列（最旧在前）', '本次淘汰键'],
            fifo_rows,
        )
    )
    add('')
    add(
        '手算: 前 %d 次写入不淘汰；第 %d 至第 %d 次每次淘汰最旧 1 键，'
        '共淘汰 %d 键（%s ... %s），保留最后 %d 键（%s）。'
        % (
            CAPACITY,
            CAPACITY + 1,
            FILL_COUNT,
            FILL_EXTRA,
            FILL_KEYS[0],
            FILL_KEYS[FILL_EXTRA - 1],
            CAPACITY,
            ', '.join(FILL_KEYS[-CAPACITY:]),
        )
    )
    add('')

    add('## 6. 陈旧窗口与普通访问语义验证')
    add('')
    for check in payload['semantic_checks']:
        add('- %s: %s' % (check['name'], 'OK' if check['ok'] else 'FAILED'))
    add('')
    receipt_rows = [
        [receipt['label'], receipt['pid'], receipt.get('hits', '-'),
         receipt.get('misses', '-'), receipt.get('writes', '-'),
         receipt.get('error') or '-']
        for receipt in payload['receipts']
    ]
    add(markdown_table(['进程', 'pid', '回执 hits', '回执 misses',
                        '回执 writes', '错误'], receipt_rows))
    add('')

    add('## 7. 结论')
    add('')
    if payload['all_match']:
        add(
            'RECONCILED：两个进程的交替命中、目标分片写爆产生的 %d 次淘汰、'
            '归零前后两个窗口的全部分片计数均与独立手算台账一致；'
            '停止后的快照为可重复读取的陈旧冻结窗口，快照读取不改变任何'
            '缓存计数与访问语义。' % FILL_EXTRA
        )
    else:
        add('NOT RECONCILED：请查看标为 MISMATCH 的行。')
    add('')
    return nl.join(lines)


def receipt_expectations():
    return {
        'P1-first': {'hits': P1_ROUNDS_FIRST * len(HOT_KEYS), 'misses': 1},
        'P2-first': {'hits': P2_ROUNDS_FIRST * len(HOT_KEYS), 'misses': 1},
        'fill-writer': {'writes': FILL_COUNT},
        'P1-after-reset': {
            'hits': P1_ROUNDS_AFTER_RESET * len(HOT_KEYS),
            'misses': 0,
        },
        'P2-after-reset': {
            'hits': P2_ROUNDS_AFTER_RESET * len(HOT_KEYS),
            'misses': 1,
        },
    }


def print_console_summary(payload):
    print()
    print('=' * 78)
    print(' SHARD SNAPSHOT SIMULATION - HAND-CHECKABLE COUNT TABLE')
    print('=' * 78)
    print(' cache_dir: %s' % payload['cache_dir'])
    for segment in payload['segments']:
        print()
        print('--- Segment %d: %s [%s] ---' % (
            segment['index'], segment['name'], segment['boundary']))
        header = 'shard | ' + ' | '.join(
            '%s(E/A/OK)' % metric for metric in COUNTER_KEYS
        )
        print(header)
        for shard in range(SHARDS):
            cells = []
            for metric in COUNTER_KEYS:
                entry = next(
                    item for item in segment['rows']
                    if item['shard'] == shard and item['metric'] == metric
                )
                cells.append(
                    '%d/%d/%s' % (
                        entry['expected'],
                        entry['actual'],
                        'OK' if entry['match'] else 'BAD',
                    )
                )
            print('  %d   | %s' % (shard, ' | '.join(cells)))
    print()
    for check in payload['semantic_checks']:
        print('  [%s] %s' % ('OK' if check['ok'] else 'FAIL', check['name']))
    print()
    print(' report: %s' % REPORT_MD)
    print(' csv   : %s' % REPORT_CSV)
    print(' json  : %s' % REPORT_JSON)
    print('=' * 78)
    print(' RESULT: %s' % ('RECONCILED' if payload['all_match'] else 'MISMATCH'))
    print('=' * 78)


def main():
    keep_cache = '--keep-cache' in sys.argv[1:]
    generated_at = time.strftime('%Y-%m-%d %H:%M:%S %z')
    cache_dir = tempfile.mkdtemp(prefix='shard-snapshot-demo-')
    context = mp.get_context('spawn')
    receipts = []
    semantic_checks = []
    controller = None

    try:
        # Static routing sanity for every fixed key used by the scenario.
        for key in HOT_KEYS + [MISS_KEY_A, MISS_KEY_B, MISS_KEY_C] + FILL_KEYS:
            assert isinstance(shard_of(key), int)
        assert all(shard_of(key) != TARGET_SHARD for key in HOT_KEYS)
        assert all(shard_of(key) == TARGET_SHARD for key in FILL_KEYS)

        controller = dc.FanoutCache(
            cache_dir, shards=SHARDS, timeout=15, cull_limit=1
        )

        # Pre-warm hot objects before the sampling baseline.
        for key in HOT_KEYS:
            controller.set(key, HOT_VALUE)

        # Calibrate the target shard limit from its fixed empty-DB page
        # overhead so exactly CAPACITY file-sized values fit.
        overhead = controller._shards[TARGET_SHARD].volume()
        limit_per_shard = overhead + CAPACITY * VALUE_SIZE + 1
        for shard in controller._shards:
            shard.reset('size_limit', limit_per_shard)
        print(
            'calibrated target shard %d: empty volume=%d, value=%d, '
            'capacity=%d -> per-shard size_limit=%d'
            % (
                TARGET_SHARD,
                overhead,
                VALUE_SIZE,
                CAPACITY,
                limit_per_shard,
            )
        )

        # ---- Sampling start: open window segment 0 ----
        start_snapshot = controller.start_shard_snapshot()
        assert start_snapshot.status == 'active'
        print('sampling started; baseline snapshot rows=%d' % len(start_snapshot.rows))

        # ---- Two processes alternately hit (window 1) ----
        jobs_first = [
            (
                hit_worker,
                (
                    cache_dir, SHARDS, P1_ROUNDS_FIRST, HOT_KEYS,
                    MISS_KEY_A, 'P1-first',
                ),
            ),
            (
                hit_worker,
                (
                    cache_dir, SHARDS, P2_ROUNDS_FIRST, HOT_KEYS,
                    MISS_KEY_B, 'P2-first',
                ),
            ),
        ]
        first_receipts, alive = run_processes(context, jobs_first)
        receipts.extend(first_receipts)
        assert not alive, 'hit workers still alive: %r' % alive

        hits_before_read = [shard.reset('hits') for shard in controller._shards]
        controller.read_shard_snapshot()
        hits_after_read = [shard.reset('hits') for shard in controller._shards]
        semantic_checks.append(
            {
                'name': '活跃窗口内读取快照不改变 hits 计数（纯 SELECT）',
                'ok': hits_before_read == hits_after_read,
            }
        )

        # ---- One writer floods the target shard ----
        fill_jobs = [
            (
                fill_worker,
                (
                    cache_dir, SHARDS, limit_per_shard, 1, FILL_KEYS,
                ),
            )
        ]
        fill_receipts, alive = run_processes(context, fill_jobs)
        receipts.extend(fill_receipts)
        assert not alive, 'fill worker still alive: %r' % alive

        fifo = fifo_ledger(FILL_KEYS, CAPACITY)
        surviving = list(controller._shards[TARGET_SHARD])
        fifo_ok = set(surviving) == set(FILL_KEYS[-CAPACITY:])
        semantic_checks.append(
            {
                'name': '写爆分片 %d 后 FIFO 仅保留最后 %d 键，淘汰 %d 键'
                % (TARGET_SHARD, CAPACITY, FILL_EXTRA),
                'ok': fifo_ok,
            }
        )
        if not fifo_ok:
            print('FIFO survivors mismatch: %r' % (surviving,))

        # ---- Zeroing boundary: close segment 0 and reset counters ----
        reset_snapshot = controller.reset_shard_snapshot()
        assert reset_snapshot.reset_count == 1
        assert len(reset_snapshot.segments) == 2
        print('reset to zero; segment 0 closed, segment 1 baseline is zero')
        reset_zero_ok = all(
            controller._shards[shard].reset(metric) == 0
            for shard in range(SHARDS)
            for metric in COUNTER_KEYS
        )
        semantic_checks.append(
            {
                'name': 'reset(归零) 后各分片 SQLite 原始计数全部为 0',
                'ok': reset_zero_ok,
            }
        )

        # ---- Two fresh processes hit in the post-zero window ----
        jobs_after = [
            (
                hit_worker,
                (
                    cache_dir, SHARDS, P1_ROUNDS_AFTER_RESET, HOT_KEYS,
                    None, 'P1-after-reset',
                ),
            ),
            (
                hit_worker,
                (
                    cache_dir, SHARDS, P2_ROUNDS_AFTER_RESET, HOT_KEYS,
                    MISS_KEY_C, 'P2-after-reset',
                ),
            ),
        ]
        after_receipts, alive = run_processes(context, jobs_after)
        receipts.extend(after_receipts)
        assert not alive, 'post-reset workers still alive: %r' % alive

        # ---- Stop: freeze segment 1 (closed/stale window) ----
        final_snapshot = controller.stop_shard_snapshot()
        assert final_snapshot.status == 'stopped'

        stale_one = controller.read_shard_snapshot()
        stale_two = controller.read_snapshot()
        stale_ok = (
            stale_one.stale is True
            and stale_two.stale is True
            and stale_one.to_dict() == stale_two.to_dict()
            and stale_one.to_dict()['segments']
            == final_snapshot.to_dict()['segments']
        )
        semantic_checks.append(
            {
                'name': 'stop 后重复快照读取返回同一冻结陈旧窗口（stale=True）',
                'ok': stale_ok,
            }
        )

        ev_before = controller._shards[TARGET_SHARD].reset('evictions')
        for _ in range(5):
            controller.read_shard_snapshot()
        ev_after = controller._shards[TARGET_SHARD].reset('evictions')
        semantic_checks.append(
            {
                'name': '陈旧快照读取不改变原始 evictions 计数',
                'ok': ev_before == ev_after,
            }
        )

        normal_value = controller.get(HOT_KEYS[0])
        semantic_checks.append(
            {
                'name': '停止采样后普通 get 仍返回正确值（访问语义保留）',
                'ok': normal_value == HOT_VALUE,
            }
        )
        statistics_off = all(
            shard.reset('statistics') == 0 for shard in controller._shards
        )
        semantic_checks.append(
            {'name': 'stop 后所有分片 statistics 开关归 0', 'ok': statistics_off}
        )

        # Raw cumulative counters for the zero-boundary reconciliation.
        raw_cumulative = {
            metric: {
                shard: int(controller._shards[shard].reset(metric))
                for shard in range(SHARDS)
            }
            for metric in COUNTER_KEYS
        }
        controller.close()
        controller = None

        # ---- Independent hand ledger vs measured snapshot deltas ----
        expected_zero = expected_segment_zero()
        expected_one = expected_segment_one()
        actual_zero = actual_segment(final_snapshot, 0)
        actual_one = actual_segment(final_snapshot, 1)
        rows_zero, match_zero = compare_ledgers(expected_zero, actual_zero)
        rows_one, match_one = compare_ledgers(expected_one, actual_one)

        # reset() zeroed the persistent counters, so the live Settings
        # values at stop must equal segment 1 (the zero-baseline segment).
        cumulative_rows = []
        cumulative_match = True
        for metric in COUNTER_KEYS:
            for shard in range(SHARDS):
                expected_post_zero = actual_one[metric][shard]
                actual_raw = raw_cumulative[metric][shard]
                match = expected_post_zero == actual_raw
                cumulative_match = cumulative_match and match
                cumulative_rows.append(
                    {
                        'shard': shard,
                        'metric': metric,
                        'expected': expected_post_zero,
                        'actual': actual_raw,
                        'match': match,
                    }
                )

        # Session grand total across the reset boundary (segment 0 + 1).
        session_total_rows = []
        session_total_match = True
        for metric in COUNTER_KEYS:
            for shard in range(SHARDS):
                expected_total = (
                    expected_zero[metric][shard] + expected_one[metric][shard]
                )
                actual_total = (
                    actual_zero[metric][shard] + actual_one[metric][shard]
                )
                match = expected_total == actual_total
                session_total_match = session_total_match and match
                session_total_rows.append(
                    {
                        'shard': shard,
                        'metric': metric,
                        'expected': expected_total,
                        'actual': actual_total,
                        'match': match,
                    }
                )

        # Cross-check every process receipt against its scripted schedule.
        receipt_map = {receipt['label']: receipt for receipt in receipts}
        receipts_ok = True
        for label, expectation in receipt_expectations().items():
            receipt = receipt_map.get(label)
            if receipt is None or receipt.get('error') is not None:
                receipts_ok = False
                continue
            for key, value in expectation.items():
                if receipt.get(key) != value:
                    receipts_ok = False
        semantic_checks.append(
            {'name': '四个工作进程回执与脚本计划完全一致', 'ok': receipts_ok}
        )

        key_routing = [(key, 'hot object pre-warmed') for key in HOT_KEYS]
        key_routing += [(key, 'missing-key probe') for key in
                       [MISS_KEY_A, MISS_KEY_B, MISS_KEY_C]]
        key_routing += [(key, 'overflow fill -> target shard') for key in FILL_KEYS]

        def totals_from_rows(rows):
            return {
                metric: sum(
                    row['actual'] for row in rows if row['metric'] == metric
                )
                for metric in COUNTER_KEYS
            }

        payload = {
            'generated_at': generated_at,
            'cache_dir': cache_dir,
            'segments': [
                {
                    'index': 0,
                    'name': '窗口① 采样开始',
                    'boundary': 'start -> reset (归零)',
                    'rows': rows_zero,
                    'all_match': match_zero,
                    'totals': totals_from_rows(rows_zero),
                },
                {
                    'index': 1,
                    'name': '窗口② 归零后',
                    'boundary': 'reset (归零) -> stop (停止/陈旧)',
                    'rows': rows_one,
                    'all_match': match_one,
                    'totals': totals_from_rows(rows_one),
                },
            ],
            'cumulative_rows': cumulative_rows,
            'session_total_rows': session_total_rows,
            'fifo': fifo,
            'semantic_checks': semantic_checks,
            'receipts': receipts,
            'key_routing': key_routing,
            'all_match': (
                match_zero
                and match_one
                and cumulative_match
                and session_total_match
                and fifo_ok
                and receipts_ok
                and all(check['ok'] for check in semantic_checks)
            ),
        }
        payload['markdown'] = build_markdown(payload)
        write_outputs(payload)
        print_console_summary(payload)

        if not keep_cache:
            shutil.rmtree(cache_dir, ignore_errors=True)
        else:
            print('kept cache directory: %s' % cache_dir)

        return 0 if payload['all_match'] else 1

    finally:
        if controller is not None:
            controller.close()


if __name__ == '__main__':
    try:
        exit_code = main()
    except BaseException:
        import traceback
        traceback.print_exc()
        exit_code = 1
    sys.exit(exit_code)
