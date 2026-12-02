"""
演示：转录校对后台的刷新信号合并。

每改一个音轨，producer 就发出一次刷新任务。任务声明了 merge_key（按音轨
合并）和 merge 函数（保留最早安排时间、合并仍需处理的片段集合）：

- worker 获取（dequeue）之前入队的两次更新会并成一个任务；
- worker 已经在算的那一份不受影响，它完成之后，后到的变更会作为新任务
  再算一次。

运行: python examples/merge_refresh.py
"""
import datetime
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from huey import MemoryHuey

huey = MemoryHuey('merge-demo', utc=False)


def merge_refresh(pending, new):
    """合并函数：保留最早安排时间，合并仍需处理的片段集合。"""
    p = pending.kwargs
    n = new.kwargs
    p['segments'] = sorted(set(p['segments']) | set(n['segments']))
    p['queued_at'] = min(p['queued_at'], n['queued_at'])
    if new.eta is not None and (pending.eta is None or new.eta < pending.eta):
        pending.eta = new.eta
    return pending


@huey.task(merge_key=lambda track_id, **kwargs: track_id, merge=merge_refresh)
def refresh_track(track_id, segments=None, queued_at=None):
    print('  [worker] 实际执行 refresh_track(track_id=%r, segments=%r, '
          'queued_at=%s)' % (track_id, segments, queued_at))


def produce(track_id, segments, queued_at):
    print('  [producer] 入队 refresh_track(track_id=%r, segments=%r, '
          'queued_at=%s)' % (track_id, segments, queued_at))
    return refresh_track(track_id, segments=segments, queued_at=queued_at)


def show_pending(label):
    pending = huey.pending()
    print('  %s: 队列中 %d 个任务' % (label, len(pending)))
    for task in pending:
        print('    合并后参数: track_id=%r, kwargs=%r'
              % (task.args[0], task.kwargs))


def main():
    t0 = datetime.datetime(2026, 12, 3, 9, 0, 0)
    t1 = t0 + datetime.timedelta(seconds=5)
    t2 = t0 + datetime.timedelta(seconds=30)

    print('1) worker 获取前，producer 连续发出两次更新（合并前两次的参数）:')
    produce('track-1', [1, 2], t0)
    produce('track-1', [3], t1)
    show_pending('合并后')

    print('2) worker 获取任务，开始计算这一份:')
    in_flight = huey.dequeue()
    print('  [worker] 已取走: track_id=%r, kwargs=%r'
          % (in_flight.args[0], in_flight.kwargs))

    print('3) 计算期间又有新变更入队（worker 获取后）:')
    produce('track-1', [4], t2)
    show_pending('此时队列')

    print('4) worker 完成第一份，再取后到的变更重新计算:')
    huey.execute(in_flight)
    next_task = huey.dequeue()
    print('  [worker] 下一次实际执行的参数: track_id=%r, kwargs=%r'
          % (next_task.args[0], next_task.kwargs))
    huey.execute(next_task)

    assert huey.pending_count() == 0


if __name__ == '__main__':
    main()
