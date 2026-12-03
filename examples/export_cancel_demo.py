#!/usr/bin/env python
"""
Composite chain-cancellation walkthrough for the export-page cancel story.

The export page starts a chain of two shard subtasks and a downstream
packaging task. After the user clicks cancel, a single composite revocation
entry point (Huey.revoke_chain / ChainCancellation) covers the whole chain:

* the shard that already wrote its file keeps the file and exits at an
  explicit cooperation checkpoint (check_cancelled);
* the shard that is still waiting in the queue observes the cancellation at
  Huey's execution entry point and is skipped without running;
* the downstream packaging callback is suppressed at the chord convergence
  point and never starts.

The scenario drives the same Huey.execute path the consumer uses, but steps
tasks deterministically so the two stop locations can be reported. Run with:

    python examples/export_cancel_demo.py
"""

import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from huey import MemoryHuey  # noqa: E402
from huey.api import group  # noqa: E402


JOB_ID = 'export-job-demo'


def main():
    huey = MemoryHuey(utc=False)
    workdir = tempfile.mkdtemp(prefix='huey-export-cancel-')
    artifacts = {}

    @huey.task()
    def export_shard(shard):
        path = os.path.join(workdir, 'export-%s.txt' % shard)
        with open(path, 'w', encoding='utf-8') as handle:
            handle.write('export payload for shard %s\n' % shard)
        artifacts[shard] = path

        if shard == 'a':
            # The export-page cancel request reaches the composite entry point
            # right after this shard's file has been written.
            huey.revoke_chain(cid=JOB_ID,
                              reason='user clicked cancel on export page')
            # Explicit cooperation point: stop here instead of continuing.
            huey.check_cancelled(checkpoint='after_write', output=path)
        return path

    @huey.task()
    def package_export(results):
        path = os.path.join(workdir, 'package.zip')
        with open(path, 'w', encoding='utf-8') as handle:
            handle.write('packaged export: %r\n' % (results,))
        artifacts['package'] = path
        return path

    scope = huey.chain_cancellation(JOB_ID, name='export-page')
    chain = group([export_shard.s('a'), export_shard.s('b')]).then(
        package_export)
    scope.bind(chain)
    huey.enqueue(chain)

    print('=' * 68)
    print('导出取消 · 组合撤销链路演练')
    print('作业 id: %s' % JOB_ID)
    print('产物目录: %s' % workdir)
    print('已入队子任务数: %d（分片 a / 分片 b），其后为打包任务'
          % huey.pending_count())
    print('=' * 68)

    print('\n[步骤 1] 执行分片 A（已写出文件的子任务）')
    task_a = huey.dequeue()
    print('  取出任务: %s args=%s cancel_id=%s'
          % (task_a.name, task_a.args, task_a.cancel_id))
    huey.execute(task_a)
    path_a = artifacts.get('a')
    print('  分片 A 已写出文件: %s (存在=%s)'
          % (path_a, os.path.exists(path_a or '')))
    print('  A 在协作点 after_write 检测到组合撤销，抛出 CancelExecution '
          '退出；已写出的文件保留。')

    print('\n[步骤 2] 撤销状态报告（A 停止后）')
    print(scope.describe())

    print('\n[步骤 3] 执行仍在等待的分片 B')
    task_b = huey.dequeue()
    print('  取出任务: %s args=%s cancel_id=%s'
          % (task_b.name, task_b.args, task_b.cancel_id))
    huey.execute(task_b)
    print('  B 在执行入口看到链撤销状态，函数体未运行、未写出文件。')

    print('\n[步骤 4] 链路汇聚')
    print('  chord 汇聚点检测到 scope=%s 已撤销，下游打包回调被抑制，'
          '未入队、未启动。' % JOB_ID)

    print('\n' + '=' * 68)
    print('最终撤销状态报告')
    print('=' * 68)
    print(scope.describe())

    path_b = os.path.join(workdir, 'export-b.txt')
    path_package = os.path.join(workdir, 'package.zip')

    print('\n' + '=' * 68)
    print('两个子任务分别停在何处')
    print('=' * 68)
    print('● 子任务 A（分片 a）：')
    print('  停在「写完文件之后的协作检查点 after_write」。')
    print('  它已经把结果写入 %s；检测到组合撤销后主动以 '
          'CancelExecution 退出，文件保留、不再继续下游。' % path_a)
    print('  文件存在: %s' % os.path.exists(path_a or ''))
    print('● 子任务 B（分片 b）：')
    print('  撤销发生时它仍在队列中等待；被取出执行时在 Huey 执行入口')
    print('  判定 chain-cancelled，直接标记 skipped，从未进入任务函数，')
    print('  因此没有写出 %s（存在=%s）。' % (path_b, os.path.exists(path_b)))
    print('● 下游打包任务 package_export：')
    print('  在 chord 汇聚点发现整条链已撤销，回调被抑制，状态 '
          'cancelled；%s 未生成（存在=%s）。'
          % (path_package, os.path.exists(path_package)))
    print('队列剩余任务数: %d' % huey.pending_count())

    member_a = next(m for m in scope.members()
                    if m.get('name') == 'export_shard'
                    and m.get('state') == 'stopped')
    member_b = next(m for m in scope.members()
                    if m.get('name') == 'export_shard'
                    and m.get('state') == 'skipped')
    member_pkg = next(m for m in scope.members()
                      if m.get('name') == 'package_export')
    assert member_a['stage'] == 'after_write'
    assert os.path.exists(path_a)
    assert member_b['reason'] == 'chain-cancelled-before-execution'
    assert not os.path.exists(path_b)
    assert member_pkg['state'] == 'cancelled'
    assert not os.path.exists(path_package)
    assert huey.pending_count() == 0

    print('\n场景校验通过：A 停在 after_write（文件已落盘），'
          'B 停在执行入口（未运行），打包未启动。')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
