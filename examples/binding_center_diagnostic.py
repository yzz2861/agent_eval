# -*- coding: utf-8 -*-
"""装订中心检修模式组合 · transitions 静态诊断演示。

运行方式（仓库根目录或任意目录均可）::

    python examples/binding_center_diagnostic.py

脚本会：
  1. 构造装订中心并行状态机（三个并行区域，含多个“看似可退出”的检修模式）；
  2. 用模型原入口把机器走到培训现场的坏组合
     ``(工艺流程/装订作业, 检修模式/检修刀具, 返工流程/返工处理)``；
  3. 现场复测两条名义出口，证明 opaque guard 互相等待、组合无法到达返工结束；
  4. 调用 ``transitions.diagnostics.diagnose`` 做纯图分析（不调用任何业务回调）；
  5. 打印缺出口 / 仅 opaque guard 可逃离的状态与一条实际可检查路径；
  6. 用原入口 ``model.trigger(...)`` 把检查路径真实执行一遍并核对终态；
  7. 用探针计数展示图分析阶段业务回调调用次数为 0。

退出码为 0 表示所有诊断不变量与执行结果核对通过。
"""

from __future__ import annotations

import os
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

if __package__:
    from . import binding_center_scenario as scenario
else:  # pragma: no cover - 直接以脚本方式运行
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import binding_center_scenario as scenario

from transitions.diagnostics import GuardKind, diagnose  # noqa: E402


TAG_LABELS = {
    "missing_exit": "缺出口（无状态改变出口）",
    "opaque_guard_only": "仅能靠不透明 guard 逃离",
    "statically_blocked": "被静态常量 guard 阻断",
    "terminal_final": "设计终态(final)",
    "opaque_guarded_exit": "名义出口含不透明 guard（同时存在可检查通道）",
    "container_with_direct_edges": "容器状态含直接转换",
}


def _line(char="=", width=72):
    print(char * width)


def _config_lines(configuration):
    return ["      - %s" % name for name in sorted(configuration)]


def _guard_description(edge):
    if not edge.guards:
        return "无 guard"
    parts = []
    for guard in edge.guards:
        label = guard.name[len("guard:"):] if guard.name.startswith("guard:") else guard.name
        if guard.kind is GuardKind.OPAQUE:
            parts.append("%s[不透明 guard]" % label)
        elif guard.kind is GuardKind.CONSTANT:
            parts.append("%s[constant=%s passes=%s]" % (
                label, guard.static_value, guard.passes_statically))
        else:
            parts.append(label)
    return ", ".join(parts)


def render_report(report, blocked):
    """Render the Chinese diagnostic view from the structured report."""
    _line()
    print("装订中心 · 并行检修模式组合 transitions 诊断报告")
    _line()
    machine_label = report.machine_name.strip().rstrip(":：").strip()
    print("机器: %s | 状态分隔符: '%s'" % (machine_label, report.separator))
    print("当前并行配置（模型实时 state）:")
    for line in _config_lines(report.configuration):
        print(line)
    print()

    print("图规模: %d 条业务边；%d 条 to_<state> 自动便捷边默认排除" % (
        len(report.edges), len(report.auto_edges)))
    print("静态可达状态: %d 个；其中仅靠无 opaque guard 的可检查边可达: %d 个" % (
        len(report.reachable_states), len(report.checkable_reachable_states)))
    if report.config_limit_reached:
        print("警告: 配置空间搜索触及上限，可达性结果可能不完整")
    print()

    print("一、状态诊断（缺出口 / 仅能靠不透明 guard 逃离）")
    _line("-", 72)
    for name in sorted(report.findings):
        finding = report.findings[name]
        tags = finding.all_tags()
        if not tags:
            continue
        active = "【当前组合活动态】" if finding.in_configuration else ""
        tag_text = "、".join(TAG_LABELS.get(tag, tag) for tag in tags)
        print("• %s %s -> %s" % (name, active, tag_text))
        for edge in finding.state_changing_outgoing:
            print("    出口 via '%s': %s -> %s | guard: %s%s" % (
                edge.trigger, edge.source, edge.dest,
                _guard_description(edge),
                "  [内部转换]" if edge.is_internal else ""))
        internal = [edge for edge in finding.outgoing if edge.is_internal]
        if internal and not finding.state_changing_outgoing:
            for edge in internal:
                print("    仅有内部动作 via '%s'（不改变状态，不算出口）" % edge.trigger)
    print()

    print("二、现场复测：名义出口在坏组合下的运行时结果")
    _line("-", 72)
    print("  model.trigger('%s') -> %r" % (
        scenario.TRIGGER_EXIT_TOOL, blocked["exit_tool_result"]))
    print("  model.trigger('%s') -> %r" % (
        scenario.TRIGGER_COMPLETE_REWORK, blocked["complete_rework_result"]))
    print("  guard 实际调用计数: %s" % blocked["guard_counts"])
    print("  复测后配置未变: %s" % sorted(blocked["configuration"]))
    print("  => 两个不透明 guard 跨区域互相等待：")
    print("     退出刀具检修 要求 返工流程 已到 返工结束；")
    print("     完成返工     要求 检修模式 已回到 检修运行。")
    print()

    print("三、一条实际可检查的路径（静态分析选出）")
    _line("-", 72)
    print("目标配置需同时包含: %s" % " + ".join(report.goal))
    checkable = report.checkable_path
    if checkable is None:
        print("  未找到全部边均可静态检查的路径。")
    elif checkable.is_empty():
        print("  当前配置已满足目标，无需触发。")
    else:
        print("  可检查路径（每条边均无 opaque guard）:")
        for index, step in enumerate(checkable.steps, 1):
            print("  %d. %s" % (index, step.trigger))
            print("      %s -> %s" % (step.edge.source, step.edge.dest))
            print("      guard: %s" % _guard_description(step.edge))
            print("      触发后配置: %s" % " | ".join(step.configuration))
    print()

    topo = report.topology_path
    print("  对照：忽略 guard 的拓扑最短路径")
    if topo is None:
        print("    无拓扑路径。")
    else:
        print("    触发序列: %s" % " -> ".join(topo.triggers))
        print("    其中 opaque guard 边数: %d（静态分析不调用、也无法确认其结果；"
              "现场复测已证明该组合下两条 guard 均为 False）"
              % topo.opaque_guard_count)
    print()
    _line()


def run():
    failures = []
    checks = []

    def check(condition, message):
        checks.append((bool(condition), message))
        print(("  [PASS] " if condition else "  [FAIL] ") + message)
        if not condition:
            failures.append(message)

    _line()
    print("装订中心检修模式 · transitions 诊断演示")
    _line()

    sc = scenario.build_binding_center()
    print("[1] 已构建并行状态机，初始配置:")
    for line in _config_lines(sc.model.state):
        print(line)

    print("[2] 经原入口 model.trigger 驱动到培训现场坏组合 ...")
    bad = scenario.drive_to_bad_combo(sc)
    for trigger in (scenario.TRIGGER_ACCEPT_ORDER, scenario.TRIGGER_FINISH_PAGINATION,
                    scenario.TRIGGER_ENTER_TOOL, scenario.TRIGGER_DEFECT_FOUND):
        print("    trigger(%s) -> 已执行" % trigger)
    print("    坏组合配置:")
    for line in _config_lines(bad):
        print(line)
    check(bad == scenario.BAD_CONFIGURATION, "当前并行配置等于培训现场坏组合")

    print("[3] 复测两条名义退出（opaque guard 运行时求值）...")
    blocked = scenario.probe_blocked_intended_exits(sc)
    check(blocked["exit_tool_result"] is False,
          "'%s' 被 guard 拦截并返回 False" % scenario.TRIGGER_EXIT_TOOL)
    check(blocked["complete_rework_result"] is False,
          "'%s' 被 guard 拦截并返回 False" % scenario.TRIGGER_COMPLETE_REWORK)
    check(blocked["configuration"] == scenario.BAD_CONFIGURATION,
          "两次拦截后配置仍停留在坏组合")
    check(blocked["guard_counts"]["guard:返工已关闭(退出刀具检修)"] == 1,
          "循环 guard 之一在复测中被真实调用 1 次（探针有效）")
    check(blocked["guard_counts"]["guard:检修通道已恢复(完成返工)"] == 1,
          "循环 guard 之二在复测中被真实调用 1 次（探针有效）")

    print("[4] 清零探针计数，执行纯静态图诊断 diagnose(...) ...")
    sc.log.reset()
    report = diagnose(sc.machine, target=scenario.GOAL_TARGETS, model=sc.model)
    analysis_callbacks = sc.log.total
    check(analysis_callbacks == 0,
          "图分析过程从未触发任何业务回调（探针调用总数 = %d）" % analysis_callbacks)
    check(sc.configuration() == scenario.BAD_CONFIGURATION,
          "诊断前后模型配置不变（分析无副作用）")

    render_report(report, blocked)

    print("[5] 诊断结论核对")
    findings = report.findings
    electrical_fq = scenario.fq(
        scenario.REGION_MAINTENANCE, scenario.STATE_MAINT_ELECTRICAL)
    mechanical_fq = scenario.fq(
        scenario.REGION_MAINTENANCE, scenario.STATE_MAINT_MECHANICAL)
    check(findings[electrical_fq].missing_exit,
          "检出缺出口状态: %s（检修电气无状态改变出口）"
          % scenario.STATE_MAINT_ELECTRICAL)
    check(findings[mechanical_fq].opaque_only_escape,
          "检出仅靠 opaque guard 逃离的状态: %s"
          % scenario.STATE_MAINT_MECHANICAL)
    check(report.checkable_path is not None,
          "给出一条全部边可静态检查的路径")
    check(tuple(report.checkable_path.triggers) == scenario.CHECKABLE_PATH_TRIGGERS,
          "可检查路径触发序列 = %s" % " -> ".join(scenario.CHECKABLE_PATH_TRIGGERS))
    check(report.checkable_path.checkable,
          "可检查路径不含 opaque guard")
    check(tuple(report.topology_path.triggers) == scenario.TOPOLOGY_PATH_TRIGGERS,
          "拓扑对照路径为名义循环出口 %s"
          % " -> ".join(scenario.TOPOLOGY_PATH_TRIGGERS))
    check(report.topology_path.opaque_guard_count == 2,
          "拓扑对照路径的两条边都带 opaque guard")

    print("[6] 把可检查路径用原入口执行一次 ...")
    before_exec = sc.log.snapshot()
    records = scenario.execute_path(sc, report.checkable_path.triggers)
    for record in records:
        print("    model.trigger('%s') -> %r" % (record["trigger"], record["result"]))
        print("        配置: %s" % " | ".join(record["configuration"]))
    check(all(record["result"] is True for record in records),
          "路径每一步经原入口都成功返回 True")
    check(sc.configuration() == scenario.GOOD_CONFIGURATION,
          "执行后到达目标好组合（含 %s 与 %s）"
          % (scenario.STATE_MAINT_RUNNING, scenario.STATE_REWORK_DONE))
    exec_counts = sc.log.snapshot()
    exec_total = sum(exec_counts.values()) - sum(before_exec.values())
    check(exec_total > 0,
          "原入口执行确实触发业务回调（本阶段新增 %d 次）" % exec_total)

    print("[7] 回调证据汇总")
    _line("-", 72)
    print("  图分析阶段（diagnose 期间）业务回调调用: 0")
    print("  路径执行阶段新增回调调用: %d 次，明细:" % exec_total)
    for label, count in sorted(exec_counts.items()):
        delta = count - before_exec.get(label, 0)
        if delta:
            print("    %-42s %d 次" % (label, delta))
    print("  注: 分析器只读取 Transition/Condition 的引用元数据，")
    print("      从不调用 Condition.check / 任何 guard 或 before/after/enter/exit。")
    _line()

    print("核对结果: %d 项通过, %d 项失败" % (
        len(checks) - len(failures), len(failures)))
    if failures:
        print("失败项:")
        for message in failures:
            print("  - %s" % message)
        return 1
    print("结论: 诊断成功定位坏组合根因并给出可检查路径，路径已由原入口执行验证；")
    print("      图分析全程未触发业务回调。")
    return 0


def main():
    return run()


if __name__ == "__main__":
    sys.exit(main())
