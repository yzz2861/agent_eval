# -*- coding: utf-8 -*-
"""装订中心培训场景：并行检修模式组合的静态诊断夹具。

场景结构（``HierarchicalMachine`` + 并行状态 ``装订中心``，三个并行区域）：

* ``工艺流程``：接单 -> 配页 -> 装订作业 -> 裁切 -> 检验合格 -> 流程完工；
* ``检修模式``：``检修运行`` 与三个检修模式 ``检修机械`` / ``检修电气`` /
  ``检修刀具``。机械、刀具模式各有一个“看起来可以退出”的出口，其中刀具出口的
  guard 要求返工区域已经 ``返工结束``；电气模式根本没有状态改变出口；
* ``返工流程``：质量正常 -> 返工处理 -> ``返工结束``。``完成返工`` 的 guard
  要求检修区域已经回到 ``检修运行``。

培训现场的坏组合是
``(工艺流程/装订作业, 检修模式/检修刀具, 返工流程/返工处理)``：
``退出刀具检修`` 等 ``返工结束``，``完成返工`` 等 ``检修运行``，两个不透明
guard 互相等待，形成跨区域死锁。配置里另留了一条无 guard 的培训应急通道
（``培训应急退出检修`` + ``培训完成返工``），诊断应把它找出来并可经原入口执行。

本模块只负责构造模型与驱动场景；中文报告与证据展示见
``examples/binding_center_diagnostic.py``，自动化校验见
``tests/test_diagnostics.py``。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, FrozenSet, List, Sequence

from transitions.extensions.nesting import HierarchicalMachine

SEP = "_"
CENTER = "装订中心"
REGION_PROCESS = "工艺流程"
REGION_MAINTENANCE = "检修模式"
REGION_REWORK = "返工流程"

STATE_ORDER_JOB = "装订作业"
STATE_MAINT_RUNNING = "检修运行"
STATE_MAINT_MECHANICAL = "检修机械"
STATE_MAINT_ELECTRICAL = "检修电气"
STATE_MAINT_TOOL = "检修刀具"
STATE_REWORK_NORMAL = "质量正常"
STATE_REWORK_DOING = "返工处理"
STATE_REWORK_DONE = "返工结束"

TRIGGER_ACCEPT_ORDER = "受理订单"
TRIGGER_FINISH_PAGINATION = "完成配页"
TRIGGER_ENTER_MECHANICAL = "进入机械检修"
TRIGGER_ENTER_ELECTRICAL = "进入电气检修"
TRIGGER_ENTER_TOOL = "进入刀具检修"
TRIGGER_EXIT_MECHANICAL = "退出机械检修"
TRIGGER_EXIT_ELECTRICAL = None  # 故意不配置：电气检修没有出口
TRIGGER_EXIT_TOOL = "退出刀具检修"
TRIGGER_ELECTRICAL_SELF_CHECK = "电气自检"
TRIGGER_TOOL_SELF_CHECK = "刀具自检"
TRIGGER_TRAINING_EXIT_TOOL = "培训应急退出检修"
TRIGGER_DEFECT_FOUND = "发现缺陷"
TRIGGER_COMPLETE_REWORK = "完成返工"
TRIGGER_TRAINING_COMPLETE_REWORK = "培训完成返工"

#: 诊断目标：返工结束且检修通道恢复运行（坏组合被完整解除）。
GOAL_TARGETS = (STATE_MAINT_RUNNING, STATE_REWORK_DONE)

#: 图上（忽略 guard）的“看似正确”路径，两条边都带不透明 guard。
TOPOLOGY_PATH_TRIGGERS = (TRIGGER_EXIT_TOOL, TRIGGER_COMPLETE_REWORK)

#: 静态可检查路径：两条边均无 guard，可直接经原入口执行。
CHECKABLE_PATH_TRIGGERS = (
    TRIGGER_TRAINING_EXIT_TOOL,
    TRIGGER_TRAINING_COMPLETE_REWORK,
)


def fq(region, leaf):
    """Return the fully qualified state name with the default separator."""
    return SEP.join((CENTER, region, leaf))


BAD_CONFIGURATION = frozenset({
    fq(REGION_PROCESS, STATE_ORDER_JOB),
    fq(REGION_MAINTENANCE, STATE_MAINT_TOOL),
    fq(REGION_REWORK, STATE_REWORK_DOING),
})

GOOD_CONFIGURATION = frozenset({
    fq(REGION_PROCESS, STATE_ORDER_JOB),
    fq(REGION_MAINTENANCE, STATE_MAINT_RUNNING),
    fq(REGION_REWORK, STATE_REWORK_DONE),
})

INITIAL_CONFIGURATION = frozenset({
    fq(REGION_PROCESS, "接单"),
    fq(REGION_MAINTENANCE, STATE_MAINT_RUNNING),
    fq(REGION_REWORK, STATE_REWORK_NORMAL),
})


class CallbackLog(object):
    """Thread-safe-ish per-label invocation counter used as analysis evidence."""

    def __init__(self):
        self.counts: Dict[str, int] = {}

    def increment(self, label):
        self.counts[label] = self.counts.get(label, 0) + 1

    @property
    def total(self):
        return sum(self.counts.values())

    def reset(self):
        self.counts.clear()

    def snapshot(self):
        return dict(self.counts)

    def summary(self):
        return {label: count for label, count in sorted(self.counts.items()) if count}


class Spy(object):
    """A callable business callback/guard that records every invocation.

    The diagnostic only reads ``name``/``static_value``-like metadata and must
    never call ``__call__``; the demo and tests use the counters to prove it.
    """

    def __init__(self, label, log, result=True, result_fn=None):
        self.name = label
        self.label = label
        self.log = log
        self._result = result
        self._result_fn = result_fn

    def __call__(self, *args, **kwargs):
        self.log.increment(self.label)
        if self._result_fn is not None:
            return bool(self._result_fn())
        return self._result

    def __repr__(self):
        return "Spy(%r)" % self.label


class BindingCenterModel(object):
    """The domain model. ``state`` is managed by the hierarchical machine and
    holds the list of active parallel leaf states."""

    def __init__(self):
        self.state = None
        self.order_id = "ZD-20261203-052"


@dataclass
class BindingCenterScenario:
    """Everything needed to run the binding-center diagnostic demo."""

    machine: HierarchicalMachine
    model: BindingCenterModel
    log: CallbackLog
    guards: Dict[str, Spy] = field(default_factory=dict)
    spies: Dict[str, Spy] = field(default_factory=dict)

    def configuration(self) -> FrozenSet[str]:
        current = self.model.state
        if isinstance(current, (list, tuple)):
            return frozenset(current)
        return frozenset({current})


def build_binding_center() -> BindingCenterScenario:
    """Build the binding-center parallel machine with all instrumented callbacks."""
    log = CallbackLog()
    model = BindingCenterModel()

    def rework_is_done():
        return fq(REGION_REWORK, STATE_REWORK_DONE) in (model.state or [])

    def maintenance_is_running():
        return fq(REGION_MAINTENANCE, STATE_MAINT_RUNNING) in (model.state or [])

    guard_rework_closed = Spy("guard:返工已关闭(退出刀具检修)", log, result_fn=rework_is_done)
    guard_maintenance_restored = Spy(
        "guard:检修通道已恢复(完成返工)", log, result_fn=maintenance_is_running)
    guard_mechanical_ready = Spy("guard:机械复位就绪(退出机械检修)", log, result=True)

    spies = {
        "machine_prepare": Spy("cb:machine.prepare_event", log),
        "machine_before": Spy("cb:machine.before_state_change", log),
        "machine_after": Spy("cb:machine.after_state_change", log),
        "machine_finalize": Spy("cb:machine.finalize_event", log),
        "enter_tool": Spy("cb:enter:检修刀具", log),
        "exit_tool": Spy("cb:exit:检修刀具", log),
        "enter_running": Spy("cb:enter:检修运行", log),
        "enter_rework_doing": Spy("cb:enter:返工处理", log),
        "enter_rework_done": Spy("cb:enter:返工结束", log),
        "enter_electrical": Spy("cb:enter:检修电气", log),
        "exit_electrical": Spy("cb:exit:检修电气", log),
        "electrical_self_check": Spy("cb:电气自检动作", log),
        "training_exit_before": Spy("cb:培训应急退出前", log),
        "training_exit_after": Spy("cb:培训应急退出后", log),
        "training_rework_before": Spy("cb:培训完成返工件", log),
        "training_rework_after": Spy("cb:培训完成返工后", log),
    }

    process_transitions = [
        {"trigger": TRIGGER_ACCEPT_ORDER, "source": "接单", "dest": "配页"},
        {"trigger": TRIGGER_FINISH_PAGINATION, "source": "配页", "dest": "装订作业"},
        {"trigger": "完成装订", "source": "装订作业", "dest": "裁切"},
        {"trigger": "完成裁切", "source": "裁切", "dest": "检验合格"},
        {"trigger": "检验通过", "source": "检验合格", "dest": "流程完工"},
    ]

    maintenance_transitions = [
        {"trigger": TRIGGER_ENTER_MECHANICAL, "source": STATE_MAINT_RUNNING,
         "dest": STATE_MAINT_MECHANICAL},
        {"trigger": TRIGGER_ENTER_ELECTRICAL, "source": STATE_MAINT_RUNNING,
         "dest": STATE_MAINT_ELECTRICAL},
        {"trigger": TRIGGER_ENTER_TOOL, "source": STATE_MAINT_RUNNING,
         "dest": STATE_MAINT_TOOL},
        {"trigger": TRIGGER_EXIT_MECHANICAL, "source": STATE_MAINT_MECHANICAL,
         "dest": STATE_MAINT_RUNNING, "conditions": [guard_mechanical_ready]},
        {
            "trigger": TRIGGER_EXIT_TOOL,
            "source": STATE_MAINT_TOOL,
            "dest": STATE_MAINT_RUNNING,
            "conditions": [guard_rework_closed],
        },
        {"trigger": TRIGGER_ELECTRICAL_SELF_CHECK, "source": STATE_MAINT_ELECTRICAL,
         "dest": None, "after": [spies["electrical_self_check"]]},
        {"trigger": TRIGGER_TOOL_SELF_CHECK, "source": STATE_MAINT_TOOL, "dest": None},
        {
            "trigger": TRIGGER_TRAINING_EXIT_TOOL,
            "source": STATE_MAINT_TOOL,
            "dest": STATE_MAINT_RUNNING,
            "before": [spies["training_exit_before"]],
            "after": [spies["training_exit_after"]],
        },
    ]

    rework_transitions = [
        {"trigger": TRIGGER_DEFECT_FOUND, "source": STATE_REWORK_NORMAL,
         "dest": STATE_REWORK_DOING},
        {
            "trigger": TRIGGER_COMPLETE_REWORK,
            "source": STATE_REWORK_DOING,
            "dest": STATE_REWORK_DONE,
            "conditions": [guard_maintenance_restored],
        },
        {
            "trigger": TRIGGER_TRAINING_COMPLETE_REWORK,
            "source": STATE_REWORK_DOING,
            "dest": STATE_REWORK_DONE,
            "before": [spies["training_rework_before"]],
            "after": [spies["training_rework_after"]],
        },
    ]

    states = [
        {
            "name": CENTER,
            "parallel": [
                {
                    "name": REGION_PROCESS,
                    "initial": "接单",
                    "children": [
                        "接单", "配页", STATE_ORDER_JOB, "裁切",
                        "检验合格",
                        {"name": "流程完工", "final": True},
                    ],
                    "transitions": process_transitions,
                },
                {
                    "name": REGION_MAINTENANCE,
                    "initial": STATE_MAINT_RUNNING,
                    "children": [
                        STATE_MAINT_RUNNING,
                        {"name": STATE_MAINT_MECHANICAL,
                         "on_enter": [Spy("cb:enter:检修机械", log)]},
                        {"name": STATE_MAINT_ELECTRICAL,
                         "on_enter": [spies["enter_electrical"]],
                         "on_exit": [spies["exit_electrical"]]},
                        {"name": STATE_MAINT_TOOL,
                         "on_enter": [spies["enter_tool"]],
                         "on_exit": [spies["exit_tool"]]},
                    ],
                    "transitions": maintenance_transitions,
                },
                {
                    "name": REGION_REWORK,
                    "initial": STATE_REWORK_NORMAL,
                    "children": [
                        STATE_REWORK_NORMAL,
                        {"name": STATE_REWORK_DOING,
                         "on_enter": [spies["enter_rework_doing"]]},
                        {"name": STATE_REWORK_DONE,
                         "final": True,
                         "on_enter": [spies["enter_rework_done"]]},
                    ],
                    "transitions": rework_transitions,
                },
            ],
        },
    ]

    machine = HierarchicalMachine(
        model=model,
        states=states,
        initial=CENTER,
        name="装订中心诊断机: ",
        before_state_change=[spies["machine_before"]],
        after_state_change=[spies["machine_after"]],
        prepare_event=[spies["machine_prepare"]],
        finalize_event=[spies["machine_finalize"]],
    )

    guards = {
        TRIGGER_EXIT_TOOL: guard_rework_closed,
        TRIGGER_COMPLETE_REWORK: guard_maintenance_restored,
        TRIGGER_EXIT_MECHANICAL: guard_mechanical_ready,
    }
    return BindingCenterScenario(
        machine=machine, model=model, log=log, guards=guards, spies=spies)


def drive_to_bad_combo(scenario: BindingCenterScenario) -> FrozenSet[str]:
    """Drive the real machine (original trigger entry) into the training
    site's stuck combination. Returns the resulting configuration."""
    for trigger in (TRIGGER_ACCEPT_ORDER, TRIGGER_FINISH_PAGINATION,
                    TRIGGER_ENTER_TOOL, TRIGGER_DEFECT_FOUND):
        result = scenario.model.trigger(trigger)
        if result is not True:
            raise RuntimeError("setup trigger %r did not succeed (got %r)"
                               % (trigger, result))
    configuration = scenario.configuration()
    if configuration != BAD_CONFIGURATION:
        raise RuntimeError("unexpected bad combo configuration: %s"
                           % sorted(configuration))
    return configuration


def probe_blocked_intended_exits(scenario: BindingCenterScenario) -> Dict[str, object]:
    """Attempt the two configured "looks like an exit" triggers in the bad
    combo. Both opaque guards evaluate to False and the configuration stays.
    """
    exit_tool_result = scenario.model.trigger(TRIGGER_EXIT_TOOL)
    complete_rework_result = scenario.model.trigger(TRIGGER_COMPLETE_REWORK)
    return {
        "exit_tool_result": exit_tool_result,
        "complete_rework_result": complete_rework_result,
        "configuration": scenario.configuration(),
        "guard_counts": {
            label: scenario.log.counts.get(label, 0)
            for label in ("guard:返工已关闭(退出刀具检修)",
                          "guard:检修通道已恢复(完成返工)")
        },
    }


def execute_path(scenario: BindingCenterScenario, triggers: Sequence[str]) -> List[Dict[str, object]]:
    """Execute a diagnostic path through the model's original trigger entry.

    Returns one record per step with the trigger return value and the
    configuration after the step.
    """
    records = []
    for trigger in triggers:
        result = scenario.model.trigger(trigger)
        records.append({
            "trigger": trigger,
            "result": result,
            "configuration": tuple(sorted(scenario.configuration())),
        })
    return records
