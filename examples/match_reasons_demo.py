#!/usr/bin/env python3
"""月底告警场景：为已有时间点返回 croniter 字段级匹配原因。

场景背景
--------
月底告警的 cron 表达式同时写了“日期条件（每月最后一天 L）”和“星期条件
（周五）”。值班同事发现某个周五也按“月末”跑了一次，想知道这个时间点到底
是被哪个字段、按什么组合规则命中的。

本脚本用 ``croniter.croniter.explain`` / ``croniter.explain_match`` 对已有时间点
输出字段级原因，并：

1. 选一个“同时命中两条分支”的日期：2026-07-31（周五，且是 7 月最后一天、
   也是 7 月第 5 个周五）。
2. 在 ``day_or=True``（默认，并集 OR）与 ``day_or=False``（交集 AND）下分别
   解释该锚点和旁边只满足一条条件的日期。
3. 覆盖 ``L`` 最后一天、``5#5`` / ``l5`` 指定第几个（含最后一个）星期几的原因。
4. 每个判定都与正常迭代（真实 ``get_prev`` 探针）做一致性断言，证明解释与
   迭代使用同一套判断。

运行：
    .venv/bin/python examples/match_reasons_demo.py
"""

from __future__ import annotations

import json
import sys
from datetime import datetime
from pathlib import Path

from dateutil.relativedelta import relativedelta

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from croniter import CroniterBadDateError, croniter, explain_match  # noqa: E402


FIELD_CN = {
    "second": "秒",
    "minute": "分钟",
    "hour": "小时",
    "day_of_month": "日(月内)",
    "month": "月份",
    "day_of_week": "星期",
    "year": "年",
}

BRANCH_CN = {
    "day_of_month": "日期分支（月末/月内日，星期列置通配）",
    "day_of_week": "星期分支（周五/第 N 个周五，日期列置通配）",
}

WEEKDAY_CN = ["周日", "周一", "周二", "周三", "周四", "周五", "周六"]
WEEKDAY_EN_TO_CN = {
    "Sunday": "周日",
    "Monday": "周一",
    "Tuesday": "周二",
    "Wednesday": "周三",
    "Thursday": "周四",
    "Friday": "周五",
    "Saturday": "周六",
}


def nth_label_cn(spec):
    if spec["nth"] == "l":
        return "最后一个"
    return f"第 {spec['nth']} 个"


def cn_summary(explanation):
    if explanation.matches and explanation.mode == "day_or_union":
        hitting = [
            BRANCH_CN.get(b["name"], b["name"])
            for b in explanation.day_branches or []
            if b["matched"]
        ]
        return (
            f"查询点 {explanation.at:%Y-%m-%d %H:%M} 是触发点：时间字段全部满足，"
            f"且日字段 OR 并集（{explanation.mode}）由以下分支满足：{'；'.join(hitting)}。"
        )
    if explanation.matches:
        return f"查询点 {explanation.at:%Y-%m-%d %H:%M} 是触发点：所有字段按同一判断均匹配（模式 {explanation.mode}）。"
    failing = [
        FIELD_CN.get(field_match.field, field_match.field)
        for field_match in explanation.fields
        if not field_match.matched
    ]
    if explanation.mode == "day_or_union":
        branch_state = "；".join(
            f"{BRANCH_CN.get(b['name'], b['name'])} {'命中' if b['matched'] else '未命中'}"
            for b in explanation.day_branches or []
        )
        return (
            f"查询点 {explanation.at:%Y-%m-%d %H:%M} 不是触发点（模式 {explanation.mode}）；"
            f"未满足字段：{', '.join(failing)}。分支情况：{branch_state}。"
        )
    return (
        f"查询点 {explanation.at:%Y-%m-%d %H:%M} 不是触发点（模式 {explanation.mode}）；"
        f"未满足字段：{', '.join(failing)}。"
    )


def iterator_membership(expr, test_dt, day_or):
    """用正常迭代判断 test_dt 是否恰为触发点（与 croniter.match 同一探针）。"""
    cron = croniter(expr, test_dt, ret_type=datetime, day_or=day_or)
    cron.set_current(test_dt + relativedelta(microseconds=1), force=True)
    try:
        fire = cron.get_prev(datetime, update_current=False)
    except CroniterBadDateError:
        return None
    return fire == test_dt


def cn_field_reason(field_match, at):
    kind = field_match.kind
    if kind == "wildcard":
        return "通配符 *，该字段不设限制"
    if kind == "last_day":
        last = field_match.facts.get("last_day_of_month")
        if field_match.matched:
            return f"命中 L 月末规则：{at.day} 日正是 {at.year}-{at.month:02d} 的最后一天（当月共 {last} 天）"
        return f"未命中 L 月末规则：当月最后一天是 {last} 日，查询点却是 {at.day} 日"
    if kind == "nth_weekday":
        specs = field_match.facts.get("specs", [])
        hit = next((spec for spec in specs if spec["hit"]), None)

        def wcn(spec):
            return WEEKDAY_CN[spec["weekday"]]

        if hit is not None:
            if hit["nth"] == "l":
                return (
                    f"命中“本月最后一个{wcn(hit)}”规则：候选日为 {hit['candidate_day']} 日，"
                    f"查询点正是 {at.day} 日（该月 {wcn(hit)} 出现日序列 {hit['occurrences']}）"
                )
            return (
                f"命中“本月第 {hit['nth']} 个{wcn(hit)}”：第 {hit['nth']} 个{wcn(hit)}"
                f"就是 {hit['candidate_day']} 日，与查询点 {at.day} 日一致（出现日序列 {hit['occurrences']}）"
            )
        spec = specs[0]
        wd = wcn(spec)
        label_cn = nth_label_cn(spec)
        if spec["candidate_day"] is None:
            return f"表达式要求{label_cn}{wd}，但本月只有 {len(spec['occurrences'])} 个{wd}：{spec['occurrences']}"
        actual_position = None
        if at.day in spec["occurrences"]:
            actual_position = spec["occurrences"].index(at.day) + 1
        tail = ""
        if actual_position is not None:
            tail = f"；查询点 {at.day} 日实际是本月第 {actual_position} 个{wd}"
        return (
            f"表达式要求{label_cn}{wd}（应为 {spec['candidate_day']} 日，出现日序列 {spec['occurrences']}），"
            f"查询点为 {at.day} 日{tail}"
        )
    if kind == "nearest_weekday":
        rule = field_match.facts["rules"][0]
        candidate_cn = WEEKDAY_EN_TO_CN.get(rule["candidate_weekday"], rule["candidate_weekday"])
        return (
            f"命中/检查 W 就近工作日规则：目标日 {rule['target_day']} 就近的工作日是 "
            f"{rule['candidate_day']}（{candidate_cn}），查询点日为 {at.day}"
        )
    allowed = field_match.expected
    verdict = "在" if field_match.matched else "不在"
    return f"字段值 {field_match.actual} {verdict}允许集合 {allowed} 中"


def print_report(title, explanation):
    ex = explanation
    print(f"\n{title}")
    print("-" * 78)
    weekday_cn = ["周一", "周二", "周三", "周四", "周五", "周六", "周日"][ex.at.weekday()]
    print(
        f"表达式: {ex.expression!r}（解析后列: {ex.parsed_expression!r}）"
        f"  查询点: {ex.at:%Y-%m-%d %H:%M} {weekday_cn}"
    )
    print(
        f"day_or={ex.day_or}  组合模式={ex.mode}  总判定: {'✅ 命中' if ex.matches else '❌ 不命中'}"
    )
    for field_match in ex.fields:
        mark = "✅" if field_match.matched else "❌"
        cn_name = FIELD_CN.get(field_match.field, field_match.field)
        reason = cn_field_reason(field_match, ex.at)
        print(
            f"  {mark} {cn_name:<8} 列={field_match.expression!r:<10} [{field_match.kind}] {reason}"
        )
    for branch in ex.day_branches or []:
        mark = "✅" if branch["matched"] else "❌"
        state = "命中" if branch["day_matched"] else "未命中"
        print(f"  {mark} 分支 {BRANCH_CN.get(branch['name'], branch['name'])}: 日级判定 {state}")
    print(f"  小结: {cn_summary(ex)}")


def main() -> int:
    failures: list[str] = []
    parity_checks = 0
    parity_raises = 0

    def check(label, condition, detail=""):
        if condition:
            print(f"  [断言通过] {label}")
        else:
            print(f"  [断言失败] {label} {detail}")
            failures.append(f"{label} {detail}")

    def parity(expr, dt, day_or, expected):
        nonlocal parity_checks, parity_raises
        got = iterator_membership(expr, dt, day_or)
        parity_checks += 1
        if got is None:
            parity_raises += 1
            return
        if got != expected:
            failures.append(
                f"迭代一致性不符 {expr} {dt} day_or={day_or}: explain={expected} iterator={got}"
            )

    print("=" * 78)
    print("croniter 字段级匹配原因演示：月底告警的 L（最后一天）与第 N 个星期几")
    print("=" * 78)

    # ------------------------------------------------------------------
    # 场景一：主故事 —— L 月末分支 + 普通周五分支，选同时命中两条的锚点
    # ------------------------------------------------------------------
    alert_expr = "0 9 L * 5"
    anchor = datetime(2026, 7, 31, 9, 0)  # 周五 + 7 月最后一天 + 第 5 个周五
    friday_only = datetime(2026, 7, 24, 9, 0)  # 周五（第 4 个），但不是月末
    month_end_only = datetime(2026, 8, 31, 9, 0)  # 8 月最后一天，周一

    print("\n【场景一】表达式", alert_expr, "= 每天 09:00；日字段 L=每月最后一天，星期字段 5=周五")
    print("锚点 2026-07-31：既是周五，又是 7 月最后一天（当月周五为 3/10/17/24/31）。")

    for day_or in (True, False):
        mode_label = (
            "day_or=True（默认：日期 OR 星期，并集）"
            if day_or
            else "day_or=False（日期 AND 星期，交集）"
        )
        print(f"\n========== {mode_label} ==========")
        for dt, tag in [
            (anchor, "同时命中两条分支的日期"),
            (friday_only, "旁边只满足星期一条：2026-07-24 周五"),
            (month_end_only, "旁边只满足日期一条：2026-08-31 月末周一"),
        ]:
            explanation = explain_match(alert_expr, dt, day_or=day_or)
            print_report(f"{tag} -> {dt:%Y-%m-%d}", explanation)

    print("\n--- 场景一断言（explain 结论 vs 业务预期 vs 真实迭代） ---")
    union_expect = {anchor: True, friday_only: True, month_end_only: True}
    and_expect = {anchor: True, friday_only: False, month_end_only: False}
    for dt, wanted in union_expect.items():
        ex = explain_match(alert_expr, dt, day_or=True)
        check(f"OR 模式 {dt:%Y-%m-%d} 总判定={wanted}", ex.matches is wanted, ex.summary)
        parity(alert_expr, dt, True, wanted)
    for dt, wanted in and_expect.items():
        ex = explain_match(alert_expr, dt, day_or=False)
        check(f"AND 模式 {dt:%Y-%m-%d} 总判定={wanted}", ex.matches is wanted, ex.summary)
        parity(alert_expr, dt, False, wanted)

    anchor_union = explain_match(alert_expr, anchor, day_or=True)
    check(
        "锚点在 OR 模式下两条分支都命中",
        all(b["matched"] for b in anchor_union.day_branches),
        str(anchor_union.day_branches),
    )
    anchor_and = explain_match(alert_expr, anchor, day_or=False)
    check("锚点在 AND 模式下仍命中（两条都满足）", anchor_and.matches is True)
    fri_and = explain_match(alert_expr, friday_only, day_or=False)
    check(
        "AND 模式下仅周五的 07-24 被日期字段拦下",
        fri_and.matches is False and fri_and.field("day_of_month").matched is False,
        fri_and.summary,
    )
    dom_and = explain_match(alert_expr, month_end_only, day_or=False)
    check(
        "AND 模式下仅月末的 08-31 被星期字段拦下",
        dom_and.matches is False and dom_and.field("day_of_week").matched is False,
        dom_and.summary,
    )

    print("\n--- 正常迭代实际产出的触发序列（从 2026-07-01 起取 8 个） ---")
    for day_or in (True, False):
        cron = croniter(alert_expr, datetime(2026, 7, 1), ret_type=datetime, day_or=day_or)
        fires = [cron.get_next(datetime) for _ in range(8)]
        label = "OR/并集" if day_or else "AND/交集"
        print(f"  {label}: " + ", ".join(f"{d:%Y-%m-%d %a}" for d in fires))
    print(
        "  解读：OR 下每个周五和每个月末都会触发；2026-07-31 两条规则指向同一时刻，"
        "并集去重后只产生一次告警——这就是值班同事看到的‘周五按月末跑了一次’。"
    )
    print("  切到 AND 后只剩‘落在月末的周五’（2026-07-31、2027-04-30、2027-12-31……）。")

    # ------------------------------------------------------------------
    # 场景二：指定第几个星期几（5#3 / 5#5 / l5）与 L 组合
    # ------------------------------------------------------------------
    print("\n【场景二】第几个星期几的字段级原因（N#K 与 lN 最后一个）")
    nth_cases = [
        ("0 9 * * 5#3", datetime(2026, 7, 17, 9, 0), True, "2026-07-17 是 7 月第 3 个周五"),
        (
            "0 9 * * 5#5",
            datetime(2026, 7, 24, 9, 0),
            False,
            "2026-07-24 是第 4 个周五，不满足第 5 个",
        ),
        ("0 9 * * 5#5", anchor, True, "2026-07-31 是第 5 个周五"),
        ("0 9 * * l5", datetime(2026, 8, 28, 9, 0), True, "2026-08-28 是 8 月最后一个周五"),
        (
            "0 9 L * 5#5",
            datetime(2026, 5, 29, 9, 0),
            True,
            "2026-05-29 是第 5 个周五，但 5 月最后一天是 31 日",
        ),
        ("0 9 L * l5", anchor, True, "2026-07-31 既是 L 月末又是最后一个周五(l5)"),
    ]
    for expr, dt, wanted, tag in nth_cases:
        ex = explain_match(expr, dt, day_or=True)
        print_report(tag, ex)
        check(f"{expr} @ {dt:%Y-%m-%d} 预期={wanted}", ex.matches is wanted, ex.summary)
        parity(expr, dt, True, wanted)

    print("\n--- 场景二关键：带 # 载体时 OR 拆分与迭代完全一致 ---")
    carrier_expr = "0 9 L * 5#5"
    carrier_points = [
        (anchor, True, True, "锚点：L 与第 5 个周五同时命中"),
        (
            datetime(2026, 5, 29, 9, 0),
            True,
            True,
            "只满足星期分支：5 月第 5 个周五（月末为 31 日）",
        ),
        (month_end_only, True, False, "只满足日期表象：2026-08-31 是 L，但 8 月只有 4 个周五"),
        (month_end_only, False, False, "day_or=False 交集：L 且第 5 个周五，不命中"),
    ]
    for dt, day_or, wanted, tag in carrier_points:
        ex = explain_match(carrier_expr, dt, day_or=day_or)
        print_report(f"{tag} [day_or={day_or}]", ex)
        check(
            f"载体语义 {dt:%Y-%m-%d} day_or={day_or} 预期={wanted}",
            ex.matches is wanted,
            ex.summary,
        )
        parity(carrier_expr, dt, day_or, wanted)

    # ------------------------------------------------------------------
    # 一致性扫网：2026-05~2026-09 每天 09:00，两个表达式 × 两种 day_or
    # ------------------------------------------------------------------
    print("\n【一致性扫网】2026-05-01..2026-09-30 每日 09:00 与真实迭代比对")
    sweep_exprs = [alert_expr, carrier_expr, "0 9 * * 5#3", "0 9 L * l5"]
    days = (datetime(2026, 9, 30) - datetime(2026, 5, 1)).days + 1
    sweep_mismatches = 0
    for expr in sweep_exprs:
        for day_or in (True, False):
            for offset in range(days):
                dt = datetime(2026, 5, 1) + relativedelta(days=offset, hours=9)
                ex = explain_match(expr, dt, day_or=day_or)
                oracle = iterator_membership(expr, dt, day_or)
                parity_checks += 1
                if oracle is None:
                    parity_raises += 1
                    continue
                if ex.matches != oracle:
                    sweep_mismatches += 1
                    failures.append(f"扫网不一致 {expr} {dt} do={day_or}")
    check(
        f"扫网 {len(sweep_exprs) * 2 * days} 个检查点全部一致",
        sweep_mismatches == 0,
        f"mismatches={sweep_mismatches}",
    )

    # ------------------------------------------------------------------
    # 机器可读输出示例
    # ------------------------------------------------------------------
    print("\n【机器可读输出】croniter.explain_match(...).to_dict() 摘要")
    sample = explain_match(alert_expr, anchor, day_or=True).to_dict()
    compact = {
        "expression": sample["expression"],
        "at": sample["at"],
        "day_or": sample["day_or"],
        "mode": sample["mode"],
        "matches": sample["matches"],
        "fields": [
            {
                "field": f["field"],
                "matched": f["matched"],
                "kind": f["kind"],
                "detail": f["detail"],
            }
            for f in sample["fields"]
        ],
        "day_branches": sample["day_branches"],
    }
    print(json.dumps(compact, ensure_ascii=False, indent=2))

    print("\n" + "=" * 78)
    if failures:
        print(f"演示失败：{len(failures)} 个问题")
        for item in failures:
            print("  -", item)
        return 1
    print(
        f"全部通过：字段级原因与正常迭代使用同一判断（共 {parity_checks} 次迭代一致性检查，"
        f"其中 {parity_raises} 次迭代自身抛错已跳过）。"
    )
    print(
        "结论：2026-07-31 同时命中 L 月末与周五两条分支；day_or=True 并集下它只产生一次"
        "告警且两条原因都可追溯；day_or=False 交集下旁边仅满足一条的日期均被正确排除。"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
