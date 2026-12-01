#!/usr/bin/env python3
"""基于共同底稿的 JSON Patch 重基演示（稳定行键数组并行编辑）。

运行方式（在仓库根目录）：
    .venv/bin/python rebase_demo.py
或：
    python rebase_demo.py

剧情：
  共同底稿 base 中有一个带稳定行键 id 的 rows 数组。
  甲班组（onto / theirs）把行 R1 从下标 0 移动到下标 2；
  乙班组（patch / ours）仍按共同底稿的下标修改 R1 的参数，
  并带一个 test 前置校验。

  第一幕：甲只移动、乙改的字段甲没动 -> rebase 按稳定键把乙的路径
          重写到 R1 的新下标，合并顺利完成。
  第二幕：甲乙把同一个 title 字段改成两个不同值 -> rebase 产出
          RebaseConflict，冲突报告点名两边的具体操作、行键和字段。
"""

import json
import sys

import jsonpatch


BASE = {
    "board": "支付中台",
    "rows": [
        {
            "id": "R1",
            "title": "需求：登录",
            "owner": "张三",
            "params": {
                "priority": "P1",
                "计费/方式": "包月",
                "折扣~等级": "A",
            },
        },
        {"id": "R2", "title": "需求：支付", "owner": "李四",
         "params": {"priority": "P0"}},
        {"id": "R3", "title": "需求：报表", "owner": "王五",
         "params": {"priority": "P2"}},
        {"id": "R4", "title": "需求：通知", "owner": "赵六",
         "params": {"priority": "P1"}},
    ],
}

# 甲班组补丁：把 R1（/rows/0）移动到 /rows/2。
# RFC 6902 的 move 等价于先 remove 再 add：
#   删掉下标 0 的 R1 后数组为 [R2, R3, R4]，
#   再在下标 2 插入 -> [R2, R3, R1, R4]，R1 的新下标是 2。
TEAM_A_MOVE = [
    {"op": "move", "from": "/rows/0", "path": "/rows/2"},
]

# 乙班组补丁：完全基于共同底稿编写，路径里的 /rows/0 指 R1。
# 注意两个字面字段名分别含 '/' 和 '~'，JSON Pointer 中必须转义为
# ~1 和 ~0：计费/方式 -> 计费~1方式，折扣~等级 -> 折扣~0等级。
TEAM_B_EDIT = [
    {"op": "test", "path": "/rows/0/title", "value": "需求：登录"},
    {"op": "replace", "path": "/rows/0/title",
     "value": "需求：登录（风控增强）"},
    {"op": "replace", "path": "/rows/0/params/priority", "value": "P0"},
    {"op": "replace", "path": "/rows/0/params/计费~1方式", "value": "包年"},
    {"op": "replace", "path": "/rows/0/params/折扣~0等级", "value": "S"},
]

# 第二幕：甲在移动之外，也改了同一个 title 字段（先改后移，补丁自身
# 对共同底稿顺序合法）；乙把同一字段改成另一个值，并保留旧值 test。
TEAM_A_CONFLICT = [
    {"op": "replace", "path": "/rows/0/title",
     "value": "A 班组标题：登录（甲改）"},
    {"op": "move", "from": "/rows/0", "path": "/rows/2"},
]

TEAM_B_CONFLICT = [
    {"op": "test", "path": "/rows/0/title", "value": "需求：登录"},
    {"op": "replace", "path": "/rows/0/title",
     "value": "B 班组标题：登录（乙改）"},
]


def show(title):
    print()
    print("=" * 72)
    print(title)
    print("=" * 72)


def check(condition, message):
    if not condition:
        raise AssertionError("断言失败: " + message)
    print("  [PASS] " + message)


def row_ids(doc):
    return [row["id"] for row in doc["rows"]]


def main():
    show("共同底稿与甲班组的移动结果")
    doc_after_a = jsonpatch.apply_patch(BASE, TEAM_A_MOVE)
    print("甲补丁:", json.dumps(TEAM_A_MOVE, ensure_ascii=False))
    print("甲应用后行顺序:", row_ids(doc_after_a))
    check(row_ids(doc_after_a) == ["R2", "R3", "R1", "R4"],
          "甲的 move 后 R1 位于下标 2，顺序为 R2,R3,R1,R4")
    check(doc_after_a["rows"][2]["id"] == "R1",
          "下标 2 现在是被移动的 R1（若直接套乙的旧下标 /rows/0 会落到 R2）")

    show("第一幕：移动 + 同行属性改动 -> 按稳定行键重基后顺利合上")
    rebased_b = jsonpatch.rebase_patch(
        BASE, TEAM_B_EDIT, TEAM_A_MOVE, key="id")
    print("重基后的乙补丁:")
    print(json.dumps(rebased_b.patch, ensure_ascii=False, indent=2))

    expected_paths = [
        "/rows/2/title",
        "/rows/2/title",
        "/rows/2/params/priority",
        "/rows/2/params/计费~1方式",
        "/rows/2/params/折扣~0等级",
    ]
    actual_paths = [op["path"] for op in rebased_b.patch]
    check(actual_paths == expected_paths,
          "乙的全部数组项引用都从 /rows/0 重写到 R1 的新位置 /rows/2")
    check(rebased_b.patch[3]["path"] == "/rows/2/params/计费~1方式",
          "含 '/' 的字面路径按 RFC 6901 转义为 ~1")
    check(rebased_b.patch[4]["path"] == "/rows/2/params/折扣~0等级",
          "含 '~' 的字面路径按 RFC 6901 转义为 ~0")

    merged = jsonpatch.merge_patches(
        BASE, TEAM_B_EDIT, TEAM_A_MOVE, key="id")
    print("合并后的行:")
    for row in merged["rows"]:
        print("  ", row["id"], row["title"], row["params"])

    r1 = next(row for row in merged["rows"] if row["id"] == "R1")
    check(row_ids(merged) == ["R2", "R3", "R1", "R4"],
          "合并结果保留甲的移动顺序")
    check(r1["title"] == "需求：登录（风控增强）",
          "乙对 R1.title 的属性改动落在移动后的 R1 上")
    check(r1["params"]["priority"] == "P0",
          "乙对 R1.params.priority 的改动合上")
    check(r1["params"]["计费/方式"] == "包年",
          "含斜杠字段（转义路径）的改动正确合上")
    check(r1["params"]["折扣~等级"] == "S",
          "含波浪号字段（转义路径）的改动正确合上")
    check(merged["rows"][0]["id"] == "R2"
          and merged["rows"][0]["title"] == "需求：支付",
          "未被编辑的 R2 保持原样，没有被旧下标误改")

    print()
    print("对照：把乙未重基的原始补丁直接应用到甲的结果上:")
    try:
        jsonpatch.apply_patch(doc_after_a, TEAM_B_EDIT)
    except jsonpatch.JsonPatchTestFailed as exc:
        print("  如预期失败: " + type(exc).__name__ + ": " + str(exc))
        check("R2" in str(exc) or "需求：支付" in str(exc),
              "旧下标 /rows/0 已指向 R2，test 前置当场拦下错位编辑")

    show("第二幕：同一字段被改成两个值 -> 产出可定位双方操作的冲突")
    result = jsonpatch.rebase_result(
        BASE, TEAM_B_CONFLICT, TEAM_A_CONFLICT, key="id")
    print("冲突数量:", len(result.conflicts))
    print(json.dumps(result.conflict_dicts(), ensure_ascii=False, indent=2))

    kinds = {item.kind for item in result.conflicts}
    check("concurrent_value_change" in kinds,
          "检测到同一逻辑字段的并发异值写入（业务冲突）")
    check("test_precondition_failed" in kinds,
          "检测到 test 前置在重基后不成立（前置冲突）")

    write_conflict = next(
        item for item in result.conflicts
        if item.kind == "concurrent_value_change")
    check(write_conflict.row_key == "R1", "冲突点稳定行键为 R1")
    check(write_conflict.field_path == "/title", "冲突字段为 /title")
    check(write_conflict.rebased_path == "/rows/2/title",
          "冲突位置已随甲的移动重写到 /rows/2/title")
    check(write_conflict.ours is not None
          and write_conflict.ours.index == 1
          and write_conflict.ours.op == "replace"
          and write_conflict.ours.path == "/rows/0/title"
          and write_conflict.ours.value.startswith("B 班组"),
          "冲突报告点出乙（ours）的具体操作 #1 replace /rows/0/title=B 值")
    check(write_conflict.theirs is not None
          and write_conflict.theirs.index == 0
          and write_conflict.theirs.op == "replace"
          and write_conflict.theirs.path == "/rows/0/title"
          and write_conflict.theirs.value.startswith("A 班组"),
          "冲突报告点出甲（theirs）的具体操作 #0 replace /rows/0/title=A 值")

    test_conflict = next(
        item for item in result.conflicts
        if item.kind == "test_precondition_failed")
    check(test_conflict.ours.index == 0
          and test_conflict.ours.op == "test",
          "test 前置冲突指向乙的 #0 test 操作")
    check(test_conflict.theirs is not None
          and test_conflict.theirs.op == "replace"
          and test_conflict.theirs.index == 0,
          "test 前置冲突同时点出导致值变化的甲 #0 replace 操作")

    print()
    print("调用 jsonpatch.rebase_patch 时抛出的结构化异常:")
    try:
        jsonpatch.rebase_patch(
            BASE, TEAM_B_CONFLICT, TEAM_A_CONFLICT, key="id")
    except jsonpatch.RebaseConflict as exc:
        print(str(exc))
        check(isinstance(exc, jsonpatch.JsonPatchConflict),
              "RebaseConflict 是 JsonPatchConflict 子类，现有冲突处理可捕获")
        check(len(exc.conflicts) == len(result.conflicts),
              "异常携带全部结构化冲突明细")

    show("全部演示断言通过")
    print("结论：稳定行键驱动的重基让『移动 + 同行改属性』无缝合上；")
    print("      同字段异值与失效 test 前置都会产出点名双方操作的冲突。")
    return 0


if __name__ == "__main__":
    sys.exit(main())

