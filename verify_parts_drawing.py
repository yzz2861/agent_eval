#!/usr/bin/env python3
"""核对协作制图服务收到的两组部件修改。

场景：同一份零件图（BASE_DRAWING）被两位制图员各自提交一条 JSON Patch，
两条补丁开头的 test 指令在原始零件图上都成立。

* 无关编辑组：两条补丁改的是互不相交的图框/审核字段，两种顺序都能
  apply 且结果一致，工具应判定可互换、无依赖。
* 依赖编辑组：甲的补丁用 move 重排 parts 数组，数组下标整体置换；乙的
  补丁仍按原始下标用 test/replace/add 操作“支架”。朴素拼接甲→乙会在
  乙的 test 处失败（或改错零件），工具应标记依赖与不可互换命令，并输出
  路径改写后的合并补丁，一次 apply 得到预期最终零件图。

运行：
    python verify_parts_drawing.py

合并后的补丁与分析报告会写入 verify_output/。
"""

import copy
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import jsonpatch  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
OUTPUT_DIR = os.path.join(HERE, "verify_output")

BASE_DRAWING = {
    "drawing": {
        "number": "ZT-2026-073",
        "name": "协作制图零件图",
        "revision": "A",
    },
    "parts": [
        {"id": "P-01", "name": "底座", "qty": 1},
        {"id": "P-02", "name": "支架", "qty": 2},
        {"id": "P-03", "name": "销轴", "qty": 4},
        {"id": "P-04", "name": "盖板", "qty": 1},
    ],
    "review": {"status": "draft", "checker": None},
}

# 无关编辑组：甲改图框版本/编辑人，乙改审核状态/审核人，路径互不相交。
UNRELATED_PATCH_A = [
    {"op": "test", "path": "/drawing/revision", "value": "A"},
    {"op": "replace", "path": "/drawing/revision", "value": "B"},
    {"op": "add", "path": "/drawing/editor", "value": "甲工程师"},
]
UNRELATED_PATCH_B = [
    {"op": "test", "path": "/review/status", "value": "draft"},
    {"op": "replace", "path": "/review/status", "value": "checked"},
    {"op": "add", "path": "/review/checker", "value": "乙工程师"},
]

EXPECTED_UNRELATED = copy.deepcopy(BASE_DRAWING)
EXPECTED_UNRELATED["drawing"]["revision"] = "B"
EXPECTED_UNRELATED["drawing"]["editor"] = "甲工程师"
EXPECTED_UNRELATED["review"]["status"] = "checked"
EXPECTED_UNRELATED["review"]["checker"] = "乙工程师"

# 依赖编辑组：甲把 /parts/0（底座）move 到 /parts/2；
# 执行后顺序为 [支架(P-02), 销轴(P-03), 底座(P-01), 盖板(P-04)]，
# 原始下标 /parts/1（支架 P-02）被置换到 /parts/0。
DEPENDENT_PATCH_A = [
    {"op": "test", "path": "/parts/0/id", "value": "P-01"},
    {"op": "move", "from": "/parts/0", "path": "/parts/2"},
]
DEPENDENT_PATCH_B = [
    {"op": "test", "path": "/parts/1/id", "value": "P-02"},
    {"op": "replace", "path": "/parts/1/qty", "value": 5},
    {"op": "add", "path": "/parts/1/remark", "value": "加强筋"},
]

EXPECTED_DEPENDENT = {
    "drawing": dict(BASE_DRAWING["drawing"]),
    "parts": [
        {"id": "P-02", "name": "支架", "qty": 5, "remark": "加强筋"},
        {"id": "P-03", "name": "销轴", "qty": 4},
        {"id": "P-01", "name": "底座", "qty": 1},
        {"id": "P-04", "name": "盖板", "qty": 1},
    ],
    "review": dict(BASE_DRAWING["review"]),
}


def print_parts(title, document):
    print("  " + title)
    for position, part in enumerate(document["parts"]):
        extra = " qty={0}".format(part.get("qty"))
        if "remark" in part:
            extra += " remark={0}".format(part["remark"])
        print("    [{0}] {1} {2}{3}".format(
            position, part["id"], part["name"], extra))


def write_json(filename, payload):
    path = os.path.join(OUTPUT_DIR, filename)
    with open(path, "w", encoding="utf-8") as stream:
        json.dump(payload, stream, indent=2, ensure_ascii=False)
        stream.write(os.linesep)
    return path


def check_unrelated():
    print("=" * 72)
    print("组一：无关编辑（图框字段 vs 审核字段，路径不相交）")
    print("=" * 72)
    base = copy.deepcopy(BASE_DRAWING)
    report = jsonpatch.analyze_patch_order(
        [UNRELATED_PATCH_A, UNRELATED_PATCH_B],
        document=base, labels=("甲", "乙"))

    assert report.commutative is True, "无关编辑应判定为两种顺序可互换"
    assert report.dependencies == [], "无关编辑不应产生依赖标记"
    assert report.order_sensitive_pairs == [], "无关编辑不应有不可互换命令"
    assert report.merged_applicable is True, "合并补丁必须可 apply"
    assert report.final_document == EXPECTED_UNRELATED, "最终零件图不符合预期"

    naive_a_b = jsonpatch.JsonPatch(
        UNRELATED_PATCH_A + UNRELATED_PATCH_B).apply(copy.deepcopy(base))
    naive_b_a = jsonpatch.JsonPatch(
        UNRELATED_PATCH_B + UNRELATED_PATCH_A).apply(copy.deepcopy(base))
    assert naive_a_b == EXPECTED_UNRELATED
    assert naive_b_a == EXPECTED_UNRELATED

    merged = jsonpatch.merge_patches(
        [UNRELATED_PATCH_A, UNRELATED_PATCH_B],
        document=copy.deepcopy(BASE_DRAWING), labels=("甲", "乙"))
    assert merged.apply(copy.deepcopy(BASE_DRAWING)) == EXPECTED_UNRELATED

    merged_path = write_json("parts_drawing_unrelated.merged.json",
                             report.merged.patch)
    print("  两种朴素顺序均 apply 且结果一致：是")
    print("  依赖标记：0；不可互换命令对：0")
    print("  合并补丁：{0}".format(os.path.relpath(merged_path, HERE)))
    print_parts("最终零件图 parts：", report.final_document)
    print("  核对结果：PASS")
    return report


def check_dependent():
    print("=" * 72)
    print("组二：依赖编辑（甲的数组 move 置换下标，乙按原下标改支架）")
    print("=" * 72)
    base = copy.deepcopy(BASE_DRAWING)
    report = jsonpatch.analyze_patch_order(
        [DEPENDENT_PATCH_A, DEPENDENT_PATCH_B],
        document=base, labels=("甲", "乙"))

    assert report.commutative is False, "move 影响路径时不应判定为可互换"
    assert report.merged_applicable is True, "改写后的合并补丁必须可 apply"
    assert report.final_document == EXPECTED_DEPENDENT, "最终零件图不符合预期"

    run_a_b = report.raw_order_runs[0]
    run_b_a = report.raw_order_runs[1]
    assert run_a_b["order"] == ["甲", "乙"]
    assert run_a_b["applicable"] is False
    assert run_a_b["error_type"] == "JsonPatchTestFailed"
    assert run_a_b["failed_index"] == 2, "应在乙的第一条 test（合并序列下标 2）失败"
    assert run_b_a["order"] == ["乙", "甲"]
    assert run_b_a["applicable"] is True
    assert report.feasible_raw_orders == [["乙", "甲"]]

    assert len(report.dependencies) == 3, "乙的三条路径都应被 move 改写"
    rewrites = {(item["pointer"], item["rewritten_pointer"])
                for item in report.dependencies}
    assert ("/parts/1/id", "/parts/0/id") in rewrites
    assert ("/parts/1/qty", "/parts/0/qty") in rewrites
    assert ("/parts/1/remark", "/parts/0/remark") in rewrites
    move_dep = report.dependencies[0]
    assert move_dep["event"]["kind"] == "array-move-permutation"
    assert move_dep["event"]["index_map"] == {0: 2, 1: 0, 2: 1, 3: 3}

    assert len(report.order_sensitive_pairs) == 3
    for pair in report.order_sensitive_pairs:
        assert pair["op_a"]["op"] == "move"
        assert pair["patch_a"] == "甲"
        assert pair["patch_b"] == "乙"
    reasons = {pair["reason"] for pair in report.order_sensitive_pairs}
    assert "a-then-b-fails" in reasons
    assert "orders-produce-different-documents" in reasons

    merged_patch = report.merged.patch
    b_test = [op for op in merged_patch
              if op.get("op") == "test" and op.get("value") == "P-02"]
    assert len(b_test) == 1 and b_test[0]["path"] == "/parts/0/id"

    reapplied = jsonpatch.JsonPatch(merged_patch).apply(
        copy.deepcopy(BASE_DRAWING))
    assert reapplied == EXPECTED_DEPENDENT
    merged_entry = jsonpatch.merge_patches(
        [DEPENDENT_PATCH_A, DEPENDENT_PATCH_B],
        document=copy.deepcopy(BASE_DRAWING), labels=("甲", "乙"))
    assert merged_entry.apply(copy.deepcopy(BASE_DRAWING)) == EXPECTED_DEPENDENT

    merged_path = write_json("parts_drawing_dependent.merged.json", merged_patch)
    report_path = write_json("parts_drawing_dependent.report.json",
                             json.loads(report.to_json()))
    print("  朴素顺序 甲->乙：在乙的 test 处失败 ({0})".format(
        run_a_b["error_type"]))
    print("  朴素顺序 乙->甲：可 apply（但依赖工具改写才能保持甲先到达的顺序）")
    print("  依赖标记：{0} 条；不可互换命令对：{1} 对".format(
        len(report.dependencies), len(report.order_sensitive_pairs)))
    print("  下标置换映射：{0}".format(move_dep["event"]["index_map"]))
    print("  路径改写示例：/parts/1/id -> /parts/0/id")
    print("  合并补丁：{0}".format(os.path.relpath(merged_path, HERE)))
    print("  分析报告：{0}".format(os.path.relpath(report_path, HERE)))
    print_parts("最终零件图 parts：", report.final_document)
    print("  核对结果：PASS")
    return report


def main():
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    check_unrelated()
    check_dependent()
    print("=" * 72)
    print("两组零件图核对全部通过：无关编辑可自由互换，")
    print("依赖编辑已标记依赖/不可互换命令，并输出可正常 apply 的合并补丁。")
    print("=" * 72)


if __name__ == "__main__":
    main()
