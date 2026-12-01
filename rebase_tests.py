"""Tests for identity-aware JSON Patch rebasing (jsonpatch.rebase_*).

Run with either:
    .venv/bin/python rebase_tests.py
    .venv/bin/python -m pytest rebase_tests.py
"""

import copy
import json
import unittest

import jsonpatch


def make_base():
    return {
        "board": "b",
        "rows": [
            {"id": "R1", "title": "登录",
             "meta": {"priority": "P1", "a/b": 1, "c~d": 2}},
            {"id": "R2", "title": "支付", "meta": {"priority": "P0"}},
            {"id": "R3", "title": "报表", "meta": {"priority": "P2"}},
            {"id": "R4", "title": "通知", "meta": {"priority": "P1"}},
        ],
    }


def ids(doc):
    return [row["id"] for row in doc["rows"]]


class RebaseHeadlineTests(unittest.TestCase):
    """The task's parallel-edit scenario."""

    def test_move_then_property_edit_merges_by_stable_key(self):
        base = make_base()
        move = [{"op": "move", "from": "/rows/0", "path": "/rows/2"}]
        edit = [
            {"op": "test", "path": "/rows/0/title", "value": "登录"},
            {"op": "replace", "path": "/rows/0/title", "value": "登录2"},
            {"op": "replace", "path": "/rows/0/meta/priority", "value": "P0"},
        ]

        rebased = jsonpatch.rebase_patch(base, edit, move, key="id")

        self.assertEqual(
            [op["path"] for op in rebased.patch],
            ["/rows/2/title", "/rows/2/title",
             "/rows/2/meta/priority"])
        self.assertEqual(rebased.patch[0]["value"], "登录")

        merged = jsonpatch.merge_patches(base, edit, move, key="id")
        self.assertEqual(ids(merged), ["R2", "R3", "R1", "R4"])
        moved = merged["rows"][2]
        self.assertEqual(moved["id"], "R1")
        self.assertEqual(moved["title"], "登录2")
        self.assertEqual(moved["meta"]["priority"], "P0")
        # untouched rows keep their values and positions
        self.assertEqual(merged["rows"][0]["id"], "R2")
        self.assertEqual(merged["rows"][0]["title"], "支付")

        # the common draft and the input patches are not mutated
        self.assertEqual(ids(base), ["R1", "R2", "R3", "R4"])
        self.assertEqual(base["rows"][0]["title"], "登录")
        self.assertEqual(edit[1]["path"], "/rows/0/title")
        self.assertEqual(move[0]["from"], "/rows/0")

    def test_literal_paths_follow_json_pointer_escaping(self):
        base = {
            "rows": [
                {"id": "R1", "a/b": 1, "c~d": 2},
                {"id": "R2"},
            ],
        }
        move = [{"op": "move", "from": "/rows/0", "path": "/rows/1"}]
        edit = [
            {"op": "replace", "path": "/rows/0/a~1b", "value": 10},
            {"op": "replace", "path": "/rows/0/c~0d", "value": 20},
        ]

        rebased = jsonpatch.rebase_patch(base, edit, move, key="id")

        self.assertEqual(rebased.patch[0]["path"], "/rows/1/a~1b")
        self.assertEqual(rebased.patch[1]["path"], "/rows/1/c~0d")

        after_move = jsonpatch.apply_patch(base, move)
        merged = rebased.apply(after_move)
        self.assertEqual(
            merged["rows"][1],
            {"id": "R1", "a/b": 10, "c~d": 20})

    def test_same_field_two_values_produces_named_conflict(self):
        base = make_base()
        theirs = [
            {"op": "replace", "path": "/rows/0/title", "value": "A标题"},
            {"op": "move", "from": "/rows/0", "path": "/rows/2"},
        ]
        ours = [
            {"op": "test", "path": "/rows/0/title", "value": "登录"},
            {"op": "replace", "path": "/rows/0/title", "value": "B标题"},
        ]

        result = jsonpatch.rebase_result(base, ours, theirs, key="id")

        self.assertFalse(result.ok)
        kinds = [item.kind for item in result.conflicts]
        self.assertIn("concurrent_value_change", kinds)
        self.assertIn("test_precondition_failed", kinds)

        write = next(item for item in result.conflicts
                     if item.kind == "concurrent_value_change")
        self.assertEqual(write.row_key, "R1")
        self.assertEqual(write.field_path, "/title")
        self.assertEqual(write.rebased_path, "/rows/2/title")
        self.assertEqual(write.ours.side, "ours")
        self.assertEqual(write.ours.index, 1)
        self.assertEqual(write.ours.op, "replace")
        self.assertEqual(write.ours.path, "/rows/0/title")
        self.assertEqual(write.ours.value, "B标题")
        self.assertEqual(write.theirs.side, "theirs")
        self.assertEqual(write.theirs.index, 0)
        self.assertEqual(write.theirs.op, "replace")
        self.assertEqual(write.theirs.path, "/rows/0/title")
        self.assertEqual(write.theirs.value, "A标题")
        # the report is JSON-serializable for downstream tooling
        encoded = json.dumps(result.conflict_dicts(), ensure_ascii=False)
        self.assertIn("concurrent_value_change", encoded)
        self.assertIn("R1", encoded)

        test = next(item for item in result.conflicts
                    if item.kind == "test_precondition_failed")
        self.assertEqual(test.ours.index, 0)
        self.assertEqual(test.ours.op, "test")
        self.assertEqual(test.theirs.index, 0)
        self.assertEqual(test.theirs.op, "replace")
        self.assertEqual(test.expected, "登录")
        self.assertEqual(test.actual, "A标题")

        with self.assertRaises(jsonpatch.RebaseConflict) as context:
            jsonpatch.rebase_patch(base, ours, theirs, key="id")
        self.assertIsInstance(context.exception, jsonpatch.JsonPatchConflict)
        self.assertEqual(len(context.exception.conflicts),
                         len(result.conflicts))
        report = str(context.exception)
        self.assertIn("ours operation #1", report)
        self.assertIn("theirs operation #0", report)
        self.assertIn("/rows/0/title", report)

    def test_move_then_edit_in_other_patch_order_matches_logically(self):
        # The other patch moves first and edits at the post-move index;
        # the conflict must still be attributed to the same logical field.
        base = make_base()
        theirs = [
            {"op": "move", "from": "/rows/0", "path": "/rows/2"},
            {"op": "replace", "path": "/rows/2/title", "value": "A标题"},
        ]
        ours = [
            {"op": "replace", "path": "/rows/0/title", "value": "B标题"},
        ]

        result = jsonpatch.rebase_result(base, ours, theirs, key="id")
        self.assertEqual(
            [item.kind for item in result.conflicts],
            ["concurrent_value_change"])
        write = result.conflicts[0]
        self.assertEqual(write.theirs.index, 1)
        self.assertEqual(write.theirs.path, "/rows/2/title")
        self.assertEqual(write.rebased_path, "/rows/2/title")


class RebaseTransformationTests(unittest.TestCase):
    def setUp(self):
        self.base = {
            "rows": [
                {"id": "R1", "v": "a"},
                {"id": "R2", "v": "b"},
                {"id": "R3", "v": "c"},
                {"id": "R4", "v": "d"},
            ],
        }

    def test_other_adds_before_and_moves_target(self):
        theirs = [
            {"op": "add", "path": "/rows/0",
             "value": {"id": "RX", "v": "x"}},
            {"op": "move", "from": "/rows/1", "path": "/rows/3"},
        ]
        ours = [{"op": "replace", "path": "/rows/0/v", "value": "A"}]

        rebased = jsonpatch.rebase_patch(
            self.base, ours, theirs, key="id")
        self.assertEqual(rebased.patch[0]["path"], "/rows/3/v")

        merged = rebased.apply(jsonpatch.apply_patch(self.base, theirs))
        self.assertEqual(
            [(row["id"], row["v"]) for row in merged["rows"]],
            [("RX", "x"), ("R2", "b"), ("R3", "c"),
             ("R1", "A"), ("R4", "d")])

    def test_other_removes_sibling_shifts_index(self):
        theirs = [{"op": "remove", "path": "/rows/1"}]  # R2
        ours = [{"op": "replace", "path": "/rows/2/v", "value": "C"}]  # R3

        rebased = jsonpatch.rebase_patch(
            self.base, ours, theirs, key="id")
        self.assertEqual(rebased.patch[0]["path"], "/rows/1/v")

        merged = rebased.apply(jsonpatch.apply_patch(self.base, theirs))
        self.assertEqual([row["id"] for row in merged["rows"]],
                         ["R1", "R3", "R4"])
        self.assertEqual(merged["rows"][1]["v"], "C")

    def test_other_removes_target_row_is_conflict(self):
        theirs = [{"op": "remove", "path": "/rows/0"}]  # R1
        ours = [{"op": "replace", "path": "/rows/0/v", "value": "Z"}]

        result = jsonpatch.rebase_result(
            self.base, ours, theirs, key="id")
        item = next((item for item in result.conflicts
                     if item.kind == "row_removed_by_other_patch"), None)
        self.assertIsNotNone(item)
        self.assertEqual(item.theirs.op, "remove")
        self.assertEqual(item.theirs.path, "/rows/0")
        self.assertEqual(item.ours.index, 0)

        with self.assertRaises(jsonpatch.RebaseConflict):
            jsonpatch.rebase_patch(self.base, ours, theirs, key="id")

    def test_equal_writes_merge_without_conflict(self):
        theirs = [{"op": "replace", "path": "/rows/0/v", "value": "same"}]
        ours = [{"op": "replace", "path": "/rows/0/v", "value": "same"}]

        result = jsonpatch.rebase_result(
            self.base, ours, theirs, key="id")
        self.assertTrue(result.ok, result.conflict_dicts())
        merged = jsonpatch.merge_patches(self.base, ours, theirs, key="id")
        self.assertEqual(merged["rows"][0]["v"], "same")

    def test_positional_identity_without_key_through_move(self):
        base = {"rows": [{"v": "a"}, {"v": "b"}, {"v": "c"}]}
        theirs = [{"op": "move", "from": "/rows/0", "path": "/rows/2"}]
        ours = [{"op": "replace", "path": "/rows/0/v", "value": "A"}]

        rebased = jsonpatch.rebase_patch(base, ours, theirs)
        self.assertEqual(rebased.patch[0]["path"], "/rows/2/v")

        merged = rebased.apply(jsonpatch.apply_patch(base, theirs))
        self.assertEqual([row["v"] for row in merged["rows"]],
                         ["b", "c", "A"])

    def test_key_paths_mapping_and_callable_key(self):
        base = {"teams": [{"team_id": "T1", "name": "t"},
                          {"team_id": "T2", "name": "u"}]}
        theirs = [{"op": "move", "from": "/teams/0", "path": "/teams/1"}]
        ours = [{"op": "replace", "path": "/teams/0/name", "value": "x"}]

        rebased = jsonpatch.rebase_patch(
            base, ours, theirs, key_paths={"/teams": "team_id"})
        self.assertEqual(rebased.patch[0]["path"], "/teams/1/name")

        base2 = {"teams": [{"code": "C1", "name": "t"},
                           {"code": "C2", "name": "u"}]}
        rebased2 = jsonpatch.rebase_patch(
            base2, ours, theirs, key=lambda item, path: item["code"])
        self.assertEqual(rebased2.patch[0]["path"], "/teams/1/name")

    def test_nested_arrays_tracked_by_stable_key(self):
        base = {
            "groups": [
                {"id": "G1", "items": [
                    {"id": "I1", "n": 1}, {"id": "I2", "n": 2}]},
                {"id": "G2", "items": [{"id": "I3", "n": 3}]},
            ],
        }
        theirs = [{"op": "move",
                   "from": "/groups/0/items/0",
                   "path": "/groups/0/items/1"}]
        ours = [{"op": "replace",
                 "path": "/groups/0/items/0/n", "value": 42}]

        rebased = jsonpatch.rebase_patch(base, ours, theirs, key="id")
        self.assertEqual(
            rebased.patch[0]["path"], "/groups/0/items/1/n")
        merged = rebased.apply(jsonpatch.apply_patch(base, theirs))
        items = merged["groups"][0]["items"]
        self.assertEqual([item["id"] for item in items], ["I2", "I1"])
        self.assertEqual(items[1]["n"], 42)

    def test_ours_own_add_then_edit_keeps_identity(self):
        theirs = [{"op": "move", "from": "/rows/2", "path": "/rows/0"}]
        ours = [
            {"op": "add", "path": "/rows/0",
             "value": {"id": "RN", "v": "new"}},
            {"op": "replace", "path": "/rows/0/v", "value": "NEWV"},
        ]

        result = jsonpatch.rebase_result(
            self.base, ours, theirs, key="id")
        self.assertTrue(result.ok, result.conflict_dicts())
        self.assertEqual(result.patch.patch[0]["path"], "/rows/1")
        self.assertEqual(result.patch.patch[1]["path"], "/rows/1/v")

        merged = result.merge_document()
        self.assertEqual(
            [(row["id"], row["v"]) for row in merged["rows"]],
            [("R3", "c"), ("RN", "NEWV"), ("R1", "a"),
             ("R2", "b"), ("R4", "d")])

    def test_copy_source_reference_is_remapped(self):
        base = {"rows": [{"id": "R1", "name": "x"},
                         {"id": "R2", "name": "y"}]}
        theirs = [{"op": "move", "from": "/rows/0", "path": "/rows/1"}]
        ours = [{"op": "copy", "from": "/rows/0/name",
                 "path": "/rows/0/name-copy"}]

        rebased = jsonpatch.rebase_patch(base, ours, theirs, key="id")
        self.assertEqual(
            rebased.patch,
            [{"op": "copy", "from": "/rows/1/name",
              "path": "/rows/1/name-copy"}])

        merged = rebased.apply(jsonpatch.apply_patch(base, theirs))
        self.assertEqual(
            merged,
            {"rows": [{"id": "R2", "name": "y"},
                      {"id": "R1", "name": "x", "name-copy": "x"}]})


class RebaseApiTests(unittest.TestCase):
    def test_accepts_strings_and_jsonpatch_and_method(self):
        base = make_base()
        move = [{"op": "move", "from": "/rows/0", "path": "/rows/2"}]
        edit = [{"op": "replace", "path": "/rows/0/title", "value": "X"}]

        from_string = jsonpatch.rebase_patch(
            base, json.dumps(edit), json.dumps(move), key="id")
        self.assertEqual(from_string.patch[0]["path"],
                         "/rows/2/title")

        jp_edit = jsonpatch.JsonPatch(edit)
        jp_move = jsonpatch.JsonPatch(move)
        via_method = jp_edit.rebase(base, jp_move, key="id")
        self.assertEqual(via_method.patch, from_string.patch)
        self.assertEqual(
            jp_edit.rebase_result(base, jp_move, key="id").patch.patch,
            from_string.patch)

        self.assertIs(jsonpatch.rebase_json_patch, jsonpatch.rebase_patch)
        self.assertIs(jsonpatch.rebase_two_patches, jsonpatch.rebase_patch)
        self.assertTrue(hasattr(jsonpatch, "PatchRebaser"))

    def test_does_not_mutate_inputs(self):
        base = make_base()
        base_snapshot = copy.deepcopy(base)
        move = [{"op": "move", "from": "/rows/0", "path": "/rows/2"}]
        move_snapshot = copy.deepcopy(move)
        edit = [{"op": "replace", "path": "/rows/0/title", "value": "X"}]
        edit_snapshot = copy.deepcopy(edit)

        jsonpatch.rebase_patch(base, edit, move, key="id")
        jsonpatch.merge_patches(base, edit, move, key="id")

        self.assertEqual(base, base_snapshot)
        self.assertEqual(move, move_snapshot)
        self.assertEqual(edit, edit_snapshot)

    def test_invalid_patch_still_raises_standard_error(self):
        base = {"rows": []}
        with self.assertRaises(jsonpatch.InvalidJsonPatch):
            jsonpatch.rebase_patch(
                base, [{"op": "bogus", "path": "/rows"}], [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
