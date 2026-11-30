"""Tests for the read-only migration-queue planner."""

import itertools
import os
import tempfile
import unittest
from pathlib import Path

from examples.migration.demo import (
    BASE_IDS,
    CHANGES,
    apply_changes,
    build_scenario,
    relaxed_policy,
    strict_policy,
)
from tools.migration_queue import (
    Policy,
    Requirement,
    build_plan,
    plan_to_dict,
    prepare_facts,
    probe_copies,
    sha256_file,
)


class MigrationQueueTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory()
        cls.specs = build_scenario(Path(cls.temporary.name))
        cls.raw_facts = probe_copies(cls.specs.values())
        cls.facts = {item.copy_id: item for item in cls.raw_facts}
        cls.prepared = prepare_facts(cls.raw_facts)
        cls.prepared_by_id = {item.copy_id: item for item in cls.prepared}

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def _base_facts(self):
        return [self.facts[copy_id] for copy_id in BASE_IDS]

    def test_container_classification(self):
        agile = self.prepared_by_id["W1"]
        self.assertEqual(agile.container, "ole2")
        self.assertEqual(agile.kind, "ooxml")
        self.assertEqual(agile.encryption, "agile")
        self.assertTrue(agile.encrypted)
        self.assertTrue(agile.integrity_verified)
        self.assertTrue(agile.eligible_for("preview"))
        self.assertTrue(agile.eligible_for("legal"))
        self.assertTrue(agile.eligible_for("offline"))

        standard = self.prepared_by_id["C2"]
        self.assertEqual(standard.encryption, "standard")
        self.assertFalse(standard.integrity_verified)
        self.assertTrue(standard.eligible_for("preview"))
        self.assertFalse(standard.eligible_for("legal"))
        self.assertTrue(standard.eligible_for("offline"))

        xor = self.prepared_by_id["W3"]
        self.assertEqual(xor.kind, "xls97")
        self.assertEqual(xor.encryption, "xor")
        self.assertFalse(xor.eligible_for("preview"))
        self.assertFalse(xor.eligible_for("legal"))
        self.assertFalse(xor.eligible_for("offline"))
        self.assertIn("obfuscation", xor.reasons["offline"])

        plain = self.prepared_by_id["B2"]
        self.assertEqual(plain.container, "zip")
        self.assertEqual(plain.encryption, "plain")
        self.assertTrue(plain.eligible_for("preview"))
        self.assertFalse(plain.eligible_for("legal"))
        self.assertFalse(plain.eligible_for("offline"))

    def test_physical_aliases_are_rejected(self):
        alias = self.prepared_by_id["W1_ALIAS"]
        owner = self.prepared_by_id["W1"]
        self.assertEqual(alias.shadowed_by, "W1")
        self.assertEqual(alias.physical_id, owner.physical_id)
        self.assertFalse(alias.usable)
        self.assertFalse(any(alias.eligible.values()))
        self.assertIn("duplicate backup is not counted", alias.reasons["legal"])

        contract_alias = self.prepared_by_id["C2_ALIAS"]
        self.assertEqual(contract_alias.shadowed_by, "C2")
        self.assertFalse(contract_alias.usable)

    def test_three_independent_limits(self):
        base = self._base_facts()
        contract = build_plan(
            base,
            Policy(
                name="L1",
                requirements=[Requirement("contract", "legal", 2)],
            ),
        )
        self.assertFalse(contract.feasible)
        self.assertEqual(contract.certificate.kind, "eligibility_shortfall")
        self.assertEqual(contract.certificate.category, "contract")
        self.assertEqual(contract.certificate.eligible, ["C1"])
        self.assertIn("C2_ALIAS", contract.certificate.rejected)

        briefing = build_plan(
            base,
            Policy(
                name="L2",
                requirements=[Requirement("briefing", "legal", 2)],
            ),
        )
        self.assertFalse(briefing.feasible)
        self.assertEqual(briefing.certificate.kind, "eligibility_shortfall")
        self.assertEqual(briefing.certificate.eligible, ["B3"])

        workbook = build_plan(
            base,
            Policy(
                name="L3",
                requirements=[],
                min_usable={"workbook": 3},
            ),
        )
        self.assertFalse(workbook.feasible)
        self.assertEqual(workbook.certificate.kind, "category_capacity_shortfall")
        self.assertEqual(workbook.certificate.category, "workbook")
        self.assertEqual(workbook.certificate.usable, ["W1", "W2"])
        self.assertIn("W3", workbook.certificate.rejected)
        self.assertIn("W1_ALIAS", workbook.certificate.rejected)

    def test_strict_bundle_is_infeasible(self):
        result = build_plan(self._base_facts(), strict_policy())
        self.assertFalse(result.feasible)
        self.assertIsNotNone(result.certificate)
        self.assertEqual(result.queue, [])

    def test_relaxed_plan_is_feasible_and_one_copy_per_slot(self):
        ids = apply_changes(
            BASE_IDS,
            tuple(change for change in CHANGES if change.old_id in {"W1_ALIAS", "C2_ALIAS"}),
        )
        result = build_plan([self.facts[copy_id] for copy_id in ids], relaxed_policy())
        self.assertTrue(result.feasible, result.certificate)
        self.assertEqual(result.total_minutes, 19)
        self.assertLessEqual(result.total_minutes, result.policy.deadline_minutes)
        self.assertEqual(len(result.assignments), 10)
        selected = [assignment.copy.copy_id for assignment in result.assignments]
        self.assertEqual(len(selected), len(set(selected)))
        physical_ids = {assignment.copy.physical_id for assignment in result.assignments}
        self.assertEqual(len(physical_ids), len(result.assignments))
        self.assertFalse(any(assignment.copy.shadowed_by for assignment in result.assignments))

        for requirement in result.policy.requirements:
            selected_for_slot = [
                assignment
                for assignment in result.assignments
                if assignment.slot.category == requirement.category and assignment.slot.endpoint == requirement.endpoint
            ]
            self.assertEqual(len(selected_for_slot), requirement.count)
        for category, minimum in result.policy.min_usable.items():
            copies = {assignment.copy.copy_id for assignment in result.assignments if assignment.slot.category == category}
            self.assertGreaterEqual(len(copies), minimum)

    def test_queue_is_read_only(self):
        ids = apply_changes(
            BASE_IDS,
            tuple(change for change in CHANGES if change.old_id in {"W1_ALIAS", "C2_ALIAS"}),
        )
        specs = [self.specs[copy_id] for copy_id in ids]
        before = {
            spec.copy_id: (
                os.stat(spec.path).st_mtime_ns,
                os.stat(spec.path).st_size,
                sha256_file(spec.path),
            )
            for spec in specs
        }
        result = build_plan([self.facts[copy_id] for copy_id in ids], relaxed_policy())
        after = {
            spec.copy_id: (
                os.stat(spec.path).st_mtime_ns,
                os.stat(spec.path).st_size,
                sha256_file(spec.path),
            )
            for spec in specs
        }
        self.assertEqual(before, after)
        for row in result.queue:
            self.assertEqual(row["source_open_mode"], "rb")
            self.assertFalse(row["source_write"])
            self.assertTrue(row["staging_target"].startswith("migration-staging/"))

    def test_two_file_change_is_minimal(self):
        repairs = {}
        for size in range(0, 3):
            for changes in itertools.combinations(CHANGES, size):
                ids = apply_changes(BASE_IDS, changes)
                result = build_plan([self.facts[copy_id] for copy_id in ids], relaxed_policy())
                repairs[tuple(change.name for change in changes)] = result

        self.assertFalse(repairs[()].feasible)
        one_file = [result for names, result in repairs.items() if len(names) == 1]
        self.assertEqual(len(one_file), len(CHANGES))
        self.assertFalse(any(result.feasible for result in one_file))

        two_file = [(names, result) for names, result in repairs.items() if len(names) == 2 and result.feasible]
        self.assertTrue(two_file)
        chosen = (
            "replace W1 alias with fresh W4",
            "replace C2 alias with independent C4",
        )
        self.assertIn(chosen, {names for names, _ in two_file})

    def test_plan_serializes_certificate_and_queue(self):
        result = build_plan(self._base_facts(), strict_policy())
        payload = plan_to_dict(result)
        self.assertEqual(payload["schema"], "msoffcrypto.readonly-migration-queue/v1")
        self.assertFalse(payload["feasible"])
        self.assertEqual(payload["certificate"]["kind"], "eligibility_shortfall")
        self.assertEqual(payload["queue"], [])


if __name__ == "__main__":
    unittest.main()
