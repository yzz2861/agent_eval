import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from lean_interact.branch_verification import (
    BranchProofVerifier,
    BranchResultStore,
    BranchStatus,
    CandidateSubmission,
    BranchSubmission,
    inspect_lean_response,
)
from lean_interact.list_split_exercise import (
    EMPTY_PLACEHOLDER_PROOF,
    PREFIX_LENGTH_BOUND,
    PREFIX_LENGTH_STATEMENT,
    PREFIX_LENGTH_VALID_PROOF,
    RECONSTRUCT_LIST,
    RECONSTRUCT_LIST_STATEMENT,
    RECONSTRUCT_LIST_VALID_PROOF,
    LIST_SPLIT_STATEMENTS,
    SimulatedListSplitRunner,
    build_real_lean_runner,
    main,
    run_demo_batch,
)


class RecordingRunner:
    def __init__(self, response=None):
        self.response = response or {"messages": [], "sorries": [], "env": 1}
        self.commands = []
        self.call_count = 0

    def run_command(self, code):
        self.commands.append(code)
        self.call_count += 1
        return self.response


class ResponseClassificationTests(unittest.TestCase):
    def test_zero_goal_count_with_sorry_is_still_placeholder(self):
        response = {
            "messages": [
                {
                    "severity": "warning",
                    "data": "declaration uses 'sorry'",
                    "pos": {"line": 1, "column": 0},
                }
            ],
            "sorries": [{"goal": "⊢ (List.take n xs).length ≤ n", "proofState": 3}],
            "env": 0,
        }

        inspection = inspect_lean_response(response, "theorem check : P := by\n  sorry")

        self.assertEqual(inspection["status"], BranchStatus.PLACEHOLDER)
        self.assertEqual(inspection["goal_count"], 0)
        self.assertTrue(inspection["placeholders"])

    def test_unsolved_goal_error_is_open_goals(self):
        response = {
            "messages": [
                {
                    "severity": "error",
                    "data": "unsolved goals\ncase cons\n⊢ List.take n xs ++ List.drop n xs = xs",
                    "pos": {"line": 1, "column": 0},
                }
            ],
            "sorries": [],
        }

        inspection = inspect_lean_response(response, "theorem check : P := by\n  skip")

        self.assertEqual(inspection["status"], BranchStatus.OPEN_GOALS)
        self.assertGreaterEqual(inspection["goal_count"], 1)
        self.assertTrue(any("⊢" in goal for goal in inspection["goals"]))

    def test_proof_step_with_goals_is_open_goals(self):
        response = {
            "proofStatus": "Incomplete",
            "proofState": 2,
            "goals": ["⊢ xs.take n ++ xs.drop n = xs"],
            "messages": [],
            "sorries": [],
        }

        inspection = inspect_lean_response(response, "skip")

        self.assertEqual(inspection["status"], BranchStatus.OPEN_GOALS)
        self.assertEqual(inspection["goals"], ["⊢ xs.take n ++ xs.drop n = xs"])

    def test_clean_command_response_is_proved(self):
        inspection = inspect_lean_response(
            {"messages": [], "sorries": [], "env": 7}, "valid proof"
        )

        self.assertEqual(inspection["status"], BranchStatus.PROVED)
        self.assertEqual(inspection["lean_env"], 7)

    def test_repl_level_error_is_error_status(self):
        inspection = inspect_lean_response({"message": "broken REPL"}, "")

        self.assertEqual(inspection["status"], BranchStatus.ERROR)
        self.assertEqual(inspection["errors"], ["broken REPL"])


class CandidateConjunctionTests(unittest.TestCase):
    def test_only_genuinely_complete_conjunction_passes(self):
        runner = SimulatedListSplitRunner()
        verifier = BranchProofVerifier(runner, BranchResultStore())
        candidates = [
            CandidateSubmission(
                "both-proved",
                {
                    PREFIX_LENGTH_BOUND: BranchSubmission(
                        "both-proved", PREFIX_LENGTH_BOUND, PREFIX_LENGTH_VALID_PROOF
                    ),
                    RECONSTRUCT_LIST: BranchSubmission(
                        "both-proved", RECONSTRUCT_LIST, RECONSTRUCT_LIST_VALID_PROOF
                    ),
                },
            ),
            CandidateSubmission(
                "one-open-goal",
                {
                    PREFIX_LENGTH_BOUND: BranchSubmission(
                        "one-open-goal", PREFIX_LENGTH_BOUND, "skip"
                    ),
                    RECONSTRUCT_LIST: BranchSubmission(
                        "one-open-goal", RECONSTRUCT_LIST, RECONSTRUCT_LIST_VALID_PROOF
                    ),
                },
            ),
            CandidateSubmission(
                "empty-with-placeholder",
                {
                    PREFIX_LENGTH_BOUND: BranchSubmission(
                        "empty-with-placeholder",
                        PREFIX_LENGTH_BOUND,
                        PREFIX_LENGTH_VALID_PROOF,
                    ),
                    RECONSTRUCT_LIST: BranchSubmission(
                        "empty-with-placeholder",
                        RECONSTRUCT_LIST,
                        EMPTY_PLACEHOLDER_PROOF,
                    ),
                },
            ),
        ]

        reports = verifier.verify_batch(candidates, statements=LIST_SPLIT_STATEMENTS)
        by_candidate = {report.candidate_id: report for report in reports}

        self.assertTrue(by_candidate["both-proved"].conjunction_passed)
        self.assertEqual(by_candidate["both-proved"].status, BranchStatus.PROVED)

        self.assertFalse(by_candidate["one-open-goal"].conjunction_passed)
        self.assertEqual(by_candidate["one-open-goal"].status, BranchStatus.OPEN_GOALS)
        self.assertEqual(
            by_candidate["one-open-goal"].branches[PREFIX_LENGTH_BOUND].goal_count,
            1,
        )

        self.assertFalse(by_candidate["empty-with-placeholder"].conjunction_passed)
        self.assertEqual(
            by_candidate["empty-with-placeholder"].status,
            BranchStatus.PLACEHOLDER,
        )
        placeholder_result = by_candidate["empty-with-placeholder"].branches[
            RECONSTRUCT_LIST
        ]
        self.assertFalse(placeholder_result.is_proved)
        self.assertTrue(placeholder_result.placeholders)

        for report in reports:
            for result in report.branches.values():
                self.assertEqual(result.candidate_id, report.candidate_id)

        self.assertEqual(runner.call_count, 6)

    def test_candidate_identity_mismatch_is_rejected(self):
        with self.assertRaises(ValueError):
            CandidateSubmission(
                "candidate-a",
                {
                    PREFIX_LENGTH_BOUND: BranchSubmission(
                        "candidate-b", PREFIX_LENGTH_BOUND, PREFIX_LENGTH_VALID_PROOF
                    )
                },
            )


class BatchPerformanceAndIdentityTests(unittest.TestCase):
    def test_48_candidates_each_two_branches_use_one_runner_and_finish_quickly(self):
        runner = SimulatedListSplitRunner()
        reports, summary = run_demo_batch(count=48, runner=runner, limit_seconds=30.0)

        self.assertEqual(len(reports), 48)
        self.assertEqual(runner.call_count, 96)
        self.assertEqual(summary.command_count, 96)
        self.assertEqual(summary.branch_check_count, 96)
        self.assertLess(summary.elapsed_seconds, 30.0)
        self.assertTrue(summary.within_limit)
        self.assertEqual(sum(summary.status_counts.values()), 96)
        self.assertEqual(summary.status_counts["proved"], 67)
        self.assertEqual(summary.status_counts["open_goals"], 10)
        self.assertEqual(summary.status_counts["placeholder"], 10)
        self.assertEqual(summary.status_counts["error"], 9)
        self.assertEqual(summary.conjunction_passed_count, 28)

        for report in reports:
            self.assertEqual(len(report.branches), 2)
            for branch_id, result in report.branches.items():
                self.assertEqual(result.candidate_id, report.candidate_id)
                self.assertEqual(result.branch_id, branch_id)
                self.assertTrue(result.result_id)


class PersistentRegistryTests(unittest.TestCase):
    def test_branch_can_be_checked_before_restart_and_other_after_reload(self):
        candidate_id = "resumable-candidate-001"
        with tempfile.TemporaryDirectory() as temporary_directory:
            store_path = Path(temporary_directory) / "branch-registry.json"

            first_runner = RecordingRunner()
            first_store = BranchResultStore(store_path)
            first_verifier = BranchProofVerifier(first_runner, first_store)
            first_result = first_verifier.verify_branch(
                candidate_id,
                PREFIX_LENGTH_BOUND,
                PREFIX_LENGTH_VALID_PROOF,
                statement=PREFIX_LENGTH_STATEMENT,
            )

            self.assertTrue(first_result.is_proved)
            self.assertEqual(first_result.candidate_id, candidate_id)
            self.assertEqual(first_runner.call_count, 1)
            stable_result_id = first_result.result_id
            session_id = first_result.session_id

            duplicate = first_verifier.verify_branch(
                candidate_id,
                PREFIX_LENGTH_BOUND,
                PREFIX_LENGTH_VALID_PROOF,
                statement=PREFIX_LENGTH_STATEMENT,
            )
            self.assertTrue(duplicate.reused_cache)
            self.assertEqual(duplicate.result_id, stable_result_id)
            self.assertEqual(first_runner.call_count, 1)

            rechecked = first_verifier.verify_branch(
                candidate_id,
                PREFIX_LENGTH_BOUND,
                PREFIX_LENGTH_VALID_PROOF,
                statement=PREFIX_LENGTH_STATEMENT,
                use_cache=False,
            )
            self.assertEqual(rechecked.status, BranchStatus.PROVED)
            self.assertEqual(rechecked.result_id, stable_result_id)
            self.assertEqual(first_runner.call_count, 2)

            restored_store = BranchResultStore(store_path)
            self.assertEqual(restored_store.session_id, session_id)
            second_runner = RecordingRunner()
            second_verifier = BranchProofVerifier(second_runner, restored_store)
            second_result = second_verifier.verify_branch(
                candidate_id,
                RECONSTRUCT_LIST,
                RECONSTRUCT_LIST_VALID_PROOF,
                statement=RECONSTRUCT_LIST_STATEMENT,
            )

            self.assertTrue(second_result.is_proved)
            self.assertEqual(second_result.candidate_id, candidate_id)
            self.assertEqual(second_result.session_id, session_id)
            self.assertEqual(second_runner.call_count, 1)

            report = restored_store.report(
                candidate_id, [PREFIX_LENGTH_BOUND, RECONSTRUCT_LIST]
            )
            self.assertTrue(report.conjunction_passed)
            self.assertEqual(report.completed_branch_count, 2)

            payload = json.loads(store_path.read_text(encoding="utf-8"))
            self.assertEqual(payload["version"], 1)
            self.assertIn(candidate_id, payload["records"])
            self.assertEqual(
                payload["records"][candidate_id][PREFIX_LENGTH_BOUND]["candidate_id"],
                candidate_id,
            )
            self.assertEqual(
                payload["records"][candidate_id][RECONSTRUCT_LIST]["candidate_id"],
                candidate_id,
            )
            self.assertEqual(
                payload["records"][candidate_id][PREFIX_LENGTH_BOUND]["title_zh"],
                "前缀截分的长度上界",
            )
            self.assertIn(
                "长度不超过",
                payload["records"][candidate_id][PREFIX_LENGTH_BOUND]["proposition_zh"],
            )

            reloaded_store = BranchResultStore(store_path)
            cached_prefix = reloaded_store.get(candidate_id, PREFIX_LENGTH_BOUND)
            self.assertIsNotNone(cached_prefix)
            self.assertEqual(cached_prefix.result_id, stable_result_id)


class CliTests(unittest.TestCase):
    def test_simulated_benchmark_cli(self):
        output = io.StringIO()
        with redirect_stdout(output):
            exit_code = main(
                ["benchmark", "--candidates", "2", "--runner", "simulated"]
            )

        self.assertEqual(exit_code, 0)
        summary = json.loads(output.getvalue())
        self.assertEqual(summary["candidate_count"], 2)
        self.assertEqual(summary["branch_check_count"], 4)
        self.assertEqual(summary["command_count"], 4)

    def test_verify_placeholder_cli_reports_unproven(self):
        output = io.StringIO()
        with redirect_stdout(output):
            exit_code = main(
                [
                    "verify",
                    "--candidate",
                    "cli-candidate",
                    "--branch",
                    PREFIX_LENGTH_BOUND,
                    "--code",
                    "sorry",
                    "--runner",
                    "simulated",
                ]
            )

        self.assertEqual(exit_code, 1)
        result = json.loads(output.getvalue())
        self.assertEqual(result["candidate_id"], "cli-candidate")
        self.assertEqual(result["branch_id"], PREFIX_LENGTH_BOUND)
        self.assertEqual(result["status"], BranchStatus.PLACEHOLDER.value)
        self.assertFalse(result["is_proved"])


@unittest.skipUnless(
    os.environ.get("LIST_SPLIT_REAL_LEAN_BENCHMARK") == "1",
    "Set LIST_SPLIT_REAL_LEAN_BENCHMARK=1 with a configured Lean REPL to run the real 96-branch timing test.",
)
class RealLeanBenchmarkTests(unittest.TestCase):
    def test_real_hot_process_48_candidates_within_30_seconds(self):
        runner, server = build_real_lean_runner()
        try:
            reports, summary = run_demo_batch(
                count=48, runner=runner, limit_seconds=30.0
            )
            self.assertEqual(len(reports), 48)
            self.assertEqual(runner.call_count, 96)
            self.assertLessEqual(summary.elapsed_seconds, 30.0, summary.to_dict())
            self.assertTrue(summary.within_limit)
        finally:
            server.kill()


if __name__ == "__main__":
    unittest.main()
