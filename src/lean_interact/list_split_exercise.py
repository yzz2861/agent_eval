"""
Concrete list-splitting exercise and deterministic 48-candidate benchmark.

The exercise has exactly two required proof branches:

1. The prefix taken at n has length bounded by n.
2. Taking a prefix and the complementary suffix reconstructs the original list.

The proof templates are ordinary Lean 4/standard-library proofs. Student code is
inserted into a theorem whose type is the fixed proposition, so a submission cannot
get a pass by proving an unrelated statement.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Iterable

try:
    from .branch_verification import (
        DEFAULT_REQUIRED_BRANCHES,
        BranchProofVerifier,
        BranchResultStore,
        BranchStatement,
        CandidateSubmission,
        BranchSubmission,
        LeanInteractCommandRunner,
        strip_lean_comments,
    )
except (
    ImportError
):  # Allow direct script/loader execution without the package __init__.
    from branch_verification import (
        DEFAULT_REQUIRED_BRANCHES,
        BranchProofVerifier,
        BranchResultStore,
        BranchStatement,
        CandidateSubmission,
        BranchSubmission,
        LeanInteractCommandRunner,
        strip_lean_comments,
    )

PREFIX_LENGTH_BOUND = "prefix_length_bound"
RECONSTRUCT_LIST = "reconstruct_list"

PREFIX_SIGNATURE = "(α : Type*) (xs : List α) (n : Nat)"
LIST_SPLIT_CONCLUSION = "List.take n xs ++ List.drop n xs = xs"
PREFIX_LENGTH_CONCLUSION = "(List.take n xs).length ≤ n"

PREFIX_LENGTH_STATEMENT = BranchStatement(
    branch_id=PREFIX_LENGTH_BOUND,
    title_zh="前缀截分的长度上界",
    proposition_zh="任意列表在第 n 处截出的前缀，其长度不超过 n",
    signature=PREFIX_SIGNATURE,
    conclusion=PREFIX_LENGTH_CONCLUSION,
)

RECONSTRUCT_LIST_STATEMENT = BranchStatement(
    branch_id=RECONSTRUCT_LIST,
    title_zh="前缀与后缀拼回原列表",
    proposition_zh="截出的前缀与剩余后缀拼接后等于原列表",
    signature=PREFIX_SIGNATURE,
    conclusion=LIST_SPLIT_CONCLUSION,
)

LIST_SPLIT_STATEMENTS: dict[str, BranchStatement] = {
    PREFIX_LENGTH_BOUND: PREFIX_LENGTH_STATEMENT,
    RECONSTRUCT_LIST: RECONSTRUCT_LIST_STATEMENT,
}

PREFIX_LENGTH_VALID_PROOF = """
induction n generalizing xs with
| zero =>
  simp [List.take]
| succ n ih =>
  cases xs with
  | nil =>
    simp [List.take]
  | cons head tail =>
    simp only [List.take, List.length_cons]
    exact Nat.succ_le_succ (ih tail)
""".strip()

RECONSTRUCT_LIST_VALID_PROOF = """
induction n generalizing xs with
| zero =>
  simp [List.take, List.drop]
| succ n ih =>
  cases xs with
  | nil =>
    simp [List.take, List.drop]
  | cons head tail =>
    simp only [List.take, List.drop, List.cons_append]
    rw [ih tail]
""".strip()

OPEN_GOALS_PROOF = "skip"
PLACEHOLDER_PROOF = "sorry"
EMPTY_PLACEHOLDER_PROOF = "-- 前端占位：此分支尚未填写真实证明\nsorry"
ERROR_PROOF = "exact list_split_undefined_lemma"

VALID_PROOFS: dict[str, str] = {
    PREFIX_LENGTH_BOUND: PREFIX_LENGTH_VALID_PROOF,
    RECONSTRUCT_LIST: RECONSTRUCT_LIST_VALID_PROOF,
}

OPEN_PROOFS: dict[str, str] = {
    PREFIX_LENGTH_BOUND: OPEN_GOALS_PROOF,
    RECONSTRUCT_LIST: OPEN_GOALS_PROOF,
}

PLACEHOLDER_PROOFS: dict[str, str] = {
    PREFIX_LENGTH_BOUND: PLACEHOLDER_PROOF,
    RECONSTRUCT_LIST: PLACEHOLDER_PROOF,
}

EMPTY_PLACEHOLDER_PROOFS: dict[str, str] = {
    PREFIX_LENGTH_BOUND: EMPTY_PLACEHOLDER_PROOF,
    RECONSTRUCT_LIST: EMPTY_PLACEHOLDER_PROOF,
}

ERROR_PROOFS: dict[str, str] = {
    PREFIX_LENGTH_BOUND: ERROR_PROOF,
    RECONSTRUCT_LIST: ERROR_PROOF,
}


@dataclass
class BatchSummary:
    candidate_count: int
    required_branch_count: int
    branch_check_count: int
    elapsed_seconds: float
    limit_seconds: float
    within_limit: bool
    conjunction_passed_count: int
    status_counts: dict[str, int] = field(default_factory=dict)
    runner: str = "simulated"
    command_count: int = 0
    candidate_ids_passed: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class SimulatedListSplitRunner:
    """Deterministic in-process runner for orchestration and performance checks.

    It is not a Lean replacement. Use the lean CLI runner for evidence produced by
    a real hot Lean REPL process.
    """

    def __init__(self, *, delay_seconds: float = 0.0):
        self.delay_seconds = delay_seconds
        self.commands: list[str] = []
        self.call_count = 0

    def run_command(self, code: str) -> dict[str, Any]:
        self.commands.append(code)
        self.call_count += 1
        if self.delay_seconds:
            time.sleep(self.delay_seconds)

        clean_code = strip_lean_comments(code)
        if re.search(r"\bsorry\b", clean_code) or re.search(r"\badmit\b", clean_code):
            return {
                "messages": [
                    {
                        "pos": {"line": 1, "column": 0},
                        "endPos": {"line": 1, "column": 5},
                        "severity": "warning",
                        "data": "declaration uses 'sorry'",
                    }
                ],
                "sorries": [
                    {
                        "pos": {"line": 1, "column": 0},
                        "goal": "⊢ fixed list-split proposition",
                        "proofState": self.call_count,
                    }
                ],
                "env": self.call_count,
            }

        if re.search(r"\bskip\b", clean_code):
            proposition = PREFIX_LENGTH_CONCLUSION
            if RECONSTRUCT_LIST in code:
                proposition = LIST_SPLIT_CONCLUSION
            return {
                "messages": [
                    {
                        "pos": {"line": 1, "column": 0},
                        "endPos": {"line": 1, "column": 4},
                        "severity": "error",
                        "data": f"unsolved goals\n⊢ {proposition}",
                    }
                ],
                "sorries": [],
                "env": self.call_count,
            }

        if "list_split_undefined_lemma" in clean_code:
            return {
                "messages": [
                    {
                        "pos": {"line": 1, "column": 8},
                        "endPos": {"line": 1, "column": 31},
                        "severity": "error",
                        "data": "unknown identifier 'list_split_undefined_lemma'",
                    }
                ],
                "sorries": [],
                "env": self.call_count,
            }

        return {"messages": [], "sorries": [], "env": self.call_count}


def _variant_code(branch_id: str, variant: str) -> str:
    tables = {
        "valid": VALID_PROOFS,
        "open": OPEN_PROOFS,
        "placeholder": PLACEHOLDER_PROOFS,
        "empty_placeholder": EMPTY_PLACEHOLDER_PROOFS,
        "error": ERROR_PROOFS,
    }
    if variant not in tables:
        raise ValueError(f"unknown fixture variant: {variant}")
    return tables[variant][branch_id]


def build_demo_candidates(count: int = 48) -> list[CandidateSubmission]:
    """Build count candidates with two branches each and stable IDs."""

    if count < 1:
        raise ValueError("count must be positive")

    variants_by_index: dict[int, tuple[str, str]] = {
        1: ("valid", "valid"),
        2: ("open", "valid"),
        3: ("valid", "empty_placeholder"),
    }
    fallback_variants = (
        "valid",
        "valid",
        "valid",
        "valid",
        "valid",
        "valid",
        "valid",
        "open",
        "placeholder",
        "error",
    )

    candidates: list[CandidateSubmission] = []
    for index in range(1, count + 1):
        candidate_id = f"cand-{index:04d}"
        if index in variants_by_index:
            prefix_variant, reconstruct_variant = variants_by_index[index]
        else:
            prefix_variant = fallback_variants[(index * 2) % len(fallback_variants)]
            reconstruct_variant = fallback_variants[
                (index * 2 + 1) % len(fallback_variants)
            ]

        branches = {
            PREFIX_LENGTH_BOUND: BranchSubmission(
                candidate_id=candidate_id,
                branch_id=PREFIX_LENGTH_BOUND,
                code=_variant_code(PREFIX_LENGTH_BOUND, prefix_variant),
                kind="tactic",
                metadata={"demo_variant": prefix_variant},
            ),
            RECONSTRUCT_LIST: BranchSubmission(
                candidate_id=candidate_id,
                branch_id=RECONSTRUCT_LIST,
                code=_variant_code(RECONSTRUCT_LIST, reconstruct_variant),
                kind="tactic",
                metadata={"demo_variant": reconstruct_variant},
            ),
        }
        candidates.append(
            CandidateSubmission(candidate_id=candidate_id, branches=branches)
        )
    return candidates


def summarize_reports(
    reports: Iterable[Any],
    elapsed_seconds: float,
    *,
    limit_seconds: float,
    runner_name: str,
    command_count: int,
    candidate_count: int,
) -> BatchSummary:
    reports_list = list(reports)
    status_counts: dict[str, int] = {}
    passed_ids: list[str] = []
    branch_check_count = 0
    for report in reports_list:
        if report.conjunction_passed:
            passed_ids.append(report.candidate_id)
        for result in report.branches.values():
            branch_check_count += 1
            status_counts[result.status.value] = (
                status_counts.get(result.status.value, 0) + 1
            )

    return BatchSummary(
        candidate_count=candidate_count,
        required_branch_count=len(DEFAULT_REQUIRED_BRANCHES),
        branch_check_count=branch_check_count,
        elapsed_seconds=round(elapsed_seconds, 4),
        limit_seconds=limit_seconds,
        within_limit=elapsed_seconds <= limit_seconds,
        conjunction_passed_count=len(passed_ids),
        status_counts=status_counts,
        runner=runner_name,
        command_count=command_count,
        candidate_ids_passed=passed_ids,
    )


def run_demo_batch(
    *,
    count: int = 48,
    store: BranchResultStore | None = None,
    runner: Any | None = None,
    limit_seconds: float = 30.0,
    use_cache: bool = False,
) -> tuple[list[Any], BatchSummary]:
    """Run 48 candidates x 2 branches through one verifier/runner."""

    candidates = build_demo_candidates(count)
    owned_store = store is None
    registry = store or BranchResultStore()
    active_runner = runner or SimulatedListSplitRunner()
    verifier = BranchProofVerifier(active_runner, registry)

    started = time.perf_counter()
    reports = verifier.verify_batch(
        candidates,
        statements=LIST_SPLIT_STATEMENTS,
        use_cache=use_cache,
    )
    elapsed = time.perf_counter() - started

    command_count = int(
        getattr(active_runner, "call_count", 0)
        or getattr(active_runner, "command_count", 0)
        or 0
    )
    runner_name = getattr(active_runner, "name", type(active_runner).__name__)
    summary = summarize_reports(
        reports,
        elapsed,
        limit_seconds=limit_seconds,
        runner_name=runner_name,
        command_count=command_count or count * len(DEFAULT_REQUIRED_BRANCHES),
        candidate_count=count,
    )
    if owned_store:
        registry.clear()
    return reports, summary


def build_real_lean_runner(
    *,
    lean_version: str | None = None,
    cache_dir: str | Path | None = None,
    timeout: float | None = None,
) -> tuple[Any, Any]:
    """Create one hot Lean server and the command adapter used for all branches."""

    from lean_interact import LeanREPLConfig, LeanServer

    config_kwargs: dict[str, Any] = {"verbose": False}
    if lean_version:
        config_kwargs["lean_version"] = lean_version
    if cache_dir is not None:
        config_kwargs["cache_dir"] = str(cache_dir)
    config = LeanREPLConfig(**config_kwargs)
    server = LeanServer(config)
    runner = LeanInteractCommandRunner(server, timeout=timeout)
    return runner, server


def _print_json(payload: Any) -> None:
    print(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True))


def _cmd_benchmark(args: argparse.Namespace) -> int:
    store = BranchResultStore(args.store) if args.store else None
    server = None
    if args.runner == "lean":
        runner, server = build_real_lean_runner(
            lean_version=args.lean_version,
            cache_dir=args.cache_dir,
        )
        runner.name = "lean-repl-hot-process"  # type: ignore[attr-defined]
    else:
        runner = SimulatedListSplitRunner(delay_seconds=args.simulated_delay)
        runner.name = "simulated-in-process"  # type: ignore[attr-defined]

    try:
        reports, summary = run_demo_batch(
            count=args.candidates,
            store=store,
            runner=runner,
            limit_seconds=args.limit,
        )
        payload = {
            "summary": summary.to_dict(),
            "reports": [report.to_dict() for report in reports],
        }
        if args.output:
            Path(args.output).write_text(
                json.dumps(payload, ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
        _print_json(summary.to_dict() if not args.include_reports else payload)
        return 0 if summary.within_limit else 2
    finally:
        if server is not None:
            server.kill()


def _cmd_show(args: argparse.Namespace) -> int:
    store = BranchResultStore(args.store)
    report = store.report(args.candidate, DEFAULT_REQUIRED_BRANCHES)
    _print_json(report.to_dict())
    return 0 if report.conjunction_passed else 1


def _cmd_verify(args: argparse.Namespace) -> int:
    if args.code_file:
        code = Path(args.code_file).read_text(encoding="utf-8")
    else:
        code = args.code or ""
    store = BranchResultStore(args.store) if args.store else BranchResultStore()
    server = None
    if args.runner == "lean":
        runner, server = build_real_lean_runner(
            lean_version=args.lean_version,
            cache_dir=args.cache_dir,
        )
    else:
        runner = SimulatedListSplitRunner()

    try:
        verifier = BranchProofVerifier(runner, store)
        statement = LIST_SPLIT_STATEMENTS.get(args.branch)
        result = verifier.verify_branch(
            args.candidate,
            args.branch,
            code,
            kind=args.kind,
            statement=statement,
            use_cache=not args.no_cache,
        )
        _print_json(result.to_dict())
        return 0 if result.is_proved else 1
    finally:
        if server is not None:
            server.kill()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Verify two list-split proof branches with real Lean status."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    benchmark = subparsers.add_parser(
        "benchmark", help="verify N candidates x two branches"
    )
    benchmark.add_argument("--candidates", type=int, default=48)
    benchmark.add_argument(
        "--store", help="JSON registry path for resumable branch results"
    )
    benchmark.add_argument("--output", help="write full JSON report to this path")
    benchmark.add_argument(
        "--runner", choices=("simulated", "lean"), default="simulated"
    )
    benchmark.add_argument("--limit", type=float, default=30.0)
    benchmark.add_argument("--simulated-delay", type=float, default=0.0)
    benchmark.add_argument("--lean-version", default=None)
    benchmark.add_argument("--cache-dir", default=None)
    benchmark.add_argument("--include-reports", action="store_true")
    benchmark.set_defaults(func=_cmd_benchmark)

    show = subparsers.add_parser(
        "show", help="show persisted candidate conjunction report"
    )
    show.add_argument("--store", required=True)
    show.add_argument("--candidate", required=True)
    show.set_defaults(func=_cmd_show)

    verify = subparsers.add_parser("verify", help="verify one branch for one candidate")
    verify.add_argument("--store", help="JSON registry path")
    verify.add_argument("--candidate", required=True)
    verify.add_argument(
        "--branch", choices=sorted(LIST_SPLIT_STATEMENTS), required=True
    )
    verify.add_argument("--code", default=None)
    verify.add_argument("--code-file", default=None)
    verify.add_argument(
        "--kind", choices=("tactic", "term", "command"), default="tactic"
    )
    verify.add_argument("--runner", choices=("simulated", "lean"), default="simulated")
    verify.add_argument("--lean-version", default=None)
    verify.add_argument("--cache-dir", default=None)
    verify.add_argument("--no-cache", action="store_true")
    verify.set_defaults(func=_cmd_verify)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv if argv is not None else sys.argv[1:])
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
