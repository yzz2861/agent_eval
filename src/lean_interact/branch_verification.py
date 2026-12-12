"""
Candidate-level verification for exercises split into independent proof branches.

The module is deliberately framework-agnostic at its core.  A Lean REPL adapter only
needs to expose a ``run_command(code)`` method; :class:`LeanInteractCommandRunner`
provides the adapter for :class:`~lean_interact.server.LeanServer`.

The important invariant is that a UI goal count of zero is not treated as proof:
Lean errors, remaining goals, and ``sorry``/placeholder evidence are recorded separately.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import threading
import time
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Protocol


STORE_VERSION = 1
DEFAULT_REQUIRED_BRANCHES = ("prefix_length_bound", "reconstruct_list")


class BranchStatus(str, Enum):
    """Actual Lean state of one proof branch."""

    PROVED = "proved"
    OPEN_GOALS = "open_goals"
    PLACEHOLDER = "placeholder"
    ERROR = "error"
    MISSING = "missing"
    UNKNOWN = "unknown"


STATUS_LABELS_ZH: dict[BranchStatus, str] = {
    BranchStatus.PROVED: "已真证闭合",
    BranchStatus.OPEN_GOALS: "仍有目标",
    BranchStatus.PLACEHOLDER: "占位未证",
    BranchStatus.ERROR: "Lean 编译错误",
    BranchStatus.MISSING: "分支未提交",
    BranchStatus.UNKNOWN: "核验异常",
}


UNPROVED_STATUSES = {
    BranchStatus.OPEN_GOALS,
    BranchStatus.PLACEHOLDER,
    BranchStatus.ERROR,
    BranchStatus.MISSING,
    BranchStatus.UNKNOWN,
}


class CommandRunner(Protocol):
    """Object capable of executing one Lean command string in a hot process."""

    def run_command(self, code: str) -> Any:
        """Run one complete Lean verification command and return its response."""
        raise NotImplementedError


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def normalize_code(code: str) -> str:
    """Normalize line endings and trailing whitespace without changing proof text."""
    if code is None:
        return ""
    text = str(code).replace("\r\n", "\n").replace("\r", "\n")
    return "\n".join(line.rstrip() for line in text.split("\n")).strip("\n")


def code_fingerprint(code: str) -> str:
    return hashlib.sha256(normalize_code(code).encode("utf-8")).hexdigest()


def stable_result_id(
    candidate_id: str, branch_id: str, code_hash: str, spec_version: str = "1"
) -> str:
    raw = f"{spec_version}\0{candidate_id}\0{branch_id}\0{code_hash}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def strip_lean_comments(code: str) -> str:
    """Replace Lean comments with spaces while preserving line and column positions."""
    chars: list[str] = []
    index = 0
    length = len(code)

    while index < length:
        if code.startswith("/-", index):
            depth = 1
            end = index + 2
            while end < length and depth:
                if code.startswith("/-", end):
                    depth += 1
                    end += 2
                elif code.startswith("-/", end):
                    depth -= 1
                    end += 2
                else:
                    end += 1
            segment = code[index:end]
            chars.extend("\n" if char == "\n" else " " for char in segment)
            index = end
        elif code.startswith("--", index):
            end = code.find("\n", index)
            if end == -1:
                end = length
            segment = code[index:end]
            chars.extend("\n" if char == "\n" else " " for char in segment)
            index = end
        else:
            chars.append(code[index])
            index += 1

    return "".join(chars)


def _as_plain_dict(value: Any) -> dict[str, Any]:
    if value is None:
        return {}
    if isinstance(value, dict):
        return value
    model_dump = getattr(value, "model_dump", None)
    if callable(model_dump):
        try:
            dumped = model_dump(by_alias=True)
            if isinstance(dumped, dict):
                return dumped
        except Exception:
            pass
    if hasattr(value, "__dict__"):
        return {
            key: item for key, item in vars(value).items() if not key.startswith("_")
        }
    return {}


def _get_any(
    mapping: Mapping[str, Any], names: Iterable[str], default: Any = None
) -> Any:
    for name in names:
        if name in mapping and mapping[name] is not None:
            return mapping[name]
    return default


def _string_list(value: Any) -> list[str]:
    if not value:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, Iterable):
        result: list[str] = []
        for item in value:
            if isinstance(item, str):
                result.append(item)
            else:
                plain = _as_plain_dict(item)
                text = _get_any(plain, ("data", "goal", "message", "text"))
                if text is not None:
                    result.append(str(text))
        return result
    return [str(value)]


_PLACEHOLDER_SOURCE_PATTERNS = (
    re.compile(r"\bsorry\b"),
    re.compile(r"\badmit\b"),
    re.compile(r"\bplaceholder\b", re.IGNORECASE),
    re.compile(r"\baxiom\b"),
    re.compile(r"\bopaque\b"),
    re.compile(r"sorryAx"),
)
_SORRY_MESSAGE_PATTERN = re.compile(
    r"declaration uses (?:‘|'|`)?sorry(?:’|'|`)?", re.IGNORECASE
)
_UNSOLVED_GOALS_PATTERN = re.compile(
    r"unsolved goals?(?:\s*:)?\s*(?P<goals>.*)", re.IGNORECASE | re.DOTALL
)


@dataclass(frozen=True)
class BranchSubmission:
    """One student submission for one required list-split branch."""

    candidate_id: str
    branch_id: str
    code: str
    kind: str = "tactic"
    theorem_name: str | None = None
    metadata: dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not str(self.candidate_id).strip():
            raise ValueError("candidate_id must not be empty")
        if not str(self.branch_id).strip():
            raise ValueError("branch_id must not be empty")
        if self.kind not in {"tactic", "term", "command"}:
            raise ValueError(f"unsupported submission kind: {self.kind!r}")

    @property
    def code_hash(self) -> str:
        return code_fingerprint(self.code)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "BranchSubmission":
        return cls(
            candidate_id=str(data["candidate_id"]),
            branch_id=str(data["branch_id"]),
            code=str(data.get("code", "")),
            kind=str(data.get("kind", "tactic")),
            theorem_name=None
            if data.get("theorem_name") is None
            else str(data["theorem_name"]),
            metadata=dict(data.get("metadata") or {}),
        )


@dataclass
class BranchResult:
    """Persistent, candidate-scoped Lean status for one branch."""

    candidate_id: str
    branch_id: str
    status: BranchStatus
    code_hash: str
    result_id: str
    checked_at: str
    duration_ms: int
    session_id: str | None = None
    goal_count: int = 0
    goals: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    placeholders: list[str] = field(default_factory=list)
    proof_status: str | None = None
    lean_env: int | None = None
    runner: str = "lean-repl"
    reused_cache: bool = False
    spec_version: str = "1"
    title_zh: str | None = None
    proposition_zh: str | None = None

    @property
    def is_proved(self) -> bool:
        return self.status is BranchStatus.PROVED

    @property
    def status_label_zh(self) -> str:
        return STATUS_LABELS_ZH[self.status]

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["status"] = self.status.value
        data["is_proved"] = self.is_proved
        data["status_label_zh"] = self.status_label_zh
        return data

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "BranchResult":
        status_value = str(data.get("status", BranchStatus.UNKNOWN.value))
        try:
            status = BranchStatus(status_value)
        except ValueError:
            status = BranchStatus.UNKNOWN
        return cls(
            candidate_id=str(data["candidate_id"]),
            branch_id=str(data["branch_id"]),
            status=status,
            code_hash=str(data.get("code_hash", "")),
            result_id=str(
                data.get(
                    "result_id",
                    stable_result_id(
                        str(data["candidate_id"]),
                        str(data["branch_id"]),
                        str(data.get("code_hash", "")),
                    ),
                )
            ),
            checked_at=str(data.get("checked_at", "")),
            duration_ms=int(data.get("duration_ms", 0)),
            session_id=None
            if data.get("session_id") is None
            else str(data["session_id"]),
            goal_count=int(data.get("goal_count", 0)),
            goals=list(data.get("goals") or []),
            errors=list(data.get("errors") or []),
            warnings=list(data.get("warnings") or []),
            placeholders=list(data.get("placeholders") or []),
            proof_status=None
            if data.get("proof_status") is None
            else str(data["proof_status"]),
            lean_env=None if data.get("lean_env") is None else int(data["lean_env"]),
            runner=str(data.get("runner", "lean-repl")),
            reused_cache=bool(data.get("reused_cache", False)),
            spec_version=str(data.get("spec_version", "1")),
            title_zh=None if data.get("title_zh") is None else str(data["title_zh"]),
            proposition_zh=None
            if data.get("proposition_zh") is None
            else str(data["proposition_zh"]),
        )


@dataclass
class CandidateReport:
    candidate_id: str
    required_branch_ids: list[str]
    branches: dict[str, BranchResult]
    conjunction_passed: bool
    status: BranchStatus
    completed_branch_count: int
    checked_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "candidate_id": self.candidate_id,
            "required_branch_ids": list(self.required_branch_ids),
            "conjunction_passed": self.conjunction_passed,
            "status": self.status.value,
            "status_label_zh": STATUS_LABELS_ZH[self.status],
            "completed_branch_count": self.completed_branch_count,
            "checked_at": self.checked_at,
            "branches": {
                branch_id: result.to_dict()
                for branch_id, result in self.branches.items()
            },
        }


@dataclass
class CandidateSubmission:
    candidate_id: str
    branches: dict[str, BranchSubmission]

    def __post_init__(self) -> None:
        if not str(self.candidate_id).strip():
            raise ValueError("candidate_id must not be empty")
        normalized: dict[str, BranchSubmission] = {}
        for branch_id, submission in self.branches.items():
            if isinstance(submission, BranchSubmission):
                if submission.candidate_id != self.candidate_id:
                    raise ValueError(
                        f"branch {branch_id!r} belongs to {submission.candidate_id!r}, "
                        f"not candidate {self.candidate_id!r}"
                    )
                normalized[branch_id] = submission
            else:
                normalized[branch_id] = BranchSubmission(
                    candidate_id=self.candidate_id,
                    branch_id=branch_id,
                    code=str(submission),
                )
        self.branches = normalized

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "CandidateSubmission":
        candidate_id = str(data["candidate_id"])
        branches_data = data.get("branches", {})
        branches: dict[str, BranchSubmission] = {}
        for branch_id, branch_data in branches_data.items():
            if isinstance(branch_data, BranchSubmission):
                branches[branch_id] = branch_data
            elif isinstance(branch_data, Mapping):
                payload = dict(branch_data)
                payload.setdefault("candidate_id", candidate_id)
                payload.setdefault("branch_id", branch_id)
                branches[branch_id] = BranchSubmission.from_dict(payload)
            else:
                branches[branch_id] = BranchSubmission(
                    candidate_id, branch_id, str(branch_data)
                )
        return cls(candidate_id=candidate_id, branches=branches)


def aggregate_status(
    results: Mapping[str, BranchResult], required_branch_ids: Iterable[str]
) -> tuple[bool, BranchStatus, int]:
    required = list(required_branch_ids)
    present = [results[branch_id] for branch_id in required if branch_id in results]
    completed = sum(result.is_proved for result in present)
    passed = (
        len(required) > 0
        and len(present) == len(required)
        and completed == len(required)
    )
    if passed:
        return True, BranchStatus.PROVED, completed

    for branch_id in required:
        result = results.get(branch_id)
        if result is None:
            return False, BranchStatus.MISSING, completed
    for status in (
        BranchStatus.PLACEHOLDER,
        BranchStatus.OPEN_GOALS,
        BranchStatus.ERROR,
        BranchStatus.UNKNOWN,
    ):
        if any(result.status is status for result in present):
            return False, status, completed
    return False, BranchStatus.MISSING, completed


class BranchResultStore:
    """JSON-backed branch registry; safe to reopen after a session restart."""

    def __init__(
        self, path: str | Path | None = None, *, session_id: str | None = None
    ):
        self.path = Path(path) if path is not None else None
        self.session_id = session_id or f"session-{uuid4_hex()}"
        self._lock = threading.RLock()
        self._records: dict[str, dict[str, BranchResult]] = {}
        if self.path is not None and self.path.exists():
            self.load()

    def load(self) -> None:
        if self.path is None or not self.path.exists():
            return
        payload = json.loads(self.path.read_text(encoding="utf-8"))
        with self._lock:
            self.session_id = str(payload.get("session_id") or self.session_id)
            records = payload.get("records", {})
            self._records = {
                candidate_id: {
                    branch_id: BranchResult.from_dict(result_data)
                    for branch_id, result_data in branches.items()
                }
                for candidate_id, branches in records.items()
            }

    def _persist_locked(self) -> None:
        if self.path is None:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "version": STORE_VERSION,
            "session_id": self.session_id,
            "updated_at": utc_now_iso(),
            "records": {
                candidate_id: {
                    branch_id: result.to_dict()
                    for branch_id, result in branches.items()
                }
                for candidate_id, branches in self._records.items()
            },
        }
        temporary = self.path.with_name(f".{self.path.name}.{os.getpid()}.tmp")
        temporary.write_text(
            json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True),
            encoding="utf-8",
        )
        os.replace(temporary, self.path)

    def put(self, result: BranchResult) -> None:
        with self._lock:
            self._records.setdefault(result.candidate_id, {})[result.branch_id] = result
            self._persist_locked()

    def get(self, candidate_id: str, branch_id: str) -> BranchResult | None:
        with self._lock:
            return self._records.get(candidate_id, {}).get(branch_id)

    def candidate_results(self, candidate_id: str) -> dict[str, BranchResult]:
        with self._lock:
            return dict(self._records.get(candidate_id, {}))

    def candidate_ids(self) -> list[str]:
        with self._lock:
            return sorted(self._records)

    def all_results(self) -> dict[str, dict[str, BranchResult]]:
        with self._lock:
            return {
                candidate_id: dict(branches)
                for candidate_id, branches in self._records.items()
            }

    def report(
        self, candidate_id: str, required_branch_ids: Iterable[str]
    ) -> CandidateReport:
        required = list(required_branch_ids)
        results = self.candidate_results(candidate_id)
        passed, status, completed = aggregate_status(results, required)
        return CandidateReport(
            candidate_id=candidate_id,
            required_branch_ids=required,
            branches=results,
            conjunction_passed=passed,
            status=status,
            completed_branch_count=completed,
            checked_at=utc_now_iso(),
        )

    def clear(self) -> None:
        with self._lock:
            self._records.clear()
            if self.path is not None and self.path.exists():
                self.path.unlink()


def uuid4_hex() -> str:
    import uuid

    return uuid.uuid4().hex[:12]


def inspect_lean_response(response: Any, submitted_code: str = "") -> dict[str, Any]:
    """Classify a Lean REPL response using only observable Lean evidence."""

    data = _as_plain_dict(response)
    if set(data.keys()) == {"message"} and not any(
        key in data for key in ("messages", "sorries", "goals")
    ):
        return {
            "status": BranchStatus.ERROR,
            "goal_count": 0,
            "goals": [],
            "errors": [str(data.get("message") or "Lean REPL error")],
            "warnings": [],
            "placeholders": [],
            "proof_status": None,
            "lean_env": None,
        }

    # Structured messages preserve severity; plain strings are handled below where needed.
    raw_messages = (
        data.get("messages") if isinstance(data.get("messages"), list) else []
    )
    errors: list[str] = []
    warnings: list[str] = []
    unsolved_goal_texts: list[str] = []

    for raw_message in raw_messages:
        message = _as_plain_dict(raw_message)
        severity = str(_get_any(message, ("severity", "level"), "")).lower()
        text = str(_get_any(message, ("data", "message", "text"), ""))
        if severity == "error":
            errors.append(text or "Lean error")
            match = _UNSOLVED_GOALS_PATTERN.search(text)
            if match:
                remainder = match.group("goals").strip()
                goal_lines = [
                    line.strip() for line in remainder.splitlines() if line.strip()
                ]
                unsolved_goal_texts.extend(goal_lines or ["unsolved goals"])
        elif severity in {"warning", "warn"}:
            warnings.append(text)

    sorries = data.get("sorries") if isinstance(data.get("sorries"), list) else []
    placeholder_evidence: list[str] = []
    for sorry in sorries:
        sorry_data = _as_plain_dict(sorry)
        goal = _get_any(sorry_data, ("goal",))
        placeholder_evidence.append(f"lean-sorry:{goal}" if goal else "lean-sorry")

    clean_code = strip_lean_comments(submitted_code)
    for pattern in _PLACEHOLDER_SOURCE_PATTERNS:
        match = pattern.search(clean_code)
        if match:
            token = match.group(0)
            placeholder_evidence.append(f"source:{token}")

    for warning in warnings:
        if _SORRY_MESSAGE_PATTERN.search(warning) or "sorryAx" in warning:
            placeholder_evidence.append(f"lean-warning:{warning}")

    goals = _string_list(_get_any(data, ("goals",), []))
    proof_status = _get_any(data, ("proofStatus", "proof_status"))
    proof_status_text = str(proof_status) if proof_status is not None else None

    if (
        not unsolved_goal_texts
        and proof_status_text
        and proof_status_text.lower().startswith("incomplete")
    ):
        if "sorry" not in proof_status_text.lower():
            unsolved_goal_texts.extend(goals or [proof_status_text])

    if goals and not unsolved_goal_texts:
        unsolved_goal_texts.extend(goals)

    lean_env = _get_any(data, ("env",))
    try:
        lean_env_value = int(lean_env) if lean_env is not None else None
    except (TypeError, ValueError):
        lean_env_value = None

    unique_placeholders = list(dict.fromkeys(placeholder_evidence))
    unique_goals = list(dict.fromkeys(unsolved_goal_texts))
    unique_errors = list(dict.fromkeys(error for error in errors if error))
    unique_warnings = list(dict.fromkeys(warning for warning in warnings if warning))

    if unique_placeholders:
        status = BranchStatus.PLACEHOLDER
    elif unique_goals or any(
        "unsolved goals" in error.lower() for error in unique_errors
    ):
        status = BranchStatus.OPEN_GOALS
    elif unique_errors:
        status = BranchStatus.ERROR
    else:
        status = BranchStatus.PROVED

    return {
        "status": status,
        "goal_count": len(unique_goals),
        "goals": unique_goals,
        "errors": unique_errors,
        "warnings": unique_warnings,
        "placeholders": unique_placeholders,
        "proof_status": proof_status_text,
        "lean_env": lean_env_value,
    }


class BranchProofVerifier:
    """Verify branches through one reusable hot Lean runner."""

    def __init__(
        self,
        runner: CommandRunner,
        store: BranchResultStore | None = None,
        *,
        spec_version: str = "1",
        clock: Callable[[], float] = time.perf_counter,
    ):
        self.runner = runner
        self.store = store or BranchResultStore()
        self.spec_version = spec_version
        self._clock = clock
        self.runner_name = getattr(runner, "name", None) or type(runner).__name__

    def render_command(
        self, submission: BranchSubmission, statement: "BranchStatement | None" = None
    ) -> str:
        if submission.kind == "command" or statement is None:
            return submission.code

        branch_id = submission.branch_id
        suffix = submission.code_hash[:12]
        theorem_name = submission.theorem_name or f"__list_split_{branch_id}_{suffix}"
        if submission.kind == "term":
            body = normalize_code(submission.code)
            return f"theorem {theorem_name} {statement.signature} : {statement.conclusion} := {body}\n"

        body_lines = (
            normalize_code(submission.code).split("\n")
            if normalize_code(submission.code)
            else [""]
        )
        indented_body = "\n".join(f"  {line}" if line else "" for line in body_lines)
        return (
            f"theorem {theorem_name} {statement.signature} : {statement.conclusion} := by\n"
            f"{indented_body}\n"
        )

    def verify_branch(
        self,
        candidate_id: str,
        branch_id: str,
        code: str | BranchSubmission | None = None,
        *,
        kind: str = "tactic",
        statement: "BranchStatement | None" = None,
        use_cache: bool = True,
        runner_name: str | None = None,
    ) -> BranchResult:
        if isinstance(code, BranchSubmission):
            submission = code
        elif code is None:
            existing = self.store.get(candidate_id, branch_id)
            if existing is None:
                raise ValueError(
                    f"no submission supplied and no stored result for {candidate_id}/{branch_id}"
                )
            return existing
        else:
            submission = BranchSubmission(candidate_id, branch_id, code, kind=kind)

        cached = self.store.get(submission.candidate_id, submission.branch_id)
        if (
            use_cache
            and cached is not None
            and cached.code_hash == submission.code_hash
            and cached.status is not BranchStatus.UNKNOWN
        ):
            return replace(cached, reused_cache=True)

        command = self.render_command(submission, statement)
        started = self._clock()
        branch_title = statement.title_zh if statement is not None else None
        branch_proposition = statement.proposition_zh if statement is not None else None
        try:
            response = self.runner.run_command(command)
            inspection = inspect_lean_response(response, command)
            status = inspection["status"]
            errors = inspection["errors"]
            goals = inspection["goals"]
            goal_count = inspection["goal_count"]
            warnings = inspection["warnings"]
            placeholders = inspection["placeholders"]
            proof_status = inspection["proof_status"]
            lean_env = inspection["lean_env"]
        except (
            Exception
        ) as exc:  # A broken hot process is an unknown state, never a proof.
            elapsed_ms = max(0, int((self._clock() - started) * 1000))
            result = BranchResult(
                candidate_id=submission.candidate_id,
                branch_id=submission.branch_id,
                status=BranchStatus.UNKNOWN,
                code_hash=submission.code_hash,
                result_id=stable_result_id(
                    submission.candidate_id,
                    submission.branch_id,
                    submission.code_hash,
                    self.spec_version,
                ),
                checked_at=utc_now_iso(),
                duration_ms=elapsed_ms,
                session_id=self.store.session_id,
                errors=[f"{type(exc).__name__}: {exc}"],
                runner=runner_name or self.runner_name,
                spec_version=self.spec_version,
                title_zh=branch_title,
                proposition_zh=branch_proposition,
            )
            self.store.put(result)
            return result

        elapsed_ms = max(0, int((self._clock() - started) * 1000))
        result = BranchResult(
            candidate_id=submission.candidate_id,
            branch_id=submission.branch_id,
            status=status,
            code_hash=submission.code_hash,
            result_id=stable_result_id(
                submission.candidate_id,
                submission.branch_id,
                submission.code_hash,
                self.spec_version,
            ),
            checked_at=utc_now_iso(),
            duration_ms=elapsed_ms,
            session_id=self.store.session_id,
            goal_count=goal_count,
            goals=goals,
            errors=errors,
            warnings=warnings,
            placeholders=placeholders,
            proof_status=proof_status,
            lean_env=lean_env,
            runner=runner_name or self.runner_name,
            spec_version=self.spec_version,
            title_zh=branch_title,
            proposition_zh=branch_proposition,
        )
        self.store.put(result)
        return result

    def verify_candidate(
        self,
        candidate: CandidateSubmission | Mapping[str, Any],
        required_branch_ids: Iterable[str] = DEFAULT_REQUIRED_BRANCHES,
        *,
        statements: Mapping[str, "BranchStatement"] | None = None,
        use_cache: bool = True,
    ) -> CandidateReport:
        if isinstance(candidate, CandidateSubmission):
            payload = candidate
        else:
            payload = CandidateSubmission.from_dict(candidate)

        for branch_id in required_branch_ids:
            submission = payload.branches.get(branch_id)
            if submission is None:
                continue
            statement = statements.get(branch_id) if statements else None
            self.verify_branch(
                submission.candidate_id,
                submission.branch_id,
                submission,
                statement=statement,
                use_cache=use_cache,
            )

        return self.store.report(payload.candidate_id, required_branch_ids)

    def verify_batch(
        self,
        candidates: Iterable[CandidateSubmission | Mapping[str, Any]],
        required_branch_ids: Iterable[str] = DEFAULT_REQUIRED_BRANCHES,
        *,
        statements: Mapping[str, "BranchStatement"] | None = None,
        use_cache: bool = True,
    ) -> list[CandidateReport]:
        reports: list[CandidateReport] = []
        for candidate in candidates:
            reports.append(
                self.verify_candidate(
                    candidate,
                    required_branch_ids=required_branch_ids,
                    statements=statements,
                    use_cache=use_cache,
                )
            )
        return reports


@dataclass(frozen=True)
class BranchStatement:
    branch_id: str
    title_zh: str
    proposition_zh: str
    signature: str
    conclusion: str


class LeanInteractCommandRunner:
    """Adapter using one existing ``lean_interact.server.LeanServer`` hot process."""

    def __init__(
        self, server: Any, *, timeout: float | None = None, declarations: bool = False
    ):
        self.server = server
        self.timeout = timeout
        self.declarations = declarations
        self.name = "lean-repl-hot-process"

    def run_command(self, code: str) -> Any:
        from lean_interact.interface import Command

        request = Command(cmd=code, declarations=self.declarations)
        return self.server.run(request, timeout=self.timeout)


class CallableCommandRunner:
    """Small adapter for tests or custom process clients."""

    def __init__(self, callback: Callable[[str], Any]):
        self.callback = callback

    def run_command(self, code: str) -> Any:
        return self.callback(code)
