from dataclasses import dataclass, field
from itertools import product
from typing import Iterable, Optional, Sequence, Tuple

from .cpe import CPE
from .cpe2_3_wfn import CPE2_3_WFN
from .cpeset2_3 import CPESet2_3


STATUS_ACCEPTABLE = "acceptable"
STATUS_MINOR_CHANGE = "minor_change"
STATUS_SUPPORT_UNKNOWN = "support_unknown"
STATUS_UNAVAILABLE = "unavailable"


@dataclass(frozen=True)
class Alternative:
    cpe: str
    minor_change: bool = False
    requires: Tuple[str, ...] = ()
    conflicts: Tuple[str, ...] = ()
    label: Optional[str] = None

    @classmethod
    def from_dict(cls, value) -> "Alternative":
        if isinstance(value, cls):
            return value
        if isinstance(value, str):
            return cls(cpe=value)
        return cls(
            cpe=value["cpe"],
            minor_change=bool(value.get("minor_change", False)),
            requires=tuple(value.get("requires", ())),
            conflicts=tuple(value.get("conflicts", ())),
            label=value.get("label"),
        )


@dataclass(frozen=True)
class AlternativeResult:
    alternative: Alternative
    status: str
    reasons: Tuple[str, ...] = ()


@dataclass(frozen=True)
class CombinationResult:
    status: str
    alternatives: Tuple[AlternativeResult, ...]
    reasons: Tuple[str, ...] = ()

    @property
    def labels(self) -> Tuple[str, ...]:
        return tuple(
            result.alternative.label
            if result.alternative.label is not None
            else result.alternative.cpe
            for result in self.alternatives
        )


@dataclass
class AlternativeSolver:
    affected_cpes: Sequence[str]
    support_directory: Sequence[str]
    rejected_combinations: Tuple[Tuple[str, ...], ...] = field(
        default_factory=tuple
    )

    def __post_init__(self) -> None:
        self.affected_set = self._build_set(self.affected_cpes)
        self.support_set = self._build_set(self.support_directory)
        normalised_rejections = []
        for combination in self.rejected_combinations:
            normalised_rejections.append(tuple(sorted(combination)))
        self.rejected_combinations = tuple(normalised_rejections)

    @staticmethod
    def _build_set(cpes: Iterable[str]) -> CPESet2_3:
        cpe_set = CPESet2_3()
        for value in cpes:
            cpe_set.append(CPE(value))
        return cpe_set

    @staticmethod
    def _as_wfn(cpe: str) -> CPE2_3_WFN:
        return CPE2_3_WFN(CPE(cpe).as_wfn())

    def _matches_set(
        self, cpe_set: CPESet2_3, candidate: str
    ) -> bool:
        if len(cpe_set) == 0:
            return False
        return cpe_set.name_match(self._as_wfn(candidate))

    def _is_affected(self, candidate: str) -> bool:
        return self._matches_set(self.affected_set, candidate)

    def _is_supported(self, candidate: str) -> bool:
        return self._matches_set(self.support_set, candidate)

    def evaluate_alternative(
        self, alternative: Alternative
    ) -> AlternativeResult:
        if self._is_affected(alternative.cpe):
            return AlternativeResult(
                alternative=alternative,
                status=STATUS_UNAVAILABLE,
                reasons=("matches a known affected CPE",),
            )

        if not self._is_supported(alternative.cpe):
            return AlternativeResult(
                alternative=alternative,
                status=STATUS_SUPPORT_UNKNOWN,
                reasons=("not found in the caller support directory",),
            )

        status = (
            STATUS_MINOR_CHANGE
            if alternative.minor_change
            else STATUS_ACCEPTABLE
        )
        reasons = (
            ("requires a minor integration change",)
            if alternative.minor_change
            else ()
        )
        return AlternativeResult(alternative, status, reasons)

    def _combination_violations(
        self, alternatives: Sequence[Alternative]
    ) -> Tuple[str, ...]:
        labels = {
            alternative.label
            if alternative.label is not None
            else alternative.cpe
            for alternative in alternatives
        }
        violations = []

        for alternative in alternatives:
            for required in alternative.requires:
                if required not in labels:
                    violations.append(
                        "{0} requires {1}".format(
                            alternative.label or alternative.cpe, required
                        )
                    )

            for conflict in alternative.conflicts:
                if conflict in labels:
                    violations.append(
                        "{0} conflicts with {1}".format(
                            alternative.label or alternative.cpe, conflict
                        )
                    )

        for rejected in self.rejected_combinations:
            if set(rejected).issubset(labels):
                violations.append(
                    "combination {0} is explicitly rejected".format(
                        ", ".join(rejected)
                    )
                )

        if len(labels) != len(alternatives):
            violations.append(
                "duplicate alternatives cannot form a combination"
            )

        return tuple(violations)

    @staticmethod
    def _combine_status(results: Sequence[AlternativeResult]) -> str:
        statuses = {result.status for result in results}
        if STATUS_UNAVAILABLE in statuses:
            return STATUS_UNAVAILABLE
        if STATUS_SUPPORT_UNKNOWN in statuses:
            return STATUS_SUPPORT_UNKNOWN
        if STATUS_MINOR_CHANGE in statuses:
            return STATUS_MINOR_CHANGE
        return STATUS_ACCEPTABLE

    def solve(
        self, groups: Sequence[Sequence]
    ) -> Tuple[CombinationResult, ...]:
        normalised_groups = [
            [Alternative.from_dict(item) for item in group]
            for group in groups
        ]
        combinations = []

        for selection in product(*normalised_groups):
            results = tuple(
                self.evaluate_alternative(alternative)
                for alternative in selection
            )
            status = self._combine_status(results)
            reasons = tuple(
                reason
                for result in results
                for reason in result.reasons
            )

            violations = self._combination_violations(selection)
            if violations:
                status = STATUS_UNAVAILABLE
                reasons = reasons + violations

            combinations.append(CombinationResult(status, results, reasons))

        return tuple(combinations)

    def best_available(
        self, groups: Sequence[Sequence]
    ) -> Optional[CombinationResult]:
        for preferred_status in (
            STATUS_ACCEPTABLE,
            STATUS_MINOR_CHANGE,
            STATUS_SUPPORT_UNKNOWN,
        ):
            for combination in self.solve(groups):
                if combination.status == preferred_status:
                    return combination
        return None
