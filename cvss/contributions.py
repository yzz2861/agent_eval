"""Exact marginal contribution analysis for finite sets of CVSS controls."""

import math
from collections import namedtuple


class Control(namedtuple("Control", "name team changes prerequisites exclusive_with")):
    """A control that assigns one or more CVSS metrics to new values."""

    __slots__ = ()

    def __new__(cls, name, team, changes, prerequisites=None, exclusive_with=None):
        prerequisites = tuple(prerequisites or ())
        exclusive_with = tuple(exclusive_with or ())
        if not name:
            raise ValueError("Control name must not be empty")
        if not team:
            raise ValueError("Control team must not be empty")
        if not changes:
            raise ValueError("Control '{0}' must change at least one metric".format(name))
        if name in prerequisites:
            raise ValueError("Control '{0}' cannot require itself".format(name))
        if name in exclusive_with:
            raise ValueError("Control '{0}' cannot be mutually exclusive with itself".format(name))
        return super(Control, cls).__new__(
            cls, name, team, dict(changes), prerequisites, exclusive_with
        )


ControlApplication = namedtuple(
    "ControlApplication",
    "control applied reason score_before score_after marginal_contribution score_delta",
)
SequenceResult = namedtuple(
    "SequenceResult",
    "sequence weight applications initial_score final_score total_contribution",
)
ContributionAnalysis = namedtuple(
    "ContributionAnalysis",
    "control_contributions team_contributions sequence_results initial_score final_score "
    "total_contribution",
)


def cvss_score_function(cvss_class, score_index=0, prefix=None):
    """Create a scoring callback that rebuilds a CVSS object for each metric state."""

    def score(metrics):
        vector = "/".join("{0}:{1}".format(metric, value) for metric, value in metrics.items())
        if prefix is not None:
            vector = prefix + vector
        return cvss_class(vector).scores()[score_index]

    return score


def _validate_controls(controls):
    names = set()
    for control in controls:
        if not isinstance(control, Control):
            raise TypeError("All controls must be Control instances")
        if control.name in names:
            raise ValueError("Duplicate control name '{0}'".format(control.name))
        names.add(control.name)

    for control in controls:
        unknown = set(control.prerequisites) - names
        if unknown:
            raise ValueError(
                "Control '{0}' has unknown prerequisites: {1}".format(
                    control.name, ", ".join(sorted(unknown))
                )
            )
        unknown = set(control.exclusive_with) - names
        if unknown:
            raise ValueError(
                "Control '{0}' has unknown exclusive controls: {1}".format(
                    control.name, ", ".join(sorted(unknown))
                )
                )


def _exclusive_controls(controls):
    exclusive = {control.name: set() for control in controls}
    for control in controls:
        for other_name in control.exclusive_with:
            exclusive[control.name].add(other_name)
            exclusive[other_name].add(control.name)
    return exclusive


def _normalized_sequence_distribution(sequence_distribution, controls_by_name):
    if not sequence_distribution:
        raise ValueError("Sequence distribution must not be empty")

    distribution = []
    total_weight = 0.0
    for item in sequence_distribution:
        if isinstance(item, tuple) and len(item) == 2:
            sequence, weight = item
        else:
            sequence, weight = item, 1.0
        sequence = tuple(sequence)
        unknown = set(sequence) - set(controls_by_name)
        if unknown:
            raise ValueError("Sequence contains unknown controls: {0}".format(", ".join(unknown)))
        if len(sequence) != len(set(sequence)):
            raise ValueError(
                "Sequence contains a repeated control: {0}".format(", ".join(sequence))
            )
        weight = float(weight)
        if weight < 0.0:
            raise ValueError("Sequence weights must not be negative")
        distribution.append((sequence, weight))
        total_weight += weight

    if total_weight <= 0.0:
        raise ValueError("Sequence distribution must have a positive total weight")
    return [(sequence, weight / total_weight) for sequence, weight in distribution]


def _application_failure(control, score, reason):
    return ControlApplication(control, False, reason, score, score, 0.0, 0.0)


def _apply_sequence(
    sequence, weight, controls_by_name, exclusive, initial_metrics, score_function
):
    metrics = dict(initial_metrics)
    applied = set()
    applications = []
    initial_score = score_function(metrics)
    current_score = initial_score

    for name in sequence:
        control = controls_by_name[name]
        missing = [item for item in control.prerequisites if item not in applied]
        if missing:
            reason = "missing prerequisites: {0}".format(", ".join(missing))
            applications.append(_application_failure(control, current_score, reason))
            continue

        blocked = [item for item in exclusive[control.name] if item in applied]
        if blocked:
            reason = "exclusive controls already applied: {0}".format(", ".join(blocked))
            applications.append(_application_failure(control, current_score, reason))
            continue

        candidate_metrics = dict(metrics)
        candidate_metrics.update(control.changes)
        try:
            next_score = score_function(candidate_metrics)
        except Exception as error:
            reason = "score function rejected control: {0}".format(error)
            applications.append(_application_failure(control, current_score, reason))
            continue

        score_delta = next_score - current_score
        applications.append(
            ControlApplication(
                control,
                True,
                None,
                current_score,
                next_score,
                current_score - next_score,
                score_delta,
            )
        )
        metrics = candidate_metrics
        applied.add(name)
        current_score = next_score

    return SequenceResult(
        sequence,
        weight,
        tuple(applications),
        initial_score,
        current_score,
        initial_score - current_score,
    )


def marginal_contributions(
    initial_metrics,
    controls,
    sequence_distribution,
    score_function,
    use_memoization=True,
):
    """Compute exact weighted marginal contributions using the supplied scoring algorithm."""
    controls = tuple(controls)
    _validate_controls(controls)
    controls_by_name = {control.name: control for control in controls}
    exclusive = _exclusive_controls(controls)
    distribution = _normalized_sequence_distribution(
        sequence_distribution, controls_by_name
    )

    if use_memoization:
        cache = {}

        def cached_score(metrics):
            key = tuple(sorted(metrics.items()))
            if key not in cache:
                cache[key] = score_function(metrics)
            return cache[key]

        scoring_function = cached_score
    else:
        scoring_function = score_function

    sequence_results = tuple(
        _apply_sequence(
            sequence,
            weight,
            controls_by_name,
            exclusive,
            initial_metrics,
            scoring_function,
        )
        for sequence, weight in distribution
    )

    control_terms = {control.name: [] for control in controls}
    team_terms = {control.team: [] for control in controls}
    for result in sequence_results:
        for application in result.applications:
            contribution = result.weight * application.marginal_contribution
            control_terms[application.control.name].append(contribution)
            team_terms[application.control.team].append(contribution)

    control_contributions = {
        name: math.fsum(terms) for name, terms in control_terms.items()
    }
    team_contributions = {name: math.fsum(terms) for name, terms in team_terms.items()}
    initial_score = sequence_results[0].initial_score
    final_score = math.fsum(
        result.weight * result.final_score for result in sequence_results
    )
    total_contribution = math.fsum(
        result.weight * result.total_contribution for result in sequence_results
    )
    return ContributionAnalysis(
        control_contributions,
        team_contributions,
        sequence_results,
        initial_score,
        final_score,
        total_contribution,
    )


def exhaustive_marginal_contributions(
    initial_metrics, controls, sequence_distribution, score_function
):
    """Brute-force oracle that invokes the real scoring function without caching."""
    return marginal_contributions(
        initial_metrics,
        controls,
        sequence_distribution,
        score_function,
        use_memoization=False,
    )


def enumerate_permutation_distribution(controls):
    """Uniform distribution over every permutation, including constraint failures."""
    from itertools import permutations

    names = [control.name for control in controls]
    return [(sequence, 1.0) for sequence in permutations(names)]
