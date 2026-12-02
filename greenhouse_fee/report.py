from __future__ import annotations

from typing import Optional, Sequence

from .analysis import CaseAnalysis, Prediction
from .sqlite_verify import VerificationReport


def _cell(value: object) -> str:
    if value is None:
        return "NULL"
    return str(value).replace("|", "\\|")


def render_markdown(
    analysis: CaseAnalysis,
    verification: Optional[VerificationReport] = None,
    predictions: Optional[Sequence[Prediction]] = None,
) -> str:
    lines = []
    lines.append("# Greenhouse fee CASE coverage report")
    lines.append("")
    lines.append("- Analysis field: `%s`" % analysis.field)
    lines.append("- Original builder preserved (not mutated): `%s`" % analysis.builder_preserved)
    lines.append("- Original builder SQL: `%s`" % analysis.original_sql)
    lines.append("")

    lines.append("## Per-WHEN coverage")
    lines.append("")
    lines.append(
        "| WHEN | source condition | result | intended | reachable | uncovered (shadowed) "
        "| source WHENs | unknown | fully masked |"
    )
    lines.append("| ---: | --- | --- | --- | --- | --- | --- | --- | :---: |")
    for when in analysis.whens:
        sources = ", ".join("#%d" % item for item in when.uncovered_sources) or "-"
        unknown = when.unknown.format() if when.unknown else "∅"
        if when.unknown_reasons:
            unknown += " (%s)" % "; ".join(when.unknown_reasons)
        lines.append(
            "| %d | `%s` | `%s` | `%s` | `%s` | `%s` | %s | `%s` | %s |"
            % (
                when.ordinal,
                _cell(when.condition_sql),
                _cell(when.result_sql),
                _cell(when.intended.format()),
                _cell(when.reachable.format()),
                _cell(when.uncovered.format() if when.uncovered else "∅"),
                sources,
                _cell(unknown),
                "yes" if when.fully_masked else "no",
            )
        )
    lines.append("")
    lines.append("## Global coverage")
    lines.append("")
    lines.append("- Covered by at least one WHEN: `%s`" % analysis.covered.format())
    lines.append("- Gaps not covered by any WHEN: `%s`" % analysis.uncovered.format())
    lines.append("- ELSE reachable over: `%s`" % analysis.else_reachable.format())
    lines.append("- ELSE result: `%s`" % (analysis.else_sql if analysis.else_sql is not None else "<none: SQL NULL>"))
    lines.append("")

    if analysis.warnings:
        lines.append("## Warnings")
        lines.append("")
        for warning in analysis.warnings:
            lines.append("- %s" % warning)
        lines.append("")

    if predictions is not None:
        lines.append("## Static predictions for supplied boundary samples")
        lines.append("")
        lines.append("| sample | predicted WHEN | predicted result | certain |")
        lines.append("| ---: | ---: | --- | :---: |")
        for prediction in predictions:
            lines.append(
                "| %s | %s | `%s` | %s |"
                % (
                    _cell(prediction.sample),
                    _cell(prediction.branch),
                    _cell(prediction.result if prediction.result_resolved else "<unresolved>"),
                    "yes" if prediction.certain else "no",
                )
            )
        lines.append("")

    if verification is not None:
        lines.append("## SQLite execution verification")
        lines.append("")
        lines.append("- Generated SELECT: `%s`" % verification.sql)
        lines.append("- Certain rows matching SQLite: `%s`" % ("all" if verification.all_certain_match else "NO"))
        lines.append("- Mismatches: %d; unresolved: %d" % (verification.mismatches, verification.unresolved))
        lines.append("")
        lines.append("| sample | stored value | SQLite result | predicted WHEN | predicted result | match |")
        lines.append("| ---: | ---: | --- | ---: | --- | :---: |")
        for row in verification.rows:
            match = "n/a" if row.matches is None else ("yes" if row.matches else "NO")
            lines.append(
                "| %s | %s | `%s` | %s | `%s` | %s |"
                % (
                    _cell(row.sample),
                    _cell(row.sqlite_value),
                    _cell(row.sqlite_result),
                    _cell(row.prediction.branch),
                    _cell(row.prediction.result if row.prediction.result_resolved else "<unresolved>"),
                    match,
                )
            )
        lines.append("")

    lines.append("## Conclusions")
    lines.append("")
    masked = [when for when in analysis.whens if when.fully_masked]
    if masked:
        for when in masked:
            lines.append(
                "- WHEN #%d (`%s` -> `%s`) is fully masked; its intended range `%s` is already claimed by %s."
                % (
                    when.ordinal,
                    when.condition_sql,
                    when.result_sql,
                    when.intended.format(),
                    ", ".join("WHEN #%d" % item for item in when.uncovered_sources) or "earlier branches",
                )
            )
    else:
        lines.append("- No WHEN branch is fully masked.")
    lines.append(
        "- Every numeric temperature difference is covered by at least one WHEN: `%s`."
        % ("yes" if analysis.uncovered.format() == "{NULL}" or analysis.uncovered.is_empty else "no")
    )
    lines.append(
        "- Values reaching ELSE/NULL: `%s`. The offline assumption that every temperature difference "
        "hits a fee tier %s."
        % (
            analysis.uncovered.format(),
            "holds for numeric inputs" if analysis.uncovered.format() in ("∅", "{NULL}") else "does not hold",
        )
    )
    return "\n".join(lines)
