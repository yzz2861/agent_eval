from __future__ import annotations

import argparse
import json
from typing import List, Optional

from .analysis import analyze_case, render_report
from .greenhouse import GREENHOUSE_SAMPLES, GreenhouseFeeInterface
from .report import render_markdown
from .samples import boundary_samples
from .sqlite_verify import render_verification, verify_with_sqlite


def _parse_sample(text: str):
    lowered = text.strip().lower()
    if lowered in {"null", "none", "nan"}:
        return None
    if lowered in {"true", "false"}:
        return lowered == "true"
    try:
        number = float(lowered)
    except ValueError:
        return text.strip()
    return int(number) if number.is_integer() else number


def _parse_samples(text: str) -> List[object]:
    return [_parse_sample(part) for part in text.split(",") if part.strip()]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m greenhouse_fee",
        description="Read-only coverage report for the greenhouse fee CASE builder.",
    )
    parser.add_argument("--json", action="store_true", help="print machine-readable JSON")
    parser.add_argument(
        "--samples",
        help="comma-separated boundary samples (use 'null' for NULL); defaults to the supplied set",
    )
    parser.add_argument(
        "--auto-samples",
        action="store_true",
        help="derive samples around every analysed threshold instead of the supplied set",
    )
    parser.add_argument("--delta", type=float, default=0.5, help="offset used by --auto-samples")
    parser.add_argument("--markdown", metavar="PATH", help="write a markdown report to PATH")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    interface = GreenhouseFeeInterface()
    case = interface.build_case()
    analysis = analyze_case(case)

    if args.samples:
        samples = _parse_samples(args.samples)
    elif args.auto_samples:
        samples = boundary_samples(case, delta=args.delta)
    else:
        samples = list(GREENHOUSE_SAMPLES)

    predictions = [analysis.predict(sample) for sample in samples]
    verification = verify_with_sqlite(case, samples, analysis=analysis)

    if args.markdown:
        with open(args.markdown, "w", encoding="utf-8") as handle:
            handle.write(render_markdown(analysis, verification, predictions) + "\n")

    if args.json:
        payload = {
            "analysis": analysis.to_dict(),
            "predictions": [prediction.to_dict() for prediction in predictions],
            "verification": verification.to_dict(),
        }
        print(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=False))
        return 0 if verification.all_certain_match else 1

    print(render_report(analysis, predictions))
    print("")
    print(render_verification(verification))
    return 0 if verification.all_certain_match else 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
