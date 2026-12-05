#!/usr/bin/env python3
"""Verify the weekly announcement evaluation layer end to end.

Demonstrates the task acceptance properties:

1. Each roster group emits exactly one announcement per local week, chosen by
   plan priority (smaller priority number wins).
2. Two adjacent short windows [t0, t1) and [t1, t2) concatenate to the same
   candidate instance batch as the covering window [t0, t2).
3. Shuffling plan order while priorities stay unchanged yields the same
   canonical result.

The script also prints the auditable skip reasons, explicitly identifying
which candidate landed on the local weekend and why it was skipped.

Run:  .venv/bin/python scripts/verify_announcement_windows.py
"""

from __future__ import annotations

import random
import sys
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

SRC = Path(__file__).resolve().parents[1] / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from croniter.announcement_eval import (  # noqa: E402
    NotificationPlan,
    WeekendPolicy,
    evaluate_schedule,
    evaluate_schedule_windows,
    expand_group,
    expand_windows,
)

SH = ZoneInfo("Asia/Shanghai")
# 2026-12-07 is Monday; the seam 2026-12-14 is itself a Monday midnight match.
MON = datetime(2026, 12, 7, 0, 0, tzinfo=SH)
SEAM = datetime(2026, 12, 14, 0, 0, tzinfo=SH)
END = datetime(2026, 12, 21, 0, 0, tzinfo=SH)


def build_plans():
    return [
        NotificationPlan(plan_id="mon-midnight", cron="0 0 * * 1", priority=4),
        NotificationPlan(plan_id="mon-kickoff", cron="0 9 * * 1", priority=1),
        NotificationPlan(plan_id="weekday-nine", cron="0 9 * * 1-5", priority=3),
        NotificationPlan(plan_id="fri-wrap", cron="0 18 * * 5", priority=2),
        NotificationPlan(plan_id="sat-standby", cron="0 10 * * 6", priority=2),
        NotificationPlan(plan_id="sun-night", cron="0 20 * * 0", priority=1),
    ]


def main() -> int:
    plans = build_plans()
    windows = [(MON, SEAM), (SEAM, END)]

    print("== 1. two short windows vs one covering window ==")
    full_candidates = expand_group(plans, MON, END, timezone=SH)
    stitched = expand_windows(plans, windows, timezone=SH)
    print(f"full window candidates : {len(full_candidates)}")
    print(f"two-window concat batch: {len(stitched)}")
    assert stitched == full_candidates, "window concatenation produced a different batch"
    seam_matches = [candidate for candidate in stitched if candidate.at == SEAM]
    assert len(seam_matches) == 1 and seam_matches[0].plan_id == "mon-midnight"
    print("PASS: concatenated instances are identical, seam match counted once")

    full_result = evaluate_schedule("roster-demo", plans, MON, END, timezone=SH)
    windowed_result = evaluate_schedule_windows("roster-demo", plans, windows, timezone=SH)
    assert windowed_result.signature() == full_result.signature()
    assert windowed_result.announcements == full_result.announcements
    print("PASS: pooled two-window merge equals the single-window evaluation")

    print()
    print("== 2. order independence (priorities unchanged) ==")
    rng = random.Random(20261206)
    shuffled = list(plans)
    rng.shuffle(shuffled)
    shuffled_result = evaluate_schedule("roster-demo", shuffled, MON, END, timezone=SH)
    assert shuffled_result.signature() == full_result.signature()
    print("PASS: shuffled plan order yields the same canonical result")

    print()
    print("== 3. weekly decisions and skip audit (default priority policy) ==")
    for decision in full_result.decisions:
        announcement = decision.announcement
        print()
        print(
            f"[{decision.cycle.cycle_id}] {decision.cycle.label} "
            f"candidates={len(decision.candidates)}"
        )
        if announcement is None:
            print("  ANNOUNCE: <none>")
            continue
        print(
            f"  ANNOUNCE -> {announcement.plan_id} "
            f"(priority={announcement.priority}, cron={announcement.cron}) "
            f"at {announcement.at.isoformat()}"
        )
        for skip in decision.skipped:
            weekend_tag = " [LOCAL-WEEKEND]" if skip.on_weekend else ""
            print(
                f"  SKIP     -> {skip.plan_id} at {skip.at.isoformat()} "
                f"reason={skip.reason}{weekend_tag}"
            )
            print(f"               {skip.message}")

    print()
    print("== 4. explicit weekend exclusion policy ==")
    excluded = evaluate_schedule(
        "roster-demo",
        plans,
        MON,
        END,
        timezone=SH,
        weekend_policy=WeekendPolicy.EXCLUDE_WEEKEND,
    )
    for decision in excluded.decisions:
        weekend_skips = [
            record for record in decision.skipped if record.reason == "weekend_excluded"
        ]
        winner = decision.announcement.plan_id if decision.announcement else None
        details = [
            (record.plan_id, record.at.strftime("%a %Y-%m-%d %H:%M %z"))
            for record in weekend_skips
        ]
        print(f"[{decision.cycle.cycle_id}] winner={winner} weekend_skipped={details}")

    print()
    print("ALL VERIFICATION CHECKS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
