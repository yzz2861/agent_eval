"""核销报告结构。"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date
from enum import Enum
from typing import List, Optional


class Decision(Enum):
    SETTLE_OK = "settle_ok"          # 可独立成交
    SETTLE_BLOCKED = "settle_blocked"  # 欠证明，禁止成交
    EXPIRED = "expired"              # 关键凭证已到期，须按到期处理执行


@dataclass(frozen=True)
class MissingProof:
    """地区仍欠的一项证明。"""

    proof: str     # 证明类别，如 trusted_artifact_identity
    detail: str    # 说明为什么欠、以及什么不能替代


@dataclass(frozen=True)
class ExpiryHandling:
    """到期处理建议。"""

    nearest_expiry: Optional[date]   # 关键凭证中最近的到期日
    days_remaining: Optional[int]    # 相对核销基准日的剩余天数
    on_expiry: str                   # 到期动作，如 revoke_and_block
    note: str = ""


@dataclass
class RegionReport:
    region_id: str
    region_name: str
    acceptance_level: str
    decision: Decision
    missing_proofs: List[MissingProof] = field(default_factory=list)
    expiry: Optional[ExpiryHandling] = None
    notes: List[str] = field(default_factory=list)


@dataclass
class ClearanceReport:
    release_id: str
    package_id: str
    as_of: date
    regions: List[RegionReport] = field(default_factory=list)

    def to_dict(self) -> dict:
        def fmt(d):
            return d.isoformat() if d else None

        return {
            "release_id": self.release_id,
            "package_id": self.package_id,
            "as_of": fmt(self.as_of),
            "regions": [
                {
                    "region_id": r.region_id,
                    "region_name": r.region_name,
                    "acceptance_level": r.acceptance_level,
                    "decision": r.decision.value,
                    "missing_proofs": [
                        {"proof": m.proof, "detail": m.detail}
                        for m in r.missing_proofs
                    ],
                    "expiry_handling": (
                        {
                            "nearest_expiry": fmt(r.expiry.nearest_expiry),
                            "days_remaining": r.expiry.days_remaining,
                            "on_expiry": r.expiry.on_expiry,
                            "note": r.expiry.note,
                        }
                        if r.expiry
                        else None
                    ),
                    "notes": list(r.notes),
                }
                for r in self.regions
            ],
        }

