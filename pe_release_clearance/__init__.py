"""PE 离线发布前核销服务.

在 WinPE 离线环境下，对两个地区共同发行的同一个 Windows 驱动包做发布前核销：
依据可信制品身份、文件版本声明与可使用许可，推断各地区的哪些发版可以独立成交。
文件属性（版本串、时间戳等）只作版本身份佐证，绝不可当作保障证明。
"""

from .models import (
    AcceptanceLevel,
    ArtifactIdentity,
    FileVersionDeclaration,
    GuaranteeEvidence,
    License,
    LicenseKind,
    RegionPolicy,
    Release,
)
from .service import ClearanceService
from .report import Decision, RegionReport, ClearanceReport

__all__ = [
    "AcceptanceLevel",
    "ArtifactIdentity",
    "FileVersionDeclaration",
    "GuaranteeEvidence",
    "License",
    "LicenseKind",
    "RegionPolicy",
    "Release",
    "ClearanceService",
    "Decision",
    "RegionReport",
    "ClearanceReport",
]
