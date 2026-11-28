"""核销服务的领域模型。

所有数据均来自离线清单（JSON），服务本身不做任何网络访问，
符合 WinPE 离线发布环境约束。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date, datetime
from enum import Enum
from typing import Optional


class AcceptanceLevel(Enum):
    """地区验收级别。"""

    LONG_TERM_GUARANTEE = "long_term_guarantee"  # 长期保障级别验收
    SHORT_TERM_TRIAL = "short_term_trial"        # 仅允许短期试用


class LicenseKind(Enum):
    GUARANTEE = "guarantee"  # 长期保障许可
    TRIAL = "trial"          # 短期试用许可


def parse_date(value) -> date:
    if isinstance(value, date):
        return value
    return datetime.strptime(str(value), "%Y-%m-%d").date()


@dataclass(frozen=True)
class RegionPolicy:
    """地区验收策略。"""

    region_id: str
    name: str
    acceptance_level: AcceptanceLevel
    # 长期保障地区要求保障覆盖的最短天数（自发版日起）
    min_guarantee_days: int = 0


@dataclass(frozen=True)
class ArtifactIdentity:
    """可信制品身份：驱动包的签名与摘要信息。"""

    package_id: str
    sha256: str
    signer_thumbprint: str          # 签名证书指纹
    signer_chain: tuple = ()        # 证书链（根在最后）
    signed_at: Optional[date] = None


@dataclass(frozen=True)
class FileVersionDeclaration:
    """文件版本声明。

    仅用于证明“这次发的是哪个版本”，属于文件属性；
    即使声明中出现 long_term / servicing 等字样，也不构成保障证明。
    """

    file_name: str
    file_version: str
    product_version: str = ""
    claimed_flags: tuple = ()       # 版本串里自称的特性，如 "long_term_servicing"


@dataclass(frozen=True)
class License:
    """可使用许可。"""

    license_id: str
    kind: LicenseKind
    region_id: str
    issuer_thumbprint: str          # 签发机构指纹（须在可信机构列表内）
    not_before: date
    not_after: date                 # 到期日（含当天）

    def valid_on(self, day: date) -> bool:
        return self.not_before <= day <= self.not_after


@dataclass(frozen=True)
class GuaranteeEvidence:
    """长期保障证据：独立的保障/维保凭证，与文件属性无关。"""

    evidence_id: str
    package_id: str
    issuer_thumbprint: str          # 保障出具方指纹（须可信）
    support_until: date             # 保障覆盖截止日


@dataclass(frozen=True)
class Release:
    """一次发版：两个地区共同发行的同一个驱动包。"""

    release_id: str
    artifact: ArtifactIdentity
    file_declarations: tuple = ()
    licenses: tuple = ()
    guarantees: tuple = ()
    release_date: Optional[date] = None


@dataclass(frozen=True)
class TrustStore:
    """离线信任库。"""

    trusted_signers: frozenset = frozenset()       # 可信签名证书指纹
    trusted_roots: frozenset = frozenset()         # 可信根证书指纹
    trusted_license_issuers: frozenset = frozenset()
    trusted_guarantee_issuers: frozenset = frozenset()
    # 制品包 -> 期望 sha256，用于离线核对摘要
    known_digests: dict = field(default_factory=dict)

