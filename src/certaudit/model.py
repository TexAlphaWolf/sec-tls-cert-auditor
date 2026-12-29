"""Core data types: a certificate summary, an audit policy, and a finding."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

SEVERITIES = ("critical", "high", "medium", "low", "info")


@dataclass(frozen=True)
class CertInfo:
    """The audit-relevant facts about one X.509 certificate."""

    subject: str
    issuer: str
    not_before: datetime
    not_after: datetime
    key_type: str  # "RSA", "EC", "Ed25519", ...
    key_bits: int  # 0 for curves where it does not apply
    sig_hash: str  # "sha256", "sha1", "md5", ... ("" if unknown)
    sans: tuple[str, ...] = ()
    is_ca: bool = False
    self_signed: bool = False

    @property
    def validity_days(self) -> int:
        return (self.not_after - self.not_before).days

    def days_until_expiry(self, now: datetime) -> int:
        return (self.not_after - now).days


@dataclass(frozen=True)
class Policy:
    """Audit thresholds."""

    expiry_warn_days: int = 30
    min_rsa_bits: int = 2048
    max_validity_days: int = 398  # CA/Browser Forum maximum for public TLS certs
    weak_hashes: tuple[str, ...] = ("md5", "sha1")


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    message: str
    detail: str = ""

    def to_dict(self) -> dict[str, str]:
        return {"rule_id": self.rule_id, "severity": self.severity, "message": self.message, "detail": self.detail}


@dataclass
class CertReport:
    """A certificate plus the findings raised against it."""

    subject: str
    not_after: datetime
    findings: list[Finding] = field(default_factory=list)

    @property
    def worst(self) -> str:
        order = {s: i for i, s in enumerate(SEVERITIES)}
        return min((f.severity for f in self.findings), key=lambda s: order.get(s, 99), default="ok")
