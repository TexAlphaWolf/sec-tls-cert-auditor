"""Audit a certificate against a policy to produce findings."""

from __future__ import annotations

from datetime import datetime

from certaudit.model import CertInfo, Finding, Policy

_SEV_ORDER = {s: i for i, s in enumerate(("critical", "high", "medium", "low", "info"))}


def audit_cert(cert: CertInfo, now: datetime, policy: Policy | None = None) -> list[Finding]:
    """Every policy problem with ``cert`` as of ``now`` yields one finding (empty if clean)."""
    policy = policy or Policy()
    findings: list[Finding] = []

    def add(rule: str, sev: str, msg: str, detail: str = "") -> None:
        findings.append(Finding(rule, sev, msg, detail))

    days = cert.days_until_expiry(now)
    if cert.not_after < now:
        add("expired", "critical", "certificate has expired", f"expired {abs(days)} days ago")
    elif days <= policy.expiry_warn_days:
        sev = "high" if days <= 7 else "medium"
        add("expiring-soon", sev, "certificate expires soon", f"{days} days left")
    if cert.not_before > now:
        add("not-yet-valid", "high", "certificate is not valid yet", f"valid from {cert.not_before:%Y-%m-%d}")

    if cert.key_type == "RSA" and cert.key_bits < policy.min_rsa_bits:
        add("weak-key", "high", "RSA key is too small", f"{cert.key_bits}-bit (minimum {policy.min_rsa_bits})")

    if cert.sig_hash.lower() in policy.weak_hashes:
        add("weak-signature", "high", "certificate uses a weak signature hash", cert.sig_hash)

    if cert.validity_days > policy.max_validity_days:
        add(
            "long-validity",
            "medium",
            "validity period is too long",
            f"{cert.validity_days} days (maximum {policy.max_validity_days})",
        )

    if cert.self_signed and not cert.is_ca:
        add("self-signed", "medium", "leaf certificate is self-signed", cert.subject)

    if not cert.is_ca and not cert.sans:
        add("missing-san", "medium", "certificate has no Subject Alternative Name", cert.subject)

    if any(s.startswith("*.") for s in cert.sans):
        wilds = ", ".join(s for s in cert.sans if s.startswith("*."))
        add("wildcard-san", "low", "certificate uses a wildcard name", wilds)

    findings.sort(key=lambda f: _SEV_ORDER.get(f.severity, 99))
    return findings
