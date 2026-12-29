"""The audit engine's rules."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from certaudit import engine
from certaudit.model import CertInfo, Policy

NOW = datetime(2026, 6, 1, tzinfo=UTC)


def _ci(**kw: object) -> CertInfo:
    base: dict[str, object] = {
        "subject": "CN=x",
        "issuer": "CN=CA",
        "not_before": NOW - timedelta(days=1),
        "not_after": NOW + timedelta(days=90),
        "key_type": "RSA",
        "key_bits": 2048,
        "sig_hash": "sha256",
        "sans": ("x",),
        "is_ca": False,
        "self_signed": False,
    }
    base.update(kw)
    return CertInfo(**base)  # type: ignore[arg-type]


def _ids(cert: CertInfo, policy: Policy | None = None) -> set[str]:
    return {f.rule_id for f in engine.audit_cert(cert, NOW, policy)}


def test_healthy_cert_is_clean() -> None:
    assert engine.audit_cert(_ci(), NOW) == []


def test_expired() -> None:
    assert "expired" in _ids(_ci(not_after=NOW - timedelta(days=2)))
    assert "expiring-soon" not in _ids(_ci(not_after=NOW - timedelta(days=2)))


def test_expiring_soon_severity() -> None:
    soon = engine.audit_cert(_ci(not_after=NOW + timedelta(days=3)), NOW)
    assert soon[0].rule_id == "expiring-soon" and soon[0].severity == "high"
    later = engine.audit_cert(_ci(not_after=NOW + timedelta(days=20)), NOW)
    assert later[0].severity == "medium"


def test_not_yet_valid() -> None:
    assert "not-yet-valid" in _ids(_ci(not_before=NOW + timedelta(days=5)))


def test_weak_key_rsa_only() -> None:
    assert "weak-key" in _ids(_ci(key_bits=1024))
    assert "weak-key" not in _ids(_ci(key_type="EC", key_bits=256))


def test_weak_signature() -> None:
    assert "weak-signature" in _ids(_ci(sig_hash="sha1"))
    assert "weak-signature" in _ids(_ci(sig_hash="MD5"))
    assert "weak-signature" not in _ids(_ci(sig_hash="sha256"))


def test_long_validity() -> None:
    assert "long-validity" in _ids(_ci(not_before=NOW - timedelta(days=1), not_after=NOW + timedelta(days=800)))


def test_self_signed_leaf_vs_ca() -> None:
    assert "self-signed" in _ids(_ci(self_signed=True))
    assert "self-signed" not in _ids(_ci(self_signed=True, is_ca=True, sans=()))


def test_missing_san() -> None:
    assert "missing-san" in _ids(_ci(sans=()))
    assert "missing-san" not in _ids(_ci(sans=(), is_ca=True))


def test_wildcard() -> None:
    assert "wildcard-san" in _ids(_ci(sans=("*.example.test",)))


def test_custom_policy() -> None:
    assert "weak-key" in _ids(_ci(key_bits=2048), Policy(min_rsa_bits=4096))


def test_findings_sorted_by_severity() -> None:
    cert = _ci(not_after=NOW - timedelta(days=1), key_bits=1024, sans=())  # expired + weak + missing-san
    sev = [f.severity for f in engine.audit_cert(cert, NOW)]
    order = ["critical", "high", "medium", "low", "info"]
    assert sev == sorted(sev, key=order.index)
