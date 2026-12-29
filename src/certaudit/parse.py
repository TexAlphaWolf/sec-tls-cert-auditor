"""Parse PEM certificates into :class:`CertInfo` using the cryptography library."""

from __future__ import annotations

from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa

from certaudit.model import CertInfo


def _key_summary(cert: x509.Certificate) -> tuple[str, int]:
    key = cert.public_key()
    if isinstance(key, rsa.RSAPublicKey):
        return "RSA", key.key_size
    if isinstance(key, ec.EllipticCurvePublicKey):
        return "EC", key.curve.key_size
    if isinstance(key, ed25519.Ed25519PublicKey):
        return "Ed25519", 0
    if isinstance(key, ed448.Ed448PublicKey):
        return "Ed448", 0
    return type(key).__name__, 0


def _sans(cert: x509.Certificate) -> tuple[str, ...]:
    try:
        ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    except x509.ExtensionNotFound:
        return ()
    return tuple(ext.value.get_values_for_type(x509.DNSName))


def _is_ca(cert: x509.Certificate) -> bool:
    try:
        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints)
    except x509.ExtensionNotFound:
        return False
    return bool(bc.value.ca)


def cert_info(cert: x509.Certificate) -> CertInfo:
    key_type, key_bits = _key_summary(cert)
    sig = cert.signature_hash_algorithm
    return CertInfo(
        subject=cert.subject.rfc4514_string(),
        issuer=cert.issuer.rfc4514_string(),
        not_before=cert.not_valid_before_utc,
        not_after=cert.not_valid_after_utc,
        key_type=key_type,
        key_bits=key_bits,
        sig_hash=sig.name if sig is not None else "",
        sans=_sans(cert),
        is_ca=_is_ca(cert),
        self_signed=cert.subject == cert.issuer,
    )


def load_pem(data: str | bytes) -> CertInfo:
    raw = data.encode() if isinstance(data, str) else data
    return cert_info(x509.load_pem_x509_certificate(raw))


def load_file(path: str | Path) -> list[CertInfo]:
    """Load every certificate in a PEM file (a leaf, or a full chain)."""
    raw = Path(path).read_bytes()
    return [cert_info(c) for c in x509.load_pem_x509_certificates(raw)]
