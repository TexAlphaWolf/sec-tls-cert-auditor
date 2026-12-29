"""Generate self-signed certificates for the benchmark, tests and lab.

These are throwaway certificates built with the cryptography library; they exist only to exercise the
parser and the auditor. Nothing here signs for a real identity.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


def build_cert(
    cn: str = "example.test",
    sans: tuple[str, ...] = ("example.test",),
    rsa_bits: int = 2048,
    days_before: int = 1,
    days_after: int = 365,
    is_ca: bool = False,
) -> bytes:
    """Return a PEM-encoded self-signed certificate with the given properties."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=rsa_bits)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.now(UTC)
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=days_before))
        .not_valid_after(now + timedelta(days=days_after))
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
    )
    if sans:
        builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]), critical=False)
    cert = builder.sign(key, hashes.SHA256())
    return cert.public_bytes(encoding=serialization.Encoding.PEM)
