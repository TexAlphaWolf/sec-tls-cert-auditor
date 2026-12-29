"""Live fetch: grab the leaf certificate a TLS server presents.

This is the only module that opens a network connection. It is excluded from coverage and exercised
by the lab; the audit core works on PEM/`CertInfo` and needs nothing here.

Retrieval uses :func:`ssl.get_server_certificate`, whose whole purpose is to return whatever
certificate a server serves without validating the chain -- exactly what an auditor needs so it can
inspect expired, self-signed or otherwise untrusted certificates. It sends SNI (``server_hostname``),
so name-based virtual hosts return the right certificate.
"""

from __future__ import annotations

import ssl

from certaudit.model import CertInfo
from certaudit.parse import load_pem


def fetch_cert(host: str, port: int = 443, timeout: float = 5.0) -> CertInfo:
    pem = ssl.get_server_certificate((host, port), timeout=timeout)
    return load_pem(pem)
