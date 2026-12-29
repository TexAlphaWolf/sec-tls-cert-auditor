"""Live fetch: grab the leaf certificate a TLS server presents.

This is the only module that opens a network connection. It is excluded from coverage and exercised
by the lab; the audit core works on PEM/`CertInfo` and needs nothing here. The TLS context used for
retrieval does not verify the chain on purpose -- the whole point is to inspect whatever a server
serves, including expired or self-signed certificates.
"""

from __future__ import annotations

import socket
import ssl

from certaudit.model import CertInfo
from certaudit.parse import load_pem


def fetch_cert(host: str, port: int = 443, timeout: float = 5.0) -> CertInfo:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with (
        socket.create_connection((host, port), timeout=timeout) as sock,
        ctx.wrap_socket(sock, server_hostname=host) as tls,
    ):
        der = tls.getpeercert(binary_form=True)
    if der is None:
        raise RuntimeError(f"no certificate presented by {host}:{port}")
    pem = ssl.DER_cert_to_PEM_cert(der)
    return load_pem(pem)
