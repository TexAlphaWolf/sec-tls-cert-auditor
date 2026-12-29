# Security Policy

## Reporting

Please report security issues privately via GitHub's "Report a vulnerability" (Security tab) rather
than opening a public issue. I aim to respond within a few days.

## Notes on scope

- **Read-only.** `certaudit` reads a PEM file or makes a single outbound TLS connection to a host you
  name, reads the certificate, and reports. It never sends data to the server beyond the TLS handshake
  and writes only the report file you ask for.
- **`fetch` does not verify the chain** on purpose, so it can inspect expired or self-signed
  certificates. Do not infer trust from a successful fetch; the audit reports problems, it does not
  establish a cert is safe to trust.
- **Untrusted input.** PEM files are parsed with the cryptography library; all strings rendered into
  the HTML dashboard are HTML-escaped.
- **Defensive tool.** This project inspects certificates for weaknesses. The lab's certificate and key
  are throwaway, generated per run; the private key is kept in a temp path and never committed or
  included in the results bundle.

## Supported versions

Fixes land on the latest `1.x` release.
