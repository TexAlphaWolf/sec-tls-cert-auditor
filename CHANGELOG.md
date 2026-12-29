# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-29

### Added

- Parse PEM certificates (leaf or chain) into audit facts via the cryptography library.
- Eight checks: expired, expiring-soon, not-yet-valid, weak RSA key, weak signature hash, over-long
  validity, self-signed leaf, missing SAN and wildcard SAN, with a tunable policy.
- Live `fetch` of a server's certificate over TLS (verification off, to inspect what is served).
- Findings as text, JSON, CSV, Markdown or a standalone HTML dashboard; `--fail-on` gate with CI exit
  codes.
- Reproducible measurement (`certaudit measure`) and `docs/results`.
- A self-contained TLS lab (self-signed server -> fetch -> audit) and Docker image.
