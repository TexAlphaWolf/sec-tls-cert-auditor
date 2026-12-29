# sec-tls-cert-auditor

`certaudit` audits TLS/X.509 certificates for the problems that bite in production: expiry (expired or
expiring soon), weak RSA keys, weak signature hashes (SHA-1/MD5), self-signed leaves, over-long
validity periods, missing Subject Alternative Names, and wildcards. It audits a PEM file or a
certificate fetched live from a server, and reports findings with a severity. The audit core is a pure
function of the certificate's facts, so it is fully deterministic and unit-tested.

```
certaudit audit cert.pem                 # audit a PEM (leaf or chain); exit 1 if any finding is >= high
certaudit fetch example.com:443          # fetch a live cert and audit it
certaudit audit chain.pem -f json --fail-on none
certaudit dashboard cert.pem -o tls.html
```

## What it does

- **Parse → audit.** A certificate is reduced to the facts that matter (subject, validity window, key
  type and size, signature hash, SANs, CA flag, self-signed) and checked against a policy.
- **Eight checks.** Expired / expiring-soon (with a configurable window), not-yet-valid, weak RSA key
  (`--min-rsa-bits`, default 2048), weak signature hash, over-long validity (> 398 days, the CA/Browser
  Forum maximum), self-signed leaf, missing SAN, and wildcard SAN.
- **Live or offline.** `audit` reads PEM from disk; `fetch` opens a TLS connection and inspects whatever
  the server presents — verification is deliberately off, so expired and self-signed certs are
  reported rather than rejected.
- **A gate for CI/cron.** `--fail-on` makes the command exit non-zero at or above a severity (default
  `high`). Reports render as text, JSON, CSV, Markdown or an HTML dashboard.

## Measured behaviour

Reproduce with `certaudit measure` (see [docs/results](docs/results/measure.md)):

- **Detection accuracy:** over 9 labelled certificates (7 with a known problem, 2 clean) the auditor
  reaches precision **100%** and recall **100%**, covering **7** distinct rules with **0** false
  positives.
- **Regression trap:** **6/6** edge cases hold (expiry-window boundary in/out, a self-signed root CA is
  not a self-signed leaf, an expired cert is not also "expiring soon", an EC key is not judged by the
  RSA minimum, and a wildcard SAN is reported).

![measurement](docs/results/measure.png)

## Install

```
pip install -e .             # core (uses the cryptography library)
pip install -e ".[measure]"  # + matplotlib, for the figure
```

## Lab

[`lab/`](lab/) builds a container that generates a self-signed certificate, serves it over real TLS,
then has `certaudit fetch` connect, retrieve the live certificate and audit it — asserting the
self-signed and long-validity findings fire. See [`lab/run_lab.sh`](lab/run_lab.sh).

## Documentation

- [Method](docs/method.md) — the checks, the policy, live fetch, and how detection is measured.
- [Architecture](docs/architecture.md) — modules and data flow.
- [Limitations](docs/limitations.md) — scope and caveats.

## License

MIT — see [LICENSE](LICENSE).
