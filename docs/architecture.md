# Architecture

```
   cert.pem                         host:port
      |                                 |
      v                                 v
  parse.load_file               netfetch.fetch_cert  (TLS, no verification)
      |                                 |
      +---------------> CertInfo <------+        model.py: CertInfo, Policy, Finding, CertReport
                           |
                           v
                   engine.audit_cert(now, policy)
                           |
                           v
                       [Finding]  --> CertReport
                           |
          +----------------+------------------------+
          v                        v                v
     report.render        report.dashboard_html     cli (--fail-on exit codes)
   text/json/csv/md           HTML dashboard
```

## Modules

- **`model.py`** — `CertInfo` (the audit-relevant facts, with `validity_days` / `days_until_expiry`),
  `Policy` (thresholds), `Finding`, and `CertReport` (a cert plus its findings).
- **`parse.py`** — turn PEM into `CertInfo` via the cryptography library (key type/size, SANs, CA flag,
  self-signed).
- **`engine.py`** — `audit_cert`: the checks, as a pure function of the facts, `now` and the policy.
- **`netfetch.py`** — the only networked module: open a TLS connection and read the presented cert
  (verification off). Excluded from coverage, exercised by the lab.
- **`report.py`** — render reports as text/JSON/CSV/Markdown or a standalone HTML dashboard.
- **`fixtures.py`** — generate throwaway self-signed certs for the benchmark, tests and lab.
- **`cli.py`** — the `certaudit` command: `audit`, `fetch`, `dashboard`, `measure`.
- **`measure.py`** — the reproducible measurement behind `docs/results`.

## Why separate parsing from auditing

The cryptography library is used only to extract facts; every policy decision is made on the plain
`CertInfo`. That keeps the rules trivial to unit-test (no key generation needed — just build a
`CertInfo`), makes `now` an explicit input so expiry logic is deterministic, and confines all network
I/O to one small module the lab proves end to end.
