# Method

## The certificate facts

Each certificate is reduced to a `CertInfo`: subject, issuer, validity window (`not_before` /
`not_after`), key type and size, signature hash, Subject Alternative Names, the CA flag, and whether
it is self-signed (subject equals issuer). Parsing uses the `cryptography` library, which handles the
X.509 details; everything downstream works on these plain facts, so the audit is a pure function and
needs no certificate library itself.

## The checks

`audit_cert(cert, now, policy)` raises a finding for each problem, sorted by severity:

| Rule | Severity | Condition |
| --- | --- | --- |
| `expired` | critical | `not_after` is before `now` |
| `expiring-soon` | high / medium | expires within `expiry_warn_days` (high if ≤ 7 days) |
| `not-yet-valid` | high | `not_before` is after `now` |
| `weak-key` | high | RSA key smaller than `min_rsa_bits` (default 2048) |
| `weak-signature` | high | signature hash is MD5 or SHA-1 |
| `long-validity` | medium | validity longer than `max_validity_days` (default 398) |
| `self-signed` | medium | a self-signed **leaf** (CA certificates are exempt) |
| `missing-san` | medium | a leaf with no Subject Alternative Name |
| `wildcard-san` | low | a SAN begins with `*.` |

`now` is passed in (the CLI uses the current UTC time), which is what makes expiry checks testable and
deterministic. The weak-key check applies only to RSA, so an EC key's small bit count is not misread.

## Live fetch

`certaudit fetch host:port` opens a TLS connection and reads the certificate the server presents, then
audits it like any PEM. Chain verification is turned **off** on purpose: the goal is to inspect what a
server actually serves — including an expired, self-signed or mis-issued certificate — not to reject
it. This is the only part that touches the network; it lives in one module (`netfetch`), excluded from
coverage and exercised by the lab.

## The gate

`--fail-on <severity>` makes `audit`/`fetch` exit `1` when any finding is at or above that severity
(default `high`), `2` on a usage error (such as a missing file or an unreachable host), and `0`
otherwise — so a scheduled scan of your certificates fails only when something crosses the line you set.

## Measurement and validation

- **`certaudit measure`** scores the auditor on labelled certificate facts (problem vs clean),
  reporting precision, recall, rule coverage and false positives, plus a regression trap for the
  fiddly boundaries. Built from a fixed `now` and crafted facts, the numbers are identical everywhere.
- **The lab** generates a real self-signed certificate, serves it over TLS, and has `certaudit fetch`
  retrieve and audit it — proving the parse → audit path and the live-fetch path end to end.
