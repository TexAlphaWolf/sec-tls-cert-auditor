# Limitations

- **Single certificate, not chain validation.** `certaudit` audits each certificate's own properties.
  It does not build or verify a trust chain, check revocation (CRL/OCSP), or confirm the leaf is
  trusted by a CA — use your TLS stack for that. `audit` reads every cert in a PEM but judges each
  independently.
- **Hostname is not matched.** The auditor flags a missing SAN and reports wildcards, but it does not
  check that a SAN matches a particular hostname you care about.
- **`fetch` does not verify.** Live fetch turns verification off by design, to inspect whatever is
  served. It also does a single TLS connection to one host:port and reads only the leaf, not the chain
  the server sends.
- **Policy is threshold-based.** The checks cover common hygiene with a few tunables
  (`--expiry-days`, `--min-rsa-bits`). Organisation-specific policy (required issuers, key-usage
  constraints, CT presence) is out of scope.
- **Validity limit is a fixed default.** The 398-day maximum reflects the current CA/Browser Forum
  rule for public TLS; internal PKIs with different policies should set their own threshold.
- **The lab is a simulator.** It proves the fetch-and-audit path against a local self-signed server,
  not against the quirks of any particular real endpoint.
