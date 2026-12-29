# Measurement

certaudit 1.0.0.

## Detection accuracy

Over 9 labelled certificates (7 with a known problem, 2 clean) the auditor has precision **100%** and recall **100%**, covering **7** distinct rules with **0** false positives.

## Regression trap

**6/6** edge cases pass: the expiry warning fires exactly at the window boundary and not past it, a self-signed root CA is not flagged as a self-signed leaf, an expired cert is not also "expiring soon", an EC key is not judged by the RSA minimum, and a wildcard SAN is reported.
