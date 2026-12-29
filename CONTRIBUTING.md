# Contributing

Thanks for your interest!

## Development

```
pip install -e ".[dev]"
ruff check .
ruff format --check .
mypy
pytest --cov
```

All of the above run in CI across Python 3.11-3.14 (Linux) and on Windows. The `measure` extra adds
matplotlib for the figure; the Docker and lab jobs build the images and run the end-to-end flows.

## Guidelines

- Keep the audit a pure function of `CertInfo`, `now` and the policy: no network, no clock reads. The
  live-fetch path lives in `netfetch.py` (excluded from coverage) and is proven by the lab.
- A new check gets a rule in `engine.py`, a labelled example in the measurement (plus a clean
  look-alike so false positives stay at zero), and a unit test.
- Coverage must stay at or above 90%. If you change what `measure` reports, regenerate `docs/results`
  (`certaudit measure`) so the docs tests pass.
- Conventional, present-tense commit messages.
