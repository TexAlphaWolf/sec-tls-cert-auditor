"""The ``certaudit`` command line."""

from __future__ import annotations

import argparse
import sys
from datetime import UTC, datetime
from pathlib import Path

from certaudit import __version__, engine, parse, report
from certaudit.model import CertInfo, CertReport, Policy

_SEV_ORDER = {s: i for i, s in enumerate(("critical", "high", "medium", "low", "info"))}


def _emit(text: str, out: str | None) -> None:
    if out:
        Path(out).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)


def _policy(args: argparse.Namespace) -> Policy:
    return Policy(expiry_warn_days=args.expiry_days, min_rsa_bits=args.min_rsa_bits)


def _reports(certs: list[CertInfo], now: datetime, policy: Policy) -> list[CertReport]:
    reports = []
    for c in certs:
        reports.append(CertReport(subject=c.subject, not_after=c.not_after, findings=engine.audit_cert(c, now, policy)))
    return reports


def _gate(reports: list[CertReport], fail_on: str) -> bool:
    if fail_on == "none":
        return False
    limit = _SEV_ORDER[fail_on]
    return any(_SEV_ORDER.get(f.severity, 99) <= limit for r in reports for f in r.findings)


def cmd_audit(args: argparse.Namespace) -> int:
    try:
        certs = parse.load_file(args.pem)
    except FileNotFoundError:
        sys.stderr.write(f"no such file: {args.pem}\n")
        return 2
    now = datetime.now(UTC)
    reports = _reports(certs, now, _policy(args))
    _emit(report.render(reports, args.format), args.out)
    return 1 if _gate(reports, args.fail_on) else 0


def cmd_fetch(args: argparse.Namespace) -> int:
    from certaudit import netfetch

    host, _, port = args.target.partition(":")
    try:
        cert = netfetch.fetch_cert(host, int(port) if port else 443)
    except OSError as exc:
        sys.stderr.write(f"could not fetch {args.target}: {exc}\n")
        return 2
    now = datetime.now(UTC)
    reports = _reports([cert], now, _policy(args))
    _emit(report.render(reports, args.format), args.out)
    return 1 if _gate(reports, args.fail_on) else 0


def cmd_dashboard(args: argparse.Namespace) -> int:
    try:
        certs = parse.load_file(args.pem)
    except FileNotFoundError:
        sys.stderr.write(f"no such file: {args.pem}\n")
        return 2
    now = datetime.now(UTC)
    reports = _reports(certs, now, _policy(args))
    Path(args.out).write_text(report.dashboard_html(reports, title=args.title), encoding="utf-8")
    sys.stdout.write(f"wrote {args.out}\n")
    return 0


def cmd_measure(args: argparse.Namespace) -> int:
    from certaudit import measure

    data = measure.measure(Path(args.bench))
    measure.write(data, Path(args.out), make_figure=not args.no_figure)
    sys.stdout.write(measure.headline(data) + "\n")
    return 0


def _common(p: argparse.ArgumentParser) -> None:
    p.add_argument("--expiry-days", type=int, default=30, help="warn when a cert expires within this many days")
    p.add_argument("--min-rsa-bits", type=int, default=2048)
    p.add_argument("-f", "--format", choices=["text", "json", "csv", "markdown"], default="text")
    p.add_argument("-o", "--out")
    p.add_argument("--fail-on", choices=["critical", "high", "medium", "low", "info", "none"], default="high")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="certaudit", description="Audit TLS/X.509 certificates.")
    p.add_argument("--version", action="version", version=f"certaudit {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    a = sub.add_parser("audit", help="audit certificate(s) from a PEM file")
    a.add_argument("pem")
    _common(a)
    a.set_defaults(func=cmd_audit)

    fe = sub.add_parser("fetch", help="fetch a live server's certificate and audit it")
    fe.add_argument("target", help="host or host:port (default port 443)")
    _common(fe)
    fe.set_defaults(func=cmd_fetch)

    d = sub.add_parser("dashboard", help="write an HTML dashboard")
    d.add_argument("pem")
    d.add_argument("-o", "--out", required=True)
    d.add_argument("--title", default="TLS certificate audit")
    d.add_argument("--expiry-days", type=int, default=30)
    d.add_argument("--min-rsa-bits", type=int, default=2048)
    d.set_defaults(func=cmd_dashboard)

    m = sub.add_parser("measure", help="run the reproducible measurement")
    m.add_argument("--bench", default="bench")
    m.add_argument("--out", default="docs/results")
    m.add_argument("--no-figure", action="store_true")
    m.set_defaults(func=cmd_measure)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
