"""PEM parsing, report rendering, and the CLI."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest

from certaudit import cli, engine, parse, report
from certaudit.cli import main
from certaudit.model import CertReport

NOW = datetime(2026, 6, 1, tzinfo=UTC)


def test_parse_pem_fields(healthy_pem: bytes) -> None:
    info = parse.load_pem(healthy_pem)
    assert info.key_type == "RSA" and info.key_bits == 2048
    assert info.sig_hash == "sha256" and info.self_signed is True
    assert "good.example.test" in info.sans and "www.good.example.test" in info.sans


def test_load_file_multiple(pem_file: Path) -> None:
    certs = parse.load_file(pem_file)
    assert len(certs) == 2


def test_parse_ec_and_minimal_cert() -> None:
    from datetime import timedelta

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ec.example.test")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(NOW - timedelta(days=1))
        .not_valid_after(NOW + timedelta(days=30))
        .sign(key, hashes.SHA256())  # no SAN, no BasicConstraints extensions
    )
    info = parse.load_pem(cert.public_bytes(serialization.Encoding.PEM))
    assert info.key_type == "EC" and info.key_bits == 256
    assert info.sans == () and info.is_ca is False and info.self_signed is True


def _reports(pem_file: Path):  # type: ignore[no-untyped-def]
    return [CertReport(c.subject, c.not_after, engine.audit_cert(c, NOW)) for c in parse.load_file(pem_file)]


def test_render_formats(pem_file: Path) -> None:
    reps = _reports(pem_file)
    assert "expires" in report.render(reps, "text").lower()
    import json

    assert json.loads(report.render(reps, "json"))["summary"]["certificates"] == 2
    assert report.render(reps, "csv").startswith("subject,not_after,")
    assert report.render(reps, "markdown").startswith("# TLS certificate audit")


def test_render_empty() -> None:
    assert "No certificates" in report.render([], "markdown")
    assert "no certificates" in report.render([], "text")


def test_render_clean_cert() -> None:
    rep = CertReport("CN=ok", NOW, [])
    assert "OK" in report.render([rep], "text")
    assert "No issues" in report.render([rep], "markdown")


def test_dashboard(pem_file: Path) -> None:
    html = report.dashboard_html(_reports(pem_file), title="TLS")
    assert html.startswith("<!doctype html>") and "TLS" in html


def test_dashboard_empty() -> None:
    assert "No certificates." in report.dashboard_html([])


def test_cli_audit(pem_file: Path, tmp_path: Path) -> None:
    import json

    out = tmp_path / "a.json"
    assert main(["audit", str(pem_file), "-f", "json", "-o", str(out), "--fail-on", "none"]) == 0
    assert json.loads(out.read_text(encoding="utf-8"))["summary"]["certificates"] == 2


def test_cli_audit_fail_on(pem_file: Path) -> None:
    # self-signed/long-validity are medium; high gate passes, medium gate trips
    assert main(["audit", str(pem_file), "--fail-on", "high"]) == 0
    assert main(["audit", str(pem_file), "--fail-on", "medium"]) == 1


def test_cli_audit_missing(tmp_path: Path) -> None:
    assert main(["audit", str(tmp_path / "nope.pem")]) == 2


def test_cli_dashboard(pem_file: Path, tmp_path: Path) -> None:
    out = tmp_path / "d.html"
    assert main(["dashboard", str(pem_file), "-o", str(out)]) == 0
    assert out.read_text(encoding="utf-8").startswith("<!doctype html>")
    assert main(["dashboard", str(tmp_path / "nope.pem"), "-o", str(tmp_path / "x.html")]) == 2


def test_cli_measure(tmp_path: Path) -> None:
    assert main(["measure", "--bench", str(tmp_path / "b"), "--out", str(tmp_path / "r"), "--no-figure"]) == 0
    assert (tmp_path / "r" / "measure.json").exists()


def test_emit_stdout(capsys: pytest.CaptureFixture[str]) -> None:
    cli._emit("x\n", None)
    assert capsys.readouterr().out == "x\n"
