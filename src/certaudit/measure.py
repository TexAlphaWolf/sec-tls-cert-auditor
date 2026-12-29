"""A reproducible measurement of the auditor: detection accuracy and a regression trap.

Deterministic -- a fixed ``now`` and crafted certificate facts, so the numbers reproduce on any
machine; only the recorded hardware line in ``machine.txt`` differs between runs."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

from certaudit import __version__, engine
from certaudit.model import CertInfo, Policy

NOW = datetime(2026, 6, 1, tzinfo=UTC)
POLICY = Policy()


def _ci(
    days_before: int = 1,
    days_after: int = 90,
    key_type: str = "RSA",
    key_bits: int = 2048,
    sig_hash: str = "sha256",
    sans: tuple[str, ...] = ("example.test",),
    is_ca: bool = False,
    self_signed: bool = False,
) -> CertInfo:
    return CertInfo(
        subject="CN=example.test",
        issuer="CN=example.test" if self_signed else "CN=Example CA",
        not_before=NOW - timedelta(days=days_before),
        not_after=NOW + timedelta(days=days_after),
        key_type=key_type,
        key_bits=key_bits,
        sig_hash=sig_hash,
        sans=sans,
        is_ca=is_ca,
        self_signed=self_signed,
    )


# (cert, should_flag, expected_rule_or_None)
_LABELLED: tuple[tuple[CertInfo, bool, str | None], ...] = (
    (_ci(days_after=-5), True, "expired"),
    (_ci(days_after=10), True, "expiring-soon"),
    (_ci(key_bits=1024), True, "weak-key"),
    (_ci(sig_hash="sha1"), True, "weak-signature"),
    (_ci(days_before=1, days_after=800), True, "long-validity"),
    (_ci(self_signed=True), True, "self-signed"),
    (_ci(sans=()), True, "missing-san"),
    (_ci(), False, None),  # healthy leaf
    (_ci(is_ca=True, self_signed=True, sans=()), False, None),  # healthy root CA
)


def detection() -> dict[str, object]:
    tp = fp = fn = tn = 0
    fired_rules: set[str] = set()
    for cert, should_flag, _rule in _LABELLED:
        findings = engine.audit_cert(cert, NOW, POLICY)
        flagged = bool(findings)
        fired_rules.update(f.rule_id for f in findings)
        tp += flagged and should_flag
        fp += flagged and not should_flag
        fn += (not flagged) and should_flag
        tn += (not flagged) and not should_flag
    expected_rules = {r for _, _, r in _LABELLED if r}
    precision = tp / (tp + fp) if (tp + fp) else 1.0
    recall = tp / (tp + fn) if (tp + fn) else 1.0
    return {
        "total": len(_LABELLED),
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": precision,
        "recall": recall,
        "rules_covered": sorted(expected_rules & fired_rules),
        "ok": fp == 0 and fn == 0 and expected_rules <= fired_rules,
    }


def trap() -> dict[str, object]:
    def fires(cert: CertInfo, rule: str) -> bool:
        return any(f.rule_id == rule for f in engine.audit_cert(cert, NOW, POLICY))

    cases: dict[str, bool] = {
        # expiry boundary: exactly at the warn window fires, one day past it does not
        "expiry_boundary_in": fires(_ci(days_after=POLICY.expiry_warn_days), "expiring-soon"),
        "expiry_boundary_out": not fires(_ci(days_after=POLICY.expiry_warn_days + 1), "expiring-soon"),
        # a self-signed root CA is not flagged as a self-signed leaf
        "ca_not_selfsigned_leaf": not fires(_ci(is_ca=True, self_signed=True, sans=()), "self-signed"),
        # an expired cert is not also reported as expiring-soon
        "expired_not_also_expiring": not fires(_ci(days_after=-1), "expiring-soon"),
        # an EC key is not judged by the RSA minimum
        "ec_key_not_weak": not fires(_ci(key_type="EC", key_bits=256), "weak-key"),
        # a wildcard SAN is reported
        "wildcard_reported": fires(_ci(sans=("*.example.test",)), "wildcard-san"),
    }
    return {"cases": len(cases), "passed": sum(cases.values()), "ok": all(cases.values()), "detail": cases}


def write_bench(bench_dir: Path) -> None:
    from certaudit.fixtures import build_cert

    bench_dir.mkdir(parents=True, exist_ok=True)
    # a healthy cert and a long-validity one, concatenated as a small PEM bundle
    pem = build_cert(cn="good.example.test", days_after=90)
    pem += build_cert(cn="stale.example.test", days_after=800)
    (bench_dir / "certs.pem").write_bytes(pem)


def measure(bench_dir: Path | None = None) -> dict[str, object]:
    if bench_dir is not None:
        write_bench(bench_dir)
    return {"certaudit": __version__, "detection": detection(), "trap": trap()}


def headline(data: dict[str, object]) -> str:
    d = data["detection"]
    t = data["trap"]
    return (
        f"detection {'ok' if d['ok'] else 'FAIL'} "  # type: ignore[index]
        f"(P={d['precision'] * 100:.0f}% R={d['recall'] * 100:.0f}%, "  # type: ignore[index]
        f"{len(d['rules_covered'])} rules); trap {t['passed']}/{t['cases']}"  # type: ignore[index]
    )


def to_markdown(data: dict[str, object]) -> str:
    d = data["detection"]
    t = data["trap"]
    return "\n".join(
        [
            "# Measurement",
            "",
            f"certaudit {data['certaudit']}.",
            "",
            "## Detection accuracy",
            "",
            f"Over {d['total']} labelled certificates ({d['tp'] + d['fn']} with a known problem, "  # type: ignore[index]
            f"{d['tn'] + d['fp']} clean) the auditor has precision **{d['precision'] * 100:.0f}%** and "  # type: ignore[index]
            f"recall **{d['recall'] * 100:.0f}%**, covering **{len(d['rules_covered'])}** distinct "  # type: ignore[index]
            f"rules with **{d['fp']}** false positives.",  # type: ignore[index]
            "",
            "## Regression trap",
            "",
            f"**{t['passed']}/{t['cases']}** edge cases pass: the expiry warning fires exactly at the "  # type: ignore[index]
            f"window boundary and not past it, a self-signed root CA is not flagged as a self-signed "
            f'leaf, an expired cert is not also "expiring soon", an EC key is not judged by the RSA '
            f"minimum, and a wildcard SAN is reported.",
            "",
        ]
    )


def figure(data: dict[str, object], path: Path) -> None:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    by_sev: dict[str, int] = {}
    for cert, should_flag, _ in _LABELLED:
        if should_flag:
            for f in engine.audit_cert(cert, NOW, POLICY):
                by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
    trap_detail = data["trap"]["detail"]  # type: ignore[index]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10, 4))

    sevs = [s for s in ("critical", "high", "medium", "low", "info") if s in by_sev]
    colors = {"critical": "#7f1d1d", "high": "#b91c1c", "medium": "#b45309", "low": "#2563eb", "info": "#6b7280"}
    ax1.bar(sevs, [by_sev[s] for s in sevs], color=[colors[s] for s in sevs])
    ax1.set_title("Findings by severity (problem certs)")
    ax1.set_ylabel("count")

    keys = list(trap_detail)
    ax2.barh(
        range(len(keys)),
        [1 if trap_detail[k] else 0 for k in keys],
        color=["#15803d" if trap_detail[k] else "#b91c1c" for k in keys],
    )
    ax2.set_yticks(range(len(keys)))
    ax2.set_yticklabels(keys, fontsize=8)
    ax2.set_xlim(0, 1.1)
    ax2.set_title(f"Trap cases ({sum(trap_detail.values())}/{len(trap_detail)})")
    ax2.invert_yaxis()

    fig.tight_layout()
    fig.savefig(path, dpi=120)
    plt.close(fig)


def write(data: dict[str, object], out_dir: Path, make_figure: bool = True) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "measure.json").write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    (out_dir / "measure.md").write_text(to_markdown(data), encoding="utf-8")
    if make_figure:
        figure(data, out_dir / "measure.png")
