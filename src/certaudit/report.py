"""Render certificate audit reports as text/JSON/CSV/Markdown or a standalone HTML dashboard."""

from __future__ import annotations

import csv
import html
import io
import json
from collections import Counter
from collections.abc import Iterable

from certaudit.model import CertReport

_SEV_COLOR = {
    "critical": "#7f1d1d",
    "high": "#b91c1c",
    "medium": "#b45309",
    "low": "#2563eb",
    "info": "#6b7280",
    "ok": "#15803d",
}


def _summary(reports: list[CertReport]) -> dict[str, object]:
    sev = Counter(f.severity for r in reports for f in r.findings)
    return {
        "certificates": len(reports),
        "findings": sum(len(r.findings) for r in reports),
        "clean": sum(1 for r in reports if not r.findings),
        "by_severity": {s: sev[s] for s in ("critical", "high", "medium", "low", "info") if sev.get(s)},
    }


def render(reports: Iterable[CertReport], fmt: str = "text") -> str:
    reps = list(reports)
    if fmt == "json":
        return json.dumps(
            {
                "summary": _summary(reps),
                "certificates": [
                    {
                        "subject": r.subject,
                        "not_after": r.not_after.strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "worst": r.worst,
                        "findings": [f.to_dict() for f in r.findings],
                    }
                    for r in reps
                ],
            },
            indent=2,
        )
    if fmt == "csv":
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["subject", "not_after", "severity", "rule_id", "message", "detail"])
        for r in reps:
            if not r.findings:
                w.writerow([r.subject, r.not_after.strftime("%Y-%m-%d"), "ok", "", "", ""])
            for f in r.findings:
                w.writerow([r.subject, r.not_after.strftime("%Y-%m-%d"), f.severity, f.rule_id, f.message, f.detail])
        return buf.getvalue()
    if fmt == "markdown":
        if not reps:
            return "# TLS certificate audit\n\nNo certificates.\n"
        lines = ["# TLS certificate audit", ""]
        for r in reps:
            lines.append(f"## `{r.subject}`")
            lines.append(f"Expires {r.not_after:%Y-%m-%d}. ")
            if not r.findings:
                lines.append("\nNo issues. \u2705\n")
                continue
            lines += ["", "| Severity | Rule | Detail |", "| --- | --- | --- |"]
            for f in r.findings:
                lines.append(f"| {f.severity} | {f.rule_id} | {f.detail} |")
            lines.append("")
        return "\n".join(lines) + "\n"

    # text
    if not reps:
        return "no certificates\n"
    out = []
    for r in reps:
        if not r.findings:
            out.append(f"OK  {r.subject} (expires {r.not_after:%Y-%m-%d})")
            continue
        out.append(f"{r.worst.upper()}  {r.subject} (expires {r.not_after:%Y-%m-%d})")
        for f in r.findings:
            out.append(f"    {f.severity:8} {f.rule_id:16} {f.detail}")
    return "\n".join(out) + "\n"


def dashboard_html(reports: Iterable[CertReport], title: str = "TLS certificate audit") -> str:
    reps = list(reports)
    summ = _summary(reps)
    by_sev: dict[str, int] = summ["by_severity"]  # type: ignore[assignment]
    cards = (
        f'<div class="kpi"><div class="n">{summ["certificates"]}</div><div class="l">certificates</div></div>'
        f'<div class="kpi"><div class="n" style="color:{_SEV_COLOR["ok"]}">{summ["clean"]}</div>'
        f'<div class="l">clean</div></div>'
    )
    for sev, n in by_sev.items():
        cards += (
            f'<div class="kpi"><div class="n" style="color:{_SEV_COLOR[sev]}">{n}</div><div class="l">{sev}</div></div>'
        )
    rows = ""
    for r in reps:
        if not r.findings:
            rows += (
                f"<tr><td><code>{html.escape(r.subject)}</code></td>"
                f"<td>{r.not_after:%Y-%m-%d}</td>"
                f"<td class='ok'>ok</td><td></td><td></td></tr>"
            )
            continue
        for i, f in enumerate(r.findings):
            subj = f"<code>{html.escape(r.subject)}</code>" if i == 0 else ""
            exp = f"{r.not_after:%Y-%m-%d}" if i == 0 else ""
            rows += (
                f"<tr><td>{subj}</td><td>{exp}</td>"
                f"<td><span class='sev' style='background:{_SEV_COLOR.get(f.severity, '#888')}'>"
                f"{html.escape(f.severity)}</span></td>"
                f"<td>{html.escape(f.rule_id)}</td><td>{html.escape(f.detail)}</td></tr>"
            )
    if not rows:
        rows = "<tr><td colspan='5'>No certificates.</td></tr>"
    return (
        '<!doctype html>\n<html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>{html.escape(title)}</title><style>"
        ":root{--bg:#fff;--fg:#111;--mut:#666;--line:#e5e7eb;--ok:#15803d;--card:#f8fafc}"
        "@media(prefers-color-scheme:dark){:root{--bg:#0b0e14;--fg:#e6e6e6;--mut:#9aa4b2;--line:#222a37;--ok:#4ade80;--card:#121722}}"
        "body{background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,sans-serif;margin:0;padding:24px}"
        "h1{font-size:20px;margin:0 0 16px}.kpis{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:20px}"
        ".kpi{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px 18px;min-width:84px}"
        ".kpi .n{font-size:24px;font-weight:700}.kpi .l{color:var(--mut);font-size:12px}"
        "table{border-collapse:collapse;width:100%;font-size:13px}"
        "th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top}"
        "th{color:var(--mut);font-weight:600}code{font-size:12px;word-break:break-all}td.ok{color:var(--ok);font-weight:600}"
        ".sev{color:#fff;border-radius:6px;padding:1px 8px;font-size:12px;font-weight:600}"
        "</style></head><body>"
        f"<h1>{html.escape(title)}</h1>"
        f'<div class="kpis">{cards}</div>'
        "<table><thead><tr><th>Subject</th><th>Expires</th><th>Severity</th><th>Rule</th><th>Detail</th></tr></thead>"
        f"<tbody>{rows}</tbody></table></body></html>"
    )
