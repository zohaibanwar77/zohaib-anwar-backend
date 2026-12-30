"""Professional HTML rendering of scan reports for the desktop GUI.

Zohaib's scan-report rule: every finding must clearly show its
damage/risk, possible attacks, how to defend/fix, and the benefit of
fixing — as readable, attractive sections, not a plain-text wall.
Used by the Frontend Scan page and the backend finding-details dialog.
"""
from __future__ import annotations

import html

SEVERITY_COLORS = {
    "critical": "#ff365e", "high": "#ff5c39", "medium": "#ffa51f",
    "low": "#ffd23f", "info": "#20c8ff",
}

_STYLE = """
body{font-family:'Segoe UI',Arial,sans-serif;background:#0a1122;color:#e8f1ff;
 font-size:14px;line-height:1.55;margin:0;padding:14px}
h1{font-size:20px;margin:0 0 4px;color:#2de2ff}
.sub{color:#9db4d4;margin:0 0 12px;word-break:break-all}
.summary{background:#101c38;border:1px solid #24406e;border-radius:12px;
 padding:12px 14px;margin-bottom:14px}
.pill{font-weight:800;font-size:13px;color:#0a1122}
table.pills{border-collapse:separate;border-spacing:8px 4px;margin:6px 0 2px}
table.pills td{border-radius:999px;padding:5px 16px;text-align:center}
table.facts{border-collapse:separate;border-spacing:8px;width:100%}
table.facts td{width:33%;background:#0e1830;border:1px solid #24406e;border-radius:10px;
 padding:9px 12px;vertical-align:top}
.fact-label{color:#8fb8dd;font-size:11px;font-weight:800;letter-spacing:.6px}
.fact-value{font-size:16px;font-weight:800;color:#f2f8ff}
.fact-sub{color:#9db4d4;font-size:12px}
.warn{color:#ffb35c}.bad{color:#ff7a93}.good{color:#4fe3b1}
.card{background:#0e1830;border:1px solid #24406e;border-left:6px solid #20c8ff;
 border-radius:12px;padding:12px 16px;margin-bottom:14px}
.badge{display:inline-block;border-radius:6px;padding:2px 9px;font-weight:800;
 font-size:12px;color:#0a1122;letter-spacing:.5px}
.title{font-size:16px;font-weight:700;margin:6px 0 8px}
.label{color:#2de2ff;font-weight:700}
.evidence{background:#08101f;border:1px solid #1c3054;border-radius:8px;
 padding:9px 12px;font-family:Consolas,monospace;font-size:13.5px;line-height:1.5;
 word-break:break-all;color:#bfe3ff;margin:6px 0}
.section{margin:10px 0 0;padding:8px 12px;border-left:3px solid #24406e}
.section h3{margin:0 0 4px;font-size:14px}
.damage h3{color:#ff7a93}.attacks h3{color:#ffb35c}
.defend h3{color:#4fe3b1}.benefit h3{color:#7dd7ff}
ul{margin:4px 0 4px 18px;padding:0}
.muted{color:#9db4d4;font-size:12.5px}
"""


def _e(value) -> str:
    return html.escape(str(value or ""))


def _section_row(icon_title, color, body_html):
    # Qt rich text paints div backgrounds only behind text lines,
    # leaving dark bands across the card (v5.7.9). Table cells paint
    # their full area, so every section is a table row instead.
    return (
        '<table width="100%" cellspacing="0" cellpadding="8" '
        'style="margin-top:8px"><tr>'
        f'<td width="4" bgcolor="{color}"></td>'
        f'<td bgcolor="#0b1730"><b><font color="{color}">{icon_title}'
        f'</font></b><br>{body_html}</td></tr></table>')


def _sections(impact="", attacks=None, defense="", benefit="") -> str:
    parts = []
    if impact:
        parts.append(_section_row("🔥 Damage / Risk", "#ff7a93", _e(impact)))
    if attacks:
        items = "<br>".join(f"•&nbsp;{_e(a)}" for a in attacks)
        parts.append(_section_row("🎯 Possible Attacks", "#ffb35c", items))
    if defense:
        parts.append(_section_row("🛡️ How to Defend / Fix", "#4fe3b1",
                                  _e(defense)))
    if benefit:
        parts.append(_section_row("✅ Benefit of Fixing", "#7dd7ff",
                                  _e(benefit)))
    return "".join(parts)


def finding_card(severity, title, evidence="", why="", impact="",
                 attacks=None, defense="", benefit="") -> str:
    sev = str(severity or "info").lower()
    color = SEVERITY_COLORS.get(sev, "#20c8ff")
    inner = [f'<b><font color="{color}">■ {_e(sev.upper())}</font></b>',
             f'<br><b><font size="4">{_e(title)}</font></b>']
    if evidence:
        inner.append(
            '<table width="100%" cellspacing="0" cellpadding="8" '
            'style="margin-top:8px"><tr><td bgcolor="#08101f">'
            f'<b><font color="#2de2ff">Evidence:</font></b> '
            f'<font face="Consolas,monospace">{_e(evidence)}</font>'
            '</td></tr></table>')
    if why:
        inner.append(f'<p><b><font color="#2de2ff">Why it matters:</font>'
                     f'</b> {_e(why)}</p>')
    inner.append(_sections(impact, attacks, defense, benefit))
    return ('<table width="100%" cellspacing="0" cellpadding="12" '
            'style="margin-bottom:14px"><tr>'
            f'<td width="6" bgcolor="{color}"></td>'
            f'<td bgcolor="#0e1830">{"".join(inner)}</td>'
            '</tr></table>')


def _expiry_fact(label, info, missing):
    if not info:
        return (f'<td><div class="fact-label">{label}</div>'
                f'<div class="fact-value">—</div>'
                f'<div class="fact-sub">{missing}</div></td>')
    days = info.get("days_left")
    cls = "good" if isinstance(days, int) and days >= 30 else \
        "warn" if isinstance(days, int) and days >= 0 else "bad"
    sub = f'<span class="{cls}">{days} days left</span>' \
        if isinstance(days, int) else ""
    extra = info.get("registrar") or info.get("protocol") or ""
    if extra:
        sub = (sub + " · " if sub else "") + _e(extra)
    return (f'<td><div class="fact-label">{label}</div>'
            f'<div class="fact-value">{_e(info.get("expires", "?"))}</div>'
            f'<div class="fact-sub">{sub}</div></td>')


def format_frontend_html(report: dict) -> str:
    s = report["summary"]
    # Qt rich text ignores inline-block/margins, so spaced pills are a
    # table with cell spacing (v5.7.7: pills were jammed together).
    pill_cells = "".join(
        f'<td class="pill" style="background:{SEVERITY_COLORS[k]}">'
        f'{k.title()}&nbsp;{s[k]}</td>'
        for k in ("critical", "high", "medium", "low", "info"))
    pills = f'<table class="pills"><tr>{pill_cells}</tr></table>'
    server = " · ".join(x for x in (report.get("server"),
                                     report.get("powered_by")) if x)
    facts = (
        '<table class="facts"><tr>'
        + _expiry_fact("📅 DOMAIN EXPIRY", report.get("domain"),
                       "Registration expiry not available via RDAP")
        + _expiry_fact("🔒 SSL / TLS EXPIRY", report.get("tls"),
                       "No TLS (plain HTTP) or check failed")
        + f'<td><div class="fact-label">🌐 HTTP STATUS</div>'
          f'<div class="fact-value">{_e(report["status"])}</div>'
          f'<div class="fact-sub">{_e(server or "Server not disclosed")}'
          f'</div></td></tr></table>')
    cards = "".join(finding_card(
        f["severity"],
        f["title"] + (f" (line {f['line']})" if f.get("line") else ""),
        evidence=f.get("evidence", ""), why=f.get("why", ""),
        impact=f.get("impact", ""), attacks=f.get("attacks") or [],
        defense=f.get("defense") or f.get("fix", ""),
        benefit=f.get("benefit", "")) for f in report["findings"])
    if not report["findings"]:
        cards = finding_card("info", "✅ No findings",
                             why="Nothing suspicious was detected in this frontend scan.")
    return (f"<html><head><style>{_STYLE}</style></head><body>"
            f"<h1>🌐 Frontend Security Report</h1>"
            f'<p class="sub">{_e(report["final_url"])}</p>'
            f'<table width="100%" cellspacing="0" cellpadding="12" style="margin-bottom:14px"><tr><td bgcolor="#101c38">{facts}{pills}</td></tr></table>{cards}'
            f'<p class="muted">Limitations: {_e(" ".join(report.get("limitations", [])))}</p>'
            f"</body></html>")


def format_backend_finding_html(result) -> str:
    """Card report for one backend file result (finding-details dialog)."""
    sev = {"High": "high", "Medium": "medium", "Low": "low"}.get(result.risk, "info")
    cards = ""
    for f in result.findings:
        cards += finding_card(
            sev, f"[{f.category}] {f.description}",
            evidence=(f"Line {f.line}: {f.evidence}" if f.line else f.evidence),
            why=getattr(f, "why", ""),
            impact=getattr(f, "why", ""),
            attacks=["Attacker code execution / backdoor access on the server",
                     "Data theft, defacement or spam injection through this file",
                     "Persistence: re-infection even after other cleanup"],
            defense=getattr(f, "fix", ""),
            benefit="Removes the entry point, protects visitors and data, "
                    "and keeps search engines from blacklisting the site.")
    if not result.findings:
        cards = finding_card("info", "✅ No indicators",
                             why="No suspicious patterns were found in this file.")
    error = f'<p class="muted">Note: {_e(result.error)}</p>' if result.error else ""
    return (f"<html><head><style>{_STYLE}</style></head><body>"
            f"<h1>🛡️ Finding Report</h1>"
            f'<p class="sub">{_e(result.path)}</p>'
            f'<table width="100%" cellspacing="0" cellpadding="12" style="margin-bottom:14px"><tr><td bgcolor="#101c38"><span class="label">Risk:</span> {_e(result.risk)}'
            f' &nbsp; <span class="label">Score:</span> {_e(result.score)}/100'
            f' &nbsp; <span class="label">Verdict:</span> {_e(getattr(result, "verdict", ""))}'
            f'<br><span class="label">SHA-256:</span> {_e(result.sha256 or "Unavailable")}</td></tr></table>'
            f"{cards}{error}</body></html>")


def format_frontend_finding_html(report: dict, finding: dict) -> str:
    """Card detail for one frontend finding (Findings double-click)."""
    facts = ('<table class="facts"><tr>'
             + _expiry_fact("📅 DOMAIN EXPIRY", report.get("domain"),
                            "Registration expiry not available via RDAP")
             + _expiry_fact("🔒 SSL / TLS EXPIRY", report.get("tls"),
                            "No TLS (plain HTTP) or check failed")
             + f'<td><div class="fact-label">🌐 HTTP STATUS</div>'
               f'<div class="fact-value">{_e(report.get("status", "—"))}</div>'
               f'<div class="fact-sub">{_e(report.get("server") or "Server not disclosed")}'
               f'</div></td></tr></table>')
    card = finding_card(
        finding.get("severity", "info"),
        finding.get("title", "") + (f" (line {finding['line']})"
                                    if finding.get("line") else ""),
        evidence=finding.get("evidence", ""), why=finding.get("why", ""),
        impact=finding.get("impact", ""),
        attacks=finding.get("attacks") or [],
        defense=finding.get("defense") or finding.get("fix", ""),
        benefit=finding.get("benefit", ""))
    return (f"<html><head><style>{_STYLE}</style></head><body>"
            f"<h1>🌐 Frontend Finding</h1>"
            f'<p class="sub">{_e(report.get("final_url", ""))}</p>'
            f'<table width="100%" cellspacing="0" cellpadding="12" style="margin-bottom:14px"><tr><td bgcolor="#101c38">{facts}</td></tr></table>{card}</body></html>')
