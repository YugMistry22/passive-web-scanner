"""Terminal, JSON and self-contained HTML reports."""

import html
import json
from pathlib import Path

from .models import Report


def terminal_report(report: Report) -> str:
    lines = ["PASSIVE WEB SCANNER", report.requested_url,
             "Completed" if report.completed else "Incomplete scan"]
    for response in report.responses:
        lines.append(f"HTTP {response.status}: {response.url}")
    if report.error:
        lines.append(f"ERROR: {report.error}")
    lines.append(" | ".join(f"{k}: {v}" for k, v in report.counts.items()))
    for finding in report.findings:
        lines.extend([f"\n[{finding.status}] {finding.check}",
                      f"  Evidence: {finding.evidence}", f"  Next step: {finding.recommendation}"])
    lines.append("\nREVIEW means manual review, not a confirmed vulnerability. PASS is not a security guarantee.")
    # Escape terminal control characters if a remote header contains them.
    return "\n".join("".join(c if ord(c) >= 32 or c == "\n" else repr(c)[1:-1]
                             for c in line) for line in lines)


def html_report(report: Report) -> str:
    escape = lambda value: html.escape(str(value), quote=True)
    counts = "".join(f'<div class="metric"><b>{count}</b><span>{status}</span></div>'
                     for status, count in report.counts.items())
    cards = "".join(
        f'<article><div class="top"><span class="badge {escape(f.status.lower())}">{escape(f.status)}</span>'
        f'<h2>{escape(f.check)}</h2></div><p class="location">{escape(f.location)}</p>'
        f'<p><strong>Evidence</strong> {escape(f.evidence)}</p>'
        f'<p><strong>Next step</strong> {escape(f.recommendation)}</p></article>'
        for f in report.findings)
    hops = "".join(f'<li><b>{r.status}</b> {escape(r.url)}</li>' for r in report.responses)
    error = f'<p class="error">{escape(report.error)}</p>' if report.error else ""
    return f'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>Passive Web Scanner - response review</title>
<style>
:root{{color-scheme:light}}*{{box-sizing:border-box}}body{{margin:0;background:#f3f6fa;color:#172b45;font:16px/1.6 system-ui,sans-serif}}
main{{max-width:1000px;margin:0 auto;padding:42px 24px}}header{{background:#102945;color:#fff;border-radius:20px;padding:30px}}
.eyebrow{{font-size:12px;letter-spacing:2px;color:#8fdcd5}}h1{{font-size:34px;line-height:1.2;margin:12px 0}}header p{{margin:8px 0;overflow-wrap:anywhere}}
.metrics{{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:24px 0}}.metric{{background:white;border:1px solid #dde5ee;border-radius:12px;padding:16px}}
.metric b{{display:block;font-size:28px}}.metric span{{font-size:12px;letter-spacing:1px;color:#587087}}article,.chain{{background:#fff;border:1px solid #dde5ee;border-radius:14px;padding:22px;margin:14px 0;overflow-wrap:anywhere}}
.top{{display:flex;gap:12px;align-items:center;flex-wrap:wrap}}h2{{font-size:18px;margin:0}}.badge{{border-radius:7px;font-size:11px;letter-spacing:1px;padding:4px 8px;font-weight:700}}
.pass{{background:#dff5eb;color:#146644}}.review{{background:#fff0cf;color:#835100}}.info,.skip{{background:#e9eff7;color:#415a76}}
.location{{font-size:12px;color:#65778c}}article p{{margin:10px 0}}strong{{display:block;font-size:12px;color:#586e84}}.error{{padding:14px;background:#ffe4df;color:#83312b;border-radius:9px}}
footer{{color:#5c7086;font-size:13px;margin-top:28px}}li{{overflow-wrap:anywhere}}@media(max-width:500px){{.metrics{{grid-template-columns:repeat(2,1fr)}}h1{{font-size:27px}}main{{padding:20px 14px}}}}
</style></head><body><main><header><div class="eyebrow">RESPONSE REVIEW / v0.1</div><h1>Passive Web Scanner</h1>
<p>{escape(report.requested_url)}</p><p>{'Completed' if report.completed else 'Incomplete scan'} · {escape(report.started_at)}</p></header>
{error}<section class="metrics" aria-label="Check counts">{counts}</section>
<section class="chain"><h2>Observed responses</h2><ol>{hops}</ol></section>{cards}
<footer>REVIEW items need application context and are not confirmed vulnerabilities. PASS refers only to a specific check.
This report does not execute JavaScript, crawl a site, authenticate, or test exploits. Cookie values are omitted.</footer>
</main></body></html>'''


def save_report(report: Report, path: Path, kind: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    content = (json.dumps(report.to_dict(), indent=2, ensure_ascii=True) + "\n"
               if kind == "json" else html_report(report))
    path.write_text(content, encoding="utf-8")
