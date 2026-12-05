"""Markdown report (used for pull-request comments and downloads)."""

from __future__ import annotations

from app.models import Finding

ICON = {"critical": "🟥", "high": "🟧", "medium": "🟨", "low": "🟦", "info": "⬜"}


def to_markdown(findings: list[Finding], stats: dict, title: str = "SecureReview report") -> str:
    reported = [f for f in findings if not f.suppressed]
    lines = [f"# {title}", ""]
    sev = stats.get("by_severity", {})
    lines.append(f"Scanned **{stats.get('files', 0)} files** ({stats.get('lines_of_code', 0)} lines). "
                 f"**{len(reported)} findings**: " + ", ".join(f"{n} {s}" for s, n in sev.items() if n) +
                 (f"; {stats.get('suppressed', 0)} low-confidence hits suppressed." if stats.get("suppressed") else "."))
    lines.append("")
    if not reported:
        lines.append("No findings above the confidence threshold. ✅")
        return "\n".join(lines) + "\n"
    lines += ["| Severity | Finding | Location | CWE | Confidence |", "|---|---|---|---|---|"]
    for f in reported:
        lines.append(f"| {ICON[f.severity]} {f.severity} | {f.title} | `{f.file}:{f.line}` | {f.cwe} | {f.confidence:.0%} |")
    lines.append("")
    for n, f in enumerate(reported, start=1):
        lines += [f"## {n}. {f.title} - `{f.file}:{f.line}`", "",
                  f"**Severity:** {f.severity} (CVSS {f.cvss}) · **{f.cwe}** · {f.owasp} · engines: {', '.join(f.engines)}", "",
                  f.message, ""]
        if f.trace:
            lines.append("**Data flow:**")
            lines += [f"{i}. `{s.file}:{s.line}` {s.description}" for i, s in enumerate(f.trace, start=1)]
            lines.append("")
        if f.llm_explanation:
            lines += [f"**AI review ({f.llm_verdict}):** {f.llm_explanation}", ""]
        lines += ["```", f.snippet, "```", "", f"**Recommendation:** {f.recommendation}", ""]
        if f.fix:
            lines += ["**Suggested fix:**", "```", f.fix, "```", ""]
    return "\n".join(lines) + "\n"
