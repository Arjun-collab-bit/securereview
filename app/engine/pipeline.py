"""Scan pipeline (Phase 1 / Phase 2 architecture, implemented):

  ingestion -> DLP sanitisation -> prompt-injection guard -> symbolic + taint analysis
  -> evidence fusion (+ reviewer feedback) -> diff filter -> LLM review (optional) -> report

Every stage is timed so latency can be measured per scan.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Optional

from app.engine import guard, sanitizer
from app.engine.diff import touches
from app.engine.fusion import feedback_adjust, merge_hits
from app.engine.js_analyzer import analyze_javascript
from app.engine.python_analyzer import RawHit, analyze_python
from app.llm.reviewer import AuditEntry, LLMReviewer
from app.models import SEVERITY_ORDER, Finding, SourceFile, TraceStep, detect_language

SNIPPET_CONTEXT = 3


@dataclass
class ScanOptions:
    threshold: float = 0.5
    changed_lines: Optional[dict[str, set[int]]] = None
    only_changed: bool = False
    feedback: dict[str, tuple[int, int]] = field(default_factory=dict)  # rule_id -> (tp, fp)
    reviewer: Optional[LLMReviewer] = None
    engines: tuple[str, ...] = ("secrets", "guard", "symbolic", "taint")


@dataclass
class ScanResult:
    findings: list[Finding]
    stats: dict
    timings_ms: dict[str, float]
    parse_errors: list[tuple[str, str]]
    audit: list[AuditEntry]


def _snippet(code: str, start: int, end: int) -> str:
    lines = code.splitlines()
    lo, hi = max(1, start - SNIPPET_CONTEXT), min(len(lines), end + SNIPPET_CONTEXT)
    return "\n".join(f"{n}\t{lines[n - 1]}" for n in range(lo, hi + 1))


def run_scan(files: list[SourceFile], options: Optional[ScanOptions] = None) -> ScanResult:
    options = options or ScanOptions()
    timings: dict[str, float] = {}
    total_start = time.perf_counter()

    def timed(stage: str, start: float) -> None:
        timings[stage] = round((time.perf_counter() - start) * 1000, 2)

    for f in files:
        if not f.language or f.language == "auto":
            f.language = detect_language(f.path)

    # 1. DLP: detect secrets, analyse only the redacted copy from here on ----------------
    t = time.perf_counter()
    raw_hits: list[RawHit] = []
    redacted: list[SourceFile] = []
    for f in files:
        hits = sanitizer.find_secrets(f.content)
        for hit in hits:
            if "secrets" in options.engines:
                raw_hits.append(RawHit("SECRET", f.path, hit.line, hit.line + hit.value.count("\n"), 0.9, "secrets",
                                       f"{hit.kind} found in source ({sanitizer.mask_value(hit.value)})."))
        redacted.append(SourceFile(f.path, sanitizer.redact(f.content, hits), f.language))
    timed("sanitize", t)

    # 2. Prompt-injection guard ------------------------------------------------------------------
    t = time.perf_counter()
    if "guard" in options.engines:
        for f in redacted:
            for hit in guard.find_injections(f.content):
                raw_hits.append(RawHit("PROMPTI", f.path, hit.line, hit.line, 0.8, "guard",
                                       f"Instruction-like text aimed at an AI reviewer: \"{hit.text}\"."))
    timed("guard", t)

    # 3. Static analysis (symbolic rules + taint) ------------------------------------------------
    t = time.perf_counter()
    py_files = [f for f in redacted if f.language == "python"]
    js_files = [f for f in redacted if f.language == "javascript"]
    py_hits, parse_errors = analyze_python(py_files) if py_files else ([], [])
    js_hits = analyze_javascript(js_files) if js_files else []
    for hit in py_hits + js_hits:
        if hit.engine in options.engines:
            raw_hits.append(hit)
    timed("analysis", t)

    # 4. Fusion + feedback ------------------------------------------------------------------------
    t = time.perf_counter()
    findings = merge_hits(raw_hits)
    for finding in findings:
        tp, fp = options.feedback.get(finding.rule_id, (0, 0))
        finding.confidence = round(feedback_adjust(finding.confidence, tp, fp), 3)
    code_by_file = {f.path: f.content for f in redacted}
    language_by_file = {f.path: f.language for f in redacted}
    for finding in findings:
        finding.id = finding.fingerprint()
        finding.snippet = _snippet(code_by_file[finding.file], finding.line, finding.end_line or finding.line)
        if options.changed_lines is not None:
            finding.in_diff = touches(options.changed_lines, finding.file, finding.line, finding.end_line or finding.line) or any(
                touches(options.changed_lines, s.file, s.line, s.line, context=0) for s in finding.trace)
    if options.only_changed and options.changed_lines is not None:
        findings = [f for f in findings if f.in_diff]
    timed("fusion", t)

    # 5. LLM review (optional) ---------------------------------------------------------------------
    t = time.perf_counter()
    audit: list[AuditEntry] = []
    if options.reviewer and options.reviewer.enabled:
        audit = options.reviewer.review(findings, code_by_file, language_by_file, options.threshold)
    timed("llm", t)

    for finding in findings:
        finding.suppressed = finding.confidence < options.threshold
    findings.sort(key=lambda f: (f.suppressed, -SEVERITY_ORDER[f.severity], -f.confidence, f.file, f.line))
    timed("total", total_start)

    languages: dict[str, int] = {}
    for f in files:
        languages[f.language] = languages.get(f.language, 0) + 1
    reported = [f for f in findings if not f.suppressed]
    stats = {
        "files": len(files),
        "lines_of_code": sum(f.content.count("\n") + 1 for f in files),
        "languages": languages,
        "findings": len(reported),
        "suppressed": len(findings) - len(reported),
        "by_severity": {s: sum(1 for f in reported if f.severity == s) for s in ("critical", "high", "medium", "low")},
        "llm_reviewed": len([a for a in audit if not a.error]),
        "llm_errors": len([a for a in audit if a.error]),
    }
    return ScanResult(findings, stats, timings, parse_errors, audit)


__all__ = ["ScanOptions", "ScanResult", "run_scan", "TraceStep"]
