"""Benchmark: precision / recall / F1 / false-positive rate / latency.

Ground truth is written into the case files as trailing comments
(`# EXPECT: CWE-89` or `// EXPECT: CWE-89`) on the line where the
vulnerability should be reported. Markers are removed before scanning so
the tool never sees them. Safe look-alike cases carry no marker; anything
reported on them is a false positive.

A reported finding is a true positive if it has the expected CWE and is
within +/-1 line of the marker in the same file.

Usage:  python -m benchmark.evaluate [--llm anthropic|ollama] [--json out.json] [--md out.md]
"""

from __future__ import annotations

import argparse
import json
import os
import re
import statistics
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

from app.config import settings
from app.engine.pipeline import ScanOptions, run_scan
from app.ingest import from_directory
from app.llm.providers import build_provider
from app.llm.reviewer import LLMReviewer
from app.models import SourceFile, detect_language
from benchmark import baseline

CASES = Path(__file__).resolve().parent / "cases"
MARKER = re.compile(r"\s*(?:#|//)\s*EXPECT:\s*(CWE-\d+(?:\s*,\s*CWE-\d+)*)\s*$")
LINE_TOLERANCE = 1


@dataclass
class Case:
    name: str
    language: str
    files: list[SourceFile]
    expected: set[tuple[str, int, str]]  # (file, line, cwe)


@dataclass
class Outcome:
    tp: int = 0
    fp: int = 0
    fn: int = 0
    safe_cases: int = 0
    safe_cases_flagged: int = 0
    latencies: list[float] = field(default_factory=list)
    per_cwe: dict[str, list[int]] = field(default_factory=dict)  # cwe -> [tp, fp, fn]
    details: list[dict] = field(default_factory=list)

    @property
    def precision(self) -> float:
        return self.tp / (self.tp + self.fp) if self.tp + self.fp else 0.0

    @property
    def recall(self) -> float:
        return self.tp / (self.tp + self.fn) if self.tp + self.fn else 0.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return 2 * p * r / (p + r) if p + r else 0.0

    @property
    def fpr(self) -> float:
        """Share of safe cases on which at least one finding was (wrongly) reported."""
        return self.safe_cases_flagged / self.safe_cases if self.safe_cases else 0.0

    def summary(self) -> dict:
        lat = sorted(self.latencies)
        return {"tp": self.tp, "fp": self.fp, "fn": self.fn, "precision": round(self.precision, 3),
                "recall": round(self.recall, 3), "f1": round(self.f1, 3),
                "safe_case_fpr": round(self.fpr, 3), "safe_cases": self.safe_cases,
                "latency_ms_median": round(statistics.median(lat), 2) if lat else 0,
                "latency_ms_p95": round(lat[min(len(lat) - 1, int(0.95 * len(lat)))], 2) if lat else 0}


def _strip(path: str, text: str) -> tuple[str, set[tuple[str, int, str]]]:
    expected, out = set(), []
    for n, line in enumerate(text.splitlines(), 1):
        m = MARKER.search(line)
        if m:
            for cwe in re.split(r"\s*,\s*", m.group(1)):
                expected.add((path, n, cwe))
            line = line[:m.start()]
        out.append(line)
    return "\n".join(out) + "\n", expected


def load_cases() -> list[Case]:
    cases = []
    for lang_dir in sorted(p for p in CASES.iterdir() if p.is_dir()):
        for entry in sorted(lang_dir.iterdir()):
            raw = from_directory(str(entry)) if entry.is_dir() else \
                [SourceFile(entry.name, entry.read_text(), detect_language(entry.name))]
            files, expected = [], set()
            for f in raw:
                content, exp = _strip(f.path, f.content)
                files.append(SourceFile(f.path, content, f.language))
                expected |= exp
            cases.append(Case(entry.stem, lang_dir.name, files, expected))
    return cases


def score(case: Case, findings, out: Outcome) -> None:
    remaining = set(case.expected)
    case_fp = []
    for f in findings:
        match = next((e for e in remaining if e[0] == f.file and e[2] == f.cwe and abs(e[1] - f.line) <= LINE_TOLERANCE), None)
        if match:
            remaining.discard(match)
            out.tp += 1
            out.per_cwe.setdefault(f.cwe, [0, 0, 0])[0] += 1
        elif any(e[0] == f.file and e[2] == f.cwe and abs(e[1] - f.line) <= LINE_TOLERANCE for e in case.expected):
            continue  # duplicate report of an already matched vulnerability: neither TP nor FP
        else:
            out.fp += 1
            out.per_cwe.setdefault(f.cwe, [0, 0, 0])[1] += 1
            case_fp.append(f"{f.file}:{f.line} {f.cwe}")
    for e in remaining:
        out.fn += 1
        out.per_cwe.setdefault(e[2], [0, 0, 0])[2] += 1
    if not case.expected:
        out.safe_cases += 1
        out.safe_cases_flagged += bool(case_fp)
    out.details.append({"case": f"{case.language}/{case.name}", "expected": len(case.expected),
                        "missed": sorted(f"{e[0]}:{e[1]} {e[2]}" for e in remaining), "false_positives": case_fp})


def run_config(name: str, cases: list[Case], scanner) -> Outcome:
    out = Outcome()
    for case in cases:
        start = time.perf_counter()
        findings = scanner(case)
        out.latencies.append((time.perf_counter() - start) * 1000)
        score(case, findings, out)
    return out


def configurations(llm: str | None):
    def regex(case):
        return baseline.scan(case.files)

    def engines(selection):
        def scanner(case):
            result = run_scan([SourceFile(f.path, f.content, f.language) for f in case.files],
                              ScanOptions(threshold=settings.report_threshold, engines=selection))
            return [f for f in result.findings if not f.suppressed]
        return scanner

    configs = [
        ("Regex baseline", regex),
        ("Symbolic rules only", engines(("secrets", "guard", "symbolic"))),
        ("Taint only", engines(("taint",))),
        ("Hybrid (symbolic + taint + fusion)", engines(("secrets", "guard", "symbolic", "taint"))),
    ]
    if llm:
        provider = build_provider(settings, llm)
        if provider.enabled:
            reviewer = LLMReviewer(provider, settings.llm_max_findings)

            def with_llm(case):
                result = run_scan([SourceFile(f.path, f.content, f.language) for f in case.files],
                                  ScanOptions(threshold=settings.report_threshold, reviewer=reviewer))
                return [f for f in result.findings if not f.suppressed]
            configs.append((f"Hybrid + LLM review ({provider.model})", with_llm))
        else:
            print(f"LLM provider '{llm}' is not configured; skipping the LLM configuration.", file=sys.stderr)
    return configs


def to_markdown(results: dict[str, Outcome], cases: list[Case]) -> str:
    vulns = sum(len(c.expected) for c in cases)
    safe = sum(1 for c in cases if not c.expected)
    lines = [f"# Benchmark results", "",
             f"{len(cases)} cases ({sum(1 for c in cases if c.language == 'python')} Python, "
             f"{sum(1 for c in cases if c.language == 'javascript')} JavaScript/TypeScript); "
             f"{vulns} labelled vulnerabilities; {safe} safe look-alike cases.", "",
             "| Configuration | TP | FP | FN | Precision | Recall | F1 | Safe cases flagged | Median ms/case |",
             "|---|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for name, o in results.items():
        s = o.summary()
        lines.append(f"| {name} | {s['tp']} | {s['fp']} | {s['fn']} | {s['precision']:.2f} | {s['recall']:.2f} | "
                     f"{s['f1']:.2f} | {o.safe_cases_flagged}/{o.safe_cases} | {s['latency_ms_median']:.1f} |")
    best = list(results.values())[-1]
    name = list(results)[-1]
    lines += ["", f"## Errors of '{name}'", ""]
    for d in best.details:
        if d["missed"] or d["false_positives"]:
            lines.append(f"- **{d['case']}**: " + "; ".join(
                [f"missed {m}" for m in d["missed"]] + [f"false positive {fp}" for fp in d["false_positives"]]))
    return "\n".join(lines) + "\n"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--llm", choices=["anthropic", "ollama"])
    parser.add_argument("--json")
    parser.add_argument("--md")
    args = parser.parse_args(argv)
    cases = load_cases()
    results = {name: run_config(name, cases, scanner) for name, scanner in configurations(args.llm)}
    width = max(len(n) for n in results)
    print(f"{'configuration'.ljust(width)}   TP  FP  FN  prec  rec   F1   safe-FPR  median-ms")
    for name, o in results.items():
        s = o.summary()
        print(f"{name.ljust(width)}  {s['tp']:3d} {s['fp']:3d} {s['fn']:3d}  {s['precision']:.2f}  {s['recall']:.2f}  "
              f"{s['f1']:.2f}  {s['safe_case_fpr']:.2f}      {s['latency_ms_median']:.1f}")
    if args.json:
        with open(args.json, "w") as fh:
            json.dump({"cases": len(cases), "results": {n: {**o.summary(), "per_cwe": o.per_cwe, "details": o.details}
                                                        for n, o in results.items()}}, fh, indent=2)
    if args.md:
        with open(args.md, "w") as fh:
            fh.write(to_markdown(results, cases))
    return 0


if __name__ == "__main__":
    sys.exit(main())
