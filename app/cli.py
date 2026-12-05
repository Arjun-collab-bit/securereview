"""Command-line interface for local use and CI pipelines.

    python -m app.cli scan PATH [--diff-base origin/main] [--sarif out.sarif] [--md report.md]
                                [--json out.json] [--fail-on high] [--llm anthropic|ollama|none]

Exit codes: 0 = no open finding at or above --fail-on, 1 = such findings exist, 2 = usage/input error.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys

from app.config import settings
from app.engine.diff import git_changed_lines
from app.engine.pipeline import ScanOptions, run_scan
from app.ingest import IngestError, check_limits, from_directory, from_upload
from app.llm.providers import build_provider
from app.llm.reviewer import LLMReviewer
from app.models import SEVERITY_ORDER
from app.report.markdown import to_markdown
from app.report.sarif import to_sarif

COLORS = {"critical": "\033[1;31m", "high": "\033[31m", "medium": "\033[33m", "low": "\033[36m"}
RESET = "\033[0m"
SEVERITIES = ("critical", "high", "medium", "low")


def _color(text: str, sev: str, enabled: bool) -> str:
    return f"{COLORS[sev]}{text}{RESET}" if enabled else text


def scan(args: argparse.Namespace) -> int:
    target = os.path.abspath(args.path)
    try:
        if os.path.isdir(target):
            files = from_directory(target)
        elif os.path.isfile(target):
            with open(target, "rb") as fh:
                files = from_upload(target, fh.read(), settings.max_upload_bytes * 10)
        else:
            print(f"error: {args.path} does not exist", file=sys.stderr)
            return 2
        check_limits(files, settings.max_upload_bytes * 10, settings.max_files * 10)
    except IngestError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    changed = None
    if args.diff_base:
        repo = target if os.path.isdir(target) else os.path.dirname(target)
        try:
            top = subprocess.run(["git", "-C", repo, "rev-parse", "--show-toplevel"], check=True,
                                 capture_output=True, text=True).stdout.strip()
            raw = git_changed_lines(repo, args.diff_base)
        except (subprocess.CalledProcessError, FileNotFoundError) as exc:
            print(f"error: git diff against {args.diff_base} failed: {exc}", file=sys.stderr)
            return 2
        # git paths are relative to the repository root; make them relative to the scanned folder
        prefix = os.path.relpath(repo, top).replace(os.sep, "/")
        changed = {(p[len(prefix) + 1:] if prefix != "." and p.startswith(prefix + "/") else p): lines
                   for p, lines in raw.items()}

    provider = build_provider(settings, args.llm)
    reviewer = LLMReviewer(provider, settings.llm_max_findings) if provider.enabled else None
    options = ScanOptions(threshold=args.threshold, changed_lines=changed, only_changed=changed is not None,
                          reviewer=reviewer)
    result = run_scan(files, options)
    reported = [f for f in result.findings if not f.suppressed]

    if args.sarif:
        with open(args.sarif, "w") as fh:
            json.dump(to_sarif(result.findings), fh, indent=2)
    if args.md:
        with open(args.md, "w") as fh:
            fh.write(to_markdown(result.findings, result.stats, f"SecureReview report - {os.path.basename(target)}"))
    if args.json:
        with open(args.json, "w") as fh:
            json.dump({"stats": result.stats, "timings_ms": result.timings_ms,
                       "findings": [f.to_dict() for f in result.findings]}, fh, indent=2)

    color = sys.stdout.isatty() and not os.getenv("NO_COLOR")
    if not args.quiet:
        for f in reported:
            print(f"{_color(f.severity.upper().ljust(8), f.severity, color)} {f.file}:{f.line}  {f.title} ({f.cwe})  "
                  f"conf={f.confidence:.2f} [{'+'.join(f.engines)}]")
            print(f"         {f.message}")
            for step in f.trace:
                print(f"           -> {step.file}:{step.line} {step.description}")
        s = result.stats
        by = ", ".join(f"{s['by_severity'].get(k, 0)} {k}" for k in SEVERITIES)
        print(f"\nScanned {s['files']} files ({s['lines_of_code']} lines) in {result.timings_ms['total']:.0f} ms: "
              f"{len(reported)} findings ({by}); {s['suppressed']} suppressed below threshold {args.threshold}.")
        for path, err in result.parse_errors:
            print(f"warning: could not parse {path}: {err}", file=sys.stderr)

    if args.fail_on == "never":
        return 0
    limit = SEVERITY_ORDER[args.fail_on]
    failing = [f for f in reported if SEVERITY_ORDER.get(f.severity, 0) >= limit]
    return 1 if failing else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="securereview", description="AI-assisted secure code review")
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("scan", help="scan a file or directory")
    p.add_argument("path")
    p.add_argument("--diff-base", help="git ref; report only findings touching lines changed since this ref")
    p.add_argument("--sarif", help="write SARIF 2.1.0 to this file")
    p.add_argument("--md", help="write a Markdown report to this file")
    p.add_argument("--json", help="write JSON results to this file")
    p.add_argument("--fail-on", default="high", choices=[*SEVERITIES, "never"],
                   help="exit 1 if a finding at or above this severity is reported (default: high)")
    p.add_argument("--threshold", type=float, default=settings.report_threshold)
    p.add_argument("--llm", choices=["anthropic", "ollama", "none"], help="override LLM_PROVIDER")
    p.add_argument("-q", "--quiet", action="store_true")
    args = parser.parse_args(argv)
    return scan(args)


if __name__ == "__main__":
    sys.exit(main())
