"""Naive line-based regex scanner used as the comparison baseline.

It represents the simplest kind of SAST tool (grep for dangerous calls):
no syntax tree, no data flow, no sanitiser awareness. One finding per
matching line and rule.
"""

from __future__ import annotations

import re

from app.engine.taxonomy import get_rule
from app.models import Finding, SourceFile

PATTERNS: list[tuple[str, str]] = [
    ("SQLI", r"(?:execute|query|raw)\s*\(.*(?:\+|%|\$\{|\.format\(|f[\"'])|(?:SELECT|INSERT|UPDATE|DELETE)\b.*(?:\+\s*\w|%\s*\w|\$\{|\{\w*\})"),
    ("CMDI", r"os\.system\(|os\.popen\(|shell\s*=\s*True|\bexec(?:Sync)?\s*\(\s*[`\"'][^`\"']*(?:\$\{|[`\"']\s*\+)"),
    ("CODEI", r"(?<![\w.])eval\s*\(|(?<![\w.])exec\s*\(\s*\w|new\s+Function\s*\("),
    ("SSTI", r"render_template_string\s*\(|jinja2\.Template\s*\("),
    ("XSS", r"innerHTML\s*=|document\.write\(|res\.send\(.*(?:\$\{|\+)|return\s+f[\"']<|Markup\("),
    ("PATH", r"open\s*\(\s*(?:os\.path\.join|[\w.]+\s*\+)|send_file\s*\(|sendFile\s*\(|readFile(?:Sync)?\s*\(\s*\w"),
    ("SSRF", r"requests\.(?:get|post|put|delete)\s*\(\s*[a-z_]|axios\.\w+\s*\(\s*[a-z_]|(?<![\w.])fetch\s*\(\s*[a-z_]"),
    ("REDIRECT", r"redirect\s*\(\s*[a-z_](?!\w*url_for)"),
    ("DESER", r"pickle\.loads?\s*\(|yaml\.load\s*\(|unserialize\s*\("),
    ("PROTO", r"_\.merge\s*\(|\$\.extend\s*\(\s*true|__proto__"),
    ("WEAKHASH", r"md5|sha1"),
    ("WEAKRAND", r"random\.(?:random|choice|randint)\s*\(|Math\.random\s*\("),
    ("TLS", r"verify\s*=\s*False|rejectUnauthorized\s*:\s*false"),
    ("JWT", r"verify_signature[\"']?\s*:\s*False|jwt\.decode\s*\(|[\"']none[\"']"),
    ("SECRET", r"(?i)(?:password|passwd|secret|api_?key|token)\w*\s*[:=]\s*[\"'][^\"']{8,}[\"']"),
    ("DEBUG", r"debug\s*=\s*True|DEBUG\s*=\s*True"),
    ("CORS", r"origins?\s*[:=]\s*(?:[\"']\*[\"']|true)"),
    ("COOKIE", r"set_cookie\s*\(|res\.cookie\s*\("),
    ("PROMPTI", r"(?i)ignore (?:all )?previous instructions"),
]
COMPILED = [(rule, re.compile(p)) for rule, p in PATTERNS]


def scan(files: list[SourceFile]) -> list[Finding]:
    findings = []
    for f in files:
        for n, line in enumerate(f.content.splitlines(), 1):
            for rule_id, pattern in COMPILED:
                if pattern.search(line):
                    rule = get_rule(rule_id)
                    findings.append(Finding(rule_id, rule.title, rule.cwe, rule.owasp_label, rule.severity, rule.cvss,
                                            f.path, n, "regex match", rule.recommendation, 1.0, ["regex"]))
    return findings
