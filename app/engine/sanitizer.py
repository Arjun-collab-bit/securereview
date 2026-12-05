"""Pre-ingestion data-loss prevention: find secrets, report them, and redact them.

Redaction keeps the line structure and the surrounding quotes, so the code
still parses after scrubbing (the AST engine and the LLM see the same
shape of code, only without the secret value).
"""

from __future__ import annotations

import hashlib
import math
import re
from dataclasses import dataclass

# (name, regex, group index holding the secret value)
_PATTERNS: list[tuple[str, re.Pattern, int]] = [
    ("Private key block", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----"), 0),
    ("AWS access key id", re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"), 1),
    ("GitHub token", re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,})\b"), 1),
    ("GitHub fine-grained token", re.compile(r"\b(github_pat_[A-Za-z0-9_]{60,})\b"), 1),
    ("Slack token", re.compile(r"\b(xox[baprs]-[A-Za-z0-9-]{10,})\b"), 1),
    ("Stripe live key", re.compile(r"\b((?:sk|rk)_live_[0-9A-Za-z]{20,})\b"), 1),
    ("Google API key", re.compile(r"\b(AIza[0-9A-Za-z_\-]{35})\b"), 1),
    ("Anthropic API key", re.compile(r"\b(sk-ant-[A-Za-z0-9_\-]{20,})\b"), 1),
    ("OpenAI API key", re.compile(r"\b(sk-(?:proj-)?[A-Za-z0-9]{32,})\b"), 1),
    ("JSON Web Token", re.compile(r"\b(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})\b"), 1),
    ("Credentials in connection string",
     re.compile(r"\b[a-z][a-z0-9+.\-]*://[^\s:/@'\"]+:([^\s@/'\"]{4,})@[^\s'\"]+", re.I), 1),
]

# key = "value" style assignments of sensitive names
_ASSIGNMENT = re.compile(
    r"""(?ix)
    \b([a-z0-9_\-]*(?:password|passwd|pwd|secret|api[_\-]?key|apikey|access[_\-]?key|auth[_\-]?token|private[_\-]?key|client[_\-]?secret|token)[a-z0-9_\-]*)
    ["']?\s*(?::|=|:=|=>)\s*
    (["'])([^"'\n]{6,})\2
    """
)

_PLACEHOLDER = re.compile(
    r"(?i)^(?:x+|\*+|\.+|changeme|change[_\-]?me|example|sample|dummy|placeholder|your[_\-].*|<.*>|\$\{.*\}|\{\{.*\}\}|%\(.*\)s|"
    r"test|testing|password|secret|redacted.*|none|null|todo|fixme|replace[_\-]?me|xxx.*)$"
)

_EMAIL = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = {ch: value.count(ch) for ch in set(value)}
    return -sum((n / len(value)) * math.log2(n / len(value)) for n in counts.values())


@dataclass
class SecretHit:
    kind: str
    line: int
    start: int  # offset in the full text
    end: int
    value: str

    @property
    def token(self) -> str:
        digest = hashlib.sha256(self.value.encode()).hexdigest()[:8]
        return f"REDACTED_SECRET_{digest}"


def _line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def find_secrets(text: str) -> list[SecretHit]:
    hits: list[SecretHit] = []
    taken: list[tuple[int, int]] = []

    def overlaps(a: int, b: int) -> bool:
        return any(a < e and s < b for s, e in taken)

    for kind, pattern, group in _PATTERNS:
        for match in pattern.finditer(text):
            start, end = match.span(group)
            if overlaps(start, end):
                continue
            if kind == "Private key block":
                # redact the whole PEM block body up to the END marker
                end_marker = text.find("-----END", end)
                if end_marker != -1:
                    end = text.find("-----", end_marker + 8) + 5
            value = text[start:end]
            if kind == "Credentials in connection string" and _PLACEHOLDER.match(value):
                continue
            hits.append(SecretHit(kind, _line_of(text, start), start, end, value))
            taken.append((start, end))

    for match in _ASSIGNMENT.finditer(text):
        name, value = match.group(1), match.group(3)
        start, end = match.span(3)
        if overlaps(start, end):
            continue
        if _PLACEHOLDER.match(value.strip()):
            continue
        # environment lookups, format strings and paths are not secrets
        if any(tok in value for tok in ("${", "{{", "process.env", "os.environ", "/", " ")):
            continue
        if shannon_entropy(value) < 3.0 and len(value) < 16:
            continue
        hits.append(SecretHit(f"Hard-coded value for '{name}'", _line_of(text, start), start, end, value))
        taken.append((start, end))

    hits.sort(key=lambda h: h.start)
    return hits


def redact(text: str, hits: list[SecretHit] | None = None, redact_emails: bool = True) -> str:
    """Replace secret values (and optionally e-mail addresses) while keeping line numbers."""
    hits = find_secrets(text) if hits is None else hits
    out, cursor = [], 0
    for hit in sorted(hits, key=lambda h: h.start):
        out.append(text[cursor:hit.start])
        replacement = hit.token
        newlines = text.count("\n", hit.start, hit.end)
        out.append(replacement + "\n" * newlines)
        cursor = hit.end
    out.append(text[cursor:])
    result = "".join(out)
    if redact_emails:
        result = _EMAIL.sub("REDACTED_EMAIL", result)
    return result


def mask_value(value: str) -> str:
    """Show only the first 4 characters of a secret in reports."""
    if len(value) <= 8:
        return "****"
    return value[:4] + "*" * min(12, len(value) - 4)
