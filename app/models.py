"""Core data structures shared by the engines, the API and the reports."""

from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from typing import Optional


SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


@dataclass
class SourceFile:
    path: str
    content: str
    language: str  # python | javascript | other


@dataclass(frozen=True)
class TraceStep:
    """One hop of a taint trace (source -> ... -> sink)."""

    file: str
    line: int
    description: str


@dataclass
class Finding:
    rule_id: str
    title: str
    cwe: str
    owasp: str
    severity: str
    cvss: float
    file: str
    line: int
    message: str
    recommendation: str
    confidence: float
    engines: list[str] = field(default_factory=list)  # symbolic | taint | secrets | guard | llm
    end_line: Optional[int] = None
    snippet: str = ""
    trace: list[TraceStep] = field(default_factory=list)
    llm_verdict: Optional[str] = None  # true_positive | false_positive | uncertain
    llm_explanation: Optional[str] = None
    fix: Optional[str] = None
    in_diff: bool = True
    suppressed: bool = False
    status: str = "open"  # open | true_positive | false_positive | accepted_risk
    id: str = ""

    def fingerprint(self) -> str:
        """Stable identifier: same rule, file and line give the same id."""
        raw = f"{self.rule_id}|{self.file}|{self.line}"
        return hashlib.sha1(raw.encode()).hexdigest()[:16]

    def to_dict(self) -> dict:
        data = asdict(self)
        data["id"] = self.id or self.fingerprint()
        return data


def severity_from_cvss(score: float) -> str:
    """CVSS v3 qualitative bands."""
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "info"


def detect_language(path: str) -> str:
    lower = path.lower()
    if lower.endswith(".py"):
        return "python"
    if lower.endswith((".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx")):
        return "javascript"
    return "other"
