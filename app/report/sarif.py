"""SARIF 2.1.0 export (accepted by GitHub Code Scanning and most CI tools)."""

from __future__ import annotations

from app import __version__
from app.engine.taxonomy import RULES
from app.models import Finding

SARIF_SCHEMA = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json"
LEVELS = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}


def _location(file: str, line: int, end_line: int | None = None) -> dict:
    return {"physicalLocation": {"artifactLocation": {"uri": file.lstrip("./")},
                                 "region": {"startLine": line, "endLine": end_line or line}}}


def to_sarif(findings: list[Finding], include_suppressed: bool = False) -> dict:
    used = [f for f in findings if include_suppressed or not f.suppressed]
    rule_ids = sorted({f.rule_id for f in used})
    rules = []
    for rid in rule_ids:
        rule = RULES[rid]
        rules.append({
            "id": rid,
            "name": rule.title.title().replace(" ", ""),
            "shortDescription": {"text": rule.title},
            "fullDescription": {"text": rule.description},
            "help": {"text": rule.recommendation},
            "defaultConfiguration": {"level": LEVELS[rule.severity]},
            "properties": {"tags": ["security", rule.cwe, rule.owasp_label], "security-severity": f"{rule.cvss:.1f}"},
        })
    results = []
    for f in used:
        result = {
            "ruleId": f.rule_id,
            "ruleIndex": rule_ids.index(f.rule_id),
            "level": LEVELS[f.severity],
            "message": {"text": f"{f.message} Recommendation: {f.recommendation}"},
            "locations": [_location(f.file, f.line, f.end_line)],
            "partialFingerprints": {"primaryLocationLineHash": f.id or f.fingerprint()},
            "properties": {"confidence": f.confidence, "engines": f.engines, "cwe": f.cwe, "owasp": f.owasp,
                           "llmVerdict": f.llm_verdict, "suppressed": f.suppressed},
        }
        if f.trace:
            result["codeFlows"] = [{"threadFlows": [{"locations": [
                {"location": {**_location(step.file, step.line), "message": {"text": step.description}}}
                for step in f.trace]}]}]
        if f.fix:
            result["fixes"] = [{"description": {"text": "AI-suggested fix (validated for syntax)"},
                                "artifactChanges": [{"artifactLocation": {"uri": f.file.lstrip("./")},
                                                     "replacements": [{"deletedRegion": {"startLine": f.line,
                                                                                         "endLine": f.end_line or f.line},
                                                                       "insertedContent": {"text": f.fix + "\n"}}]}]}]
        results.append(result)
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "SecureReview", "version": __version__,
                                "informationUri": "https://github.com/", "rules": rules}},
            "results": results,
        }],
    }
