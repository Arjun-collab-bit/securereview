"""Evidence fusion: combine the engines' raw hits into one finding per (rule, file, line).

Confidence is handled in log-odds space:

* hits of the same finding from independent engines are combined with a
  noisy-OR (two weak signals give a stronger one);
* reviewer feedback (human-in-the-loop triage) shifts a rule's log-odds by
  0.5 * ln((TP + 1) / (FP + 1)) - a rule that reviewers keep marking as a
  false positive is gradually pushed below the report threshold;
* the LLM verdict shifts the log-odds up or down in proportion to the
  model's own confidence. A finding backed by a complete taint trace
  (deterministic evidence) cannot be pushed below the threshold by the
  LLM alone - it stays visible with the AI's disagreement shown.
"""

from __future__ import annotations

import math
from typing import Iterable

from app.engine.python_analyzer import RawHit, to_finding
from app.models import Finding

ENGINE_PRIORITY = {"taint": 0, "secrets": 1, "guard": 2, "symbolic": 3, "llm": 4}


def logit(p: float) -> float:
    p = min(max(p, 1e-4), 1 - 1e-4)
    return math.log(p / (1 - p))


def sigmoid(x: float) -> float:
    return 1 / (1 + math.exp(-x))


def merge_hits(hits: Iterable[RawHit]) -> list[Finding]:
    groups: dict[tuple, list[RawHit]] = {}
    for hit in hits:
        groups.setdefault((hit.rule_id, hit.file, hit.line), []).append(hit)
    findings = []
    for group in groups.values():
        group.sort(key=lambda h: ENGINE_PRIORITY.get(h.engine, 9))
        lead = group[0]
        finding = to_finding(lead)
        miss = 1.0
        for hit in group:
            miss *= 1 - hit.confidence
        finding.confidence = round(1 - miss, 3)
        finding.engines = sorted({h.engine for h in group}, key=lambda e: ENGINE_PRIORITY.get(e, 9))
        finding.end_line = max(h.end_line for h in group)
        findings.append(finding)
    return findings


def feedback_adjust(confidence: float, tp: int, fp: int) -> float:
    if tp == 0 and fp == 0:
        return confidence
    shift = 0.5 * math.log((tp + 1) / (fp + 1))
    return sigmoid(logit(confidence) + shift)


def llm_adjust(finding: Finding, verdict: str, model_confidence: float, threshold: float) -> float:
    c = min(max(model_confidence, 0.0), 1.0)
    x = logit(finding.confidence)
    if verdict == "true_positive":
        x += 1.5 * c
    elif verdict == "false_positive":
        x -= 2.5 * c
    new = sigmoid(x)
    if "taint" in finding.engines and verdict == "false_positive":
        new = max(new, threshold + 0.05)
    return new
