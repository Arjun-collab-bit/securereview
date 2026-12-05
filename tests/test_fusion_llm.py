import json

from app.engine.fusion import feedback_adjust, llm_adjust
from app.engine.pipeline import ScanOptions, run_scan
from app.llm.providers import LLMError
from app.llm.reviewer import LLMReviewer, validate_fix
from tests.conftest import FakeProvider, src

VULN = ("import sqlite3\nfrom flask import request\n\n"
        "def find():\n    name = request.args['name']\n    c = sqlite3.connect('x')\n"
        "    return c.execute(\"SELECT * FROM u WHERE n = '\" + name + \"'\").fetchall()\n"
        "\nAPI_TOKEN = \"9f2c4e7a1b3d5f8e0c6a2b4d\"\n")


def test_feedback_moves_confidence():
    assert feedback_adjust(0.6, 0, 0) == 0.6
    assert feedback_adjust(0.6, 0, 10) < 0.5 < feedback_adjust(0.6, 10, 0)


def test_llm_cannot_hide_taint_backed_finding():
    from app.models import Finding
    f = Finding("SQLI", "t", "CWE-89", "A03", "critical", 9.8, "a.py", 1, "m", "r", 0.95, ["taint"])
    assert llm_adjust(f, "false_positive", 1.0, 0.5) >= 0.55
    g = Finding("SQLI", "t", "CWE-89", "A03", "critical", 9.8, "a.py", 1, "m", "r", 0.6, ["symbolic"])
    assert llm_adjust(g, "false_positive", 1.0, 0.5) < 0.5
    assert llm_adjust(g, "true_positive", 1.0, 0.5) > 0.6


def test_llm_stage_redacts_and_validates_fix():
    fixed = '    return c.execute("SELECT * FROM u WHERE n = ?", (name,)).fetchall()'

    def answer(prompt):
        return {"verdict": "true_positive", "confidence": 0.9, "explanation": "User input reaches the query.",
                "fixed_code": fixed}
    provider = FakeProvider(answer)
    result = run_scan([src("app.py", VULN)], ScanOptions(reviewer=LLMReviewer(provider)))
    sqli = next(f for f in result.findings if f.rule_id == "SQLI")
    assert sqli.llm_verdict == "true_positive" and "llm" in sqli.engines
    assert sqli.fix == fixed
    # the secret never reaches the model, and SECRET findings are not sent for review
    assert provider.prompts and all("9f2c4e7a1b3d5f8e0c6a2b4d" not in p for p in provider.prompts)
    assert len(result.audit) == len(provider.prompts) == 1


def test_invalid_fix_is_discarded():
    from app.models import Finding
    f = Finding("SQLI", "t", "CWE-89", "A03", "critical", 9.8, "a.py", 2, "m", "r", 0.9, ["taint"])
    code = "def f(x):\n    return run(x)\n"
    assert validate_fix(code, f, "python", "    return run(x\n") is None
    assert validate_fix(code, f, "python", "```python\nreturn 1\n```") is None
    assert validate_fix(code, f, "python", "    return run(quote(x))") == "    return run(quote(x))"


def test_llm_false_positive_suppresses_weak_finding():
    code = "import hashlib\n\ndef cache_token_name(path):\n    return hashlib.md5(path.encode()).hexdigest()\n"
    provider = FakeProvider(lambda p: {"verdict": "false_positive", "confidence": 0.95,
                                       "explanation": "Cache key, not a credential.", "fixed_code": ""})
    result = run_scan([src("c.py", code)], ScanOptions(reviewer=LLMReviewer(provider)))
    f = next(f for f in result.findings if f.rule_id == "WEAKHASH")
    assert f.llm_verdict == "false_positive" and f.suppressed


def test_provider_errors_and_schema_violations_are_audited():
    calls = iter([LLMError("timeout"), {"verdict": "maybe"}])
    provider = FakeProvider(lambda p: next(calls))
    code = VULN.replace("API_TOKEN", "# ") + "\nimport os\nos.system('ls ' + request.args['d'])\n"
    result = run_scan([src("app.py", code)], ScanOptions(reviewer=LLMReviewer(provider, workers=1)))
    errors = sorted(a.error for a in result.audit)
    assert errors == ["schema violation", "timeout"]
    assert result.stats["llm_errors"] == 2
    assert all(f.llm_verdict is None for f in result.findings)
