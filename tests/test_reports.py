import json

from app.engine.pipeline import run_scan
from app.report.markdown import to_markdown
from app.report.sarif import to_sarif
from tests.conftest import src

CODE = ("import os\nfrom flask import request\n\ndef h():\n    cmd = request.args['c']\n    os.system('run ' + cmd)\n")


def test_sarif_structure():
    result = run_scan([src("svc/h.py", CODE)])
    sarif = to_sarif(result.findings)
    json.dumps(sarif)
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
    res = run["results"][0]
    assert res["ruleId"] in rule_ids and res["level"] == "error"
    loc = res["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"] == "svc/h.py" and loc["region"]["startLine"] == 6
    assert res["codeFlows"][0]["threadFlows"][0]["locations"]
    assert "security-severity" in run["tool"]["driver"]["rules"][0]["properties"]


def test_markdown_report():
    result = run_scan([src("h.py", CODE)])
    md = to_markdown(result.findings, result.stats, "Report")
    assert md.startswith("# Report") and "CWE-78" in md and "h.py:6" in md
