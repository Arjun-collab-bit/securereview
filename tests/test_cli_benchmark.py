import json
from pathlib import Path

from app.cli import main
from benchmark.evaluate import configurations, load_cases, run_config

ROOT = Path(__file__).resolve().parents[1]


def test_cli_exit_codes_and_outputs(tmp_path, capsys):
    sarif, md = tmp_path / "o.sarif", tmp_path / "o.md"
    code = main(["scan", str(ROOT / "samples" / "flask_shop"), "--sarif", str(sarif), "--md", str(md), "-q"])
    assert code == 1  # critical findings present, default --fail-on high
    assert json.loads(sarif.read_text())["runs"][0]["results"]
    assert main(["scan", str(ROOT / "samples" / "flask_shop"), "--fail-on", "never", "-q"]) == 0
    clean = tmp_path / "ok.py"
    clean.write_text("def add(a, b):\n    return a + b\n")
    assert main(["scan", str(clean)]) == 0
    assert main(["scan", str(tmp_path / "missing")]) == 2


def test_benchmark_regression():
    """Guards detection quality: the hybrid engine must stay ahead of the regex baseline."""
    cases = load_cases()
    configs = dict(configurations(None))
    hybrid = run_config("hybrid", cases, configs["Hybrid (symbolic + taint + fusion)"])
    regex = run_config("regex", cases, configs["Regex baseline"])
    assert len(cases) >= 70
    assert hybrid.recall >= 0.95
    assert hybrid.precision >= 0.9
    assert hybrid.fpr < regex.fpr
