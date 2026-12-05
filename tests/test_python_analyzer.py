from app.engine.python_analyzer import analyze_python
from tests.conftest import src


def rules(files, engine=None):
    hits, _ = analyze_python(files)
    return {(h.rule_id, h.file, h.line) for h in hits if engine is None or h.engine == engine}


def test_cross_file_taint_with_trace():
    routes = src("routes.py", "from flask import request\nfrom db import find_user\n\n"
                 "def handler():\n    name = request.args.get('name')\n    return find_user(name)\n")
    db = src("db.py", "import sqlite3\n\ndef find_user(n):\n    c = sqlite3.connect('x')\n"
             "    return c.execute(\"SELECT * FROM u WHERE n = '\" + n + \"'\")\n")
    hits, errors = analyze_python([routes, db])
    assert errors == []
    taint = [h for h in hits if h.engine == "taint" and h.rule_id == "SQLI"]
    assert len(taint) == 1 and taint[0].file == "db.py" and taint[0].line == 5
    steps = [(s.file, s.line) for s in taint[0].trace]
    assert steps[0] == ("routes.py", 5) and steps[-1] == ("db.py", 5)


def test_sanitisers_stop_taint():
    code = ("import os, subprocess\nfrom flask import request\n\ndef h():\n"
            "    n = int(request.args['n'])\n    os.system('sleep %d' % n)\n"
            "    p = os.path.basename(request.args['p'])\n    open('/srv/' + p).read()\n"
            "    subprocess.run(['ls', request.args['d']])\n")
    assert not any(r[0] in {"CMDI", "PATH"} for r in rules([src("a.py", code)], "taint"))


def test_context_sanitiser_only_for_its_sink():
    code = ("import html, os\nfrom flask import request\n\ndef h():\n"
            "    q = html.escape(request.args['q'])\n    os.system('grep ' + q)\n    return '<p>' + q + '</p>'\n")
    found = rules([src("a.py", code)], "taint")
    assert ("CMDI", "a.py", 6) in found          # html.escape does not protect a shell
    assert not any(r[0] == "XSS" for r in found)  # but it does protect HTML


def test_symbolic_rules():
    code = ("import hashlib, random, requests, yaml\n"
            "def set_password(u, password):\n    u.pw = hashlib.md5(password.encode()).hexdigest()\n"
            "def checksum(b):\n    return hashlib.md5(b).hexdigest()\n"
            "def token():\n    return random.randint(0, 10**6)\n"
            "def get():\n    return requests.get('https://x.example', verify=False)\n"
            "def load(s):\n    return yaml.load(s)\n")
    hits, _ = analyze_python([src("a.py", code)])
    by_line = {(h.rule_id, h.line): h.confidence for h in hits}
    assert by_line[("WEAKHASH", 3)] > 0.8
    assert by_line[("WEAKHASH", 5)] < 0.5     # checksum context
    assert ("WEAKRAND", 7) in by_line
    assert ("TLS", 9) in by_line
    assert ("DESER", 11) in by_line


def test_route_parameters_are_sources():
    code = ("from flask import Flask\napp = Flask(__name__)\n\n@app.route('/u/<name>')\n"
            "def show(name):\n    return f'<h1>{name}</h1>'\n")
    assert ("XSS", "a.py", 6) in rules([src("a.py", code)], "taint")


def test_syntax_errors_are_reported_not_raised():
    hits, errors = analyze_python([src("broken.py", "def f(:\n  pass\n")])
    assert hits == [] and errors and errors[0][0] == "broken.py"
