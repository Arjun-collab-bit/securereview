from app.engine.js_analyzer import analyze_javascript, mask_comments
from tests.conftest import src


def found(*files):
    return {(h.rule_id, h.file, h.line, h.engine) for h in analyze_javascript(list(files))}


def test_express_taint_and_sanitisers():
    code = (
        "const express = require('express');\nconst { exec } = require('child_process');\nconst app = express();\n"
        "app.get('/a', (req, res) => {\n  const id = parseInt(req.query.id, 10);\n  db.query('SELECT * FROM t WHERE id = ' + id);\n});\n"
        "app.get('/b', (req, res) => {\n  db.query(`SELECT * FROM t WHERE n = '${req.query.n}'`);\n});\n"
        "app.get('/c', (req, res) => {\n  exec('ping ' + req.query.host);\n});\n"
    )
    hits = found(src("app.js", code))
    assert ("SQLI", "app.js", 9, "taint") in hits
    assert ("CMDI", "app.js", 12, "taint") in hits
    assert not any(h[0] == "SQLI" and h[2] == 6 for h in hits)


def test_cross_file_member_call():
    index = src("index.js", "const backup = require('./backup');\napp.post('/b', (req, res) => {\n"
                "  backup.run(req.body.name);\n});\n")
    lib = src("backup.js", "const { execSync } = require('child_process');\nfunction run(name) {\n"
              "  execSync('tar czf ' + name);\n}\nmodule.exports = { run };\n")
    assert ("CMDI", "backup.js", 3, "taint") in found(index, lib)


def test_prototype_pollution_and_guarded_merge():
    code = ("function merge(t, s) {\n  for (const k in s) {\n    t[k] = s[k];\n  }\n}\n"
            "function safeMerge(t, s) {\n  for (const k in s) {\n    if (k === '__proto__') continue;\n    t[k] = s[k];\n  }\n}\n"
            "app.put('/p', (req, res) => { merge(cfg, req.body); safeMerge(cfg, req.body); });\n")
    hits = found(src("m.js", code))
    assert ("PROTO", "m.js", 3, "taint") in hits
    assert not any(h[0] == "PROTO" and h[2] == 9 for h in hits)


def test_comments_are_masked_keep_positions():
    code = "a(); // exec('rm ' + req.query.x)\n/* eval(req.body.x) */ b();\n"
    masked = mask_comments(code)
    assert len(masked) == len(code) and "exec" not in masked and "eval" not in masked
    assert found(src("c.js", "const cp = require('child_process');\n" + code)) == set()


def test_browser_dom_xss():
    code = "const q = new URLSearchParams(location.search).get('q');\ndocument.getElementById('o').innerHTML = q;\n"
    assert ("XSS", "dom.js", 2, "taint") in found(src("dom.js", code))
