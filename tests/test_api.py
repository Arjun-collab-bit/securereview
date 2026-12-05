import base64
import io
import zipfile

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app

CODE = ("from flask import request\nimport sqlite3\n\ndef h():\n    q = request.args['q']\n"
        "    return sqlite3.connect('x').execute(\"SELECT * FROM t WHERE a = '\" + q + \"'\")\n")


@pytest.fixture
def client(tmp_path):
    return TestClient(create_app(Settings(database_path=str(tmp_path / "t.db"), llm_provider="none")))


def test_health_config_rules(client):
    assert client.get("/api/health").json()["status"] == "ok"
    cfg = client.get("/api/config").json()
    assert cfg["llm_enabled"] is False and cfg["auth_enabled"] is False
    assert len(client.get("/api/rules").json()) >= 19


def test_scan_lifecycle(client):
    res = client.post("/api/scans", json={"files": [{"path": "a.py", "content": CODE}], "label": "unit"})
    assert res.status_code == 200
    scan = res.json()
    assert scan["stats"]["findings"] >= 1
    f = next(x for x in scan["findings"] if x["rule_id"] == "SQLI")
    assert f["trace"] and f["snippet"]
    assert any(s["id"] == scan["id"] for s in client.get("/api/scans").json())

    sarif = client.get(f"/api/scans/{scan['id']}/sarif")
    assert sarif.status_code == 200 and sarif.json()["version"] == "2.1.0"
    assert "CWE-89" in client.get(f"/api/scans/{scan['id']}/report.md").text

    t = client.post(f"/api/scans/{scan['id']}/findings/{f['id']}/triage", json={"verdict": "false_positive"})
    assert t.json()["status"] == "false_positive"
    assert client.get(f"/api/scans/{scan['id']}").json()["findings"][0]["status"] in {"false_positive", "open"}
    rule = next(r for r in client.get("/api/rules").json() if r["id"] == "SQLI")
    assert rule["feedback"]["false_positive"] == 1
    assert client.post(f"/api/scans/{scan['id']}/findings/{f['id']}/triage", json={"verdict": "nonsense"}).status_code == 400

    assert client.delete(f"/api/scans/{scan['id']}").status_code == 200
    assert client.get(f"/api/scans/{scan['id']}").status_code == 404


def test_source_code_is_not_stored(client, tmp_path):
    secret_line = "    marker = 'unique-marker-line-not-near-finding'\n"
    code = secret_line + "\n" * 30 + CODE
    client.post("/api/scans", json={"files": [{"path": "a.py", "content": code}]})
    raw = (tmp_path / "t.db").read_bytes()
    assert b"unique-marker-line-not-near-finding" not in raw


def test_upload_zip_and_samples(client):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("proj/a.py", CODE)
    res = client.post("/api/scans/upload", files=[("files", ("proj.zip", buf.getvalue(), "application/zip"))])
    assert res.status_code == 200 and res.json()["stats"]["files"] == 1
    samples = client.get("/api/samples").json()
    assert {s["name"] for s in samples} >= {"flask_shop", "express_api"}
    scan = client.post("/api/samples/flask_shop/scan").json()
    assert scan["stats"]["findings"] >= 10
    assert client.post("/api/samples/..%2F..%2Fetc/scan").status_code == 404


def test_validation_errors(client):
    assert client.post("/api/scans", json={"files": []}).status_code == 422
    assert client.post("/api/scans/github", json={"url": "https://evil.example/x"}).status_code == 400
    assert client.post("/api/scans/upload", files=[("files", ("x.bin", b"\x00\x01\x02", "application/octet-stream"))]).status_code == 400


def test_basic_auth_and_security_headers(tmp_path):
    c = TestClient(create_app(Settings(database_path=str(tmp_path / "a.db"), app_password="s3cret-pass")))
    assert c.get("/api/health").status_code == 200
    assert c.get("/api/scans").status_code == 401
    token = base64.b64encode(b"reviewer:s3cret-pass").decode()
    ok = c.get("/api/scans", headers={"Authorization": f"Basic {token}"})
    assert ok.status_code == 200
    assert "default-src 'self'" in ok.headers["content-security-policy"]
    assert ok.headers["x-frame-options"] == "DENY"
    bad = base64.b64encode(b"reviewer:wrong").decode()
    assert c.get("/api/scans", headers={"Authorization": f"Basic {bad}"}).status_code == 401


def test_web_ui_is_served(client):
    page = client.get("/")
    assert page.status_code == 200 and "SecureReview" in page.text
    assert client.get("/static/app.js").status_code == 200
