"""FastAPI application: REST API + static web interface."""

from __future__ import annotations

import base64
import os
import secrets
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from app import __version__
from app.config import Settings, settings as default_settings
from app.engine.diff import changed_lines
from app.engine.pipeline import ScanOptions, run_scan
from app.engine.taxonomy import RULES
from app.ingest import IngestError, Ingested, check_limits, from_directory, from_github, from_upload
from app.llm.providers import build_provider
from app.llm.reviewer import LLMReviewer
from app.models import Finding, SourceFile, TraceStep, detect_language
from app.report.markdown import to_markdown
from app.report.sarif import to_sarif
from app.storage import Store

BASE_DIR = Path(__file__).resolve().parent
SAMPLES_DIR = BASE_DIR.parent / "samples"


class FileIn(BaseModel):
    path: str = Field(..., min_length=1, max_length=300)
    content: str
    language: Optional[str] = None


class ScanIn(BaseModel):
    files: list[FileIn] = Field(..., min_length=1)
    label: str = "Pasted code"
    diff: Optional[str] = None
    only_changed: bool = False
    use_llm: bool = True


class GitHubIn(BaseModel):
    url: str
    only_changed: bool = True
    use_llm: bool = True


class TriageIn(BaseModel):
    verdict: str
    note: str = ""


def _finding_from_dict(data: dict) -> Finding:
    data = dict(data)
    data["trace"] = [TraceStep(**s) for s in data.get("trace", [])]
    return Finding(**{k: v for k, v in data.items() if k in Finding.__dataclass_fields__})


def create_app(config: Optional[Settings] = None) -> FastAPI:
    cfg = config or default_settings
    store = Store(cfg.database_path)
    store.purge_audit(cfg.audit_retention_days)
    provider = build_provider(cfg)
    reviewer = LLMReviewer(provider, cfg.llm_max_findings)

    app = FastAPI(title="SecureReview API", version=__version__,
                  description="AI-assisted secure code review and vulnerability detection.")
    app.state.store, app.state.settings, app.state.reviewer = store, cfg, reviewer

    # -- access control ----------------------------------------------------------
    @app.middleware("http")
    async def basic_auth(request: Request, call_next):
        if cfg.app_password and request.url.path != "/api/health":
            header = request.headers.get("authorization", "")
            ok = False
            if header.startswith("Basic "):
                try:
                    user, _, password = base64.b64decode(header[6:]).decode().partition(":")
                    ok = secrets.compare_digest(user, cfg.app_username) and secrets.compare_digest(password, cfg.app_password)
                except (ValueError, UnicodeDecodeError):
                    ok = False
            if not ok:
                return Response("Authentication required", status_code=401,
                                headers={"WWW-Authenticate": 'Basic realm="SecureReview"'})
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        if request.url.path in {"/docs", "/redoc"}:
            # interactive API docs load Swagger UI / ReDoc from jsDelivr; allow only that origin there
            cdn = "https://cdn.jsdelivr.net"
            csp = (f"default-src 'self'; script-src 'self' 'unsafe-inline' {cdn}; style-src 'self' 'unsafe-inline' {cdn}; "
                   "img-src 'self' data: https://fastapi.tiangolo.com; worker-src blob:")
        else:
            csp = "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:"
        response.headers.setdefault("Content-Security-Policy", csp)
        return response

    # -- helpers --------------------------------------------------------------------
    def execute(ingested: Ingested, only_changed: bool, use_llm: bool) -> dict:
        try:
            check_limits(ingested.files, cfg.max_upload_bytes, cfg.max_files)
        except IngestError as exc:
            raise HTTPException(400, str(exc)) from exc
        options = ScanOptions(threshold=cfg.report_threshold, changed_lines=ingested.changed,
                              only_changed=only_changed and ingested.changed is not None,
                              feedback=store.feedback_stats(), reviewer=reviewer if use_llm else None)
        result = run_scan(ingested.files, options)
        llm_name = f"{provider.name}:{provider.model}" if (use_llm and reviewer.enabled) else "none"
        scan_id = store.save_scan(result, ingested.label[:200], ingested.source, llm_name, cfg.report_threshold)
        return store.get_scan(scan_id)

    # -- API ---------------------------------------------------------------------------
    @app.get("/api/health")
    def health():
        return {"status": "ok", "version": __version__}

    @app.get("/api/config")
    def config_info():
        return {"version": __version__, "llm_provider": provider.name, "llm_model": provider.model,
                "llm_enabled": reviewer.enabled, "threshold": cfg.report_threshold,
                "max_upload_bytes": cfg.max_upload_bytes, "auth_enabled": bool(cfg.app_password),
                "audit_retention_days": cfg.audit_retention_days}

    @app.get("/api/rules")
    def rules():
        stats = store.feedback_stats()
        out = []
        for rule in RULES.values():
            tp, fp = stats.get(rule.id, (0, 0))
            out.append({"id": rule.id, "title": rule.title, "cwe": rule.cwe, "owasp": rule.owasp_label,
                        "severity": rule.severity, "cvss": rule.cvss, "description": rule.description,
                        "recommendation": rule.recommendation, "languages": list(rule.languages),
                        "feedback": {"true_positive": tp, "false_positive": fp,
                                     "precision": round(tp / (tp + fp), 2) if tp + fp else None}})
        return out

    @app.post("/api/scans")
    def create_scan(body: ScanIn):
        files = [SourceFile(f.path, f.content, f.language if f.language and f.language != "auto" else detect_language(f.path))
                 for f in body.files]
        changed = changed_lines(body.diff) if body.diff else None
        return execute(Ingested(files, body.label, "paste", changed), body.only_changed, body.use_llm)

    @app.post("/api/scans/upload")
    async def upload_scan(files: list[UploadFile] = File(...), label: str = Form(""), use_llm: bool = Form(True)):
        collected: list[SourceFile] = []
        for upload in files:
            data = await upload.read(cfg.max_upload_bytes + 1)
            if len(data) > cfg.max_upload_bytes:
                raise HTTPException(413, f"{upload.filename} exceeds {cfg.max_upload_bytes} bytes.")
            try:
                collected += from_upload(upload.filename or "upload", data, cfg.max_upload_bytes)
            except IngestError as exc:
                raise HTTPException(400, str(exc)) from exc
        name = label or ", ".join(u.filename or "upload" for u in files)[:200]
        return execute(Ingested(collected, name, "upload"), False, use_llm)

    @app.post("/api/scans/github")
    def github_scan(body: GitHubIn):
        try:
            ingested = from_github(body.url, cfg.github_token, cfg.max_upload_bytes)
        except IngestError as exc:
            raise HTTPException(400, str(exc)) from exc
        return execute(ingested, body.only_changed, body.use_llm)

    @app.get("/api/samples")
    def samples():
        if not SAMPLES_DIR.is_dir():
            return []
        out = []
        for d in sorted(p for p in SAMPLES_DIR.iterdir() if p.is_dir()):
            readme = d / "README.md"
            description = readme.read_text().strip().splitlines()[2] if readme.exists() and len(readme.read_text().splitlines()) > 2 else ""
            out.append({"name": d.name, "description": description, "files": len(from_directory(str(d)))})
        return out

    @app.post("/api/samples/{name}/scan")
    def scan_sample(name: str, use_llm: bool = True):
        target = (SAMPLES_DIR / name).resolve()
        if target.parent != SAMPLES_DIR.resolve() or not target.is_dir():
            raise HTTPException(404, "Unknown sample")
        files = [f for f in from_directory(str(target)) if f.path != "README.md"]
        return execute(Ingested(files, f"Sample project: {name}", "sample"), False, use_llm)

    @app.get("/api/scans")
    def list_scans():
        return store.list_scans()

    def _scan_or_404(scan_id: str) -> dict:
        scan = store.get_scan(scan_id)
        if scan is None:
            raise HTTPException(404, "Scan not found")
        return scan

    @app.get("/api/scans/{scan_id}")
    def get_scan(scan_id: str):
        return _scan_or_404(scan_id)

    @app.delete("/api/scans/{scan_id}")
    def delete_scan(scan_id: str):
        if not store.delete_scan(scan_id):
            raise HTTPException(404, "Scan not found")
        return {"deleted": scan_id}

    @app.get("/api/scans/{scan_id}/sarif")
    def sarif(scan_id: str):
        scan = _scan_or_404(scan_id)
        findings = [_finding_from_dict(f) for f in scan["findings"]]
        return JSONResponse(to_sarif(findings), headers={"Content-Disposition": f'attachment; filename="securereview-{scan_id}.sarif"'})

    @app.get("/api/scans/{scan_id}/report.md")
    def markdown(scan_id: str):
        scan = _scan_or_404(scan_id)
        findings = [_finding_from_dict(f) for f in scan["findings"]]
        return PlainTextResponse(to_markdown(findings, scan["stats"], f"SecureReview report - {scan['label']}"),
                                 media_type="text/markdown",
                                 headers={"Content-Disposition": f'attachment; filename="securereview-{scan_id}.md"'})

    @app.get("/api/scans/{scan_id}/audit")
    def audit(scan_id: str):
        _scan_or_404(scan_id)
        return store.audit_entries(scan_id)

    @app.post("/api/scans/{scan_id}/findings/{finding_id}/triage")
    def triage(scan_id: str, finding_id: str, body: TriageIn):
        try:
            result = store.triage(scan_id, finding_id, body.verdict, body.note)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        if result is None:
            raise HTTPException(404, "Finding not found")
        return result

    # -- web UI ---------------------------------------------------------------------------
    static_dir = BASE_DIR / "static"
    app.mount("/static", StaticFiles(directory=static_dir), name="static")

    @app.get("/", include_in_schema=False)
    def index():
        return FileResponse(static_dir / "index.html")

    return app


app = create_app() if os.getenv("SECUREREVIEW_NO_APP") != "1" else None
