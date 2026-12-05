"""Ingestion: turn pasted code, uploads, ZIP archives and GitHub URLs into SourceFile objects."""

from __future__ import annotations

import io
import json
import os
import re
import urllib.error
import urllib.request
import zipfile
from dataclasses import dataclass, field
from typing import Optional

from app.engine.diff import changed_lines
from app.models import SourceFile, detect_language

TEXT_EXTENSIONS = {".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".json", ".yml", ".yaml", ".env", ".ini",
                   ".cfg", ".toml", ".properties", ".conf", ".xml", ".sh", ".txt", ".md", ".html", ".sql", ".tf"}
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".tox", ".mypy_cache", ".idea"}
GITHUB_PR = re.compile(r"^https://github\.com/([\w.-]+)/([\w.-]+)/pull/(\d+)/?(?:files)?/?$")
GITHUB_REPO = re.compile(r"^https://github\.com/([\w.-]+)/([\w.-]+?)(?:\.git)?(?:/tree/([\w./-]+))?/?$")


class IngestError(ValueError):
    pass


@dataclass
class Ingested:
    files: list[SourceFile]
    label: str
    source: str
    changed: Optional[dict[str, set[int]]] = None
    skipped: list[str] = field(default_factory=list)


def _accept(path: str) -> bool:
    parts = path.replace("\\", "/").split("/")
    if any(p in SKIP_DIRS for p in parts[:-1]):
        return False
    name = parts[-1]
    ext = os.path.splitext(name)[1].lower()
    return ext in TEXT_EXTENSIONS or name in {"Dockerfile", ".env"} or name.startswith(".env")


def _decode(data: bytes) -> Optional[str]:
    if b"\x00" in data[:4096]:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1")


def check_limits(files: list[SourceFile], max_bytes: int, max_files: int) -> None:
    if not files:
        raise IngestError("No supported source files found.")
    if len(files) > max_files:
        raise IngestError(f"Too many files ({len(files)}); the limit is {max_files}.")
    total = sum(len(f.content.encode()) for f in files)
    if total > max_bytes:
        raise IngestError(f"Upload too large ({total} bytes); the limit is {max_bytes} bytes.")


def from_zip(data: bytes, max_bytes: int, strip_root: bool = True) -> list[SourceFile]:
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise IngestError("Not a valid ZIP archive.") from exc
    def safe(n: str) -> bool:
        return not (n.endswith("/") or n.startswith("/") or ".." in n.split("/"))

    names = [n for n in archive.namelist() if safe(n) and _accept(n)]
    prefix = os.path.commonprefix(names) if len(names) > 1 else (names[0] if names else "")
    root = prefix.rsplit("/", 1)[0] + "/" if strip_root and "/" in prefix else ""
    files, total = [], 0
    for info in archive.infolist():
        name = info.filename
        if not safe(name):
            continue  # directories and zip-slip paths
        if not _accept(name):
            continue
        total += info.file_size
        if total > max_bytes:
            raise IngestError(f"Archive content exceeds {max_bytes} bytes.")
        text = _decode(archive.read(info))
        if text is None:
            continue
        path = name[len(root):] if root and name.startswith(root) else name
        files.append(SourceFile(path, text, detect_language(path)))
    return files


def from_upload(filename: str, data: bytes, max_bytes: int) -> list[SourceFile]:
    if filename.lower().endswith(".zip"):
        return from_zip(data, max_bytes)
    text = _decode(data)
    if text is None:
        raise IngestError(f"{filename} is not a text file.")
    return [SourceFile(os.path.basename(filename), text, detect_language(filename))]


def from_directory(root: str) -> list[SourceFile]:
    files = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in sorted(filenames):
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            if not _accept(rel):
                continue
            with open(full, "rb") as fh:
                text = _decode(fh.read())
            if text is not None:
                files.append(SourceFile(rel, text, detect_language(rel)))
    return files


# -- GitHub ---------------------------------------------------------------------

def _github_get(url: str, token: str, raw: bool = False) -> bytes:
    if not url.startswith(("https://api.github.com/", "https://raw.githubusercontent.com/", "https://codeload.github.com/")):
        raise IngestError("Refusing to fetch a non-GitHub URL.")
    headers = {"Accept": "application/vnd.github+json" if not raw else "*/*", "User-Agent": "SecureReview"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=30) as resp:  # noqa: S310 - host checked above
            return resp.read()
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            raise IngestError("GitHub returned 404 - the repository or pull request does not exist or is private.") from exc
        if exc.code == 403:
            raise IngestError("GitHub API rate limit reached; set GITHUB_TOKEN.") from exc
        raise IngestError(f"GitHub request failed ({exc.code}).") from exc
    except urllib.error.URLError as exc:
        raise IngestError(f"Cannot reach GitHub: {exc.reason}") from exc


def from_github(url: str, token: str, max_bytes: int) -> Ingested:
    url = url.strip()
    pr = GITHUB_PR.match(url)
    if pr:
        owner, repo, number = pr.groups()
        meta = json.loads(_github_get(f"https://api.github.com/repos/{owner}/{repo}/pulls/{number}", token))
        head_repo = meta["head"]["repo"]["full_name"] if meta["head"].get("repo") else f"{owner}/{repo}"
        sha = meta["head"]["sha"]
        files, diff_parts, skipped, page = [], [], [], 1
        while True:
            batch = json.loads(_github_get(
                f"https://api.github.com/repos/{owner}/{repo}/pulls/{number}/files?per_page=100&page={page}", token))
            for item in batch:
                path = item["filename"]
                if item.get("status") == "removed" or not _accept(path):
                    continue
                if item.get("patch"):
                    diff_parts.append(f"+++ b/{path}\n{item['patch']}")
                content = _decode(_github_get(f"https://raw.githubusercontent.com/{head_repo}/{sha}/{path}", token, raw=True))
                if content is None:
                    skipped.append(path)
                    continue
                files.append(SourceFile(path, content, detect_language(path)))
            if len(batch) < 100:
                break
            page += 1
        return Ingested(files, f"{owner}/{repo} PR #{number}: {meta.get('title', '')}"[:200], url,
                        changed_lines("\n".join(diff_parts)), skipped)
    repo_match = GITHUB_REPO.match(url)
    if repo_match:
        owner, repo, ref = repo_match.groups()
        ref = ref or json.loads(_github_get(f"https://api.github.com/repos/{owner}/{repo}", token))["default_branch"]
        data = _github_get(f"https://api.github.com/repos/{owner}/{repo}/zipball/{ref}", token, raw=True)
        return Ingested(from_zip(data, max_bytes), f"{owner}/{repo}@{ref}", url)
    raise IngestError("Expected https://github.com/<owner>/<repo>[/tree/<branch>] or a pull request URL.")
