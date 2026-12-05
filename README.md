# SecureReview: AI-assisted secure code review

SecureReview is a web application that reviews source code for security vulnerabilities before it is merged.
It combines deterministic static analysis (AST rules, inter-procedural cross-file taint tracking, secret
detection, a prompt-injection guard) with an optional large-language-model review stage that confirms or
rejects each candidate, explains it and proposes a syntax-checked fix. Reviewer feedback (confirm / false
positive / accept risk) is fed back into the confidence of future findings.

*IU Internationale Hochschule, DLMCSPSE01 Project: Software Engineering, Phase 3 (finalisation).*

## Features

| Area | What it does |
|---|---|
| Input | Paste code, upload files or a ZIP archive, import a public GitHub repository or pull request, or scan one of two demo projects |
| Languages | Python (full AST + taint), JavaScript / TypeScript (lexical data flow), secrets in every text file |
| Detection | 19 rules mapped to CWE and the OWASP Top 10 2021 (plus OWASP LLM01): SQL / command / code / template injection, XSS, path traversal, SSRF, open redirect, insecure deserialisation, prototype pollution, weak hash / randomness, disabled TLS checks, unverified JWT, hard-coded credentials, debug mode, permissive CORS, insecure cookies, prompt injection |
| Evidence | Each taint finding shows the full source → sink data-flow trace across functions and files |
| AI review (optional) | Claude (Anthropic API) or a local model through Ollama. Redacted code only; structured JSON verdicts; fixes are kept only if the patched file still parses; every prompt/response is audit-logged |
| Triage | Confirm, false positive, accept risk, reopen; feedback adjusts per-rule confidence in later scans |
| Output | Web report, SARIF 2.1.0 (GitHub code scanning), Markdown report, JSON, CLI exit codes for CI gates |
| Privacy | Secrets and e-mail addresses are redacted before analysis; full source code is never stored |

## Quick start (Docker)

```bash
git clone https://github.com/Arjun-collab-bit/securereview.git && cd securereview
cp .env.example .env          # optional: set APP_PASSWORD, LLM_PROVIDER, ANTHROPIC_API_KEY
docker compose up --build
```

Open <http://localhost:8000>. If port 8000 is taken: `HOST_PORT=8088 docker compose up --build`.
Scan data is kept in the `securereview-data` volume.

To use a local language model instead of a cloud API:

```bash
docker compose --profile local-llm up --build
docker compose exec ollama ollama pull llama3.1:8b
# then set LLM_PROVIDER=ollama in .env and restart the app service
```

## Local installation (without Docker)

Requires Python 3.12.

```bash
python3.12 -m venv .venv
source .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt
uvicorn app.main:app --reload        # http://127.0.0.1:8000
```

## Configuration

All settings are environment variables (see [.env.example](.env.example)); every one has a safe default.

| Variable | Default | Meaning |
|---|---|---|
| `APP_USERNAME` / `APP_PASSWORD` | `reviewer` / empty | HTTP Basic login for UI and API; disabled while the password is empty. Always set it for a public deployment |
| `LLM_PROVIDER` | `none` | `none`, `anthropic` or `ollama` |
| `ANTHROPIC_API_KEY`, `ANTHROPIC_MODEL`, `ANTHROPIC_EFFORT` | none, `claude-opus-5-5`, `medium` | Cloud AI review |
| `OLLAMA_URL`, `OLLAMA_MODEL` | `http://localhost:11434`, `llama3.1:8b` | Local AI review |
| `LLM_MAX_FINDINGS` | 25 | Most findings sent to the model per scan (cost control) |
| `REPORT_THRESHOLD` | 0.5 | Findings below this fused confidence are hidden (still visible with "Show suppressed") |
| `MAX_UPLOAD_BYTES`, `MAX_FILES` | 2 000 000, 300 | Upload limits |
| `DATABASE_PATH` | `data/securereview.db` | SQLite file |
| `AUDIT_RETENTION_DAYS` | 90 | LLM audit-log retention |
| `GITHUB_TOKEN` | empty | Higher GitHub API rate limit / private repositories |

## Command line and CI

```bash
python -m app.cli scan path/to/project --sarif out.sarif --md report.md --fail-on high
python -m app.cli scan . --diff-base origin/main          # only findings on changed lines
```

Exit code 1 if a finding at or above `--fail-on` is reported, 0 otherwise, 2 for input errors.
[.github/workflows/security-review.yml](.github/workflows/security-review.yml) shows a pull-request gate
that uploads SARIF to GitHub code scanning; [ci.yml](.github/workflows/ci.yml) runs this project's own
tests, the benchmark and a Docker smoke test.

## Tests and benchmark

```bash
python -m pytest -q                       # 39 unit, integration, API and regression tests
python -m benchmark.evaluate --md benchmark-results.md
python -m benchmark.evaluate --llm anthropic   # adds the AI-review configuration (needs an API key)
```

16 end-user test cases (MT-01 … MT-16, run in a browser) are in [tests/e2e](tests/e2e/README.md); results:
[docs/end-user-test-results.json](docs/end-user-test-results.json) (16 / 16 passed).

The benchmark has 76 labelled cases (44 Python, 32 JavaScript/TypeScript; 52 vulnerabilities, 25 safe
look-alikes). Current results:

| Configuration | Precision | Recall | F1 | Safe cases flagged |
|---|---:|---:|---:|---:|
| Regex baseline | 0.79 | 1.00 | 0.88 | 14 / 25 |
| Symbolic rules only | 1.00 | 0.67 | 0.81 | 0 / 25 |
| Taint only | 0.94 | 0.64 | 0.76 | 2 / 25 |
| **Hybrid** | **0.96** | **1.00** | **0.98** | **2 / 25** |

The corpus was written by the project author and used during development, so these numbers show the
behaviour of the design, not performance on unseen real-world code.

## Cloud deployment

The image is a standard container listening on `$PORT` (default 8000), so it runs on any container host.
Example for **Render** (free tier, deploys from GitHub):

1. Push this repository to GitHub.
2. Render → *New* → *Web Service* → select the repository → runtime *Docker*.
3. Environment: `APP_PASSWORD=<choose one>`, optionally `LLM_PROVIDER=anthropic` + `ANTHROPIC_API_KEY`.
4. Add a persistent disk mounted at `/data` (otherwise history resets on redeploy).
5. Health check path: `/api/health`.

The same works on Fly.io (`fly launch`, which detects the Dockerfile), Railway, Azure Container Apps or Google
Cloud Run.

## Project layout

```
app/
  main.py            FastAPI app: REST API, auth, security headers, static UI
  cli.py             command-line interface / CI gate
  ingest.py          paste, upload, ZIP and GitHub ingestion (size limits, zip-slip protection)
  storage.py         SQLite: scans, findings, feedback, LLM audit log
  engine/            sanitizer (DLP), guard (prompt injection), python_analyzer, js_analyzer,
                     fusion, pipeline, diff, taxonomy (CWE / OWASP / CVSS)
  llm/               providers (Anthropic, Ollama) and reviewer (prompting, validation of fixes)
  report/            SARIF 2.1.0 and Markdown
  static/            web interface (HTML/CSS/JS, no build step)
samples/             two intentionally vulnerable demo projects
benchmark/           labelled cases, regex baseline, evaluator
tests/               pytest suite
docs/                end-user test results and example reports (SARIF, Markdown)
```

API documentation is generated at `/docs` (OpenAPI).

## Security notes

The demo projects in `samples/` and the benchmark cases are deliberately vulnerable; never deploy them.
The secrets in them are fabricated test values.
