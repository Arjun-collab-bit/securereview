"""Runtime configuration, read once from environment variables.

Every setting has a safe default so the platform runs out of the box
(no LLM, local SQLite database, no authentication).
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field


def _bool(name: str, default: bool) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _float(name: str, default: float) -> float:
    try:
        return float(os.getenv(name, default))
    except ValueError:
        return default


def _int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, default))
    except ValueError:
        return default


@dataclass
class Settings:
    # Storage
    database_path: str = field(default_factory=lambda: os.getenv("DATABASE_PATH", "data/securereview.db"))
    audit_retention_days: int = field(default_factory=lambda: _int("AUDIT_RETENTION_DAYS", 90))

    # Detection
    report_threshold: float = field(default_factory=lambda: _float("REPORT_THRESHOLD", 0.5))
    max_upload_bytes: int = field(default_factory=lambda: _int("MAX_UPLOAD_BYTES", 2_000_000))
    max_files: int = field(default_factory=lambda: _int("MAX_FILES", 300))

    # LLM layer: none | anthropic | ollama
    llm_provider: str = field(default_factory=lambda: os.getenv("LLM_PROVIDER", "none").strip().lower())
    anthropic_model: str = field(default_factory=lambda: os.getenv("ANTHROPIC_MODEL", "claude-opus-5-5"))
    anthropic_effort: str = field(default_factory=lambda: os.getenv("ANTHROPIC_EFFORT", "medium"))
    ollama_url: str = field(default_factory=lambda: os.getenv("OLLAMA_URL", "http://localhost:11434"))
    ollama_model: str = field(default_factory=lambda: os.getenv("OLLAMA_MODEL", "llama3.1:8b"))
    llm_max_findings: int = field(default_factory=lambda: _int("LLM_MAX_FINDINGS", 25))
    llm_timeout: float = field(default_factory=lambda: _float("LLM_TIMEOUT", 120.0))

    # Access control (HTTP Basic). Empty password = open access (local use).
    app_username: str = field(default_factory=lambda: os.getenv("APP_USERNAME", "reviewer"))
    app_password: str = field(default_factory=lambda: os.getenv("APP_PASSWORD", ""))

    # GitHub import (optional token raises the API rate limit / allows private repos)
    github_token: str = field(default_factory=lambda: os.getenv("GITHUB_TOKEN", ""))


settings = Settings()


def reload_settings() -> Settings:
    """Re-read the environment (used by tests)."""
    global settings
    settings = Settings()
    return settings
