"""LLM providers behind one small interface.

* ``AnthropicProvider`` - Claude through the official Anthropic SDK, with
  structured JSON output (output_config.format) and server-side refusal
  fallbacks. The API key is read by the SDK from ANTHROPIC_API_KEY.
* ``OllamaProvider`` - a local open-weight model (e.g. Llama 3.1 8B) served by
  Ollama; source code never leaves the machine / cluster.
* ``NullProvider`` - LLM stage switched off (default). The platform is fully
  functional without it; findings then carry the engines' own explanations.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Optional

from app.config import Settings


class LLMError(RuntimeError):
    pass


@dataclass
class LLMResult:
    data: dict
    raw_text: str
    model: str
    latency_ms: int


class Provider:
    name = "none"
    model = ""

    @property
    def enabled(self) -> bool:
        return False

    def complete_json(self, system: str, prompt: str, schema: dict) -> LLMResult:  # pragma: no cover
        raise LLMError("LLM provider disabled")


class NullProvider(Provider):
    pass


class AnthropicProvider(Provider):
    name = "anthropic"

    def __init__(self, settings: Settings):
        import anthropic  # imported lazily: optional dependency at runtime

        self._anthropic = anthropic
        self.model = settings.anthropic_model
        self.effort = settings.anthropic_effort
        self.client = anthropic.Anthropic(timeout=settings.llm_timeout, max_retries=2)

    @property
    def enabled(self) -> bool:
        return True

    def complete_json(self, system: str, prompt: str, schema: dict) -> LLMResult:
        a = self._anthropic
        started = time.perf_counter()
        try:
            response = self.client.beta.messages.create(
                model=self.model,
                max_tokens=16000,
                betas=["server-side-fallback-2026-07-01"],
                fallbacks="default",
                output_config={"effort": self.effort, "format": {"type": "json_schema", "schema": schema}},
                system=system,
                messages=[{"role": "user", "content": prompt}],
            )
        except a.AuthenticationError as exc:
            raise LLMError("Anthropic API key missing or invalid") from exc
        except a.RateLimitError as exc:
            raise LLMError("Anthropic rate limit reached") from exc
        except a.BadRequestError as exc:
            raise LLMError(f"Anthropic request rejected: {exc.message}") from exc
        except a.APIStatusError as exc:
            raise LLMError(f"Anthropic API error {exc.status_code}") from exc
        except a.APIConnectionError as exc:
            raise LLMError("Cannot reach the Anthropic API") from exc
        latency = int((time.perf_counter() - started) * 1000)
        if response.stop_reason == "refusal":
            raise LLMError("Model declined the request")
        if response.stop_reason == "max_tokens":
            raise LLMError("Model output truncated")
        text = next((b.text for b in response.content if b.type == "text"), "")
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise LLMError("Model returned invalid JSON") from exc
        return LLMResult(data, text, response.model, latency)


class OllamaProvider(Provider):
    name = "ollama"

    def __init__(self, settings: Settings):
        self.url = settings.ollama_url.rstrip("/")
        self.model = settings.ollama_model
        self.timeout = settings.llm_timeout

    @property
    def enabled(self) -> bool:
        return True

    def complete_json(self, system: str, prompt: str, schema: dict) -> LLMResult:
        body = json.dumps({
            "model": self.model,
            "stream": False,
            "format": schema,
            "options": {"temperature": 0},
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": prompt}],
        }).encode()
        request = urllib.request.Request(f"{self.url}/api/chat", data=body, headers={"Content-Type": "application/json"})
        started = time.perf_counter()
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as resp:  # noqa: S310 - fixed, configured URL
                payload = json.loads(resp.read())
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            raise LLMError(f"Ollama request failed: {exc}") from exc
        text = payload.get("message", {}).get("content", "")
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise LLMError("Model returned invalid JSON") from exc
        return LLMResult(data, text, self.model, int((time.perf_counter() - started) * 1000))


def build_provider(settings: Settings, override: Optional[str] = None) -> Provider:
    name = (override or settings.llm_provider or "none").lower()
    if name == "anthropic":
        return AnthropicProvider(settings)
    if name == "ollama":
        return OllamaProvider(settings)
    return NullProvider()
