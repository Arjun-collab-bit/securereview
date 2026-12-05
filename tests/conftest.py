import os
import sys
from pathlib import Path

import pytest

os.environ["SECUREREVIEW_NO_APP"] = "1"  # tests build their own app instances
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.llm.providers import LLMError, LLMResult, Provider  # noqa: E402
from app.models import SourceFile, detect_language  # noqa: E402


class FakeProvider(Provider):
    """Deterministic stand-in for a language model: answers from a callback."""

    name = "fake"
    model = "fake-model"

    def __init__(self, answer):
        self.answer = answer
        self.prompts: list[str] = []

    @property
    def enabled(self) -> bool:
        return True

    def complete_json(self, system, prompt, schema):
        self.prompts.append(prompt)
        data = self.answer(prompt)
        if isinstance(data, Exception):
            raise data
        return LLMResult(data, str(data), self.model, 5)


@pytest.fixture
def fake_provider():
    return FakeProvider


def src(path: str, code: str) -> SourceFile:
    return SourceFile(path, code, detect_language(path))


__all__ = ["FakeProvider", "LLMError", "src"]
