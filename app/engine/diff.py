"""Unified-diff handling: which lines of which files a change (pull request) touches."""

from __future__ import annotations

import re
import subprocess

_FILE = re.compile(r"^\+\+\+ (?:b/)?(.+?)\s*$")
_HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


def changed_lines(diff_text: str) -> dict[str, set[int]]:
    """Map of file path -> line numbers (in the new version) that were added or modified."""
    result: dict[str, set[int]] = {}
    current: str | None = None
    new_line = 0
    for raw in diff_text.splitlines():
        file_match = _FILE.match(raw)
        if file_match:
            path = file_match.group(1)
            current = None if path == "/dev/null" else path
            if current:
                result.setdefault(current, set())
            continue
        hunk = _HUNK.match(raw)
        if hunk:
            new_line = int(hunk.group(1))
            continue
        if current is None or raw.startswith(("---", "diff ", "index ")):
            continue
        if raw.startswith("+"):
            result[current].add(new_line)
            new_line += 1
        elif raw.startswith("-"):
            continue
        elif raw.startswith(" ") or raw == "":
            new_line += 1
    return result


def git_changed_lines(repo_dir: str, base_ref: str) -> dict[str, set[int]]:
    """Changed lines between base_ref and the working tree of a git checkout."""
    diff = subprocess.run(
        ["git", "-C", repo_dir, "diff", "--unified=0", "--no-color", f"{base_ref}"],
        check=True, capture_output=True, text=True,
    ).stdout
    return changed_lines(diff)


def touches(changed: dict[str, set[int]], path: str, start: int, end: int, context: int = 2) -> bool:
    lines = changed.get(path)
    if lines is None:
        # tolerate different path prefixes (repo/x.py vs x.py)
        for key, value in changed.items():
            if key.endswith("/" + path) or path.endswith("/" + key):
                lines = value
                break
    if not lines:
        return False
    return any(start - context <= n <= end + context for n in lines)
