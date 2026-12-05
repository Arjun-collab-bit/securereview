import io
import zipfile

import pytest

from app.engine.diff import changed_lines, touches
from app.engine.pipeline import ScanOptions, run_scan
from app.ingest import IngestError, check_limits, from_zip
from tests.conftest import src

DIFF = """diff --git a/app/views.py b/app/views.py
--- a/app/views.py
+++ b/app/views.py
@@ -10,2 +10,3 @@ def x():
     a = 1
+    b = 2
+    c = 3
@@ -40,0 +42,1 @@
+    d = 4
"""


def test_changed_lines():
    assert changed_lines(DIFF) == {"app/views.py": {11, 12, 42}}
    assert touches({"app/views.py": {11}}, "views.py", 13, 13)


def test_only_changed_filters_findings():
    code = "import os\nfrom flask import request\n\ndef a():\n    os.system('x ' + request.args['a'])\n" \
           "\ndef b():\n    os.system('y ' + request.args['b'])\n"
    result = run_scan([src("v.py", code)], ScanOptions(changed_lines={"v.py": {8}}, only_changed=True))
    assert [f.line for f in result.findings if f.rule_id == "CMDI"] == [8]


def _zip(entries):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, data in entries.items():
            z.writestr(name, data)
    return buf.getvalue()


def test_zip_root_is_stripped_and_zip_slip_ignored():
    data = _zip({"proj/app.py": "x = 1\n", "proj/lib/u.js": "let a;\n", "../evil.py": "x\n",
                 "proj/node_modules/m/index.js": "x\n", "proj/logo.png": "\x89PNG"})
    files = {f.path for f in from_zip(data, 10_000)}
    assert files == {"app.py", "lib/u.js"}


def test_limits():
    with pytest.raises(IngestError):
        check_limits([], 100, 10)
    with pytest.raises(IngestError):
        check_limits([src("a.py", "x" * 200)], 100, 10)
    with pytest.raises(IngestError):
        from_zip(b"not a zip", 100)
