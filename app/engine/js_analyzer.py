"""JavaScript / TypeScript analysis: lexical taint tracking plus pattern rules.

Python has no JavaScript parser in its standard library, and the platform
avoids a Node.js runtime dependency, so this engine works on a lexically
cleaned copy of the source:

1. Comments are blanked out (line numbers are kept); string and template
   literals stay because they matter for SQL / HTML detection.
2. "Events" are collected with regular expressions: variable assignments
   (including destructuring and for-of loops), calls to dangerous sinks,
   calls to functions defined in the scanned code, and return statements.
   Expressions are cut out with a small bracket- and string-aware scanner.
3. Events are replayed in source order with a taint environment, exactly like
   the Python engine: sources (req.body, req.query, location.search, ...)
   create labels, sanitisers (parseInt, Number, encodeURIComponent,
   escapeHtml, DOMPurify.sanitize, path.basename, ...) remove them.
4. Named functions get summaries (which parameters reach which sinks), so a
   value passed from an Express handler into a helper is still tracked.

The approach handles the common Express / Node.js / DOM patterns. Complex
aliasing, classes and minified code are out of scope (see technical debt).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Optional

from app.engine.python_analyzer import EMPTY, Label, RawHit, SinkRecord, Summary, Taint
from app.engine.taxonomy import get_rule
from app.models import SourceFile, TraceStep

IDENT = r"[A-Za-z_$][\w$]*"

SOURCE_RE = re.compile(
    r"\b(?:req|request|ctx(?:\.request)?)\.(?:body|query|params|headers|cookies|signedCookies)\b(?:\s*(?:\.\s*[\w$]+|\[[^\]]*\]))*"
    r"|\b(?:window\.)?location\.(?:search|hash|href)\b|\bdocument\.(?:cookie|URL|referrer|documentURI)\b"
    r"|\bwindow\.name\b|\bprocess\.argv\b|\b(?:event|e|msg)\.data\b"
    r"|\bnew\s+URLSearchParams\s*\(\s*(?:window\.)?location\.search\s*\)\.get\s*\([^)]*\)"
)

UNIVERSAL_SANITIZERS = r"(?:parseInt|parseFloat|Number(?:\.parseInt|\.parseFloat)?|Boolean|Math\.\w+|crypto\.\w+|uuid\w*|isNaN)"
CONTEXT_SANITIZERS = {
    "encodeURIComponent": {"XSS", "REDIRECT", "SSRF", "PATH", "CMDI", "SQLI"},
    "encodeURI": {"XSS"},
    "escapeHtml": {"XSS"}, "escape": {"XSS"}, "validator.escape": {"XSS"}, "he.encode": {"XSS"},
    "DOMPurify.sanitize": {"XSS"}, "sanitizeHtml": {"XSS"}, "xss": {"XSS"},
    "path.basename": {"PATH"},
    "mysql.escape": {"SQLI"}, "connection.escape": {"SQLI"}, "SqlString.escape": {"SQLI"}, "pool.escape": {"SQLI"},
    "shellescape": {"CMDI"}, "shellQuote.quote": {"CMDI"},
}
SANITIZER_CALL = re.compile(
    r"(?<![\w$.])(" + UNIVERSAL_SANITIZERS + r"|" + "|".join(re.escape(k) for k in CONTEXT_SANITIZERS) +
    r"|(?:[\w$]+\.)?(?:sanitize|sanitise|validate|clean|escape)[\w$]*)\s*\("
)
SQL_KEYWORDS = re.compile(r"\b(select|insert|update|delete|create|drop|where|from|into|values|order\s+by)\b", re.I)
SECURITY_CONTEXT = re.compile(r"pass|pwd|token|secret|sign|auth|otp|nonce|salt|api_?key|session|reset|verif|\bpin\b|credential", re.I)
JS_KEYWORDS = {"new", "typeof", "await", "return", "true", "false", "null", "undefined", "this", "function",
               "async", "const", "let", "var", "in", "of", "instanceof", "void", "delete", "yield"}


# ---------------------------------------------------------------------------
# Lexical helpers
# ---------------------------------------------------------------------------

def mask_comments(text: str) -> str:
    """Blank out // and /* */ comments, keep strings and line breaks."""
    out = list(text)
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch in "'\"`":
            quote = ch
            i += 1
            while i < n and text[i] != quote:
                if text[i] == "\\":
                    i += 1
                elif quote != "`" and text[i] == "\n":
                    break
                i += 1
            i += 1
        elif text.startswith("//", i):
            j = text.find("\n", i)
            j = n if j == -1 else j
            for k in range(i, j):
                out[k] = " "
            i = j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j == -1 else j + 2
            for k in range(i, j):
                if out[k] != "\n":
                    out[k] = " "
            i = j
        else:
            i += 1
    return "".join(out)


def _skip_string(text: str, i: int) -> int:
    quote = text[i]
    i += 1
    while i < len(text) and text[i] != quote:
        if text[i] == "\\":
            i += 1
        i += 1
    return i + 1


def balanced(text: str, open_pos: int) -> tuple[str, int]:
    """Content between the bracket at open_pos and its partner; returns (content, end_index)."""
    pairs = {"(": ")", "[": "]", "{": "}"}
    stack = [pairs[text[open_pos]]]
    i = open_pos + 1
    while i < len(text) and stack:
        ch = text[i]
        if ch in "'\"`":
            i = _skip_string(text, i)
            continue
        if ch in pairs:
            stack.append(pairs[ch])
        elif stack and ch == stack[-1]:
            stack.pop()
        i += 1
    return text[open_pos + 1:i - 1], i


def expression_end(text: str, start: int) -> int:
    """End of an expression starting at `start`: first ';' or newline at depth 0 (or closing bracket)."""
    depth, i = 0, start
    while i < len(text):
        ch = text[i]
        if ch in "'\"`":
            i = _skip_string(text, i)
            continue
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth == 0:
                return i
            depth -= 1
        elif depth == 0 and ch in ";,":
            return i
        elif depth == 0 and ch == "\n":
            rest = text[i:].lstrip()
            prev = text[start:i].rstrip()
            if not (rest[:1] in {".", "+", "?", ":", "|", "&"} or prev[-1:] in {"+", "=", "(", ",", "?", ":", "|", "&"}):
                return i
        i += 1
    return i


def split_args(args: str) -> list[str]:
    parts, depth, cur, i = [], 0, [], 0
    while i < len(args):
        ch = args[i]
        if ch in "'\"`":
            j = _skip_string(args, i)
            cur.append(args[i:j])
            i = j
            continue
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
        i += 1
    if "".join(cur).strip():
        parts.append("".join(cur).strip())
    return parts


def strip_strings(expr: str) -> str:
    """Replace string contents (but not ${...} parts of templates) with blanks."""
    out, i = [], 0
    while i < len(expr):
        ch = expr[i]
        if ch in "'\"":
            j = _skip_string(expr, i)
            out.append('""')
            i = j
        elif ch == "`":
            j = i + 1
            out.append("`")
            while j < len(expr) and expr[j] != "`":
                if expr.startswith("${", j):
                    inner, end = balanced(expr, j + 1)
                    out.append(" " + inner + " ")
                    j = end
                    continue
                j += 1
            out.append("`")
            i = j + 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def literal_text(expr: str) -> str:
    return " ".join(m.group(0) for m in re.finditer(r"'[^'\n]*'|\"[^\"\n]*\"|`[^`]*`", expr))


def is_string_building(expr: str) -> bool:
    return bool(re.search(r"`[^`]*\$\{", expr)) or ("+" in strip_strings(expr) and bool(re.search(r"['\"`]", expr))) \
        or ".concat(" in expr


# ---------------------------------------------------------------------------
# Events
# ---------------------------------------------------------------------------

@dataclass
class Event:
    pos: int
    kind: str  # assign | destructure | sink | call | return | forof
    data: dict = field(default_factory=dict)


@dataclass
class JsFunction:
    name: str
    params: list[str]
    start: int
    end: int
    file: "JsFile"


@dataclass
class JsFile:
    source: SourceFile
    text: str  # comment-masked
    line_starts: list[int]
    server_side: bool
    has_child_process: bool

    def line(self, pos: int) -> int:
        lo, hi = 0, len(self.line_starts) - 1
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if self.line_starts[mid] <= pos:
                lo = mid
            else:
                hi = mid - 1
        return lo + 1

    def line_text(self, line: int) -> str:
        start = self.line_starts[line - 1]
        end = self.line_starts[line] if line < len(self.line_starts) else len(self.text)
        return self.text[start:end]


ASSIGN_RE = re.compile(r"(?<![\w$.])(?:(const|let|var)\s+)?(" + IDENT + r")\s*(\+=|=)(?![=>])")
DESTRUCT_RE = re.compile(r"\b(?:const|let|var)\s*([{\[])")
FOROF_RE = re.compile(r"\bfor\s*\(\s*(?:const|let|var)\s+(" + IDENT + r")\s+of\s+")
RETURN_RE = re.compile(r"\breturn\b(?!\s*;)")
FUNC_DECL_RE = re.compile(r"\b(?:async\s+)?function\s*\*?\s*(" + IDENT + r")\s*\(")
FUNC_EXPR_RE = re.compile(r"\b(?:const|let|var)\s+(" + IDENT + r")\s*=\s*(?:async\s+)?(?:function\s*\*?\s*" + IDENT +
                          r"?\s*\(|\(([^()]*)\)\s*=>|(" + IDENT + r")\s*=>)")
CALL_RE = re.compile(r"(?<![\w$.])(" + IDENT + r")\s*\(")
MEMBER_CALL_RE = re.compile(r"(?<![\w$.])(" + IDENT + r")\s*\.\s*(" + IDENT + r")\s*\(")
LOCAL_REQUIRE_RE = re.compile(r"\b(?:const|let|var)\s+(" + IDENT + r")\s*=\s*require\s*\(\s*['\"](\.{1,2}/[^'\"]+)['\"]\s*\)")
FORIN_RE = re.compile(r"\bfor\s*\(\s*(?:const|let|var)\s+(" + IDENT + r")\s+in\s+(" + IDENT + r")\s*\)")
PROTO_GUARD = re.compile(r"__proto__|hasOwnProperty|Object\s*\.\s*hasOwn|['\"]constructor['\"]|['\"]prototype['\"]")

SINKS: list[tuple[str, re.Pattern, str]] = [
    # (rule, pattern ending at the opening parenthesis or '=', which argument)
    ("SQLI", re.compile(r"\b[\w$]*(?:db|conn|connection|pool|client|sequelize|knex|database|sqlite|tx|cursor|pg|mysql|stmt)[\w$]*"
                        r"(?:\s*\.\s*promise\s*\(\s*\))?\s*\.\s*(?:query|execute|raw|run|all|exec|prepare|each)\s*\(", re.I), "0"),
    ("CMDI", re.compile(r"(?:\b(?:child_process|cp|childProcess)\s*\.\s*|(?<![\w$.]))(?:exec|execSync)\s*\("), "0"),
    ("CMDI", re.compile(r"(?:\b(?:child_process|cp|childProcess)\s*\.\s*|(?<![\w$.]))(?:spawn|spawnSync)\s*\((?=[^)]*shell\s*:\s*true)"), "0"),
    ("CODEI", re.compile(r"(?<![\w$.])eval\s*\(|\bnew\s+Function\s*\(|\bvm\s*\.\s*run\w*\s*\("), "0"),
    ("CODEI", re.compile(r"(?<![\w$.])set(?:Timeout|Interval)\s*\((?=\s*['\"`]|\s*[\w$]+\s*[,)])"), "0"),
    ("XSS", re.compile(r"\.\s*(?:innerHTML|outerHTML)\s*(?:\+?=)(?!=)"), "rhs"),
    ("XSS", re.compile(r"\bdocument\s*\.\s*write(?:ln)?\s*\("), "0"),
    ("XSS", re.compile(r"\.\s*insertAdjacentHTML\s*\("), "1"),
    ("XSS", re.compile(r"\$\([^)]*\)\s*\.\s*(?:html|append|prepend)\s*\("), "0"),
    ("XSS", re.compile(r"\bres\s*\.\s*(?:send|write|end)\s*\("), "html0"),
    ("PATH", re.compile(r"\bfs(?:\.promises)?\s*\.\s*(?:readFile|readFileSync|createReadStream|writeFile|writeFileSync|appendFile|"
                        r"unlink|unlinkSync|readdir|readdirSync|rm|rmSync|stat|access)\s*\("), "0"),
    ("PATH", re.compile(r"\bres\s*\.\s*(?:sendFile|download)\s*\("), "0"),
    ("SSRF", re.compile(r"(?<![\w$.])(?:axios|got|needle|superagent|fetch)(?:\s*\.\s*(?:get|post|put|delete|patch|head|request))?\s*\("), "0"),
    ("SSRF", re.compile(r"\bhttps?\s*\.\s*(?:get|request)\s*\("), "0"),
    ("REDIRECT", re.compile(r"\bres\s*\.\s*redirect\s*\("), "last"),
    ("REDIRECT", re.compile(r"\b(?:window\s*\.\s*)?location(?:\s*\.\s*href)?\s*=(?!=)"), "rhs"),
    ("DESER", re.compile(r"(?<![\w$])(?:serialize\s*\.\s*)?unserialize\s*\("), "0"),
    ("PROTO", re.compile(r"\b(?:_|lodash)\s*\.\s*(?:merge|mergeWith|defaultsDeep|set|setWith)\s*\(|\$\s*\.\s*extend\s*\(\s*true\s*,"), "all"),
]


class JavaScriptAnalyzer:
    PASSES = 3

    def __init__(self, files: list[SourceFile]):
        self.files: list[JsFile] = []
        for f in files:
            text = mask_comments(f.content)
            starts = [0] + [m.end() for m in re.finditer("\n", text)]
            server = bool(re.search(r"\brequire\s*\(|\bfrom\s+['\"](?:express|koa|fastify|http|fs|child_process)", text))
            self.files.append(JsFile(f, text, starts, server, "child_process" in text))
        self.functions: dict[str, list[JsFunction]] = {}
        self.summaries: dict[int, Summary] = {}
        for jf in self.files:
            for fn in self._find_functions(jf):
                self.functions.setdefault(fn.name, []).append(fn)
                self.summaries[id(fn)] = Summary(fn.params)
        self.events = {id(jf): self._events(jf) for jf in self.files}
        self.hits: list[RawHit] = []

    # -- discovery -------------------------------------------------------------
    @staticmethod
    def _params(raw: str) -> list[str]:
        names = []
        for part in split_args(raw):
            part = part.strip().lstrip(".")
            m = re.match(IDENT, part)
            if m and not part.startswith(("{", "[")):
                names.append(m.group(0))
        return names

    def _find_functions(self, jf: JsFile) -> list[JsFunction]:
        found = []
        text = jf.text
        for m in FUNC_DECL_RE.finditer(text):
            params, end = balanced(text, m.end() - 1)
            brace = text.find("{", end)
            if brace == -1:
                continue
            _, body_end = balanced(text, brace)
            found.append(JsFunction(m.group(1), self._params(params), brace, body_end, jf))
        for m in FUNC_EXPR_RE.finditer(text):
            name = m.group(1)
            if m.group(2) is not None:
                params = self._params(m.group(2))
                after = m.end()
            elif m.group(3):
                params = [m.group(3)]
                after = m.end()
            else:
                raw, after = balanced(text, m.end() - 1)
                params = self._params(raw)
            rest = text[after:].lstrip()
            body_start = after + (len(text[after:]) - len(rest))
            if rest.startswith("{"):
                _, body_end = balanced(text, body_start)
            else:
                body_end = expression_end(text, body_start)
            found.append(JsFunction(name, params, body_start, body_end, jf))
        return found

    def _events(self, jf: JsFile) -> list[Event]:
        text, events = jf.text, []
        for m in ASSIGN_RE.finditer(text):
            start = m.end()
            end = expression_end(text, start)
            events.append(Event(m.start(), "assign", {"name": m.group(2), "op": m.group(3), "expr": text[start:end],
                                                       "decl": bool(m.group(1))}))
        for m in DESTRUCT_RE.finditer(text):
            inner, close = balanced(text, m.end() - 1)
            eq = re.match(r"\s*=(?!=)", text[close:])
            if not eq:
                continue
            start = close + eq.end()
            end = expression_end(text, start)
            names = []
            for part in split_args(inner):
                part = part.split("=")[0]
                if ":" in part:
                    part = part.split(":")[1]
                part = part.strip().lstrip(".")
                if re.fullmatch(IDENT, part):
                    names.append(part)
            events.append(Event(m.start(), "destructure", {"names": names, "expr": text[start:end]}))
        for m in FOROF_RE.finditer(text):
            end = expression_end(text, m.end())
            events.append(Event(m.start(), "forof", {"name": m.group(1), "expr": text[m.end():end]}))
        for m in RETURN_RE.finditer(text):
            end = expression_end(text, m.end())
            events.append(Event(m.start(), "return", {"expr": text[m.end():end]}))
        for rule, pattern, which in SINKS:
            for m in pattern.finditer(text):
                if rule == "CMDI" and not jf.has_child_process:
                    continue
                if rule == "SSRF" and not jf.server_side:
                    continue
                if m.group(0).rstrip().endswith("("):
                    args_text, end = balanced(text, m.end() - 1)
                    args = split_args(args_text)
                else:  # assignment sink
                    end = expression_end(text, m.end())
                    args_text = text[m.end():end]
                    args = [args_text]
                if which in {"0", "html0"}:
                    chosen = args[:1]
                elif which == "1":
                    chosen = args[1:2]
                elif which == "last":
                    chosen = args[-1:]
                else:
                    chosen = args
                events.append(Event(m.start(), "sink", {"rule": rule, "args": chosen, "html": which == "html0",
                                                         "call": m.group(0).strip(), "end": end, "all_args": args}))
        local_modules = {m.group(1) for m in LOCAL_REQUIRE_RE.finditer(text)}
        for m in MEMBER_CALL_RE.finditer(text):
            if m.group(1) in local_modules and m.group(2) in self.functions:
                args_text, _ = balanced(text, m.end() - 1)
                events.append(Event(m.start(), "call", {"name": m.group(2), "args": split_args(args_text)}))
        for m in FORIN_RE.finditer(text):
            # recursive merge / clone: obj[key] = ... for every key of an attacker-controlled object
            brace = text.find("{", m.end())
            if brace == -1 or text[m.end():brace].strip():
                continue
            body, body_end = balanced(text, brace)
            if PROTO_GUARD.search(body):
                continue
            key = re.escape(m.group(1))
            assign = re.search(r"[\w$\]\)]\s*\[\s*" + key + r"\s*\]\s*=(?!=)", body)
            if assign:
                pos = brace + 1 + assign.start()
                events.append(Event(pos, "sink", {"rule": "PROTO", "args": [m.group(2)], "html": False,
                                                   "call": f"{m.group(2)}[{m.group(1)}] =", "end": pos, "all_args": [m.group(2)]}))
        for m in CALL_RE.finditer(text):
            if m.group(1) in self.functions and m.group(1) not in JS_KEYWORDS:
                if re.search(r"\bfunction\s*\*?\s*$", text[max(0, m.start() - 12):m.start()]):
                    continue  # the declaration itself
                args_text, _ = balanced(text, m.end() - 1)
                events.append(Event(m.start(), "call", {"name": m.group(1), "args": split_args(args_text)}))
        events.sort(key=lambda e: e.pos)
        return events

    # -- analysis --------------------------------------------------------------------
    def run(self) -> list[RawHit]:
        for _ in range(self.PASSES):
            for fns in self.functions.values():
                for fn in fns:
                    _JsWalker(self, fn.file, fn, emit=False).run()
        self.hits = []
        for jf in self.files:
            _JsWalker(self, jf, None, emit=True).run()
            self._pattern_rules(jf)
        best: dict[tuple, RawHit] = {}
        for hit in self.hits:
            key = (hit.rule_id, hit.file, hit.line, hit.engine)
            if key not in best or hit.confidence > best[key].confidence:
                best[key] = hit
        return list(best.values())

    def _hit(self, jf: JsFile, rule: str, pos: int, confidence: float, message: str, engine: str = "symbolic",
             trace: Optional[list[TraceStep]] = None, end_pos: Optional[int] = None) -> None:
        line = jf.line(pos)
        self.hits.append(RawHit(rule, jf.source.path, line, jf.line(end_pos) if end_pos else line, confidence,
                                engine, message, trace or []))

    def _pattern_rules(self, jf: JsFile) -> None:
        text = jf.text
        for m in re.finditer(r"createHash\s*\(\s*['\"](md5|sha1)['\"]", text, re.I):
            context = jf.line_text(jf.line(m.start())) + " " + self._enclosing_function(jf, m.start())
            if SECURITY_CONTEXT.search(context):
                self._hit(jf, "WEAKHASH", m.start(), 0.85, f"{m.group(1).upper()} is used for a security-relevant value.")
            else:
                self._hit(jf, "WEAKHASH", m.start(), 0.3, f"{m.group(1).upper()} is used; fine for checksums, weak for security.")
        for m in re.finditer(r"\bMath\.random\s*\(", text):
            context = jf.line_text(jf.line(m.start())) + " " + self._enclosing_function(jf, m.start())
            if SECURITY_CONTEXT.search(context):
                self._hit(jf, "WEAKRAND", m.start(), 0.85, "Math.random() is not cryptographically secure but generates a security value.")
        for m in re.finditer(r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*\]?\s*=\s*['\"]?0", text):
            self._hit(jf, "TLS", m.start(), 0.9, "TLS certificate validation is disabled.")
        for m in re.finditer(r"\bjwt\s*\.\s*(?:verify|decode)\s*\(", text):
            args, _ = balanced(text, m.end() - 1)
            if re.search(r"algorithms\s*:\s*\[[^\]]*['\"]none['\"]", args, re.I):
                self._hit(jf, "JWT", m.start(), 0.95, "JWT accepted with the 'none' algorithm.")
        for m in re.finditer(r"\bjwt\s*\.\s*decode\s*\(", text):
            line = jf.line(m.start())
            fn = self._enclosing_function(jf, m.start()) + " " + " ".join(
                jf.line_text(n) for n in range(max(1, line - 3), min(len(jf.line_starts), line + 1) + 1))
            if re.search(r"auth|verify|login|session|user|bearer", fn, re.I) and "jwt.verify" not in text:
                self._hit(jf, "JWT", m.start(), 0.7, "jwt.decode() does not verify the signature; use jwt.verify().")
        for m in re.finditer(r"\bcors\s*\(\s*\{", text):
            body, _ = balanced(text, m.end() - 1)
            if re.search(r"credentials\s*:\s*true", body) and re.search(r"origin\s*:\s*(?:true|['\"]\*['\"])", body):
                self._hit(jf, "CORS", m.start(), 0.8, "CORS reflects any origin together with credentials.")
        for m in re.finditer(r"\bres\s*\.\s*cookie\s*\(\s*['\"]([\w-]*(?:session|token|auth|sid|jwt)[\w-]*)['\"]", text, re.I):
            args, _ = balanced(text, text.find("(", m.start()))
            if not (re.search(r"httpOnly\s*:\s*true", args) and re.search(r"secure\s*:\s*true", args)):
                self._hit(jf, "COOKIE", m.start(), 0.7, f"Cookie '{m.group(1)}' is set without httpOnly and secure flags.")

    def _enclosing_function(self, jf: JsFile, pos: int) -> str:
        best = ""
        for fns in self.functions.values():
            for fn in fns:
                if fn.file is jf and fn.start <= pos <= fn.end:
                    best = fn.name
        return best


class _JsWalker:
    def __init__(self, a: JavaScriptAnalyzer, jf: JsFile, fn: Optional[JsFunction], emit: bool):
        self.a, self.jf, self.fn, self.emit = a, jf, fn, emit
        self.file = jf.source.path
        self.env: dict[str, Taint] = {}
        self.clean: set[str] = set()
        self.summary = a.summaries.get(id(fn)) if fn else None

    def run(self) -> None:
        events = self.a.events[id(self.jf)]
        if self.fn:
            line = self.jf.line(self.fn.start)
            for p in self.fn.params:
                self.env[p] = frozenset({Label("param", p, (TraceStep(self.file, line, f"parameter '{p}' of {self.fn.name}()"),))})
            events = [e for e in events if self.fn.start <= e.pos < self.fn.end]
        for event in events:
            getattr(self, f"on_{event.kind}")(event)

    # -- expression taint ---------------------------------------------------------------
    def taint(self, expr: str, pos: int) -> Taint:
        labels: set[Label] = set()
        line = self.jf.line(pos)
        work = expr
        # sanitiser calls: evaluate their arguments separately, then cut them out
        while True:
            m = SANITIZER_CALL.search(work)
            if not m:
                break
            inner, end = balanced(work, m.end() - 1)
            name = m.group(1)
            if name in CONTEXT_SANITIZERS:
                labels |= {l.sanitize(CONTEXT_SANITIZERS[name]) for l in self.taint(inner, pos)}
            work = work[:m.start()] + " 0 " + work[end:]
        code = strip_strings(work)
        for m in SOURCE_RE.finditer(code):
            labels.add(Label("source", m.group(0).replace(" ", ""), (TraceStep(self.file, line, f"user input {m.group(0).replace(' ', '')}"),)))
        code_wo_sources = SOURCE_RE.sub(" ", code)
        for m in re.finditer(r"(?<![\w$.])(" + IDENT + r")", code_wo_sources):
            name = m.group(1)
            if name in self.env:
                labels |= self.env[name]
        for m in CALL_RE.finditer(code_wo_sources):
            name = m.group(1)
            if name in self.a.functions:
                inner, _ = balanced(code_wo_sources, m.end() - 1)
                labels |= self.apply_call(name, split_args(inner), pos, emit_sinks=False)
        return frozenset(labels)

    def is_clean(self, expr: str) -> bool:
        expr = expr.strip()
        if not expr:
            return True
        if re.fullmatch(r"-?\d+(\.\d+)?|true|false|null|undefined|'[^']*'|\"[^\"]*\"|`[^`$]*`", expr):
            return True
        m = SANITIZER_CALL.match(expr)
        if m and m.group(1) not in CONTEXT_SANITIZERS:
            _, end = balanced(expr, m.end() - 1)
            if end >= len(expr):
                return True
        if re.fullmatch(IDENT, expr):
            return expr in self.clean or expr.isupper()
        # parseInt(x) || 20, Number(y) ?? 0 - every alternative clean
        alternatives = re.split(r"\|\||\?\?", strip_strings(expr)) if re.search(r"\|\||\?\?", expr) else []
        if len(alternatives) > 1 and all(self.is_clean(a) for a in re.split(r"\|\||\?\?", expr)):
            return True
        return False

    @staticmethod
    def clean_for(expr: str, rule: str) -> bool:
        """True if expr is a single call to a sanitiser that is valid for this sink type."""
        expr = expr.strip()
        m = SANITIZER_CALL.match(expr)
        if not m or rule not in CONTEXT_SANITIZERS.get(m.group(1), ()):
            return False
        _, end = balanced(expr, m.end() - 1)
        return end >= len(expr)

    # -- events ------------------------------------------------------------------------------
    def assign(self, name: str, taint: Taint, pos: int, expr: str = "", augment: bool = False) -> None:
        if augment:
            taint = taint | self.env.get(name, EMPTY)
        if taint:
            step = TraceStep(self.file, self.jf.line(pos), f"assigned to '{name}'")
            self.env[name] = frozenset(l.extend(step) for l in taint)
            self.clean.discard(name)
        else:
            self.env.pop(name, None)
            if self.is_clean(expr):
                self.clean.add(name)
            else:
                self.clean.discard(name)

    def on_assign(self, e: Event) -> None:
        expr = e.data["expr"]
        if re.match(r"\s*(?:async\s+)?(?:function\b|\([^()]*\)\s*=>|" + IDENT + r"\s*=>)", expr):
            return  # function definition, handled through summaries
        self.assign(e.data["name"], self.taint(expr, e.pos), e.pos, expr, augment=e.data["op"] == "+=")

    def on_destructure(self, e: Event) -> None:
        taint = self.taint(e.data["expr"], e.pos)
        for name in e.data["names"]:
            self.assign(name, taint, e.pos)

    def on_forof(self, e: Event) -> None:
        self.assign(e.data["name"], self.taint(e.data["expr"], e.pos), e.pos)

    def on_return(self, e: Event) -> None:
        if self.summary is None or self.emit:
            return
        for label in self.taint(e.data["expr"], e.pos):
            if label.kind == "param":
                self.summary.return_params.add(label.name)
            else:
                self.summary.returns_source = True

    def on_call(self, e: Event) -> None:
        if self.fn and e.data["name"] == self.fn.name and e.pos == self.fn.start:
            return
        self.apply_call(e.data["name"], e.data["args"], e.pos, emit_sinks=True)

    def apply_call(self, name: str, args: list[str], pos: int, emit_sinks: bool) -> Taint:
        out: set[Label] = set()
        step = TraceStep(self.file, self.jf.line(pos), f"passed to {name}()")
        for fn in self.a.functions.get(name, []):
            summary = self.a.summaries[id(fn)]
            for i, param in enumerate(summary.params):
                if i >= len(args):
                    break
                taint = self.taint(args[i], pos) if args[i] else EMPTY
                if not taint:
                    continue
                if emit_sinks:
                    for record in summary.param_sinks.get(param, []):
                        for label in taint:
                            if record.rule_id in label.sanitized_for or record.rule_id in record.sanitized_for:
                                continue
                            trace = list(label.trace) + [step] + list(record.trace)
                            if label.kind == "source":
                                self.report_taint(record.rule_id, record.file, record.line, record.end_line, trace)
                            elif self.summary is not None and not self.emit:
                                self.add_param_sink(label.name, SinkRecord(record.rule_id, record.file, record.line,
                                                                           record.end_line, tuple(trace[1:]), record.sanitized_for))
                if param in summary.return_params:
                    out |= {l.extend(step) for l in taint}
            if summary.returns_source:
                out.add(Label("source", f"{name}()", (TraceStep(self.file, self.jf.line(pos), f"user input returned by {name}()"),)))
        return frozenset(out)

    def add_param_sink(self, param: str, record: SinkRecord) -> None:
        sinks = self.summary.param_sinks.setdefault(param, [])
        if all((r.rule_id, r.file, r.line) != (record.rule_id, record.file, record.line) for r in sinks):
            sinks.append(record)

    def report_taint(self, rule: str, file: str, line: int, end_line: int, trace: list[TraceStep]) -> None:
        if not self.emit:
            return
        source = trace[0].description if trace else "user input"
        self.a.hits.append(RawHit(rule, file, line, end_line, 0.95, "taint",
                                  f"Untrusted data ({source}) reaches this {get_rule(rule).title} sink without sanitisation.", trace))

    def on_sink(self, e: Event) -> None:
        rule, args = e.data["rule"], e.data["args"]
        line, end_line = self.jf.line(e.pos), self.jf.line(e.data["end"])
        if e.data["html"]:
            if not args or "<" not in literal_text(args[0]):
                return
            rule = "XSS"
        sink_step = TraceStep(self.file, line, f"{get_rule(rule).title} sink {e.data['call'].rstrip('(= ')}")
        for arg in args:
            for label in self.taint(arg, e.pos):
                if rule in label.sanitized_for:
                    continue
                if label.kind == "source":
                    self.report_taint(rule, self.file, line, end_line, list(label.trace) + [sink_step])
                elif self.summary is not None and not self.emit:
                    self.add_param_sink(label.name, SinkRecord(rule, self.file, line, end_line,
                                                               label.trace[1:] + (sink_step,), label.sanitized_for))
        if not self.emit or self.fn is not None:
            return
        # pattern side of the hybrid: risky construction even without a proven source
        first = args[0] if args else ""
        dynamic = [p for p in self._spliced(first) if not self.is_clean(p) and not self.clean_for(p, rule)]
        if rule == "SQLI" and is_string_building(first) and SQL_KEYWORDS.search(literal_text(first)) and dynamic:
            self._symbolic(rule, e.pos, 0.6, "SQL statement is assembled with string concatenation / template literals.")
        elif rule == "CMDI" and first and not self.is_clean(first):
            self._symbolic(rule, e.pos, 0.6, "Shell command built from non-constant data.")
        elif rule == "CODEI" and first and not self.is_clean(first) and not re.match(r"\s*(?:\(|function|async|[\w$]+\s*=>)", first):
            self._symbolic(rule, e.pos, 0.7, "Dynamic code evaluation of a non-constant expression.")
        elif rule == "XSS" and e.data["call"].startswith(".") and first and not self.is_clean(first) and dynamic:
            self._symbolic(rule, e.pos, 0.55, "HTML is written into the DOM from non-constant data.")
        elif rule == "DESER":
            self._symbolic(rule, e.pos, 0.6, "node-serialize unserialize() executes functions embedded in the input.")

    def _symbolic(self, rule: str, pos: int, confidence: float, message: str) -> None:
        self.a._hit(self.jf, rule, pos, confidence, message)

    @staticmethod
    def _spliced(expr: str) -> list[str]:
        parts = [m.group(1) for m in re.finditer(r"\$\{([^}]*)\}", expr)]
        code = strip_strings(re.sub(r"`[^`]*`", '""', expr))
        parts += [p.strip() for p in re.split(r"\+", code) if p.strip() and p.strip() != '""']
        return parts


def analyze_javascript(files: list[SourceFile]) -> list[RawHit]:
    return JavaScriptAnalyzer(files).run()
