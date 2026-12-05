"""Python analysis: AST-based symbolic rules plus inter-procedural taint tracking.

How it works
------------
1. Every Python file is parsed into an AST (stdlib ``ast``), and import aliases
   are resolved so that ``import subprocess as sp; sp.run(...)`` is recognised
   as ``subprocess.run``.
2. Each function is analysed with a small abstract interpreter that walks the
   statements in order and tracks which variables carry *taint labels*:
   - a ``source`` label marks data that comes from the caller (request.args,
     request.form, route parameters, input(), ...);
   - a ``param`` label marks data that comes from a function parameter. It is
     used to build *function summaries* ("parameter 0 of find_user reaches an
     SQL sink", "the return value depends on parameter 1").
3. Summaries are computed for all functions of all files in the scan and
   iterated to a fixed point, so a value read from the request in
   ``routes.py`` and passed to a helper in ``db.py`` that builds a query is
   reported with the full source -> call -> sink trace (cross-file tracking).
4. Sanitisers remove taint either completely (int(), float(), uuid.UUID, ...)
   or for one vulnerability class (shlex.quote -> command injection,
   html.escape -> XSS, secure_filename -> path traversal).
5. Pattern rules that do not need data flow (weak hashes, disabled TLS
   verification, debug mode, ...) are evaluated in the same walk so they can
   use local context (variable names, enclosing function name).

The analysis is deliberately flow-insensitive across branches (branches are
walked one after another in one environment). This keeps it fast and simple;
the limits are documented as technical debt.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from typing import Iterable, Optional

from app.engine.taxonomy import get_rule
from app.models import Finding, SourceFile, TraceStep

# ---------------------------------------------------------------------------
# Knowledge base
# ---------------------------------------------------------------------------

SOURCE_ATTRS = (
    "flask.request.args", "flask.request.form", "flask.request.values", "flask.request.json",
    "flask.request.cookies", "flask.request.headers", "flask.request.data", "flask.request.files",
    "flask.request.view_args", "request.GET", "request.POST", "request.COOKIES", "request.META",
    "request.body", "request.query_params", "request.path_params", "request.args", "request.form",
    "request.values", "request.json", "request.cookies", "request.headers", "request.data", "sys.argv",
)
SOURCE_CALLS = (
    "flask.request.get_json", "flask.request.get_data", "request.get_json", "request.get_data",
    "input", "builtins.input",
)

# fully removes taint
UNIVERSAL_SANITIZERS = {
    "int", "float", "bool", "len", "abs", "round", "uuid.UUID", "ipaddress.ip_address",
    "decimal.Decimal", "datetime.date.fromisoformat", "datetime.datetime.fromisoformat",
}
UNIVERSAL_SANITIZER_PREFIXES = ("hashlib.", "hmac.", "secrets.")
# removes taint only for some rules
CONTEXT_SANITIZERS = {
    "shlex.quote": {"CMDI"}, "pipes.quote": {"CMDI"},
    "html.escape": {"XSS", "SSTI"}, "markupsafe.escape": {"XSS", "SSTI"}, "flask.escape": {"XSS", "SSTI"},
    "bleach.clean": {"XSS"}, "cgi.escape": {"XSS"},
    "werkzeug.utils.secure_filename": {"PATH"}, "os.path.basename": {"PATH"},
    "urllib.parse.quote": {"REDIRECT", "SSRF", "PATH"}, "urllib.parse.quote_plus": {"REDIRECT", "SSRF"},
    "re.escape": {"CMDI"},
}
# user helpers whose name says they validate/sanitise (heuristic, see docs)
SANITIZER_NAME = re.compile(r"^_?(sanitize|sanitise|validate|escape|clean|is_safe|safe_|whitelist|allowlist|check_)", re.I)
BOOL_METHODS = {"isdigit", "isnumeric", "isdecimal", "isalnum", "isalpha", "startswith", "endswith",
                "isidentifier", "match", "fullmatch"}

ROUTE_DECORATOR = re.compile(r"\.(route|get|post|put|delete|patch|api_route|websocket)$")
NON_INPUT_PARAMS = {"self", "cls", "request", "db", "session", "current_user", "background_tasks", "response"}

SQL_METHODS = {"execute", "executemany", "executescript", "raw", "mogrify"}
SQL_FUNCS = {"sqlalchemy.text", "pandas.read_sql", "pandas.read_sql_query"}
SQL_KEYWORDS = re.compile(r"\b(select|insert|update|delete|replace|create|drop|alter|where|from|into|values|order\s+by)\b", re.I)
SUBPROCESS_FUNCS = {"subprocess.call", "subprocess.run", "subprocess.Popen", "subprocess.check_output",
                    "subprocess.check_call"}
SHELL_ALWAYS = {"os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput", "commands.getoutput"}
PATH_FUNCS = {"open", "builtins.open", "io.open", "codecs.open", "os.remove", "os.unlink", "os.rmdir",
              "shutil.rmtree", "shutil.copy", "shutil.copyfile", "shutil.move", "flask.send_file",
              "os.listdir", "pathlib.Path"}
SSRF_FUNCS = {f"{lib}.{verb}" for lib in ("requests", "httpx") for verb in
              ("get", "post", "put", "delete", "patch", "head", "options")} | {
    "urllib.request.urlopen", "urllib.request.Request", "urllib.urlopen"}
REDIRECT_FUNCS = {"flask.redirect", "django.shortcuts.redirect", "django.http.HttpResponseRedirect",
                  "fastapi.responses.RedirectResponse", "starlette.responses.RedirectResponse"}
DESER_FUNCS = {"pickle.loads", "pickle.load", "cPickle.loads", "cPickle.load", "dill.loads", "marshal.loads",
               "jsonpickle.decode", "shelve.open"}
SSTI_FUNCS = {"flask.render_template_string", "jinja2.Template"}
XSS_FUNCS = {"markupsafe.Markup", "flask.Markup", "django.utils.safestring.mark_safe"}
WEAK_HASHES = {"hashlib.md5", "hashlib.sha1"}
RANDOM_FUNCS = {"random.random", "random.randint", "random.choice", "random.choices", "random.randrange",
                "random.getrandbits", "random.sample", "random.uniform"}

SECURITY_CONTEXT = re.compile(r"pass|pwd|token|secret|sign|auth|otp|nonce|salt|api_?key|session|reset|verif|pin\b|credential", re.I)


# ---------------------------------------------------------------------------
# Taint labels and summaries
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Label:
    kind: str  # "source" | "param"
    name: str  # source description or parameter name
    trace: tuple[TraceStep, ...]
    sanitized_for: frozenset = frozenset()

    def extend(self, step: TraceStep) -> "Label":
        if len(self.trace) >= 8 or (self.trace and self.trace[-1] == step):
            return self
        return Label(self.kind, self.name, self.trace + (step,), self.sanitized_for)

    def sanitize(self, rules: set[str]) -> "Label":
        return Label(self.kind, self.name, self.trace, self.sanitized_for | frozenset(rules))


Taint = frozenset  # frozenset[Label]
EMPTY: Taint = frozenset()


@dataclass
class SinkRecord:
    rule_id: str
    file: str
    line: int
    end_line: int
    trace: tuple[TraceStep, ...]
    sanitized_for: frozenset


@dataclass
class Summary:
    params: list[str]
    param_sinks: dict[str, list[SinkRecord]] = field(default_factory=dict)
    return_params: set[str] = field(default_factory=set)
    returns_source: bool = False
    returns_clean: bool = False  # every return is a constant / sanitised value


@dataclass
class FuncUnit:
    name: str
    node: ast.AST  # FunctionDef / AsyncFunctionDef / Module
    module: "ModuleInfo"
    is_route: bool = False


@dataclass
class ModuleInfo:
    file: SourceFile
    tree: ast.Module
    aliases: dict[str, str]
    lines: list[str]
    constants: set[str]


@dataclass
class RawHit:
    rule_id: str
    file: str
    line: int
    end_line: int
    confidence: float
    engine: str
    message: str
    trace: list[TraceStep] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _dotted(node: ast.AST) -> Optional[str]:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    if isinstance(node, ast.Call):
        inner = _dotted(node.func)
        if inner:
            parts.append(inner + "()")
            return ".".join(reversed(parts))
    return None


def _collect_aliases(tree: ast.Module) -> dict[str, str]:
    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                aliases[alias.asname or alias.name.split(".")[0]] = alias.name if alias.asname else alias.name.split(".")[0]
        elif isinstance(node, ast.ImportFrom) and node.module:
            for alias in node.names:
                aliases[alias.asname or alias.name] = f"{node.module}.{alias.name}"
    return aliases


def _resolve(name: Optional[str], aliases: dict[str, str]) -> Optional[str]:
    if not name:
        return None
    head, _, rest = name.partition(".")
    if head in aliases:
        full = aliases[head]
        return f"{full}.{rest}" if rest else full
    return name


def _const_str(node: ast.AST) -> Optional[str]:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _kw(call: ast.Call, name: str) -> Optional[ast.AST]:
    for kw in call.keywords:
        if kw.arg == name:
            return kw.value
    return None


def _is_true(node: Optional[ast.AST]) -> bool:
    return isinstance(node, ast.Constant) and node.value is True


def _is_false(node: Optional[ast.AST]) -> bool:
    return isinstance(node, ast.Constant) and node.value is False


def _literal_text(node: ast.AST) -> str:
    """All string constants inside an expression (used to look for SQL keywords / HTML)."""
    return " ".join(n.value for n in ast.walk(node) if isinstance(n, ast.Constant) and isinstance(n.value, str))


def _is_string_building(node: ast.AST) -> bool:
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return True
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in {"format", "join"}:
        return True
    return False


def _interpolated(node: ast.AST) -> list[ast.AST]:
    """Non-constant expressions that are spliced into a built string."""
    if isinstance(node, ast.JoinedStr):
        return [v.value for v in node.values if isinstance(v, ast.FormattedValue)]
    if isinstance(node, ast.BinOp):
        out = []
        for side in (node.left, node.right):
            if isinstance(side, (ast.BinOp, ast.JoinedStr)):
                out.extend(_interpolated(side))
            elif isinstance(side, ast.Tuple):
                out.extend(e for e in side.elts if not isinstance(e, ast.Constant))
            elif not isinstance(side, ast.Constant):
                out.append(side)
        return out
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        args = [a for a in node.args if not isinstance(a, ast.Constant)]
        args += [k.value for k in node.keywords if not isinstance(k.value, ast.Constant)]
        if node.func.attr == "join" and not isinstance(node.func.value, ast.Constant):
            args.append(node.func.value)
        return args
    return []


# ---------------------------------------------------------------------------
# The analyser
# ---------------------------------------------------------------------------

class PythonAnalyzer:
    PASSES = 4

    def __init__(self, files: Iterable[SourceFile]):
        self.modules: list[ModuleInfo] = []
        self.parse_errors: list[tuple[str, str]] = []
        for f in files:
            try:
                tree = ast.parse(f.content, filename=f.path)
            except SyntaxError as exc:
                self.parse_errors.append((f.path, f"line {exc.lineno}: {exc.msg}"))
                continue
            constants = {
                t.id for node in tree.body if isinstance(node, ast.Assign)
                for t in node.targets if isinstance(t, ast.Name) and t.id.isupper()
            }
            self.modules.append(ModuleInfo(f, tree, _collect_aliases(tree), f.content.splitlines(), constants))
        self.units: list[FuncUnit] = []
        self.summaries: dict[str, list[Summary]] = {}
        self._unit_summary: dict[int, Summary] = {}
        for module in self.modules:
            self.units.append(FuncUnit("<module>", module.tree, module))
            for node in ast.walk(module.tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    unit = FuncUnit(node.name, node, module, self._is_route(node, module))
                    self.units.append(unit)
                    params = [a.arg for a in node.args.posonlyargs + node.args.args + node.args.kwonlyargs]
                    summary = Summary(params)
                    self._unit_summary[id(node)] = summary
                    self.summaries.setdefault(node.name, []).append(summary)
        self.hits: list[RawHit] = []
        self.local_modules = set()
        for module in self.modules:
            stem = module.file.path.replace("\\", "/").rsplit("/", 1)[-1][:-3]
            parts = module.file.path.replace("\\", "/")[:-3].split("/")
            self.local_modules.add(stem)
            self.local_modules.add(".".join(parts))
            if stem == "__init__" and len(parts) > 1:
                self.local_modules.add(parts[-2])

    def is_local_module(self, module: str) -> bool:
        module = module.lstrip(".")
        return module in self.local_modules or module.rsplit(".", 1)[-1] in self.local_modules or module == ""

    # -- public ------------------------------------------------------------
    def run(self) -> list[RawHit]:
        for _ in range(self.PASSES):
            for unit in self.units:
                _FunctionWalker(self, unit, emit=False).run()
        self.hits = []
        for unit in self.units:
            _FunctionWalker(self, unit, emit=True).run()
        return self._dedupe(self.hits)

    # -- helpers -----------------------------------------------------------
    @staticmethod
    def _is_route(node: ast.AST, module: ModuleInfo) -> bool:
        for dec in getattr(node, "decorator_list", []):
            target = dec.func if isinstance(dec, ast.Call) else dec
            name = _dotted(target) or ""
            if ROUTE_DECORATOR.search(name) or name.endswith("api_view"):
                return True
        return False

    @staticmethod
    def _dedupe(hits: list[RawHit]) -> list[RawHit]:
        best: dict[tuple, RawHit] = {}
        for hit in hits:
            key = (hit.rule_id, hit.file, hit.line, hit.engine)
            if key not in best or hit.confidence > best[key].confidence:
                best[key] = hit
        return list(best.values())


class _FunctionWalker:
    def __init__(self, analyzer: PythonAnalyzer, unit: FuncUnit, emit: bool):
        self.a = analyzer
        self.unit = unit
        self.m = unit.module
        self.file = unit.module.file.path
        self.emit = emit
        self.env: dict[str, Taint] = {}
        self.clean: set[str] = set()  # names assigned from constants / sanitisers
        self.summary = analyzer._unit_summary.get(id(unit.node))
        self.return_taints: list[Taint] = []
        self.return_all_clean = True

    # -- entry -----------------------------------------------------------------
    def run(self) -> None:
        node = self.unit.node
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            args = node.args
            defaults = dict(zip([a.arg for a in args.args][::-1], args.defaults[::-1]))
            for a in args.posonlyargs + args.args + args.kwonlyargs:
                step = TraceStep(self.file, node.lineno, f"parameter '{a.arg}' of {node.name}()")
                labels = {Label("param", a.arg, (step,))}
                default = defaults.get(a.arg)
                injected = isinstance(default, ast.Call) and (_dotted(default.func) or "").endswith("Depends")
                if self.unit.is_route and a.arg not in NON_INPUT_PARAMS and not injected:
                    labels.add(Label("source", f"route parameter '{a.arg}'", (TraceStep(
                        self.file, node.lineno, f"HTTP route parameter '{a.arg}' of {node.name}()"),)))
                self.env[a.arg] = frozenset(labels)
            body = node.body
        else:
            body = [s for s in node.body if not isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))]
        self.block(body)
        if self.summary is not None and not self.emit:
            for taint in self.return_taints:
                for label in taint:
                    if label.kind == "param":
                        self.summary.return_params.add(label.name)
                    else:
                        self.summary.returns_source = True
            self.summary.returns_clean = self.return_all_clean

    # -- statements --------------------------------------------------------------
    def block(self, stmts: list[ast.stmt]) -> None:
        for stmt in stmts:
            self.stmt(stmt)

    def stmt(self, s: ast.stmt) -> None:
        if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            return  # analysed as their own unit
        self.check_calls(s)
        if isinstance(s, ast.Assign):
            taint = self.expr(s.value)
            for target in s.targets:
                self.assign(target, taint, s.value)
            self.check_assign_rules(s)
        elif isinstance(s, ast.AnnAssign) and s.value is not None:
            self.assign(s.target, self.expr(s.value), s.value)
        elif isinstance(s, ast.AugAssign):
            taint = self.expr(s.value) | self.expr(s.target)
            self.assign(s.target, taint, None)
        elif isinstance(s, (ast.For, ast.AsyncFor)):
            self.assign(s.target, self.expr(s.iter), None)
            self.block(s.body)
            self.block(s.orelse)
        elif isinstance(s, (ast.While, ast.If)):
            self.block(s.body)
            self.block(s.orelse)
        elif isinstance(s, (ast.With, ast.AsyncWith)):
            for item in s.items:
                if item.optional_vars is not None:
                    self.assign(item.optional_vars, self.expr(item.context_expr), item.context_expr)
            self.block(s.body)
        elif isinstance(s, ast.Try) or s.__class__.__name__ == "TryStar":
            self.block(s.body)
            for handler in s.handlers:
                self.block(handler.body)
            self.block(s.orelse)
            self.block(s.finalbody)
        elif isinstance(s, ast.Match):
            for case in s.cases:
                self.block(case.body)
        elif isinstance(s, ast.Return) and s.value is not None:
            taint = self.expr(s.value)
            self.return_taints.append(taint)
            if taint or not self.is_clean(s.value):
                self.return_all_clean = False
            if self.unit.is_route:
                self.check_xss_return(s.value, taint)

    def assign(self, target: ast.AST, taint: Taint, value: Optional[ast.AST]) -> None:
        line = getattr(target, "lineno", 0)
        if isinstance(target, ast.Name):
            if taint:
                step = TraceStep(self.file, line, f"assigned to '{target.id}'")
                self.env[target.id] = frozenset(l.extend(step) for l in taint)
                self.clean.discard(target.id)
            else:
                self.env.pop(target.id, None)
                if value is not None and self.is_clean(value):
                    self.clean.add(target.id)
                else:
                    self.clean.discard(target.id)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for elt in target.elts:
                self.assign(elt, taint, None)
        elif isinstance(target, (ast.Subscript, ast.Attribute)) and taint:
            base = target.value
            while isinstance(base, (ast.Subscript, ast.Attribute)):
                base = base.value
            if isinstance(base, ast.Name) and base.id != "self":
                self.env[base.id] = self.env.get(base.id, EMPTY) | taint

    def is_clean(self, node: ast.AST, rule: Optional[str] = None) -> bool:
        """True when the value is a constant, a sanitiser result or built only from clean names.

        With `rule`, sanitisers that are only valid for that sink type also count as clean.
        """
        if isinstance(node, ast.Constant):
            return True
        if isinstance(node, ast.Name):
            return node.id in self.clean or node.id in self.m.constants
        if isinstance(node, ast.Call):
            callee = _resolve(_dotted(node.func), self.m.aliases) or ""
            if callee in UNIVERSAL_SANITIZERS or callee.startswith(UNIVERSAL_SANITIZER_PREFIXES):
                return True
            if callee in CONTEXT_SANITIZERS:
                return rule is not None and rule in CONTEXT_SANITIZERS[callee]
            last = callee.rsplit(".", 1)[-1]
            if SANITIZER_NAME.match(last) or last in BOOL_METHODS:
                return True
            summaries = self.a.summaries.get(last)
            if summaries and all(s.returns_clean and not s.return_params and not s.returns_source for s in summaries):
                return True
            return False
        if isinstance(node, ast.Subscript):
            return isinstance(node.value, ast.Name) and (node.value.id in self.m.constants or node.value.id in self.clean)
        if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
            return all(self.is_clean(e, rule) for e in node.elts)
        if isinstance(node, ast.JoinedStr):
            return all(self.is_clean(v.value, rule) for v in node.values if isinstance(v, ast.FormattedValue))
        if isinstance(node, ast.BinOp):
            return self.is_clean(node.left, rule) and self.is_clean(node.right, rule)
        if isinstance(node, (ast.Compare, ast.BoolOp, ast.UnaryOp)):
            return True
        return False

    # -- expressions -----------------------------------------------------------------
    def expr(self, node: Optional[ast.AST]) -> Taint:
        if node is None:
            return EMPTY
        if isinstance(node, ast.Name):
            return self.env.get(node.id, EMPTY)
        if isinstance(node, ast.Attribute):
            resolved = _resolve(_dotted(node), self.m.aliases)
            if resolved and any(resolved == s or resolved.startswith(s + ".") for s in SOURCE_ATTRS):
                return frozenset({Label("source", resolved, (TraceStep(self.file, node.lineno, f"user input {resolved}"),))})
            return self.expr(node.value)
        if isinstance(node, ast.Subscript):
            base = self.expr(node.value)
            if isinstance(node.value, ast.Name) and node.value.id in self.m.constants:
                return EMPTY  # lookup in a constant allow-list table
            return base
        if isinstance(node, ast.Call):
            return self.call_taint(node)
        if isinstance(node, ast.JoinedStr):
            return self._union(v.value for v in node.values if isinstance(v, ast.FormattedValue))
        if isinstance(node, ast.BinOp):
            return self.expr(node.left) | self.expr(node.right)
        if isinstance(node, ast.BoolOp):
            return self._union(node.values)
        if isinstance(node, ast.IfExp):
            return self.expr(node.body) | self.expr(node.orelse)
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return self._union(node.elts)
        if isinstance(node, ast.Dict):
            return self._union([v for v in node.values if v is not None])
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            return self._union([g.iter for g in node.generators] + [node.elt])
        if isinstance(node, ast.DictComp):
            return self._union([g.iter for g in node.generators] + [node.value])
        if isinstance(node, ast.Starred):
            return self.expr(node.value)
        if isinstance(node, (ast.Await, ast.FormattedValue)):
            return self.expr(node.value)
        if isinstance(node, ast.NamedExpr):
            taint = self.expr(node.value)
            self.assign(node.target, taint, node.value)
            return taint
        return EMPTY  # constants, comparisons, lambdas

    def _union(self, nodes: Iterable[ast.AST]) -> Taint:
        out: set[Label] = set()
        for n in nodes:
            out |= self.expr(n)
        return frozenset(out)

    def call_taint(self, call: ast.Call) -> Taint:
        raw = _dotted(call.func)
        callee = _resolve(raw, self.m.aliases) or ""
        last = callee.rsplit(".", 1)[-1]
        if callee in SOURCE_CALLS or any(callee.startswith(s + ".") and last in {"get", "getlist", "to_dict"} for s in SOURCE_ATTRS):
            return frozenset({Label("source", callee, (TraceStep(self.file, call.lineno, f"user input {callee}()"),))})
        args_taint = self._union(list(call.args) + [k.value for k in call.keywords])
        receiver = self.expr(call.func.value) if isinstance(call.func, ast.Attribute) else EMPTY
        if callee in UNIVERSAL_SANITIZERS or callee.startswith(UNIVERSAL_SANITIZER_PREFIXES) or last in BOOL_METHODS:
            return EMPTY
        if callee in CONTEXT_SANITIZERS:
            rules = CONTEXT_SANITIZERS[callee]
            return frozenset(l.sanitize(rules) for l in args_taint)
        if SANITIZER_NAME.match(last):
            return EMPTY
        summaries = self.summaries_for(call, raw, last)
        if summaries:
            return self.apply_summaries(call, summaries)
        return args_taint | receiver

    def summaries_for(self, call: ast.Call, raw: Optional[str], last: str) -> Optional[list[Summary]]:
        """Summaries of a function defined in the scanned code, if this call targets one."""
        summaries = self.a.summaries.get(last)
        if not summaries or not raw:
            return None
        if isinstance(call.func, ast.Name):
            target = self.m.aliases.get(raw)
            if target and "." in target and not self.a.is_local_module(target.rsplit(".", 1)[0]):
                return None  # imported from a third-party library
            return summaries
        head = raw.split(".")[0]
        if head in self.m.aliases:
            return summaries if self.a.is_local_module(self.m.aliases[head]) else None
        return summaries  # method call on a local object (self.repo.find_user, repo.find_user)

    def _bind_args(self, call: ast.Call, summary: Summary) -> dict[str, Taint]:
        params = list(summary.params)
        if params and params[0] in {"self", "cls"} and isinstance(call.func, ast.Attribute):
            params = params[1:]
        bound: dict[str, Taint] = {}
        for i, arg in enumerate(call.args):
            if isinstance(arg, ast.Starred):
                continue
            if i < len(params):
                bound[params[i]] = self.expr(arg)
        for kw in call.keywords:
            if kw.arg in summary.params:
                bound[kw.arg] = self.expr(kw.value)
        return bound

    def apply_summaries(self, call: ast.Call, summaries: list[Summary]) -> Taint:
        out: set[Label] = set()
        callee_name = _dotted(call.func) or "call"
        step = TraceStep(self.file, call.lineno, f"passed to {callee_name}()")
        for summary in summaries:
            bound = self._bind_args(call, summary)
            for param, taint in bound.items():
                if not taint:
                    continue
                for record in summary.param_sinks.get(param, []):
                    for label in taint:
                        if record.rule_id in label.sanitized_for or record.rule_id in record.sanitized_for:
                            continue
                        trace = label.trace + (step,) + record.trace
                        if label.kind == "source":
                            self.report_taint(record.rule_id, record.file, record.line, record.end_line, list(trace))
                        elif self.summary is not None and not self.emit:
                            self._add_param_sink(label.name, SinkRecord(record.rule_id, record.file, record.line,
                                                                        record.end_line, trace[1:], record.sanitized_for))
                if param in summary.return_params:
                    out |= {l.extend(step) for l in taint}
            if summary.returns_source:
                out.add(Label("source", f"return value of {callee_name}()", (TraceStep(
                    self.file, call.lineno, f"user input returned by {callee_name}()"),)))
        return frozenset(out)

    def _add_param_sink(self, param: str, record: SinkRecord) -> None:
        sinks = self.summary.param_sinks.setdefault(param, [])
        key = (record.rule_id, record.file, record.line)
        if all((r.rule_id, r.file, r.line) != key for r in sinks):
            sinks.append(record)

    # -- reporting -------------------------------------------------------------------
    def report(self, rule_id: str, node: ast.AST, confidence: float, engine: str, message: str,
               trace: Optional[list[TraceStep]] = None) -> None:
        if not self.emit:
            return
        self.a.hits.append(RawHit(rule_id, self.file, node.lineno, getattr(node, "end_lineno", node.lineno) or node.lineno,
                                  confidence, engine, message, trace or []))

    def report_taint(self, rule_id: str, file: str, line: int, end_line: int, trace: list[TraceStep]) -> None:
        if not self.emit:
            return
        source = trace[0].description if trace else "user input"
        message = f"Untrusted data ({source}) reaches this {get_rule(rule_id).title} sink without sanitisation."
        self.a.hits.append(RawHit(rule_id, file, line, end_line, 0.95, "taint", message, trace))

    def sink(self, rule_id: str, call: ast.Call, arg: Optional[ast.AST]) -> None:
        """A dangerous argument: report source labels, record param labels in the summary."""
        if arg is None:
            return
        taint = self.expr(arg)
        sink_step = TraceStep(self.file, call.lineno, f"{get_rule(rule_id).title} sink {_dotted(call.func)}()")
        for label in taint:
            if rule_id in label.sanitized_for:
                continue
            if label.kind == "source":
                self.report_taint(rule_id, self.file, call.lineno, call.end_lineno or call.lineno,
                                  list(label.trace) + [sink_step])
            elif self.summary is not None and not self.emit:
                self._add_param_sink(label.name, SinkRecord(rule_id, self.file, call.lineno,
                                                            call.end_lineno or call.lineno,
                                                            label.trace[1:] + (sink_step,), label.sanitized_for))

    # -- rules on calls ------------------------------------------------------------
    def check_calls(self, stmt: ast.stmt) -> None:
        for node in self._calls_in(stmt):
            self.check_call(node)

    @staticmethod
    def _calls_in(stmt: ast.stmt) -> list[ast.Call]:
        calls = []
        todo = [stmt] if not isinstance(stmt, (ast.If, ast.For, ast.While, ast.With, ast.Try, ast.AsyncFor,
                                               ast.AsyncWith, ast.Match)) else _header_exprs(stmt)
        while todo:
            node = todo.pop()
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                continue
            if isinstance(node, ast.Call):
                calls.append(node)
            todo.extend(ast.iter_child_nodes(node))
        return sorted(calls, key=lambda c: (c.lineno, c.col_offset))

    def check_call(self, call: ast.Call) -> None:
        raw = _dotted(call.func)
        callee = _resolve(raw, self.m.aliases) or ""
        last = callee.rsplit(".", 1)[-1]
        arg0 = call.args[0] if call.args else None

        # SQL injection -------------------------------------------------------
        if (last in SQL_METHODS and isinstance(call.func, ast.Attribute)) or callee in SQL_FUNCS:
            query = arg0 if arg0 is not None else _kw(call, "sql") or _kw(call, "query")
            if query is not None:
                self.sink("SQLI", call, query)
                if _is_string_building(query) and SQL_KEYWORDS.search(_literal_text(query)):
                    dynamic = [e for e in _interpolated(query) if not self.is_clean(e)]
                    if dynamic:
                        self.report("SQLI", call, 0.6, "symbolic",
                                    "SQL statement is assembled with string formatting from non-constant values.")
                elif isinstance(query, ast.Name) and not self.is_clean(query) and query.id not in self.env:
                    pass  # query built elsewhere; taint engine decides

        # Command injection -------------------------------------------------------
        shell = callee in SHELL_ALWAYS or (callee in SUBPROCESS_FUNCS and _is_true(_kw(call, "shell")))
        if shell:
            cmd = arg0 if arg0 is not None else _kw(call, "args")
            self.sink("CMDI", call, cmd)
            if cmd is not None and not self.is_clean(cmd, "CMDI"):
                self.report("CMDI", call, 0.6, "symbolic", f"{callee}() runs a shell command built from non-constant data.")

        # Code injection ------------------------------------------------------------
        if callee in {"eval", "exec", "builtins.eval", "builtins.exec"} and arg0 is not None:
            self.sink("CODEI", call, arg0)
            if not self.is_clean(arg0):
                self.report("CODEI", call, 0.7, "symbolic", f"{last}() evaluates a non-constant expression.")

        # Template injection / XSS ----------------------------------------------------
        if callee in SSTI_FUNCS or (last == "from_string" and isinstance(call.func, ast.Attribute)):
            self.sink("SSTI", call, arg0)
        if callee in XSS_FUNCS and arg0 is not None:
            self.sink("XSS", call, arg0)
            if not self.is_clean(arg0):
                self.report("XSS", call, 0.55, "symbolic", f"{last}() marks non-constant data as safe HTML.")
        if callee in {"flask.make_response", "django.http.HttpResponse", "fastapi.responses.HTMLResponse"} and arg0 is not None:
            if "<" in _literal_text(arg0):
                self.sink("XSS", call, arg0)

        # Path traversal / SSRF / redirect -----------------------------------------------
        if callee in PATH_FUNCS:
            self.sink("PATH", call, arg0)
        if callee in SSRF_FUNCS:
            self.sink("SSRF", call, arg0 if arg0 is not None else _kw(call, "url"))
        if callee in {"requests.request", "httpx.request"} and len(call.args) > 1:
            self.sink("SSRF", call, call.args[1])
        if callee in REDIRECT_FUNCS:
            self.sink("REDIRECT", call, arg0 if arg0 is not None else _kw(call, "url"))

        # Insecure deserialisation ----------------------------------------------------
        if callee in DESER_FUNCS:
            self.sink("DESER", call, arg0)
            self.report("DESER", call, 0.6, "symbolic", f"{callee}() can execute code when the input is untrusted.")
        if callee == "yaml.load":
            loader = _kw(call, "Loader") or (call.args[1] if len(call.args) > 1 else None)
            loader_name = _dotted(loader) if loader is not None else ""
            if not loader_name or not loader_name.split(".")[-1] in {"SafeLoader", "CSafeLoader", "BaseLoader"}:
                self.sink("DESER", call, arg0)
                self.report("DESER", call, 0.7, "symbolic", "yaml.load() without SafeLoader can construct arbitrary objects.")

        # Weak hash -----------------------------------------------------------------------
        algo = None
        if callee in WEAK_HASHES:
            algo = last
        elif callee == "hashlib.new" and arg0 is not None and (_const_str(arg0) or "").lower() in {"md5", "sha1"}:
            algo = _const_str(arg0).lower()
        if algo and not _is_false(_kw(call, "usedforsecurity")):
            context = self._context_text(call)
            if SECURITY_CONTEXT.search(context):
                self.report("WEAKHASH", call, 0.85, "symbolic", f"{algo.upper()} is used for a security-relevant value.")
            else:
                self.report("WEAKHASH", call, 0.3, "symbolic", f"{algo.upper()} is used; fine for checksums, weak for security.")

        # Insecure randomness --------------------------------------------------------------
        if callee in RANDOM_FUNCS and SECURITY_CONTEXT.search(self._context_text(call)):
            self.report("WEAKRAND", call, 0.85, "symbolic", f"{callee}() is not cryptographically secure but generates a security value.")

        # TLS verification -------------------------------------------------------------------
        if (callee in SSRF_FUNCS or callee in {"requests.request", "httpx.Client", "httpx.AsyncClient", "httpx.request"}
                or last in {"get", "post", "put", "delete", "request"} and "session" in (raw or "").lower()):
            if _is_false(_kw(call, "verify")):
                self.report("TLS", call, 0.9, "symbolic", "HTTPS request with verify=False.")
        if callee in {"ssl._create_unverified_context"}:
            self.report("TLS", call, 0.9, "symbolic", "Unverified SSL context created.")

        # JWT ------------------------------------------------------------------------------
        if callee == "jwt.decode":
            options = _kw(call, "options")
            no_verify = False
            if isinstance(options, ast.Dict):
                for k, v in zip(options.keys, options.values):
                    if _const_str(k) == "verify_signature" and _is_false(v):
                        no_verify = True
            if _is_false(_kw(call, "verify")):
                no_verify = True
            algorithms = _kw(call, "algorithms")
            if algorithms is not None and "none" in _literal_text(algorithms).lower():
                no_verify = True
            if no_verify:
                self.report("JWT", call, 0.95, "symbolic", "jwt.decode() accepts tokens without a verified signature.")

        # Debug mode -----------------------------------------------------------------------------
        if last == "run" and _is_true(_kw(call, "debug")):
            self.report("DEBUG", call, 0.9, "symbolic", "Application started with debug=True.")

        # CORS -----------------------------------------------------------------------------------
        if callee in {"flask_cors.CORS"} and _is_true(_kw(call, "supports_credentials")):
            origins = _kw(call, "origins") or _kw(call, "resources")
            if origins is None or "*" in _literal_text(origins):
                self.report("CORS", call, 0.8, "symbolic", "CORS allows any origin together with credentials.")
        if last == "add_middleware" and call.args and (_dotted(call.args[0]) or "").endswith("CORSMiddleware"):
            if _is_true(_kw(call, "allow_credentials")) and "*" in _literal_text(_kw(call, "allow_origins") or ast.Constant("")):
                self.report("CORS", call, 0.85, "symbolic", "CORSMiddleware allows any origin together with credentials.")

        # Cookies --------------------------------------------------------------------------------
        if last == "set_cookie" and isinstance(call.func, ast.Attribute):
            name = _const_str(arg0) if arg0 is not None else _const_str(_kw(call, "key") or ast.Constant(None))
            if name and re.search(r"session|token|auth|sid|jwt", name, re.I):
                if not (_is_true(_kw(call, "secure")) and _is_true(_kw(call, "httponly"))):
                    self.report("COOKIE", call, 0.7, "symbolic", f"Cookie '{name}' is set without secure=True and httponly=True.")

    def check_assign_rules(self, s: ast.Assign) -> None:
        if not self.emit:
            return
        for target in s.targets:
            name = target.id if isinstance(target, ast.Name) else (_dotted(target) or "")
            if name.endswith("DEBUG") and _is_true(s.value) and self.file.endswith("settings.py"):
                self.report("DEBUG", s, 0.6, "symbolic", "DEBUG = True in a settings module.")
            if name.endswith("verify_mode") and (_dotted(s.value) or "").endswith("CERT_NONE"):
                self.report("TLS", s, 0.85, "symbolic", "SSL context verify_mode set to CERT_NONE.")
            if name.endswith("check_hostname") and _is_false(s.value):
                self.report("TLS", s, 0.6, "symbolic", "SSL hostname checking disabled.")

    def check_xss_return(self, value: ast.AST, taint: Taint) -> None:
        if not taint or "<" not in _literal_text(value):
            return
        if not _is_string_building(value):
            return
        for label in taint:
            if label.kind == "source" and "XSS" not in label.sanitized_for:
                step = TraceStep(self.file, value.lineno, "returned as HTML response")
                self.report_taint("XSS", self.file, value.lineno, getattr(value, "end_lineno", value.lineno),
                                  list(label.trace) + [step])
                return

    def _context_text(self, call: ast.Call) -> str:
        """Function name, variable names on the call's line and the argument names."""
        parts = [self.unit.name]
        line = self.m.lines[call.lineno - 1] if call.lineno - 1 < len(self.m.lines) else ""
        parts.append(line.split("=")[0] if "=" in line else "")
        for node in ast.walk(call):
            if isinstance(node, ast.Name):
                parts.append(node.id)
            elif isinstance(node, ast.Attribute):
                parts.append(node.attr)
        return " ".join(parts)


def _header_exprs(stmt: ast.stmt) -> list[ast.AST]:
    """Expressions in the header of a compound statement (its body is walked separately)."""
    if isinstance(stmt, (ast.If, ast.While)):
        return [stmt.test]
    if isinstance(stmt, (ast.For, ast.AsyncFor)):
        return [stmt.iter]
    if isinstance(stmt, (ast.With, ast.AsyncWith)):
        return [item.context_expr for item in stmt.items]
    if isinstance(stmt, ast.Match):
        return [stmt.subject]
    return []


def analyze_python(files: list[SourceFile]) -> tuple[list[RawHit], list[tuple[str, str]]]:
    analyzer = PythonAnalyzer(files)
    return analyzer.run(), analyzer.parse_errors


def to_finding(hit: RawHit) -> Finding:
    rule = get_rule(hit.rule_id)
    return Finding(
        rule_id=rule.id, title=rule.title, cwe=rule.cwe, owasp=rule.owasp_label, severity=rule.severity,
        cvss=rule.cvss, file=hit.file, line=hit.line, end_line=hit.end_line, message=hit.message,
        recommendation=rule.recommendation, confidence=hit.confidence, engines=[hit.engine], trace=hit.trace,
    )
