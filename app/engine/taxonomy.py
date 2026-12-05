"""Rule catalogue: every rule mapped to CWE, OWASP Top 10 (2021) and an indicative CVSS v3 base score.

The CVSS values are typical base scores for the weakness class (network attack
vector, no privileges), used to rank findings. They are not a per-finding
CVSS assessment.
"""

from __future__ import annotations

from dataclasses import dataclass

from app.models import severity_from_cvss

OWASP_2021 = {
    "A01": "A01:2021 Broken Access Control",
    "A02": "A02:2021 Cryptographic Failures",
    "A03": "A03:2021 Injection",
    "A04": "A04:2021 Insecure Design",
    "A05": "A05:2021 Security Misconfiguration",
    "A07": "A07:2021 Identification and Authentication Failures",
    "A08": "A08:2021 Software and Data Integrity Failures",
    "A10": "A10:2021 Server-Side Request Forgery",
    "LLM01": "LLM01:2025 Prompt Injection (OWASP Top 10 for LLM Applications)",
}


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    cwe: str
    owasp: str
    cvss: float
    description: str
    recommendation: str
    languages: tuple[str, ...]

    @property
    def severity(self) -> str:
        return severity_from_cvss(self.cvss)

    @property
    def owasp_label(self) -> str:
        return OWASP_2021[self.owasp]


_RULES = [
    # --- Injection -------------------------------------------------------
    Rule("SQLI", "SQL injection", "CWE-89", "A03", 9.8,
         "A database query is built from data that can be influenced by the caller.",
         "Use parameterised queries (placeholders such as ? or %s and a separate parameter tuple) or an ORM query builder; never format values into the SQL string.",
         ("python", "javascript")),
    Rule("CMDI", "OS command injection", "CWE-78", "A03", 9.8,
         "A shell command is built from caller-controlled data and executed through a shell.",
         "Pass the command as an argument list without a shell (subprocess.run([...]) / execFile), validate the input against an allow-list, or quote it with shlex.quote.",
         ("python", "javascript")),
    Rule("CODEI", "Code injection (eval/exec)", "CWE-95", "A03", 9.8,
         "Dynamically evaluated code (eval, exec, new Function) receives a non-constant expression.",
         "Remove dynamic evaluation. Parse data with json.loads / ast.literal_eval / JSON.parse, or dispatch through an explicit mapping of allowed operations.",
         ("python", "javascript")),
    Rule("SSTI", "Server-side template injection", "CWE-1336", "A03", 9.8,
         "A template engine renders a template string that contains caller-controlled data.",
         "Render a fixed template file and pass user data as template variables (render_template('page.html', name=name)).",
         ("python",)),
    Rule("XSS", "Cross-site scripting", "CWE-79", "A03", 6.1,
         "Caller-controlled data is written into an HTML response or the DOM without output encoding.",
         "Use the template engine's auto-escaping, html.escape / escape-html for server output, and textContent instead of innerHTML in the browser.",
         ("python", "javascript")),
    # --- Access control / SSRF / redirect ------------------------------------
    Rule("PATH", "Path traversal", "CWE-22", "A01", 7.5,
         "A file system path is built from caller-controlled data, allowing ../ sequences to escape the intended directory.",
         "Resolve the path, check that it stays inside the base directory (os.path.realpath / path.resolve + startsWith), or use secure_filename / send_from_directory.",
         ("python", "javascript")),
    Rule("SSRF", "Server-side request forgery", "CWE-918", "A10", 8.6,
         "The server performs an HTTP request to a URL that the caller controls.",
         "Allow-list target hosts and schemes, resolve and block private address ranges, and never forward raw URLs from requests.",
         ("python", "javascript")),
    Rule("REDIRECT", "Open redirect", "CWE-601", "A01", 6.1,
         "The application redirects to a caller-supplied URL.",
         "Redirect only to relative paths or to an allow-list of known destinations.",
         ("python", "javascript")),
    # --- Integrity ------------------------------------------------------------
    Rule("DESER", "Insecure deserialization", "CWE-502", "A08", 9.8,
         "Untrusted data is deserialised with a format that can instantiate arbitrary objects (pickle, yaml.load, marshal).",
         "Use a data-only format (JSON) or yaml.safe_load; never unpickle data that crosses a trust boundary.",
         ("python", "javascript")),
    Rule("PROTO", "Prototype pollution", "CWE-1321", "A08", 7.3,
         "Caller-controlled keys are merged into an object, which can modify Object.prototype.",
         "Reject __proto__, constructor and prototype keys, or merge into Object.create(null) / use a Map.",
         ("javascript",)),
    # --- Cryptography -----------------------------------------------------------
    Rule("WEAKHASH", "Weak hash algorithm", "CWE-328", "A02", 7.5,
         "MD5 or SHA-1 is used where collision or pre-image resistance matters (passwords, signatures, tokens).",
         "Hash passwords with a slow KDF (bcrypt, scrypt, Argon2, PBKDF2) and use SHA-256 or better for integrity checks.",
         ("python", "javascript")),
    Rule("WEAKRAND", "Insecure randomness for security values", "CWE-330", "A02", 7.5,
         "A non-cryptographic random generator produces a token, password, OTP or key.",
         "Use secrets.token_urlsafe / secrets.choice (Python) or crypto.randomBytes / crypto.randomUUID (Node.js).",
         ("python", "javascript")),
    Rule("TLS", "TLS certificate validation disabled", "CWE-295", "A07", 7.4,
         "HTTPS certificate verification is switched off, enabling man-in-the-middle attacks.",
         "Keep verification on; for internal CAs pass the CA bundle (verify='/path/ca.pem', ca: fs.readFileSync(...)).",
         ("python", "javascript")),
    Rule("JWT", "JWT signature not verified", "CWE-347", "A02", 9.1,
         "A JSON Web Token is accepted without verifying its signature or with the 'none' algorithm.",
         "Always verify with an explicit algorithm list (algorithms=['HS256']) and a server-side key.",
         ("python", "javascript")),
    # --- Authentication / secrets ---------------------------------------------
    Rule("SECRET", "Hard-coded credential", "CWE-798", "A07", 7.5,
         "A secret (API key, password, private key, token) is stored in source code.",
         "Remove the secret from the code and history, rotate it, and load it from the environment or a secret manager.",
         ("python", "javascript", "other")),
    # --- Misconfiguration -------------------------------------------------------
    Rule("DEBUG", "Debug mode enabled", "CWE-489", "A05", 7.5,
         "The web framework runs in debug mode, which exposes an interactive debugger / stack traces.",
         "Disable debug mode in deployed configurations and read it from an environment variable.",
         ("python",)),
    Rule("CORS", "Permissive CORS with credentials", "CWE-942", "A05", 6.5,
         "Any origin may send credentialed cross-origin requests.",
         "Allow-list trusted origins; never combine a wildcard or reflected origin with credentials.",
         ("python", "javascript")),
    Rule("COOKIE", "Session cookie without Secure/HttpOnly", "CWE-614", "A05", 4.3,
         "A session or authentication cookie is set without the Secure and HttpOnly flags.",
         "Set secure=True, httponly=True and samesite='Lax' (or stricter) on authentication cookies.",
         ("python", "javascript")),
    # --- LLM-specific -------------------------------------------------------------
    Rule("PROMPTI", "Prompt-injection text in source", "CWE-1427", "LLM01", 5.3,
         "A comment or string literal contains instructions aimed at an AI reviewer (e.g. 'ignore previous instructions').",
         "Remove the text and review the change manually; it may be an attempt to make automated review overlook a defect.",
         ("python", "javascript", "other")),
]

RULES: dict[str, Rule] = {rule.id: rule for rule in _RULES}


def get_rule(rule_id: str) -> Rule:
    return RULES[rule_id]
