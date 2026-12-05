# SecureReview report - express_api

Scanned **7 files** (171 lines). **16 findings**: 4 critical, 7 high, 5 medium.

| Severity | Finding | Location | CWE | Confidence |
|---|---|---|---|---|
| 🟥 critical | Code injection (eval/exec) | `server.js:27` | CWE-95 | 98% |
| 🟥 critical | OS command injection | `routes/tickets.js:31` | CWE-78 | 98% |
| 🟥 critical | SQL injection | `lib/db.js:7` | CWE-89 | 95% |
| 🟥 critical | JWT signature not verified | `server.js:16` | CWE-347 | 70% |
| 🟧 high | Prototype pollution | `lib/util.js:6` | CWE-1321 | 95% |
| 🟧 high | Path traversal | `routes/tickets.js:22` | CWE-22 | 95% |
| 🟧 high | Server-side request forgery | `routes/webhooks.js:10` | CWE-918 | 95% |
| 🟧 high | TLS certificate validation disabled | `routes/webhooks.js:6` | CWE-295 | 90% |
| 🟧 high | Hard-coded credential | `server.js:9` | CWE-798 | 90% |
| 🟧 high | Insecure randomness for security values | `lib/util.js:15` | CWE-330 | 85% |
| 🟧 high | Weak hash algorithm | `lib/util.js:19` | CWE-328 | 85% |
| 🟨 medium | Cross-site scripting | `routes/tickets.js:42` | CWE-79 | 95% |
| 🟨 medium | Open redirect | `routes/webhooks.js:15` | CWE-601 | 95% |
| 🟨 medium | Open redirect | `routes/webhooks.js:20` | CWE-601 | 95% |
| 🟨 medium | Permissive CORS with credentials | `server.js:12` | CWE-942 | 80% |
| 🟨 medium | Session cookie without Secure/HttpOnly | `server.js:22` | CWE-614 | 70% |

## 1. Code injection (eval/exec) - `server.js:27`

**Severity:** critical (CVSS 9.8) · **CWE-95** · A03:2021 Injection · engines: taint, symbolic

Untrusted data (user input req.body.expression) reaches this Code injection (eval/exec) sink without sanitisation.

**Data flow:**
1. `server.js:27` user input req.body.expression
2. `server.js:27` Code injection (eval/exec) sink eval

```
24	});
25	
26	app.post("/api/calc", (req, res) => {
27	  const result = eval(req.body.expression);
28	  res.json({ result });
29	});
30	
```

**Recommendation:** Remove dynamic evaluation. Parse data with json.loads / ast.literal_eval / JSON.parse, or dispatch through an explicit mapping of allowed operations.

## 2. OS command injection - `routes/tickets.js:31`

**Severity:** critical (CVSS 9.8) · **CWE-78** · A03:2021 Injection · engines: taint, symbolic

Untrusted data (user input req.body.label) reaches this OS command injection sink without sanitisation.

**Data flow:**
1. `routes/tickets.js:30` user input req.body.label
2. `routes/tickets.js:30` assigned to 'label'
3. `routes/tickets.js:31` OS command injection sink exec

```
28	
29	router.post("/:id/archive", (req, res) => {
30	  const label = req.body.label;
31	  exec("tar czf /backups/" + label + ".tgz " + ATTACHMENTS, (err) => {
32	    res.json({ ok: !err });
33	  });
34	});
35	
36	router.patch("/settings", (req, res) => {
```

**Recommendation:** Pass the command as an argument list without a shell (subprocess.run([...]) / execFile), validate the input against an allow-list, or quote it with shlex.quote.

## 3. SQL injection - `lib/db.js:7`

**Severity:** critical (CVSS 9.8) · **CWE-89** · A03:2021 Injection · engines: taint

Untrusted data (user input req.query.author) reaches this SQL injection sink without sanitisation.

**Data flow:**
1. `routes/tickets.js:12` user input req.query.author
2. `routes/tickets.js:12` passed to findTicketsByAuthor()
3. `lib/db.js:6` assigned to 'sql'
4. `lib/db.js:7` SQL injection sink pool.promise().query

```
4	
5	function findTicketsByAuthor(author) {
6	  const sql = `SELECT id, title, state FROM tickets WHERE author = '${author}' ORDER BY created DESC`;
7	  return pool.promise().query(sql);
8	}
9	
10	function getTicket(id) {
```

**Recommendation:** Use parameterised queries (placeholders such as ? or %s and a separate parameter tuple) or an ORM query builder; never format values into the SQL string.

## 4. JWT signature not verified - `server.js:16`

**Severity:** critical (CVSS 9.1) · **CWE-347** · A02:2021 Cryptographic Failures · engines: symbolic

jwt.decode() does not verify the signature; use jwt.verify().

```
13	
14	app.use((req, res, next) => {
15	  const token = req.headers.authorization || "";
16	  req.user = jwt.decode(token.replace("Bearer ", ""));
17	  next();
18	});
19	
```

**Recommendation:** Always verify with an explicit algorithm list (algorithms=['HS256']) and a server-side key.

## 5. Prototype pollution - `lib/util.js:6`

**Severity:** high (CVSS 7.3) · **CWE-1321** · A08:2021 Software and Data Integrity Failures · engines: taint

Untrusted data (user input req.body) reaches this Prototype pollution sink without sanitisation.

**Data flow:**
1. `routes/tickets.js:37` user input req.body
2. `routes/tickets.js:37` passed to merge()
3. `lib/util.js:6` Prototype pollution sink source[key]

```
3	function merge(target, source) {
4	  for (const key in source) {
5	    if (typeof source[key] === "object" && source[key] !== null) {
6	      target[key] = merge(target[key] || {}, source[key]);
7	    } else {
8	      target[key] = source[key];
9	    }
```

**Recommendation:** Reject __proto__, constructor and prototype keys, or merge into Object.create(null) / use a Map.

## 6. Path traversal - `routes/tickets.js:22`

**Severity:** high (CVSS 7.5) · **CWE-22** · A01:2021 Broken Access Control · engines: taint

Untrusted data (user input req.params.name) reaches this Path traversal sink without sanitisation.

**Data flow:**
1. `routes/tickets.js:22` user input req.params.name
2. `routes/tickets.js:22` Path traversal sink res.sendFile

```
19	});
20	
21	router.get("/:id/attachments/:name", (req, res) => {
22	  res.sendFile(path.join(ATTACHMENTS, req.params.name));
23	});
24	
25	router.get("/:id/attachments-safe/:name", (req, res) => {
```

**Recommendation:** Resolve the path, check that it stays inside the base directory (os.path.realpath / path.resolve + startsWith), or use secure_filename / send_from_directory.

## 7. Server-side request forgery - `routes/webhooks.js:10`

**Severity:** high (CVSS 8.6) · **CWE-918** · A10:2021 Server-Side Request Forgery · engines: taint

Untrusted data (user input req.body.callbackUrl) reaches this Server-side request forgery sink without sanitisation.

**Data flow:**
1. `routes/webhooks.js:9` user input req.body.callbackUrl
2. `routes/webhooks.js:9` assigned to 'target'
3. `routes/webhooks.js:10` Server-side request forgery sink axios.post

```
7	
8	router.post("/test", async (req, res) => {
9	  const target = req.body.callbackUrl;
10	  const response = await axios.post(target, { event: "ping" }, { httpsAgent: agent });
11	  res.json({ status: response.status });
12	});
13	
```

**Recommendation:** Allow-list target hosts and schemes, resolve and block private address ranges, and never forward raw URLs from requests.

## 8. TLS certificate validation disabled - `routes/webhooks.js:6`

**Severity:** high (CVSS 7.4) · **CWE-295** · A07:2021 Identification and Authentication Failures · engines: symbolic

TLS certificate validation is disabled.

```
3	const axios = require("axios");
4	
5	const router = express.Router();
6	const agent = new https.Agent({ rejectUnauthorized: false });
7	
8	router.post("/test", async (req, res) => {
9	  const target = req.body.callbackUrl;
```

**Recommendation:** Keep verification on; for internal CAs pass the CA bundle (verify='/path/ca.pem', ca: fs.readFileSync(...)).

## 9. Hard-coded credential - `server.js:9`

**Severity:** high (CVSS 7.5) · **CWE-798** · A07:2021 Identification and Authentication Failures · engines: secrets

Hard-coded value for 'JWT_SECRET' found in source (9c4e************).

```
6	const { newApiToken, hashPassword } = require("./lib/util");
7	
8	const app = express();
9	const JWT_SECRET = "REDACTED_SECRET_9059d5fd";
10	
11	app.use(express.json());
12	app.use(cors({ origin: "*", credentials: true }));
```

**Recommendation:** Remove the secret from the code and history, rotate it, and load it from the environment or a secret manager.

## 10. Insecure randomness for security values - `lib/util.js:15`

**Severity:** high (CVSS 7.5) · **CWE-330** · A02:2021 Cryptographic Failures · engines: symbolic

Math.random() is not cryptographically secure but generates a security value.

```
12	}
13	
14	function newApiToken() {
15	  return Math.random().toString(36).slice(2) + Math.random().toString(36).slice(2);
16	}
17	
18	function hashPassword(password) {
```

**Recommendation:** Use secrets.token_urlsafe / secrets.choice (Python) or crypto.randomBytes / crypto.randomUUID (Node.js).

## 11. Weak hash algorithm - `lib/util.js:19`

**Severity:** high (CVSS 7.5) · **CWE-328** · A02:2021 Cryptographic Failures · engines: symbolic

MD5 is used for a security-relevant value.

```
16	}
17	
18	function hashPassword(password) {
19	  return crypto.createHash("md5").update(password).digest("hex");
20	}
21	
22	function etag(body) {
```

**Recommendation:** Hash passwords with a slow KDF (bcrypt, scrypt, Argon2, PBKDF2) and use SHA-256 or better for integrity checks.

## 12. Cross-site scripting - `routes/tickets.js:42`

**Severity:** medium (CVSS 6.1) · **CWE-79** · A03:2021 Injection · engines: taint

Untrusted data (user input req.query.title) reaches this Cross-site scripting sink without sanitisation.

**Data flow:**
1. `routes/tickets.js:42` user input req.query.title
2. `routes/tickets.js:42` Cross-site scripting sink res.send

```
39	});
40	
41	router.get("/:id/preview", (req, res) => {
42	  res.send("<h2>Preview for ticket " + req.query.title + "</h2>");
43	});
44	
45	module.exports = router;
```

**Recommendation:** Use the template engine's auto-escaping, html.escape / escape-html for server output, and textContent instead of innerHTML in the browser.

## 13. Open redirect - `routes/webhooks.js:15`

**Severity:** medium (CVSS 6.1) · **CWE-601** · A01:2021 Broken Access Control · engines: taint

Untrusted data (user input req.query.to) reaches this Open redirect sink without sanitisation.

**Data flow:**
1. `routes/webhooks.js:15` user input req.query.to
2. `routes/webhooks.js:15` Open redirect sink res.redirect

```
12	});
13	
14	router.get("/return", (req, res) => {
15	  res.redirect(req.query.to);
16	});
17	
18	router.get("/return-safe", (req, res) => {
```

**Recommendation:** Redirect only to relative paths or to an allow-list of known destinations.

## 14. Open redirect - `routes/webhooks.js:20`

**Severity:** medium (CVSS 6.1) · **CWE-601** · A01:2021 Broken Access Control · engines: taint

Untrusted data (user input req.query.to) reaches this Open redirect sink without sanitisation.

**Data flow:**
1. `routes/webhooks.js:20` user input req.query.to
2. `routes/webhooks.js:20` Open redirect sink res.redirect

```
17	
18	router.get("/return-safe", (req, res) => {
19	  const allowed = ["/tickets", "/dashboard"];
20	  res.redirect(allowed.includes(req.query.to) ? req.query.to : "/");
21	});
22	
23	module.exports = router;
```

**Recommendation:** Redirect only to relative paths or to an allow-list of known destinations.

## 15. Permissive CORS with credentials - `server.js:12`

**Severity:** medium (CVSS 6.5) · **CWE-942** · A05:2021 Security Misconfiguration · engines: symbolic

CORS reflects any origin together with credentials.

```
9	const JWT_SECRET = "REDACTED_SECRET_9059d5fd";
10	
11	app.use(express.json());
12	app.use(cors({ origin: "*", credentials: true }));
13	
14	app.use((req, res, next) => {
15	  const token = req.headers.authorization || "";
```

**Recommendation:** Allow-list trusted origins; never combine a wildcard or reflected origin with credentials.

## 16. Session cookie without Secure/HttpOnly - `server.js:22`

**Severity:** medium (CVSS 4.3) · **CWE-614** · A05:2021 Security Misconfiguration · engines: symbolic

Cookie 'api_token' is set without httpOnly and secure flags.

```
19	
20	app.post("/api/users", (req, res) => {
21	  const user = { name: req.body.name, password: hashPassword(req.body.password), apiToken: newApiToken() };
22	  res.cookie("api_token", user.apiToken);
23	  res.status(201).json({ name: user.name });
24	});
25	
```

**Recommendation:** Set secure=True, httponly=True and samesite='Lax' (or stricter) on authentication cookies.

