/* SecureReview single-page web interface (no framework, no build step, CSP-safe: no inline code). */
"use strict";

const view = document.getElementById("view");
const SEVERITIES = ["critical", "high", "medium", "low"];
const STATUS_LABEL = { open: "Open", true_positive: "Confirmed", false_positive: "False positive", accepted_risk: "Accepted risk" };
let CONFIG = null;

/* ---------- helpers ---------- */
function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") el.className = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const c of children.flat()) {
    if (c === null || c === undefined || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}
function setWidth(el, pct) { el.style.width = Math.max(0, Math.min(100, pct)) + "%"; return el; } // CSSOM is allowed by CSP

async function api(path, options = {}) {
  const res = await fetch(path, options);
  const type = res.headers.get("content-type") || "";
  const body = type.includes("application/json") ? await res.json() : await res.text();
  if (!res.ok) {
    let msg = typeof body === "string" ? body : body.detail;
    if (Array.isArray(msg)) msg = msg.map(d => d.msg).join("; ");
    throw new Error(msg || `Request failed (${res.status})`);
  }
  return body;
}
function toast(message, isError = false) {
  const t = document.getElementById("toast");
  t.textContent = message;
  t.className = "toast show" + (isError ? " error" : "");
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => { t.className = "toast"; }, 3500);
}
function fmtDate(iso) { return new Date(iso).toLocaleString(); }
function sevBadge(sev) { return h("span", { class: `badge sev-${sev}` }, sev); }
function engineChip(e) { return h("span", { class: `chip ${e}` }, e); }
function setNav(name) {
  document.querySelectorAll("[data-nav]").forEach(a => a.classList.toggle("active", a.dataset.nav === name));
}
function busy(button, label) {
  button.disabled = true;
  button.replaceChildren(h("span", { class: "spinner" }), label);
}

/* ---------- router ---------- */
const routes = [
  [/^#?\/?$/, renderNewScan, "new"],
  [/^#\/scans$/, renderHistory, "scans"],
  [/^#\/scans\/([\w-]+)$/, renderScan, "scans"],
  [/^#\/rules$/, renderRules, "rules"],
  [/^#\/about$/, renderAbout, "about"],
];
async function route() {
  const hash = location.hash || "#/";
  for (const [re, fn, nav] of routes) {
    const m = hash.match(re);
    if (m) {
      setNav(nav);
      view.replaceChildren(h("div", { class: "empty" }, "Loading…"));
      try { await fn(...m.slice(1)); } catch (err) {
        view.replaceChildren(h("div", { class: "panel empty" }, h("h3", {}, "Something went wrong"), err.message));
      }
      window.scrollTo(0, 0);
      return;
    }
  }
  location.hash = "#/";
}
window.addEventListener("hashchange", route);

/* ---------- new scan ---------- */
const EXAMPLE = `from flask import Flask, request
import sqlite3

app = Flask(__name__)

@app.route("/orders")
def orders():
    customer = request.args.get("customer")
    db = sqlite3.connect("shop.db")
    query = "SELECT id, total FROM orders WHERE customer = '" + customer + "'"
    return {"orders": db.execute(query).fetchall()}
`;

async function renderNewScan() {
  const samples = await api("/api/samples").catch(() => []);
  const llmOn = CONFIG && CONFIG.llm_enabled;
  const useLlm = h("input", { type: "checkbox", id: "use-llm", checked: llmOn, disabled: !llmOn });
  const llmToggle = h("label", { class: "check", title: llmOn ? "" : "Set LLM_PROVIDER to enable the AI review stage" },
    useLlm, llmOn ? `AI review with ${CONFIG.llm_model}` : "AI review (not configured on this server)");

  const tabs = ["Paste code", "Upload files", "GitHub", "Demo projects"];
  const panes = [pastePane(useLlm), uploadPane(useLlm), githubPane(useLlm), samplesPane(samples, useLlm)];
  const tabBar = h("div", { class: "tabs", role: "tablist" });
  const holder = h("div");
  tabs.forEach((name, i) => {
    const b = h("button", { role: "tab", onclick: () => select(i) }, name);
    tabBar.append(b);
  });
  function select(i) {
    [...tabBar.children].forEach((b, j) => b.classList.toggle("active", i === j));
    holder.replaceChildren(panes[i]);
  }
  view.replaceChildren(
    h("div", { class: "hero" },
      h("div", {}, h("h1", {}, "Scan code for security vulnerabilities"),
        h("p", { class: "muted" }, "Paste a snippet, upload files or a ZIP, or point to a GitHub pull request. Python and JavaScript/TypeScript are analysed in depth; secrets are detected in every text file.")),
      llmToggle),
    h("div", { class: "panel" }, tabBar, holder));
  select(samples.length && !sessionStorage.getItem("visited") ? 3 : 0);
  sessionStorage.setItem("visited", "1");
}

function openResult(scan) {
  toast(`Scan finished: ${scan.stats.findings} finding(s)`);
  location.hash = `#/scans/${scan.id}`;
}

function pastePane(useLlm) {
  const filename = h("input", { type: "text", value: "app.py", "aria-label": "File name" });
  const code = h("textarea", { class: "code", spellcheck: "false", "aria-label": "Source code" });
  code.value = EXAMPLE;
  code.addEventListener("keydown", e => {
    if (e.key === "Tab") { e.preventDefault(); code.setRangeText("    ", code.selectionStart, code.selectionEnd, "end"); }
  });
  const btn = h("button", { class: "primary", onclick: run }, "Scan code");
  async function run() {
    if (!code.value.trim()) return toast("Paste some code first", true);
    busy(btn, "Scanning…");
    try {
      openResult(await api("/api/scans", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ files: [{ path: filename.value || "snippet.py", content: code.value }],
          label: `Pasted: ${filename.value}`, use_llm: useLlm.checked }),
      }));
    } catch (err) { toast(err.message, true); btn.disabled = false; btn.replaceChildren("Scan code"); }
  }
  return h("div", { class: "grid" },
    h("div", { class: "row" },
      h("div", { class: "spacer" }, h("label", { class: "field" }, "File name (the extension selects the language)"), filename)),
    code,
    h("div", { class: "row" }, btn, h("span", { class: "muted small" }, "Secrets are redacted before any code is sent to an AI model.")));
}

function uploadPane(useLlm) {
  const input = h("input", { type: "file", multiple: true, hidden: true });
  const list = h("p", { class: "muted small" }, "No files selected.");
  const zone = h("div", { class: "dropzone", tabindex: "0", role: "button", onclick: () => input.click() },
    h("p", {}, h("strong", {}, "Drop files or a ZIP archive here"), " or click to browse"),
    h("p", { class: "small" }, `.py, .js, .ts, config and .env files · up to ${Math.round((CONFIG?.max_upload_bytes || 2e6) / 1e6)} MB`));
  let files = [];
  const show = () => list.replaceChildren(files.length ? files.map(f => f.name).join(", ") : "No files selected.");
  input.addEventListener("change", () => { files = [...input.files]; show(); });
  zone.addEventListener("dragover", e => { e.preventDefault(); zone.classList.add("drag"); });
  zone.addEventListener("dragleave", () => zone.classList.remove("drag"));
  zone.addEventListener("drop", e => { e.preventDefault(); zone.classList.remove("drag"); files = [...e.dataTransfer.files]; show(); });
  const btn = h("button", { class: "primary", onclick: run }, "Upload and scan");
  async function run() {
    if (!files.length) return toast("Choose at least one file", true);
    const form = new FormData();
    files.forEach(f => form.append("files", f));
    form.append("use_llm", useLlm.checked ? "true" : "false");
    busy(btn, "Scanning…");
    try { openResult(await api("/api/scans/upload", { method: "POST", body: form })); }
    catch (err) { toast(err.message, true); btn.disabled = false; btn.replaceChildren("Upload and scan"); }
  }
  return h("div", { class: "grid" }, zone, input, list, h("div", {}, btn));
}

function githubPane(useLlm) {
  const url = h("input", { type: "url", placeholder: "https://github.com/owner/repo/pull/42", "aria-label": "GitHub URL" });
  const only = h("input", { type: "checkbox", checked: true });
  const btn = h("button", { class: "primary", onclick: run }, "Fetch and scan");
  async function run() {
    if (!/^https:\/\/github\.com\//.test(url.value.trim())) return toast("Enter a https://github.com/ URL", true);
    busy(btn, "Fetching from GitHub…");
    try {
      openResult(await api("/api/scans/github", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: url.value.trim(), only_changed: only.checked, use_llm: useLlm.checked }),
      }));
    } catch (err) { toast(err.message, true); btn.disabled = false; btn.replaceChildren("Fetch and scan"); }
  }
  return h("div", { class: "grid" },
    h("div", {}, h("label", { class: "field" }, "Public repository or pull request URL"), url),
    h("label", { class: "check" }, only, "For pull requests, report only findings that touch changed lines (whole files are still analysed so cross-file flows are found)"),
    h("div", {}, btn),
    h("p", { class: "muted small" }, "Repository URLs scan the default branch (or /tree/<branch>). Private repositories need GITHUB_TOKEN on the server."));
}

function samplesPane(samples, useLlm) {
  if (!samples.length) return h("p", { class: "muted" }, "No demo projects installed.");
  return h("div", { class: "grid cols-2" }, samples.map(s => {
    const btn = h("button", { class: "primary", onclick: async () => {
      busy(btn, "Scanning…");
      try { openResult(await api(`/api/samples/${encodeURIComponent(s.name)}/scan?use_llm=${useLlm.checked}`, { method: "POST" })); }
      catch (err) { toast(err.message, true); btn.disabled = false; btn.replaceChildren("Scan this project"); }
    } }, "Scan this project");
    return h("div", { class: "panel sample" }, h("h3", {}, s.name), h("p", {}, s.description),
      h("div", { class: "row" }, btn, h("span", { class: "muted small" }, `${s.files} files`)));
  }));
}

/* ---------- history ---------- */
async function renderHistory() {
  const scans = await api("/api/scans");
  const head = h("div", { class: "hero" }, h("div", {}, h("h1", {}, "Scan history"),
    h("p", { class: "muted" }, "Previous scans with their findings and triage state. Source code itself is never stored.")));
  if (!scans.length) {
    view.replaceChildren(head, h("div", { class: "panel empty" }, "No scans yet. ", h("a", { href: "#/" }, "Run your first scan.")));
    return;
  }
  const rows = scans.map(s => {
    const by = s.stats.by_severity || {};
    return h("tr", { class: "click", onclick: () => { location.hash = `#/scans/${s.id}`; } },
      h("td", {}, h("strong", {}, s.label), h("div", { class: "muted small" }, `${s.source} · ${s.llm_provider === "none" ? "static only" : s.llm_provider}`)),
      h("td", { class: "small" }, fmtDate(s.created_at)),
      h("td", {}, `${s.stats.files} / ${s.stats.lines_of_code}`),
      h("td", {}, SEVERITIES.filter(x => by[x]).map(x => h("span", { class: `badge sev-${x}` }, `${by[x]} ${x}`)), s.stats.findings ? "" : h("span", { class: "muted" }, "clean")),
      h("td", { class: "small" }, `${Math.round(s.timings_ms.total)} ms`));
  });
  view.replaceChildren(head, h("table", {},
    h("thead", {}, h("tr", {}, ["Scan", "When", "Files / LOC", "Findings", "Duration"].map(t => h("th", {}, t)))),
    h("tbody", {}, rows)));
}

/* ---------- scan detail ---------- */
async function renderScan(id) {
  const scan = await api(`/api/scans/${id}`);
  const by = scan.stats.by_severity || {};
  const visible = scan.findings.filter(f => !f.suppressed);
  const open = visible.filter(f => f.status === "open" || f.status === "true_positive").length;

  const stat = (n, l, cls = "") => h("div", { class: `stat ${cls}` }, h("div", { class: "n" }, n), h("div", { class: "l" }, l));
  const owasp = {};
  visible.forEach(f => { owasp[f.owasp] = (owasp[f.owasp] || 0) + 1; });
  const max = Math.max(1, ...Object.values(owasp));
  const bars = h("div", { class: "bars" }, Object.entries(owasp).sort((a, b) => b[1] - a[1]).map(([k, v]) =>
    h("div", { class: "bar" }, h("span", {}, k), h("div", { class: "track" }, setWidth(h("div", { class: "fill" }), v / max * 100)), h("strong", {}, v))));

  const t = scan.timings_ms;
  const timings = h("div", { class: "timings" },
    ["sanitize", "guard", "analysis", "fusion", "llm", "total"].filter(k => k in t).map(k => h("span", {}, `${k}: `, h("strong", {}, `${Math.round(t[k])} ms`))));

  const del = h("button", { class: "small", onclick: async () => {
    if (!confirm("Delete this scan and its findings? This cannot be undone.")) return;
    await api(`/api/scans/${id}`, { method: "DELETE" });
    toast("Scan deleted"); location.hash = "#/scans";
  } }, "Delete");

  // filters
  const fSev = h("select", { "aria-label": "Severity" }, h("option", { value: "" }, "All severities"), SEVERITIES.map(s => h("option", { value: s }, s)));
  const fStatus = h("select", { "aria-label": "Status" }, h("option", { value: "" }, "Any status"), Object.entries(STATUS_LABEL).map(([k, v]) => h("option", { value: k }, v)));
  const fText = h("input", { type: "text", placeholder: "Filter by file, CWE or text", "aria-label": "Text filter" });
  const fSupp = h("input", { type: "checkbox" });
  const fDiff = h("input", { type: "checkbox" });
  const hasDiff = scan.findings.some(f => !f.in_diff);
  const list = h("div");
  function draw() {
    const q = fText.value.toLowerCase();
    const items = scan.findings.filter(f =>
      (fSupp.checked || !f.suppressed) && (!fSev.value || f.severity === fSev.value) &&
      (!fStatus.value || f.status === fStatus.value) && (!fDiff.checked || f.in_diff) &&
      (!q || `${f.file} ${f.cwe} ${f.title} ${f.message} ${f.owasp}`.toLowerCase().includes(q)));
    list.replaceChildren(...(items.length ? items.map(f => findingCard(scan, f)) :
      [h("div", { class: "panel empty" }, scan.findings.length ? "No findings match the filters." : "No vulnerabilities found. ✔")]));
  }
  [fSev, fStatus, fSupp, fDiff].forEach(el => el.addEventListener("change", draw));
  fText.addEventListener("input", draw);

  const parseErrors = scan.parse_errors || [];
  view.replaceChildren(
    h("div", { class: "hero" },
      h("div", {}, h("p", { class: "small" }, h("a", { href: "#/scans" }, "← History")), h("h1", {}, scan.label),
        h("p", { class: "muted small" }, `${fmtDate(scan.created_at)} · ${scan.stats.files} files · ${scan.stats.lines_of_code} lines · ${Object.keys(scan.stats.languages || {}).join(", ")} · AI review: ${scan.llm_provider}`)),
      h("div", { class: "row" },
        h("a", { class: "btn", href: `/api/scans/${id}/sarif`, download: "" }, "SARIF"),
        h("a", { class: "btn", href: `/api/scans/${id}/report.md`, download: "" }, "Markdown report"),
        del)),
    h("div", { class: "stats" },
      stat(visible.length, "Findings"), stat(by.critical || 0, "Critical", "critical"), stat(by.high || 0, "High", "high"),
      stat(by.medium || 0, "Medium", "medium"), stat(by.low || 0, "Low", "low"), stat(open, "Open / confirmed")),
    h("div", { class: "grid cols-2" },
      h("div", { class: "panel" }, h("h3", {}, "OWASP Top 10 categories"), Object.keys(owasp).length ? bars : h("p", { class: "muted" }, "None")),
      h("div", { class: "panel" }, h("h3", {}, "Pipeline"), timings,
        h("p", { class: "muted small" }, `Report threshold ${scan.threshold}: ${scan.stats.suppressed || 0} low-confidence candidate(s) suppressed.`,
          scan.stats.llm_reviewed ? ` ${scan.stats.llm_reviewed} finding(s) reviewed by the AI model${scan.stats.llm_errors ? `, ${scan.stats.llm_errors} error(s)` : ""}.` : ""),
        parseErrors.length ? h("p", { class: "small" }, h("strong", {}, "Could not parse: "), parseErrors.map(([f, e]) => `${f} (${e})`).join("; ")) : "",
        scan.stats.llm_reviewed ? h("a", { class: "small", href: "#", onclick: e => { e.preventDefault(); showAudit(id); } }, "View AI audit log") : "")),
    h("h2", {}, "Findings"),
    h("div", { class: "filters" }, fSev, fStatus, fText,
      h("label", { class: "check" }, fSupp, "Show suppressed"),
      hasDiff ? h("label", { class: "check" }, fDiff, "Only changed lines") : ""),
    list,
    h("div", { id: "audit" }));
  draw();
}

function codeBlock(snippet, start, end, cls = "") {
  return h("div", { class: `code ${cls}` }, snippet.split("\n").map(line => {
    const tab = line.indexOf("\t");
    const no = tab > 0 ? Number(line.slice(0, tab)) : null;
    const text = tab > 0 ? line.slice(tab + 1) : line;
    return h("div", { class: "ln" + (no && no >= start && no <= end ? " hit" : "") }, h("span", { class: "no" }, no ?? ""), text || " ");
  }));
}

function findingCard(scan, f) {
  const meter = h("span", { class: "meter" }, setWidth(h("span"), f.confidence * 100));
  const statusEl = h("span", { class: `status ${f.status}` }, f.status !== "open" ? STATUS_LABEL[f.status] : "");
  const card = h("div", { class: `finding ${f.severity}${f.suppressed ? " suppressed" : ""}` });
  const head = h("div", { class: "head", onclick: () => card.classList.toggle("open") },
    sevBadge(f.severity),
    h("div", {}, h("div", { class: "title" }, f.title, " ", h("span", { class: "muted small" }, `${f.cwe} · ${f.owasp}`)),
      h("div", { class: "loc" }, `${f.file}:${f.line}`)),
    h("div", { class: "row" }, statusEl, f.engines.map(engineChip),
      h("span", { class: "conf", title: "Fused confidence" }, meter, `${Math.round(f.confidence * 100)}%`)));

  const note = h("input", { type: "text", placeholder: "Optional note for the team" });
  const triage = verdict => async () => {
    try {
      await api(`/api/scans/${scan.id}/findings/${f.id}/triage`, {
        method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ verdict, note: note.value }) });
      f.status = verdict;
      statusEl.className = `status ${verdict}`;
      statusEl.textContent = verdict !== "open" ? STATUS_LABEL[verdict] : "";
      toast(`Marked as ${STATUS_LABEL[verdict].toLowerCase()} - future scans use this feedback`);
    } catch (err) { toast(err.message, true); }
  };

  const body = h("div", { class: "body" },
    h("p", {}, f.message),
    f.snippet ? codeBlock(f.snippet, f.line, f.end_line || f.line) : "",
    f.trace && f.trace.length ? [h("h3", {}, "Data flow"),
      h("ol", { class: "trace" }, f.trace.map(s => h("li", {}, s.description, " ", h("code", {}, `${s.file}:${s.line}`))))] : "",
    f.llm_verdict ? h("div", { class: `ai ${f.llm_verdict}` }, h("strong", {}, `AI review: ${f.llm_verdict.replace("_", " ")}. `), f.llm_explanation || "") : "",
    f.fix ? [h("h3", {}, "Suggested fix (syntax-checked)"), codeBlock(f.fix.split("\n").map((l, i) => `${f.line + i}\t${l}`).join("\n"), 0, 0, "fix")] : "",
    h("div", { class: "reco" }, h("strong", {}, "How to fix: "), f.recommendation),
    h("p", { class: "muted small" }, `Severity ${f.severity} (CVSS base ${f.cvss}) · detected by ${f.engines.join(" + ")} · fingerprint ${f.id}${f.suppressed ? " · below report threshold" : ""}`),
    h("div", { class: "triage" }, h("strong", { class: "small" }, "Triage:"),
      h("button", { class: "small", onclick: triage("true_positive") }, "Confirm"),
      h("button", { class: "small", onclick: triage("false_positive") }, "False positive"),
      h("button", { class: "small", onclick: triage("accepted_risk") }, "Accept risk"),
      h("button", { class: "small", onclick: triage("open") }, "Reopen"), note));
  card.append(head, body);
  return card;
}

async function showAudit(id) {
  const entries = await api(`/api/scans/${id}/audit`);
  const box = document.getElementById("audit");
  box.replaceChildren(h("h2", {}, "AI audit log"),
    h("p", { class: "muted small" }, "Every prompt sent to the model (already redacted) and its raw response, kept for the configured retention period."),
    entries.map(e => h("details", { class: "panel" },
      h("summary", {}, `${e.finding_id} · ${e.provider}:${e.model} · ${e.latency_ms} ms${e.error ? " · error: " + e.error : ""}`),
      h("p", { class: "small muted" }, `sha256 ${e.prompt_sha256}`),
      h("h3", {}, "Prompt"), h("pre", { class: "code" }, e.prompt),
      h("h3", {}, "Response"), h("pre", { class: "code" }, e.response))));
  box.scrollIntoView({ behavior: "smooth" });
}

/* ---------- rules ---------- */
async function renderRules() {
  const rules = await api("/api/rules");
  view.replaceChildren(
    h("div", { class: "hero" }, h("div", {}, h("h1", {}, "Detection rules"),
      h("p", { class: "muted" }, "Each rule maps to a CWE weakness and an OWASP Top 10 category. Severity comes from the CVSS v3.1 base score. Precision is learned from reviewer triage."))),
    h("table", {},
      h("thead", {}, h("tr", {}, ["Rule", "Weakness", "Severity", "Languages", "Reviewer precision"].map(t => h("th", {}, t)))),
      h("tbody", {}, rules.map(r => h("tr", {},
        h("td", {}, h("strong", {}, r.title), h("div", { class: "muted small" }, r.description)),
        h("td", { class: "small" }, r.cwe, h("br"), r.owasp),
        h("td", {}, sevBadge(r.severity), h("div", { class: "muted small" }, `CVSS ${r.cvss}`)),
        h("td", { class: "small" }, r.languages.join(", ")),
        h("td", { class: "small" }, r.feedback.precision === null ? h("span", { class: "muted" }, "no feedback yet") :
          `${Math.round(r.feedback.precision * 100)}% (${r.feedback.true_positive} TP / ${r.feedback.false_positive} FP)`))))));
}

/* ---------- about ---------- */
function renderAbout() {
  const stage = (title, text) => h("div", { class: "stage" }, h("b", {}, title), text);
  const arrow = () => h("span", { class: "arrow" }, "→");
  view.replaceChildren(
    h("h1", {}, "How SecureReview works"),
    h("p", { class: "muted" }, "A hybrid pipeline: deterministic analysis finds candidates with evidence, an optional language model reviews them, and reviewer feedback calibrates future scans."),
    h("div", { class: "pipeline" },
      stage("1 · Sanitise", "Secrets and e-mail addresses are detected and redacted (DLP)."), arrow(),
      stage("2 · Guard", "Prompt-injection text in comments is flagged and neutralised."), arrow(),
      stage("3 · Analyse", "AST rules + inter-procedural, cross-file taint tracking."), arrow(),
      stage("4 · Fuse", "Engine evidence and reviewer feedback combined in log-odds."), arrow(),
      stage("5 · AI review", "LLM confirms or rejects, explains and proposes a syntax-checked fix.")),
    h("div", { class: "grid cols-3" },
      h("div", { class: "panel" }, h("h3", {}, "Privacy"),
        h("p", { class: "small" }, "Source code is analysed in memory and never stored; only short redacted snippets are kept with findings. Code sent to an AI model is redacted first, and every prompt is written to an audit log that is purged after ",
          String(CONFIG?.audit_retention_days ?? 90), " days. A local model (Ollama) can be used so no code leaves your network.")),
      h("div", { class: "panel" }, h("h3", {}, "Reading a finding"),
        h("p", { class: "small" }, "Engines: ", engineChip("taint"), "data-flow proven, ", engineChip("symbolic"), "pattern on the syntax tree, ",
          engineChip("secrets"), "credential, ", engineChip("guard"), "prompt injection, ", engineChip("llm"), "confirmed by AI. ",
          "Confidence is the fused probability that the finding is real; findings under the threshold are hidden by default.")),
      h("div", { class: "panel" }, h("h3", {}, "In CI"),
        h("p", { class: "small" }, "The same engine runs as a command-line tool: ", h("code", {}, "python -m app.cli scan . --diff-base origin/main --sarif out.sarif --fail-on high"),
          ". Upload the SARIF file to GitHub code scanning to see findings inline on pull requests."))),
    h("h2", {}, "Limitations"),
    h("ul", { class: "small" },
      h("li", {}, "Taint analysis is flow-insensitive within a function and does not model containers or object fields precisely."),
      h("li", {}, "JavaScript/TypeScript analysis is lexical (no full parser); dynamic dispatch and framework magic can be missed."),
      h("li", {}, "Findings are advisory. A human decides; the AI review can be wrong in either direction.")));
}

/* ---------- boot ---------- */
(async function boot() {
  try {
    CONFIG = await api("/api/config");
    const pill = document.getElementById("llm-status");
    pill.className = "pill " + (CONFIG.llm_enabled ? "on" : "off");
    pill.textContent = CONFIG.llm_enabled ? `AI: ${CONFIG.llm_model}` : "AI review off · static analysis";
  } catch (err) { toast("Cannot reach the server: " + err.message, true); }
  route();
})();
