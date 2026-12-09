"use strict";

const MODES = ["paste", "upload", "site", "path"];
const SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];
// Skipped at any depth, and build-output names that are skipped only directly under the picked/dropped folder
// (a nested src/build/ is real source). The picked folder's own name is never checked.
const SKIP_DIRS = new Set([".git", "node_modules", ".venv", "venv", "__pycache__", ".next", ".nuxt", ".tox",
  ".mypy_cache", ".pytest_cache", ".idea", ".vscode", "site-packages", "vendor", ".svelte-kit", ".turbo", ".cache"]);
const SKIP_ROOT_DIRS = new Set(["env", "dist", "build", "target", "coverage"]);
const skipDir = (name, directlyUnderRoot) => SKIP_DIRS.has(name) || (directlyUnderRoot && SKIP_ROOT_DIRS.has(name));
const SKIP_FILES = new Set(["package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "Pipfile.lock",
  "uv.lock", "bun.lockb", "composer.lock", "Cargo.lock", "go.sum"]);
const SKIP_EXT = /\.(png|jpe?g|gif|webp|ico|pdf|zip|gz|tar|woff2?|ttf|eot|mp[34]|mov|pyc|so|dylib|exe|db|sqlite3?|bin|parquet|pkl|map|svg)$|\.min\.(js|css)$/i;
const MAX_FILE_BYTES = 1000000, MAX_FILES = 3000, MAX_TOTAL_BYTES = 20 * 1024 * 1024;

const $ = (sel) => document.querySelector(sel);
const state = { mode: "paste", files: [], result: null, sev: new Set(), cat: "all", q: "", health: {} };

function h(tag, props = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (v === false || v == null) continue;
    if (k === "class") el.className = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const kid of kids.flat()) {
    if (kid == null || kid === false) continue;
    el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  return el;
}

const store = {
  get(k) { try { return sessionStorage.getItem(k) || ""; } catch { return ""; } },
  set(k, v) { try { sessionStorage.setItem(k, v); } catch { /* storage unavailable */ } },
};

// ---------- input handling ----------
function setMode(mode) {
  state.mode = mode;
  for (const m of MODES) {
    const on = m === mode;
    $(`#tab-${m}`).setAttribute("aria-selected", String(on));
    $(`#tab-${m}`).tabIndex = on ? 0 : -1;
    $(`#pane-${m}`).hidden = !on;
  }
}

function skippable(path) {
  const parts = path.split("/");
  const name = parts[parts.length - 1];
  // parts[0] is the folder the user picked (when there is a folder); only what is inside it is judged
  const inside = parts.length > 1 ? parts.slice(1, -1) : [];
  return inside.some((p, i) => skipDir(p, i === 0)) || SKIP_FILES.has(name) || SKIP_EXT.test(name);
}

const byteLength = (s) => new TextEncoder().encode(s).length; // the server limit is in bytes, not characters

// The server rejects duplicate paths. Same file added twice: keep one. Different files with the same name (e.g. two
// index.js picked from different folders): keep both under a numbered name.
function uniquePath(path, content) {
  const taken = new Map(state.files.map((f) => [f.path, f.content]));
  if (!taken.has(path)) return path;
  if (taken.get(path) === content) return null;
  const dot = path.lastIndexOf(".");
  const slash = path.lastIndexOf("/");
  const [stem, ext] = dot > slash + 1 ? [path.slice(0, dot), path.slice(dot)] : [path, ""];
  for (let i = 2; ; i++) {
    const candidate = `${stem} (${i})${ext}`;
    if (!taken.has(candidate)) return candidate;
    if (taken.get(candidate) === content) return null;
  }
}

async function addFile(file, path) {
  if (skippable(path) || file.size > MAX_FILE_BYTES) return;
  try {
    const content = await file.text();
    if (content.includes("\u0000")) return; // binary
    const unique = uniquePath(path, content);
    if (unique) state.files.push({ path: unique, content });
  } catch { /* unreadable file: skip */ }
}

function walkEntry(entry, prefix) {
  return new Promise((resolve) => {
    if (entry.isFile) {
      entry.file(async (f) => { await addFile(f, prefix + entry.name); resolve(); }, () => resolve());
    } else if (entry.isDirectory) {
      if (prefix !== "" && skipDir(entry.name, prefix.split("/").length === 2)) return resolve();
      const reader = entry.createReader();
      const all = [];
      const next = () => reader.readEntries(async (batch) => {
        if (!batch.length) {
          for (const e of all) await walkEntry(e, prefix + entry.name + "/");
          return resolve();
        }
        all.push(...batch);
        next();
      }, () => resolve());
      next();
    } else resolve();
  });
}

function updateUploadSummary() {
  const n = state.files.length;
  const bytes = state.files.reduce((s, f) => s + byteLength(f.content), 0);
  $("#upload-summary").textContent = n
    ? `${n} file${n === 1 ? "" : "s"} ready (${(bytes / 1024).toFixed(0)} KB)`
    : "";
  $("#clear-files").hidden = n === 0;
}

async function ingest(promise) {
  setStatus("Reading files…");
  await promise;
  if (state.files.length > MAX_FILES) state.files.length = MAX_FILES;
  updateUploadSummary();
  setStatus("");
}

// ---------- scanning ----------
function setStatus(msg) { $("#status").textContent = msg; }
function showError(msg) { const e = $("#error"); e.textContent = msg || ""; e.hidden = !msg; }

function buildRequest() {
  if (state.mode === "paste") {
    const content = $("#paste-code").value;
    if (!content.trim()) throw new Error("Paste some code first.");
    const name = $("#paste-name").value.trim() || "snippet.py";
    return { files: [{ path: name, content }] };
  }
  if (state.mode === "upload") {
    if (!state.files.length) throw new Error("Choose files or a folder first.");
    const total = state.files.reduce((s, f) => s + byteLength(f.content), 0);
    if (total > MAX_TOTAL_BYTES) throw new Error("That is too much code for one scan (20 MB limit). Pick a smaller folder.");
    return { files: state.files };
  }
  if (state.mode === "site") {
    const url = $("#site-url").value.trim();
    if (!url) throw new Error("Enter a website address.");
    const probe = $("#site-probe").checked;
    return probe ? { url, probe: true, authorized: true } : { url };
  }
  const path = $("#path-input").value.trim();
  if (!path) throw new Error("Enter a path to scan.");
  return { path };
}

async function runScan() {
  showError("");
  let body;
  try { body = buildRequest(); } catch (e) { return showError(e.message); }
  body.include_prompt = true; // the server also returns a self-contained fix brief for Claude
  const btn = $("#scan");
  btn.disabled = true;
  setStatus(state.mode === "site" ? "Loading and checking the site (can take up to a minute)…" : "Scanning…");
  try {
    const headers = { "Content-Type": "application/json" };
    const token = $("#token").value;
    if (token) { headers.Authorization = "Bearer " + token; store.set("cc-token", token); }
    const res = await fetch("/api/scan", { method: "POST", headers, body: JSON.stringify(body) });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `Request failed (${res.status})`);
    state.result = data;
    state.resultMode = state.mode;
    state.lastRequest = body;
    for (const id of ["#copy-brief", "#dl-brief"]) $(id).hidden = !data.findings.length;
    state.sev = new Set();
    renderResults();
    setStatus("");
    $("#results").scrollIntoView({ behavior: "smooth", block: "start" });
  } catch (e) {
    setStatus("");
    showError(e.message);
  } finally {
    btn.disabled = false;
  }
}

// ---------- results ----------
function visibleFindings() {
  const q = state.q.toLowerCase();
  return state.result.findings.filter((f) =>
    (!state.sev.size || state.sev.has(f.severity)) &&
    (state.cat === "all" || f.category === state.cat) &&
    (!q || `${f.path} ${f.rule_id} ${f.title} ${f.message} ${f.snippet}`.toLowerCase().includes(q)));
}

function renderTiles() {
  const box = $("#tiles");
  box.replaceChildren(...SEVERITIES.map((s) => {
    const n = state.result.summary[s] || 0;
    return h("button", {
      type: "button", class: "tile" + (n ? "" : " zero"), "aria-pressed": String(state.sev.has(s)),
      onclick: () => { state.sev.has(s) ? state.sev.delete(s) : state.sev.add(s); renderTiles(); renderList(); },
    }, h("span", { class: "n" }, n), h("span", { class: "l" }, s));
  }));
}

function copyText(btn, text) {
  navigator.clipboard.writeText(text).then(() => {
    btn.textContent = "Copied";
    setTimeout(() => { btn.textContent = "Copy"; }, 1200);
  }).catch(() => { btn.textContent = "Copy failed"; });
}

function guideEl(g) {
  if (!g) return null;
  const openFirst = g.examples.length <= 5; // long per-stack lists (headers) stay collapsed
  return h("div", { class: "guide" },
    h("h3", {}, "How to fix"),
    h("ol", {}, g.steps.map((step) => h("li", {}, step))),
    g.examples.map((e, i) => h("details", { class: "ex", open: openFirst && i === 0 },
      h("summary", {}, e.title, h("span", { class: "lang" }, e.lang)),
      h("div", { class: "codewrap" },
        h("pre", {}, e.code),
        h("button", { type: "button", class: "btn ghost copy", onclick: (ev) => copyText(ev.currentTarget, e.code) }, "Copy")))),
    g.learn_more && g.learn_more.startsWith("https://") &&
      h("p", { class: "learn" }, h("a", { href: g.learn_more, target: "_blank", rel: "noopener noreferrer" }, "Learn more")));
}

function card(f) {
  const sev = f.severity.toLowerCase();
  const loc = f.line ? `${f.path}:${f.line}` : f.path;
  return h("details", { class: `card sev-${sev}`, open: f.severity === "CRITICAL" || f.severity === "HIGH" },
    h("summary", {},
      h("span", { class: "badge" }, f.severity),
      h("span", { class: "title" }, f.title),
      h("span", { class: "loc" }, loc)),
    h("div", { class: "body" },
      f.snippet && h("pre", {}, f.snippet),
      h("p", {}, f.message),
      f.fix && h("p", { class: "fix" }, h("b", {}, "Fix: "), f.fix),
      guideEl(f.how_to_fix),
      h("span", { class: "rid" }, `${f.rule_id} · ${f.category}`)));
}

function renderList() {
  const items = visibleFindings();
  const list = $("#list");
  if (!state.result.findings.length) {
    list.replaceChildren(h("div", { class: "empty" }, h("strong", {}, "No findings"), h("br"),
      "Nothing matched these checks. That is not proof the code is secure."));
  } else if (!items.length) {
    list.replaceChildren(h("div", { class: "empty" }, "No findings match the current filters."));
  } else {
    list.replaceChildren(...items.map(card));
  }
}

function renderResults() {
  const r = state.result;
  $("#results").hidden = false;
  const total = r.findings.length;
  const unit = state.resultMode === "site" ? "request" : "file";
  $("#meta").textContent = `${total} finding${total === 1 ? "" : "s"} in ${r.files_scanned} ${unit}${r.files_scanned === 1 ? "" : "s"}`;
  renderTiles();
  renderTools();
  renderList();
}

// ---------- red / blue team tools ----------
function renderTools() {
  const r = state.result, box = $("#tools");
  const tools = r.suggested_tools || [];
  box.hidden = !tools.length;
  $("#tool-results").replaceChildren();
  $("#tool-status").textContent = "";
  const req = state.lastRequest || {};
  const canRun = Boolean(req.url || req.files); // server-side path scans have nothing to hand to a tool
  $("#tool-list").replaceChildren(...tools.map((t) => {
    const runnable = t.runnable && canRun;
    return h("div", { class: "tool" },
      h("label", { class: "tool-head" },
        runnable ? h("input", { type: "checkbox", value: t.id, class: "tool-pick", checked: true }) : null,
        h("a", { href: t.url, target: "_blank", rel: "noopener noreferrer" }, t.name),
        h("span", { class: "chip " + t.list }, t.list === "red" ? "Red team" : "Blue team"),
        h("span", { class: "chip " + (runnable ? "run" : "") }, runnable ? "Run here" : "Run yourself")),
      h("p", {}, t.summary),
      t.why && t.why.length ? h("p", { class: "muted" }, "Why: " + t.why.join("; ")) : null,
      t.run ? h("div", { class: "codewrap" }, h("pre", {}, t.run),
        h("button", { type: "button", class: "btn ghost copy", onclick: (ev) => copyText(ev.currentTarget, t.run) }, "Copy")) : null);
  }));
  $("#run-tools").hidden = !document.querySelector(".tool-pick");
}

async function runSelectedTools() {
  const ids = [...document.querySelectorAll(".tool-pick:checked")].map((i) => i.value);
  const st = $("#tool-status");
  if (!ids.length) { st.textContent = "Select at least one tool."; return; }
  if (!$("#tool-auth").checked) { st.textContent = "Confirm you are allowed to test this target first."; return; }
  const req = state.lastRequest || {};
  const body = { tools: ids, authorized: true };
  if (req.url) body.url = req.url; else body.files = req.files;
  const btn = $("#run-tools");
  btn.disabled = true;
  st.textContent = "Running tools (nmap can take a minute)…";
  try {
    const headers = { "Content-Type": "application/json" };
    const token = $("#token").value;
    if (token) headers.Authorization = "Bearer " + token;
    const res = await fetch("/api/rescan", { method: "POST", headers, body: JSON.stringify(body) });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `Request failed (${res.status})`);
    state.result.tool_results = data.results; // included in the JSON download
    state.result.tool_findings = data.findings;
    st.textContent = "";
    $("#tool-results").replaceChildren(...data.results.map((r) => h("div", { class: "tool-run" },
      h("h4", {}, r.tool + (r.ran ? "" : " (not run)")),
      r.ran ? null : h("p", { class: "muted" }, r.reason),
      r.ran && !r.findings.length ? h("p", { class: "muted" }, "Nothing risky found by this tool.") : null,
      r.findings.map(card),
      r.ran && r.output ? h("details", { class: "ex" }, h("summary", {}, "Raw output"), h("pre", {}, r.output)) : null)));
  } catch (e) {
    st.textContent = e.message;
  } finally {
    btn.disabled = false;
  }
}

function toMarkdown() {
  const r = state.result;
  const lines = [`# codecheck report`, "", `${r.findings.length} findings in ${r.files_scanned} files`, ""];
  for (const f of r.findings) {
    lines.push(`- **${f.severity}** ${f.title} (\`${f.rule_id}\`) — \`${f.path}${f.line ? ":" + f.line : ""}\``);
    lines.push(`  - ${f.message}`);
    if (f.fix) lines.push(`  - Fix: ${f.fix}`);
    if (f.how_to_fix) f.how_to_fix.steps.forEach((step, i) => lines.push(`    ${i + 1}. ${step}`));
  }
  return lines.join("\n");
}

function download(name, text, type) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = h("a", { href: url, download: name });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

// ---------- wiring ----------
function init() {
  for (const m of MODES) $(`#tab-${m}`).addEventListener("click", () => setMode(m));
  $(".tabs").addEventListener("keydown", (e) => {
    if (e.key !== "ArrowRight" && e.key !== "ArrowLeft") return;
    const tabs = [...document.querySelectorAll('[role="tab"]:not([hidden])')];
    const i = tabs.indexOf(document.activeElement);
    if (i < 0) return;
    const next = tabs[(i + (e.key === "ArrowRight" ? 1 : tabs.length - 1)) % tabs.length];
    next.focus();
    next.click();
  });

  $("#scan").addEventListener("click", runScan);
  $("#site-url").addEventListener("keydown", (e) => { if (e.key === "Enter") runScan(); });
  $("#paste-code").addEventListener("keydown", (e) => { if ((e.ctrlKey || e.metaKey) && e.key === "Enter") runScan(); });

  const drop = $("#drop");
  $("#pick-files").addEventListener("click", () => $("#file-input").click());
  $("#pick-folder").addEventListener("click", () => $("#folder-input").click());
  $("#clear-files").addEventListener("click", () => { state.files = []; updateUploadSummary(); });
  drop.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); $("#file-input").click(); } });
  $("#file-input").addEventListener("change", (e) => {
    const picked = [...e.target.files];
    e.target.value = "";
    ingest(Promise.all(picked.map((f) => addFile(f, f.name))));
  });
  $("#folder-input").addEventListener("change", (e) => {
    const picked = [...e.target.files];
    e.target.value = "";
    ingest(Promise.all(picked.map((f) => addFile(f, f.webkitRelativePath || f.name))));
  });
  for (const ev of ["dragenter", "dragover"]) drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.add("over"); });
  for (const ev of ["dragleave", "drop"]) drop.addEventListener(ev, () => drop.classList.remove("over"));
  drop.addEventListener("drop", (e) => {
    e.preventDefault();
    const items = [...(e.dataTransfer.items || [])];
    const entries = items.map((i) => i.webkitGetAsEntry && i.webkitGetAsEntry()).filter(Boolean);
    if (entries.length) {
      setMode("upload");
      ingest((async () => { for (const en of entries) await walkEntry(en, ""); })());
    } else {
      ingest(Promise.all([...e.dataTransfer.files].map((f) => addFile(f, f.name))));
    }
  });

  $("#f-cat").addEventListener("change", (e) => { state.cat = e.target.value; renderList(); });
  $("#f-q").addEventListener("input", (e) => { state.q = e.target.value; renderList(); });
  $("#run-tools").addEventListener("click", runSelectedTools);
  $("#copy-brief").addEventListener("click", async () => {
    try { await navigator.clipboard.writeText(state.result.prompt || ""); setStatus("Fix brief copied. Paste it into Claude Code in your project folder."); }
    catch { showError("Could not access the clipboard. Use Download instead."); }
    setTimeout(() => setStatus(""), 2500);
  });
  $("#dl-brief").addEventListener("click", () => download("codecheck-fix-brief.md", state.result.prompt || "", "text/markdown"));
  $("#copy-md").addEventListener("click", async () => {
    try { await navigator.clipboard.writeText(toMarkdown()); setStatus("Copied."); } catch { showError("Could not access the clipboard."); }
    setTimeout(() => setStatus(""), 1500);
  });
  $("#dl-json").addEventListener("click", () => download("codecheck-report.json", JSON.stringify(state.result, null, 2), "application/json"));

  fetch("/api/health").then((r) => r.json()).then((hl) => {
    state.health = hl;
    if (hl.allow_path) $("#tab-path").hidden = false;
    if (!hl.allow_private) $("#private-note").hidden = false;
    if (hl.auth_required) {
      $("#token").value = hl.token || store.get("cc-token");
      $("#token-row").hidden = Boolean(hl.token); // filled in automatically: nothing for the user to do
    }
  }).catch(() => showError("Cannot reach the codecheck server."));
}

init();
