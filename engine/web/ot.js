"use strict";
/* net-inspector: OT asset discovery page. All rendering uses DOM nodes and textContent; no HTML from data. */

const API = "/api/ot";
const SEVS = ["critical", "high", "medium", "low", "info"];
const SEV_COLOR = { critical: "#bd271e", high: "#e7664c", medium: "#c9a227", low: "#6092c0", info: "#98a2b3", none: "#c5ccd6" };
const LEVELS = ["5", "4", "3.5", "3", "2", "1", "0"];
const LEVEL_NAME = { "5": "Level 5 - enterprise / internet", "4": "Level 4 - business network", "3.5": "Level 3.5 - industrial DMZ",
  "3": "Level 3 - site operations", "2": "Level 2 - supervisory control", "1": "Level 1 - basic control",
  "0": "Level 0 - field devices", "": "Not placed" };
const ACTIONS = { write: "Write values / commands", program: "Program download/upload", mode: "Change operating mode",
  firmware: "Update firmware", restart: "Restart / reset", config: "Change configuration", discovery: "Discovery / scanning",
  all: "Everything" };
const PORT_PROTOS = { modbus: "Modbus/TCP", s7: "S7comm / ISO-TSAP", enip: "EtherNet/IP", dnp3: "DNP3", iec104: "IEC 60870-5-104",
  opcua: "OPC UA", bacnet: "BACnet/IP (UDP)", fins: "Omron FINS", mqtt: "MQTT", http: "HTTP", melsec: "MELSEC MC protocol",
  ads: "Beckhoff ADS" };
const ROLES = ["PLC / controller", "RTU / outstation", "IED / protection relay", "I/O module / field device", "Drive", "HMI / SCADA",
  "Engineering workstation", "Historian / data server", "Building automation controller", "PMU", "Phasor data concentrator",
  "Protocol gateway", "Network switch", "Router / gateway", "Windows host", "Domain controller", "IT server", "Printer",
  "Camera", "Linux/Unix host"];
const CHANGE_KINDS = ["program_download", "program_upload", "program_modify", "mode_change", "firmware", "restart", "config",
  "time", "security", "force_io", "dos", "file_write", "file_delete", "block_reporting", "write", "command"];

const S = { me: null, status: null, jobs: [], files: [], job: null, result: null, sub: "findings", admin: null, timer: null };

/* ---------------- helpers ---------------- */
function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") el.className = v;
    else if (k === "text") el.textContent = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const kid of kids.flat(Infinity)) {
    if (kid === null || kid === undefined || kid === false) continue;
    el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  return el;
}
const $ = (id) => document.getElementById(id);
const svgEl = (tag, attrs) => {
  const el = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(attrs || {})) el.setAttribute(k, v);
  return el;
};
const t = (ts) => (ts ? new Date(ts * 1000).toISOString().replace("T", " ").slice(0, 19) : "-");
const dur = (s) => (s < 120 ? `${Math.round(s)} s` : s < 7200 ? `${Math.round(s / 60)} min` : s < 172800 ? `${(s / 3600).toFixed(1)} h`
  : `${(s / 86400).toFixed(1)} days`);
const mb = (b) => (b > 1048576 ? `${(b / 1048576).toFixed(1)} MB` : `${Math.max(1, Math.round(b / 1024))} KB`);
const name = (a) => (a && (a.name || a.hostname)) || "";
const addr = (a) => (a && (a.ip || a.mac || a.key)) || "";
const sev = (s) => h("span", { class: `sev ${s}`, text: s });
const lines = (v) => String(v || "").split(/[\s,;]+/).map((x) => x.trim()).filter(Boolean);

function toast(msg, kind) {
  const el = h("div", { class: `toast ${kind || ""}`, text: msg });
  $("toasts").append(el);
  setTimeout(() => el.remove(), kind === "error" ? 8000 : 4000);
}

async function api(path, body) {
  const opt = body === undefined ? {} : { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) };
  const res = await fetch(path, opt);
  if (res.status === 401) { location.replace("/login"); throw new Error("Signed out"); }
  const ct = res.headers.get("Content-Type") || "";
  if (!res.ok) {
    const err = ct.includes("json") ? (await res.json()).error : res.statusText;
    throw new Error(err || `HTTP ${res.status}`);
  }
  return ct.includes("json") ? res.json() : res.blob();
}

function upload(path, file, onProgress) {
  return new Promise((resolve, reject) => {
    const x = new XMLHttpRequest();
    x.open("POST", path);
    x.setRequestHeader("Content-Type", "application/octet-stream");
    x.upload.onprogress = (e) => e.lengthComputable && onProgress(e.loaded / e.total);
    x.onload = () => {
      let body = {};
      try { body = JSON.parse(x.responseText); } catch (e) { /* not JSON */ }
      if (x.status === 401) location.replace("/login");
      if (x.status >= 200 && x.status < 300) resolve(body);
      else reject(new Error(body.error || `${file.name}: upload failed (${x.status})`));
    };
    x.onerror = () => reject(new Error(`${file.name}: upload failed (network error)`));
    x.send(file);
  });
}

function saveBlob(blob, filename) {
  const a = h("a", { href: URL.createObjectURL(blob), download: filename });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 5000);
}

function table(cols, rows, onRow) {
  const body = h("tbody");
  for (const r of rows) {
    const tr = h("tr", { class: onRow ? "click" : null, onclick: onRow ? () => onRow(r) : null },
      cols.map((c) => h("td", {}, c.render ? c.render(r) : String(r[c.key] ?? ""))));
    body.append(tr);
  }
  if (!rows.length) body.append(h("tr", {}, h("td", { colspan: cols.length, class: "muted", text: "Nothing to show" })));
  return h("div", { class: "table-wrap" }, h("table", { class: "ot-table" },
    h("thead", {}, h("tr", {}, cols.map((c) => h("th", { text: c.name })))), body));
}

/* ---------------- start ---------------- */
async function start() {
  $("signOut").addEventListener("click", async () => { try { await api("/api/logout", {}); } catch (e) { /* ignore */ } location.replace("/login"); });
  $("tabDiscover").addEventListener("click", () => showTab("discover"));
  $("tabAdmin").addEventListener("click", () => showTab("admin"));
  $("fileInput").addEventListener("change", (e) => setFiles(Array.from(e.target.files || [])));
  const drop = $("drop");
  drop.addEventListener("dragover", (e) => { e.preventDefault(); drop.classList.add("live"); });
  drop.addEventListener("dragleave", () => drop.classList.remove("live"));
  drop.addEventListener("drop", (e) => { e.preventDefault(); drop.classList.remove("live"); setFiles(Array.from(e.dataTransfer.files || [])); });
  $("analyse").addEventListener("click", analyse);
  $("cancelJob").addEventListener("click", async () => {
    if (S.job) { try { await api(`${API}/jobs/${S.job.id}/cancel`, {}); } catch (e) { toast(e.message, "error"); } }
  });
  try {
    S.me = await api("/api/me");
    S.status = await api(`${API}/status`);
  } catch (e) {
    $("engineInfo").textContent = "";
    $("discover").prepend(h("div", { class: "ot-note bad", text: `OT asset discovery unavailable: ${e.message}` }));
    return;
  }
  if (S.me.user) {
    $("userBox").hidden = false;
    $("userName").textContent = S.me.user;
    $("userRole").textContent = S.me.role || "";
    $("avatar").textContent = S.me.user.slice(0, 2).toUpperCase();
    if (!S.me.auth) $("signOut").hidden = true;
  }
  $("tabAdmin").hidden = !S.status.admin;
  renderEngine();
  await loadJobs();
}

function renderEngine() {
  const st = S.status;
  $("engineInfo").textContent = `otdiscovery ${st.version} · ${st.zones} zones · ` +
    (st.baseline ? `baseline ${st.baseline.devices} devices` : "no baseline") +
    (st.vulnerability_check ? "" : " · firmware CVE check off");
}

function showTab(which) {
  $("tabDiscover").setAttribute("aria-selected", String(which === "discover"));
  $("tabAdmin").setAttribute("aria-selected", String(which === "admin"));
  $("discover").hidden = which !== "discover";
  $("admin").hidden = which !== "admin";
  if (which === "admin") renderAdmin();
}

function setFiles(files) {
  S.files = files;
  const total = files.reduce((n, f) => n + f.size, 0);
  const max = (S.status ? S.status.max_pcap_mb : 1024) * 1048576;
  const big = files.find((f) => f.size > max);
  $("dropTitle").textContent = files.length ? `${files.length} file(s), ${mb(total)}` : "Select or drop capture files";
  $("dropInfo").textContent = files.length ? files.map((f) => f.name).join(", ") : "pcap, pcapng, .gz";
  $("sizeErr").hidden = !big;
  $("sizeErr").textContent = big ? `${big.name} is larger than the ${S.status.max_pcap_mb} MB limit.` : "";
  $("analyse").disabled = !files.length || !!big || (S.job && ["queued", "running"].includes(S.job.status));
}

async function loadJobs() {
  try { S.jobs = (await api(`${API}/jobs`)).jobs || []; } catch (e) { toast(e.message, "error"); }
  const rows = $("jobRows");
  rows.replaceChildren();
  if (!S.jobs.length) rows.append(h("tr", {}, h("td", { colspan: 8, class: "muted", text: "No analyses yet" })));
  for (const j of S.jobs) {
    const fs = j.summary ? j.summary.findings || {} : null;
    rows.append(h("tr", {},
      h("td", { text: t(j.created) }), h("td", { text: j.user }), h("td", { text: j.note || "" }),
      h("td", { text: j.files.map((f) => f.name).join(", ") }),
      h("td", {}, h("span", { class: "ot-tag", title: j.error || "", text: j.status })),
      h("td", { text: j.summary ? j.summary.assets : "-" }),
      h("td", {}, fs ? SEVS.slice(0, 4).filter((k) => fs[k]).map((k) => [sev(`${fs[k]} ${k}`), " "]) : "-"),
      h("td", {}, j.status === "done" ? h("button", { class: "btn small", type: "button", text: "Open", onclick: () => openResult(j) }) : null,
        " ", h("button", { class: "btn ghost small", type: "button", text: "Delete", onclick: () => deleteJob(j) }))));
  }
}

async function deleteJob(j) {
  if (!confirm(`Delete analysis ${j.id}?`)) return;
  try { await api(`${API}/jobs/${j.id}/delete`, {}); if (S.result && S.result.id === j.id) closeResult(); loadJobs(); }
  catch (e) { toast(e.message, "error"); }
}

/* ---------------- analysis ---------------- */
function progress(text, frac) {
  $("progressBox").hidden = false;
  $("progressText").textContent = text;
  $("progressPct").textContent = `${Math.round(frac * 100)}%`;
  $("progressBar").style.width = `${Math.round(frac * 100)}%`;
}

async function analyse() {
  $("jobError").hidden = true;
  closeResult();
  $("analyse").disabled = true;
  try {
    const j = await api(`${API}/jobs`, { note: $("note").value });
    for (const f of S.files) {
      progress(`Uploading ${f.name}`, 0);
      await upload(`${API}/jobs/${j.id}/files?name=${encodeURIComponent(f.name)}`, f, (x) => progress(`Uploading ${f.name}`, x));
    }
    S.job = await api(`${API}/jobs/${j.id}/start`, {});
    $("fileInput").value = "";
    setFiles([]);
    $("cancelJob").hidden = false;
    poll();
    loadJobs();
  } catch (e) {
    $("progressBox").hidden = true;
    toast(e.message, "error");
    setFiles(S.files);
  }
}

function poll() {
  clearTimeout(S.timer);
  S.timer = setTimeout(async () => {
    try {
      const j = await api(`${API}/jobs/${S.job.id}`);
      S.job = j;
      if (["queued", "running"].includes(j.status)) {
        progress(`Analysing: ${j.stage}`, j.progress || 0);
        poll();
        return;
      }
      $("progressBox").hidden = true;
      $("cancelJob").hidden = true;
      if (j.status === "done") openResult(j);
      else if (j.status === "failed") { $("jobError").hidden = false; $("jobError").textContent = `Analysis failed: ${j.error}`; }
      loadJobs();
      setFiles(S.files);
    } catch (e) { poll(); }
  }, 1500);
}

async function openResult(j) {
  try {
    S.result = await api(`${API}/jobs/${j.id}/result`);
    S.sub = "findings";
    renderResult();
    $("result").scrollIntoView({ behavior: "smooth", block: "start" });
  } catch (e) { toast(e.message, "error"); }
}

function closeResult() {
  S.result = null;
  $("result").replaceChildren();
  $("drawer").hidden = true;
}

/* ---------------- result ---------------- */
function labelFor(res) {
  const by = Object.fromEntries(res.assets.map((a) => [a.key, a]));
  return (k) => (by[k] ? `${addr(by[k])}${name(by[k]) ? ` (${name(by[k])})` : ""}` : k);
}

function renderResult() {
  const res = S.result;
  const s = res.summary;
  const label = labelFor(res);
  const customer = h("input", { class: "ot-input", type: "text", placeholder: "Customer name for reports", maxlength: "120" });
  const dl = async (fmt) => {
    try { saveBlob(await api(`${API}/jobs/${res.id}/report?format=${fmt}`, { customer: customer.value }), `ot-discovery-${res.id}.${fmt}`); }
    catch (e) { toast(e.message, "error"); }
  };
  const baseline = async (mode) => {
    try {
      const b = await api(`${API}/baseline`, { job: res.id, mode });
      toast(`Baseline ${mode === "merge" ? "updated" : "set"}: ${b.devices} devices, ${b.paths} OT paths`);
      S.status = await api(`${API}/status`);
      renderEngine();
    } catch (e) { toast(e.message, "error"); }
  };
  const real = res.findings.filter((f) => f.severity !== "info");
  const fsev = s.findings || {};
  const card = h("div", { class: "ot-card" },
    h("div", { class: "ot-head" },
      h("div", {}, h("h2", { class: "ot-h2", text: `Analysis ${res.id}${res.note ? ` - ${res.note}` : ""}` }),
        h("div", { class: "muted", text: `${t(s.start)} to ${t(s.end)} UTC (${dur(s.duration_s)}) · ${s.packets.toLocaleString()} packets · ` +
          `${s.files.map((f) => f.name).join(", ")} · by ${res.user}` })),
      h("div", { class: "ot-actions" }, customer,
        h("button", { class: "btn small", type: "button", text: "PDF", onclick: () => dl("pdf") }),
        h("button", { class: "btn small", type: "button", text: "Excel", onclick: () => dl("xlsx") }),
        h("button", { class: "btn small", type: "button", text: "HTML", onclick: () => dl("html") }),
        S.status.admin ? h("button", { class: "btn small", type: "button", text: "Set as baseline", onclick: () => baseline("replace") }) : null,
        S.status.admin ? h("button", { class: "btn ghost small", type: "button", text: "Add to baseline", onclick: () => baseline("merge") }) : null,
        h("button", { class: "btn ghost small", type: "button", text: "Close", onclick: closeResult }))),
    h("div", { class: "stats" },
      h("div", { class: "stat" }, h("small", { text: "Devices" }), h("b", { text: s.assets })),
      h("div", { class: "stat" }, h("small", { text: "OT devices" }), h("b", { text: s.ot_assets })),
      SEVS.slice(0, 4).map((k) => h("div", { class: "stat" }, h("small", { text: k }), h("b", { class: k === "critical" ? "critical" : "", text: fsev[k] || 0 }))),
      h("div", { class: "stat" }, h("small", { text: `CVEs (${s.kev} known exploited)` }), h("b", { class: s.kev ? "critical" : "", text: s.vulnerabilities }))),
    s.short_capture ? h("div", { class: "ot-note warn", text: "Short capture: devices that communicate rarely may be missing. Capture 24 hours or more for a complete inventory." }) : null,
    !s.zones_defined ? h("div", { class: "ot-note", text: `No zones defined: Purdue levels are estimated from device roles.${S.status.admin ? " Define zones in Administration." : " Ask an administrator to define zones."}` }) : null);
  const tabs = [["findings", `Findings (${real.length})`], ["assets", `Assets (${res.assets.length})`], ["map", "Communication map"],
    ["vulns", `Vulnerabilities (${res.vulnerabilities.length})`], ["activity", "Activity"]];
  const nav = h("nav", { class: "tabs ot-tabs", role: "tablist" }, tabs.map(([id, txt]) =>
    h("button", { class: "tab", role: "tab", type: "button", "aria-selected": String(S.sub === id), text: txt,
      onclick: () => { S.sub = id; renderResult(); } })));
  const body = h("div");
  if (S.sub === "findings") body.append(findingsView(res, label));
  else if (S.sub === "assets") body.append(assetsView(res));
  else if (S.sub === "map") body.append(mapView(res, label));
  else if (S.sub === "vulns") body.append(vulnsView(res, label));
  else body.append(activityView(res, label));
  card.append(nav, body);
  $("result").replaceChildren(card);
}

function findingsView(res, label) {
  const wrap = h("div");
  const sel = h("select", { class: "ot-select" }, h("option", { value: "", text: "All severities" }), SEVS.map((k) => h("option", { value: k, text: k })));
  const q = h("input", { class: "ot-input", type: "search", placeholder: "Search findings" });
  const list = h("div");
  const draw = () => {
    list.replaceChildren();
    const items = res.findings.filter((f) => (!sel.value || f.severity === sel.value) &&
      (!q.value || `${f.title} ${f.check_id} ${f.evidence.join(" ")}`.toLowerCase().includes(q.value.toLowerCase())));
    if (!items.length) list.append(h("p", { class: "muted", text: "No findings." }));
    for (const f of items) {
      list.append(h("details", { class: "ot-finding" },
        h("summary", {}, sev(f.severity), h("strong", { text: f.title }),
          h("span", { class: "ot-meta", text: `${f.check_id}${f.authorized ? ` · authorized (${f.authorized})` : ""} · ${f.count}x` })),
        h("div", { class: "ot-fbody" },
          h("p", { text: f.why }),
          h("pre", { class: "ot-pre", text: f.evidence.join("\n") }),
          h("p", { class: "ot-todo" }, h("strong", { text: "What to do: " }), f.recommendation),
          h("p", { class: "ot-meta" }, f.first ? `${t(f.first)} to ${t(f.last)} UTC · ` : "", "Devices: ",
            f.assets.slice(0, 12).map((k, i) => [i ? ", " : "", h("button", { class: "ot-link", type: "button", text: label(k), onclick: () => openAsset(k) })]),
            f.assets.length > 12 ? ` and ${f.assets.length - 12} more` : ""),
          f.techniques.length ? h("p", { class: "ot-meta" }, "MITRE ATT&CK for ICS: ",
            f.techniques.map((x, i) => [i ? ", " : "", h("a", { href: x.url, target: "_blank", rel: "noopener noreferrer", text: x.id }), ` ${x.name}`])) : null)));
    }
  };
  sel.addEventListener("change", draw);
  q.addEventListener("input", draw);
  draw();
  wrap.append(h("div", { class: "ot-filters" }, sel, q), list);
  return wrap;
}

function assetsView(res) {
  const wrap = h("div");
  const q = h("input", { class: "ot-input", type: "search", placeholder: "Search address, name, vendor, model, firmware" });
  const roles = Array.from(new Set(res.assets.map((a) => a.role))).sort();
  const zones = Array.from(new Set(res.assets.map((a) => a.zone || "(none)"))).sort();
  const role = h("select", { class: "ot-select" }, h("option", { value: "", text: "All roles" }), roles.map((r) => h("option", { value: r, text: r })));
  const zone = h("select", { class: "ot-select" }, h("option", { value: "", text: "All zones" }), zones.map((z) => h("option", { value: z, text: z })));
  const kind = h("select", { class: "ot-select" }, h("option", { value: "", text: "All kinds" }),
    ["ot", "it", "network", "external", "unknown"].map((k) => h("option", { value: k, text: k })));
  const holder = h("div");
  const draw = () => {
    const needle = q.value.toLowerCase();
    const items = res.assets.filter((a) => (!role.value || a.role === role.value) && (!kind.value || a.kind === kind.value) &&
      (!zone.value || (a.zone || "(none)") === zone.value) &&
      (!needle || `${a.ip} ${a.mac} ${name(a)} ${a.vendor || ""} ${a.model || ""} ${a.order_number || ""} ${a.firmware || ""}`.toLowerCase().includes(needle)));
    holder.replaceChildren(table([
      { name: "Address", render: (a) => addr(a) }, { name: "Name", render: (a) => name(a) },
      { name: "Vendor", key: "vendor" }, { name: "Model", render: (a) => a.model || a.order_number || "" },
      { name: "Firmware", key: "firmware" }, { name: "Role", key: "role" },
      { name: "Zone / level", render: (a) => `${a.zone || "-"}${a.level ? ` / L${a.level}` : ""}${a.level_source === "estimated" ? " (est.)" : ""}` },
      { name: "Serves", render: (a) => a.serves.map((x) => x.protocol).join(", ") },
      { name: "Risk", render: (a) => (a.risk && a.risk !== "none" ? sev(a.risk) : "") },
      { name: "CVEs", key: "vulnerability_count" },
    ], items.slice(0, 2000), (a) => openAsset(a.key)));
  };
  [q, role, zone, kind].forEach((el) => el.addEventListener(el === q ? "input" : "change", draw));
  draw();
  wrap.append(h("div", { class: "ot-filters" }, q, role, kind, zone), holder);
  return wrap;
}

function openAsset(key) {
  const res = S.result;
  const a = res.assets.find((x) => x.key === key);
  if (!a) return;
  const label = labelFor(res);
  const d = $("drawer");
  d.hidden = false;
  const findings = res.findings.filter((f) => f.assets.includes(key));
  const vulns = res.vulnerabilities.filter((v) => v.asset === key);
  const edges = res.edges.filter((e) => e.src === key || e.dst === key).slice(0, 200);
  const acts = res.activities.filter((x) => (x.client === key || x.server === key) && !x.quiet).slice(0, 100);
  const kv = (pairs) => h("dl", { class: "ot-kv" }, pairs.filter(([, v]) => v !== undefined && v !== "").map(([k, v]) => [h("dt", { text: k }), h("dd", { text: v })]));
  const nodes = [
    h("button", { class: "btn ghost small ot-close", type: "button", text: "Close", onclick: () => { d.hidden = true; } }),
    h("h2", { class: "ot-h2", text: `${addr(a)}${name(a) ? ` - ${name(a)}` : ""}` }),
    h("p", { class: "muted", text: `${a.role} · ${a.vendor || "unknown vendor"} ${a.model || ""}${a.firmware ? ` · firmware ${a.firmware}` : ""}` +
      `${a.zone ? ` · zone ${a.zone}` : ""}${a.level ? ` · level ${a.level}${a.level_source === "estimated" ? " (estimated)" : ""}` : ""}` }),
    h("h3", { class: "ot-h3", text: "Identity" }),
    table([{ name: "Attribute", render: (r) => r.k.replace(/_/g, " ") }, { name: "Value", key: "value" },
      { name: "Seen in", render: (r) => r.sources.join(", ") }, { name: "Confidence", render: (r) => `${r.confidence}/5` }],
    Object.entries(a.identity).map(([k, v]) => ({ k, ...v }))),
    Object.keys(a.observed_values || {}).length ? h("div", { class: "ot-note warn", text: "Different values were reported: " +
      Object.entries(a.observed_values).map(([k, v]) => `${k}: ${v.join(" / ")}`).join("; ") }) : null,
    kv([["Addresses", [...a.ips, ...a.macs].join(", ")], ["MAC maker", a.mac_vendor || "-"], ["VLANs", (a.vlans || []).join(", ") || "-"],
      ["Seen", `${t(a.first_seen)} to ${t(a.last_seen)} UTC`],
      ["Serves", a.serves.map((x) => `${x.protocol} (${x.ports.join(", ")})`).join("; ") || "-"], ["Uses", a.uses.join(", ") || "-"],
      ["Role evidence", a.roles.map((r) => `${r.role}: ${r.reasons.join("; ")}`).join(" | ") || "-"],
      ...(a.modbus_units ? [["Modbus units", a.modbus_units.join(", ")]] : []),
      ...Object.entries(a.notes || {}).map(([k, v]) => [k.replace(/_/g, " "), v.join(", ")])]),
  ];
  if (findings.length) nodes.push(h("h3", { class: "ot-h3", text: "Findings" }), ...findings.map((f) => h("p", {}, sev(f.severity), " ", f.title)));
  if (vulns.length) {
    nodes.push(h("h3", { class: "ot-h3", text: "Vulnerabilities" }), table([
      { name: "CVE", render: (v) => h("a", { href: v.nvd, target: "_blank", rel: "noopener noreferrer", text: v.id }) },
      { name: "CVSS", key: "score" }, { name: "KEV", render: (v) => (v.kev ? "yes" : "") }, { name: "Priority", key: "priority" },
      { name: "Fixed in", render: (v) => v.fixed_in || "" }, { name: "Match", key: "confidence" }], vulns));
  }
  nodes.push(h("h3", { class: "ot-h3", text: "Conversations" }), table([
    { name: "From", render: (e) => label(e.src) }, { name: "To", render: (e) => label(e.dst) }, { name: "Protocol", key: "protocol" },
    { name: "Packets", key: "packets" }], edges));
  if (acts.length) {
    nodes.push(h("h3", { class: "ot-h3", text: "Activity" }), table([
      { name: "From", render: (x) => label(x.client) }, { name: "To", render: (x) => label(x.server) },
      { name: "Kind", render: (x) => x.kind.replace(/_/g, " ") },
      { name: "What", render: (x) => x.details.slice(0, 3).map((y) => `${y.detail} x${y.count}`).join("; ") }], acts));
  }
  if (S.status.admin) {
    const f = { name: h("input", { class: "ot-input" }), role: h("select", { class: "ot-select" }, h("option", { value: "", text: "-" }), ROLES.map((r) => h("option", { value: r, text: r }))),
      owner: h("input", { class: "ot-input" }), cpe: h("input", { class: "ot-input", placeholder: "siemens:simatic_s7-1500_cpu_firmware" }) };
    const save = async () => {
      try {
        const cur = (await api(`${API}/settings`)).settings;
        const ov = { ...(cur.asset_overrides || {}) };
        const vals = Object.fromEntries(Object.entries(f).map(([k, el]) => [k, el.value.trim()]).filter(([, v]) => v));
        ov[key] = { ...(ov[key] || {}), ...vals };
        await api(`${API}/settings`, { settings: { ...cur, asset_overrides: ov } });
        toast("Saved. It applies to the next analysis.");
      } catch (e) { toast(e.message, "error"); }
    };
    nodes.push(h("h3", { class: "ot-h3", text: "Administrator overrides (apply to the next analysis)" }),
      h("div", { class: "ot-grid4" },
        h("label", { class: "ot-label" }, "Name", f.name), h("label", { class: "ot-label" }, "Role", f.role),
        h("label", { class: "ot-label" }, "Owner", f.owner), h("label", { class: "ot-label" }, "NVD product (vendor:product)", f.cpe)),
      h("p", {}, h("button", { class: "btn small", type: "button", text: "Save overrides", onclick: save })));
  }
  d.replaceChildren(...nodes.filter(Boolean));
}

function mapView(res, label) {
  const wrap = h("div");
  const all = h("input", { type: "checkbox" });
  const holder = h("div");
  const draw = () => {
    const showAll = all.checked;
    const assets = res.assets.filter((a) => a.kind !== "external" || showAll);
    const traffic = {};
    for (const e of res.edges) { traffic[e.src] = (traffic[e.src] || 0) + e.bytes; traffic[e.dst] = (traffic[e.dst] || 0) + e.bytes; }
    const shown = assets.filter((a) => a.kind === "ot" || a.kind === "network" || showAll || a.level)
      .sort((x, y) => (traffic[y.key] || 0) - (traffic[x.key] || 0)).slice(0, 160);
    const keys = new Set(shown.map((a) => a.key));
    const W = 1200, nodeW = 122, gap = 8, left = 175;
    const pos = {};
    let y = 10;
    const bands = [];
    for (const lvl of [...LEVELS, ""]) {
      const r = shown.filter((a) => (a.level || "") === lvl).sort((p, q) => `${p.zone}${p.role}${p.ip}`.localeCompare(`${q.zone}${q.role}${q.ip}`));
      if (!r.length) continue;
      const per = Math.max(1, Math.floor((W - left - 10) / (nodeW + gap)));
      const hgt = Math.max(92, Math.ceil(r.length / per) * 44 + 20);
      bands.push({ lvl, y, hgt });
      r.forEach((a, i) => { pos[a.key] = { x: left + (i % per) * (nodeW + gap), y: y + 14 + Math.floor(i / per) * 44 }; });
      y += hgt + 6;
    }
    const svg = svgEl("svg", { width: W, height: y + 10, role: "img", "aria-label": "Communication map by Purdue level" });
    for (const b of bands) {
      svg.append(svgEl("rect", { x: 0, y: b.y, width: W, height: b.hgt, fill: b.lvl === "" ? "#fafbfd" : "#f4f6f9", stroke: "#d7dde5" }));
      const tx = svgEl("text", { x: 10, y: b.y + 20, "font-weight": "600", fill: "#343741" }); tx.textContent = LEVEL_NAME[b.lvl]; svg.append(tx);
    }
    const edges = res.edges.filter((e) => keys.has(e.src) && keys.has(e.dst) && (e.ot || showAll)).slice(0, 1500);
    const lineEls = [];
    for (const e of edges) {
      const a = pos[e.src], b = pos[e.dst];
      const ln = svgEl("line", { x1: a.x + nodeW / 2, y1: a.y + 15, x2: b.x + nodeW / 2, y2: b.y + 15, stroke: e.ot ? "#006bb4" : "#b0b6c0",
        "stroke-opacity": "0.35" });
      const ti = svgEl("title"); ti.textContent = `${label(e.src)} -> ${label(e.dst)}: ${e.protocol}, ${e.packets} packets`; ln.append(ti);
      ln.dataset.src = e.src; ln.dataset.dst = e.dst;
      lineEls.push(ln); svg.append(ln);
    }
    const color = (a) => ({ ot: "#006bb4", network: "#69707d", it: "#9170b8", external: "#bd271e" }[a.kind] || "#98a2b3");
    for (const a of shown) {
      const p = pos[a.key];
      const risky = a.risk && !["none", "info"].includes(a.risk);
      const g = svgEl("g", { class: "node", transform: `translate(${p.x},${p.y})` });
      g.append(svgEl("rect", { width: nodeW, height: 30, rx: 4, fill: "#fff", stroke: risky ? SEV_COLOR[a.risk] : color(a), "stroke-width": risky ? 2.5 : 1.2 }));
      g.append(svgEl("rect", { width: 5, height: 30, rx: 2, fill: color(a) }));
      const t1 = svgEl("text", { x: 10, y: 13, "font-weight": "600", fill: "#1a1c21" }); t1.textContent = (name(a) || addr(a)).slice(0, 18);
      const t2 = svgEl("text", { x: 10, y: 25, fill: "#69707d" }); t2.textContent = (a.role === "Unknown" ? a.vendor || "" : a.role).slice(0, 20);
      const ti = svgEl("title"); ti.textContent = `${addr(a)} ${name(a)}\n${a.vendor || ""} ${a.model || ""} ${a.firmware || ""}\n${a.role}${a.zone ? `, zone ${a.zone}` : ""}`;
      g.append(t1, t2, ti);
      g.addEventListener("click", () => openAsset(a.key));
      g.addEventListener("mouseenter", () => lineEls.forEach((l) => l.setAttribute("stroke-opacity", l.dataset.src === a.key || l.dataset.dst === a.key ? "0.9" : "0.05")));
      g.addEventListener("mouseleave", () => lineEls.forEach((l) => l.setAttribute("stroke-opacity", "0.35")));
      svg.append(g);
    }
    holder.replaceChildren(
      h("p", { class: "muted", text: `${shown.length} devices, ${edges.length} flows shown${assets.length > shown.length ? ` (busiest ${shown.length} of ${assets.length})` : ""}. ` +
        "Blue: OT, purple: IT, grey: network, red: external; a coloured border marks the device's highest finding. Click a device for details." }),
      h("div", { class: "ot-map" }, svg),
      h("h3", { class: "ot-h3", text: "Industrial conversations" }),
      table([{ name: "Client", render: (e) => label(e.src) }, { name: "Server", render: (e) => label(e.dst) }, { name: "Protocol", key: "protocol" },
        { name: "Zones", render: (e) => `${e.src_zone || "-"} -> ${e.dst_zone || "-"}` }, { name: "Packets", key: "packets" },
        { name: "Last seen (UTC)", render: (e) => t(e.last) }], res.edges.filter((e) => e.ot).slice(0, 1000)));
  };
  all.addEventListener("change", draw);
  draw();
  wrap.append(h("label", { class: "check" }, all, h("span", { text: "Include IT devices, external addresses and non-industrial traffic" })), holder);
  return wrap;
}

function vulnsView(res, label) {
  const wrap = h("div");
  if (!res.vulnerabilities.length) {
    wrap.append(h("div", { class: "ot-note", text: "No firmware vulnerabilities were matched. A device is checked when its vendor, model and firmware are known " +
      "from protocol identification; administrators can set the NVD product for a device in its details." }));
  }
  const vl = res.vulnerabilities.slice().sort((a, b) => (b.kev - a.kev) || ((b.score || 0) - (a.score || 0)));
  wrap.append(table([
    { name: "Device", render: (v) => label(v.asset) },
    { name: "CVE", render: (v) => h("a", { href: v.nvd, target: "_blank", rel: "noopener noreferrer", text: v.id }) },
    { name: "CVSS", render: (v) => v.score ?? "" }, { name: "KEV", render: (v) => (v.kev ? sev("critical") : "") },
    { name: "EPSS", render: (v) => (v.epss != null ? `${(v.epss * 100).toFixed(1)}%` : "") }, { name: "Priority", key: "priority" },
    { name: "Fixed in", render: (v) => v.fixed_in || "" }, { name: "Match", key: "confidence" },
    { name: "CISA ICS advisory", render: (v) => (v.ics_advisories || []).map((u) => h("a", { href: u, target: "_blank", rel: "noopener noreferrer", text: u.split("/").pop() })) },
  ], vl));
  for (const n of (res.vulnerability_notes || []).slice(0, 40)) wrap.append(h("p", { class: "muted", text: `${label(n.asset)}: ${n.note}` }));
  return wrap;
}

function activityView(res, label) {
  const wrap = h("div");
  const all = h("input", { type: "checkbox" });
  const holder = h("div");
  const draw = () => {
    const items = res.activities.filter((a) => all.checked || (!a.quiet && CHANGE_KINDS.includes(a.kind)))
      .sort((a, b) => (a.first || 0) - (b.first || 0));
    holder.replaceChildren(table([
      { name: "First (UTC)", render: (a) => t(a.first) }, { name: "From", render: (a) => label(a.client) }, { name: "To", render: (a) => label(a.server) },
      { name: "Protocol", key: "protocol" }, { name: "Kind", render: (a) => a.kind.replace(/_/g, " ") }, { name: "Count", key: "count" },
      { name: "What", render: (a) => a.details.slice(0, 4).map((x) => `${x.detail} x${x.count}`).join("; ") }], items.slice(0, 2000)));
  };
  all.addEventListener("change", draw);
  draw();
  wrap.append(h("label", { class: "check" }, all, h("span", { text: "Show all activity (reads, sessions, discovery)" })), holder);
  return wrap;
}

/* ---------------- administration ---------------- */
async function renderAdmin() {
  const pane = $("admin");
  pane.replaceChildren(h("p", { class: "muted", text: "Loading…" }));
  let r, changes, base;
  try {
    r = await api(`${API}/settings`);
    changes = (await api(`${API}/changes`)).changes || [];
    base = (await api(`${API}/baseline`)).baseline;
  } catch (e) { pane.replaceChildren(h("div", { class: "ot-note bad", text: e.message })); return; }
  const s = r.settings;
  const checks = r.checks || [];
  const err = h("div", { class: "ot-note bad", hidden: true });
  const save = async () => {
    err.hidden = true;
    collect();
    try {
      await api(`${API}/settings`, { settings: s });
      toast("Settings saved. They apply to analyses started from now on.");
      S.status = await api(`${API}/status`);
      renderEngine();
      renderAdmin();
    } catch (e) { err.hidden = false; err.textContent = `Settings not saved: ${e.message}`; err.scrollIntoView({ block: "center" }); }
  };
  // zones
  const zoneRows = h("div");
  const zoneRow = (z) => {
    const row = h("div", { class: "ot-row zone" });
    const fName = h("input", { class: "ot-input", value: z.name || "" });
    const fSite = h("input", { class: "ot-input", value: z.site || "" });
    const fLevel = h("select", { class: "ot-select" }, LEVELS.slice().reverse().map((l) => h("option", { value: l, text: LEVEL_NAME[l], selected: z.level === l })));
    const fNets = h("input", { class: "ot-input", value: (z.cidrs || []).join(", "), placeholder: "10.10.1.0/24, 10.10.2.5" });
    const fVlans = h("input", { class: "ot-input", value: (z.vlans || []).join(", ") });
    const fCrit = h("select", { class: "ot-select" }, ["", "high", "medium", "low"].map((c) => h("option", { value: c, text: c || "-", selected: (z.criticality || "") === c })));
    row._get = () => ({ name: fName.value.trim(), site: fSite.value.trim(), level: fLevel.value, cidrs: lines(fNets.value), vlans: lines(fVlans.value),
      criticality: fCrit.value, description: z.description || "" });
    row.append(h("label", { class: "ot-label" }, "Zone", fName), h("label", { class: "ot-label" }, "Site", fSite),
      h("label", { class: "ot-label" }, "Purdue level", fLevel), h("label", { class: "ot-label" }, "Networks", fNets),
      h("label", { class: "ot-label" }, "VLANs", fVlans), h("label", { class: "ot-label" }, "Criticality", fCrit),
      h("button", { class: "btn ghost small", type: "button", text: "Remove", onclick: () => row.remove() }));
    return row;
  };
  s.zones.forEach((z) => zoneRows.append(zoneRow(z)));
  // authorized
  const authRows = h("div");
  const authRow = (a) => {
    const row = h("div", { class: "ot-row auth" });
    const fCidr = h("input", { class: "ot-input", value: a.cidr || "" });
    const fLabel = h("input", { class: "ot-input", value: a.label || "" });
    const boxes = Object.entries(ACTIONS).map(([k, txt]) => {
      const cb = h("input", { type: "checkbox", value: k, checked: (a.actions || []).includes(k) });
      return [cb, h("label", {}, cb, txt)];
    });
    row._get = () => ({ cidr: fCidr.value.trim(), label: fLabel.value.trim(), actions: boxes.filter(([cb]) => cb.checked).map(([cb]) => cb.value) });
    row.append(h("label", { class: "ot-label" }, "Host or network", fCidr), h("label", { class: "ot-label" }, "Label", fLabel),
      h("div", {}, h("span", { class: "ot-label", text: "Allowed" }), h("div", { class: "ot-acts" }, boxes.map(([, l]) => l))),
      h("button", { class: "btn ghost small", type: "button", text: "Remove", onclick: () => row.remove() }));
    return row;
  };
  s.authorized.forEach((a) => authRows.append(authRow(a)));
  const internal = h("input", { class: "ot-input", value: s.internal_ranges.join(", ") });
  // checks
  const checkCtl = checks.map(([id, title]) => {
    const on = h("input", { type: "checkbox", checked: !s.disabled_checks.includes(id) });
    const sv = h("select", { class: "ot-select" }, h("option", { value: "", text: "default" }), SEVS.map((k) => h("option", { value: k, text: k, selected: s.severity_overrides[id] === k })));
    return { id, title, on, sv };
  });
  const th = Object.fromEntries(Object.keys(s.thresholds).map((k) => [k, h("input", { class: "ot-input", type: "number", min: "1", value: s.thresholds[k] })]));
  const ports = Object.fromEntries(Object.keys(PORT_PROTOS).map((k) => [k, h("input", { class: "ot-input", placeholder: "ports", value: (s.custom_ports[k] || []).join(", ") })]));
  const vuln = h("input", { type: "checkbox", checked: s.vulnerability_check });
  const keep = h("input", { type: "checkbox", checked: s.keep_pcaps });
  const maxMb = h("input", { class: "ot-input", type: "number", min: "1", value: s.max_pcap_mb });
  const ret = h("input", { class: "ot-input", type: "number", min: "1", value: s.retention_days });
  const par = h("input", { class: "ot-input", type: "number", min: "1", max: "4", value: s.max_parallel_jobs });
  function collect() {
    s.zones = Array.from(zoneRows.children).map((r2) => r2._get()).filter((z) => z.name || z.cidrs.length || z.vlans.length);
    s.authorized = Array.from(authRows.children).map((r2) => r2._get()).filter((a) => a.cidr);
    s.internal_ranges = lines(internal.value);
    s.disabled_checks = checkCtl.filter((c) => !c.on.checked).map((c) => c.id);
    s.severity_overrides = Object.fromEntries(checkCtl.filter((c) => c.sv.value).map((c) => [c.id, c.sv.value]));
    s.thresholds = Object.fromEntries(Object.entries(th).map(([k, el]) => [k, Number(el.value)]));
    s.custom_ports = Object.fromEntries(Object.entries(ports).map(([k, el]) => [k, lines(el.value)]).filter(([, v]) => v.length));
    s.vulnerability_check = vuln.checked;
    s.keep_pcaps = keep.checked;
    s.max_pcap_mb = Number(maxMb.value);
    s.retention_days = Number(ret.value);
    s.max_parallel_jobs = Number(par.value);
  }
  // baseline
  const done = S.jobs.filter((j) => j.status === "done");
  const pick = h("select", { class: "ot-select" }, h("option", { value: "", text: "Choose an analysis" }),
    done.map((j) => h("option", { value: j.id, text: `${t(j.created)} - ${j.note || j.files.map((f) => f.name).join(", ")} (${j.summary ? j.summary.assets : "?"} devices)` })));
  const doBase = async (mode) => {
    try {
      if (mode === "clear") { if (!confirm("Clear the baseline?")) return; await api(`${API}/baseline/clear`, {}); }
      else { if (!pick.value) { toast("Choose an analysis first", "error"); return; } await api(`${API}/baseline`, { job: pick.value, mode }); }
      toast("Baseline updated");
      S.status = await api(`${API}/status`);
      renderEngine();
      renderAdmin();
    } catch (e) { toast(e.message, "error"); }
  };
  pane.replaceChildren(
    h("div", { class: "ot-save" }, h("button", { class: "btn primary", type: "button", text: "Save settings", onclick: save })), err,
    h("div", { class: "ot-card" }, h("h2", { class: "ot-h2", text: "Zones and Purdue levels" }),
      h("p", { class: "muted", text: "Devices are placed in the most specific zone whose networks contain their address (or whose VLAN they use). " +
        "Zone levels drive the segmentation findings and the communication map." }),
      zoneRows,
      h("button", { class: "btn ghost small", type: "button", text: "Add zone", onclick: () => zoneRows.append(zoneRow({ level: "1" })) }),
      h("div", { class: "ot-grid4" }, h("label", { class: "ot-label" }, "Internal address ranges (public-looking ranges used inside the plant)", internal))),
    h("div", { class: "ot-card" }, h("h2", { class: "ot-h2", text: "Authorized masters and engineering workstations" }),
      h("p", { class: "muted", text: "Control commands from any other host are reported as findings; changes by these hosts are still listed, marked as authorized." }),
      authRows,
      h("button", { class: "btn ghost small", type: "button", text: "Add authorized host", onclick: () => authRows.append(authRow({ actions: ["write"] })) })),
    h("div", { class: "ot-card" }, h("h2", { class: "ot-h2", text: "Baseline" }),
      h("p", { class: "muted", text: base ? `${base.devices} devices and ${base.paths} OT communication paths, updated ${t(base.updated)} UTC by ${base.by}. ` +
        "New devices, new OT paths and changed firmware, model, serial or MAC addresses are reported against it." : "No baseline yet." }),
      h("div", { class: "ot-actions" }, pick,
        h("button", { class: "btn small", type: "button", text: "Set baseline from this analysis", onclick: () => doBase("replace") }),
        h("button", { class: "btn small", type: "button", text: "Add to baseline", onclick: () => doBase("merge") }),
        base ? h("button", { class: "btn ghost small", type: "button", text: "Clear baseline", onclick: () => doBase("clear") }) : null)),
    h("div", { class: "ot-card" }, h("h2", { class: "ot-h2", text: "Checks" }),
      table([{ name: "Check", key: "id" }, { name: "Description", key: "title" }, { name: "Enabled", render: (c) => c.on },
        { name: "Severity", render: (c) => c.sv }], checkCtl),
      h("h3", { class: "ot-h3", text: "Thresholds" }),
      h("div", { class: "ot-grid4" }, Object.entries({ scan_hosts: "Scan: hosts per port", scan_ports: "Scan: ports per host",
        discovery_targets: "Discovery: devices per source", modbus_exceptions: "Protocol errors per host" }).map(([k, l]) => h("label", { class: "ot-label" }, l, th[k])))),
    h("div", { class: "ot-card" }, h("h2", { class: "ot-h2", text: "Protocols on non-standard ports" }),
      h("div", { class: "ot-grid4" }, Object.entries(PORT_PROTOS).map(([k, l]) => h("label", { class: "ot-label" }, l, ports[k])))),
    h("div", { class: "ot-card" }, h("h2", { class: "ot-h2", text: "Analysis and storage" }),
      h("label", { class: "check" }, vuln, h("span", { text: "Check firmware against NVD, CISA KEV and EPSS" })),
      h("label", { class: "check" }, keep, h("span", { text: "Keep uploaded captures after analysis (they contain everything that crossed the network, including clear-text passwords)" })),
      h("div", { class: "ot-grid4" }, h("label", { class: "ot-label" }, "Largest capture (MB)", maxMb),
        h("label", { class: "ot-label" }, "Keep results (days)", ret), h("label", { class: "ot-label" }, "Analyses at the same time", par))),
    h("div", { class: "ot-card" }, h("h2", { class: "ot-h2", text: "Change log" }),
      table([{ name: "When (UTC)", render: (c) => t(c.time) }, { name: "Who", key: "user" }, { name: "What", key: "action" },
        { name: "Details", key: "summary" }], changes.slice(0, 100))));
}

document.addEventListener("DOMContentLoaded", start);
