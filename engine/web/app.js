"use strict";
/* net-inspector workbench front end. All rendering uses textContent or DOM nodes; no HTML from data. */

const state = {
  devices: [], selected: null, platforms: [], tab: "findings", busy: false, feeds: null,
  sev: new Set(["critical", "high", "medium", "low"]), query: "", kevOnly: false, inUseOnly: false, fw: "nist",
};
const MAX_FILE = 10 * 1024 * 1024;
const SEVS = ["critical", "high", "medium", "low", "info"];
const SEV_LABEL = { critical: "Critical", high: "High", medium: "Medium", low: "Low", info: "Info" };
let uid = 0;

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
  for (const kid of kids.flat()) {
    if (kid === null || kid === undefined || kid === false) continue;
    el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  return el;
}
const $ = (id) => document.getElementById(id);

const ICONS = {
  firewall: "M3 5h18v14H3z M3 9.7h18 M3 14.3h18 M9 5v4.7 M15 5v4.7 M6 9.7v4.6 M12 9.7v4.6 M18 9.7v4.6 M9 14.3V19 M15 14.3V19",
  switch: "M2.5 8h19v8h-19z M5.5 13h2 M9 13h2 M12.5 13h2 M16 13h2 M17.5 10.5h1",
  router: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18z M12 7v10 M7 12h10 M9.5 9.5 12 7l2.5 2.5 M9.5 14.5 12 17l2.5-2.5",
  ap: "M8 16h8v4H8z M12 16v-3 M8.5 9.5a5 5 0 0 1 7 0 M5.8 6.8a9 9 0 0 1 12.4 0 M11.2 12.2a1.2 1.2 0 0 1 1.6 0",
  vswitch: "M4 10h16v6H4z M7 7h13v3 M7 13h1.5 M10.5 13H12 M14 13h1.5",
  device: "M4 6h16v12H4z M7 15h4 M16 9.5h1",
  upload: "M12 15V4 M7.5 8.5 12 4l4.5 4.5 M4 15v3.5A1.5 1.5 0 0 0 5.5 20h13a1.5 1.5 0 0 0 1.5-1.5V15",
  lock: "M6 11h12v9H6z M8.5 11V8a3.5 3.5 0 0 1 7 0v3",
  refresh: "M20 11a8 8 0 0 0-14.3-4.9L4 8 M4 4v4h4 M4 13a8 8 0 0 0 14.3 4.9L20 16 M20 20v-4h-4",
  search: "M10.5 4a6.5 6.5 0 1 0 0 13 6.5 6.5 0 0 0 0-13z M15.5 15.5 20 20",
  chevron: "M9 6l6 6-6 6",
  copy: "M9 9h11v11H9z M5 15H4V4h11v1",
  download: "M12 4v11 M7.5 10.5 12 15l4.5-4.5 M4 19h16",
  grid: "M4 4h7v7H4z M13 4h7v7h-7z M4 13h7v7H4z M13 13h7v7h-7z",
  shield: "M12 3l8 3v6c0 4.5-3.4 8-8 9-4.6-1-8-4.5-8-9V6z M9 12l2 2 4-4",
  alert: "M12 3.5 2.8 19.5h18.4z M12 10v4.5 M12 17v.01",
  gear: "M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6z M19.4 13.5a7.6 7.6 0 0 0 0-3l2-1.6-2-3.4-2.4 1a7.5 7.5 0 0 0-2.6-1.5L14 2.5h-4l-.4 2.5A7.5 7.5 0 0 0 7 6.5l-2.4-1-2 3.4 2 1.6a7.6 7.6 0 0 0 0 3l-2 1.6 2 3.4 2.4-1a7.5 7.5 0 0 0 2.6 1.5l.4 2.5h4l.4-2.5a7.5 7.5 0 0 0 2.6-1.5l2.4 1 2-3.4z",
};
function icon(name, cls) {
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("viewBox", "0 0 24 24"); svg.setAttribute("fill", "none"); svg.setAttribute("stroke", "currentColor");
  svg.setAttribute("stroke-width", "1.7"); svg.setAttribute("stroke-linecap", "round"); svg.setAttribute("stroke-linejoin", "round");
  svg.setAttribute("aria-hidden", "true");
  if (cls) svg.setAttribute("class", cls);
  const p = document.createElementNS(ns, "path"); p.setAttribute("d", ICONS[name] || ICONS.device); svg.append(p);
  return svg;
}
function roleIcon(role, cls = "role-icon") {
  const r = (role || "").toLowerCase();
  const name = r.includes("virtual") ? "vswitch" : r.includes("firewall") ? "firewall" : r.includes("access point") || r.includes("wireless") ? "ap"
    : r.includes("switch") ? "switch" : r.includes("router") ? "router" : "device";
  return icon(name, cls);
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

function download(name, data, type) {
  const blob = data instanceof Blob ? data : new Blob([data], { type: type || "text/plain" });
  const a = h("a", { href: URL.createObjectURL(blob), download: name });
  document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
  toast(`Downloaded ${name}`);
}

function toast(msg, kind) {
  const t = h("div", { class: `toast${kind === "error" ? " error" : ""}`, text: msg });
  $("toasts").append(t);
  setTimeout(() => t.remove(), kind === "error" ? 6000 : 2600);
}

async function copyText(text, what) {
  try { await navigator.clipboard.writeText(text); toast(`${what || "Text"} copied`); }
  catch { toast("Copy blocked by the browser. Select the text and copy it.", "error"); }
}
function codebox(text, numbered) {
  const pre = h("pre");
  if (numbered) text.split("\n").forEach((line) => pre.append(h("span", { text: line || " " })));
  else pre.textContent = text;
  return h("div", { class: `codebox${numbered ? " numbered" : ""}` }, pre,
    h("button", { class: "btn small copy", type: "button", onclick: () => copyText(text, "Configuration") }, icon("copy"), "Copy"));
}
const plural = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;
const openCount = (c) => c.critical + c.high + c.medium + c.low;

/* ---------------- feeds ---------------- */
function renderFeeds(feeds) {
  state.feeds = feeds;
  const dot = $("feedDot"), text = $("feedText"), pill = $("feedPill");
  if (!feeds) {
    dot.className = "dot off"; text.textContent = "Feeds off"; pill.title = "Vulnerability feeds are disabled: configuration audit only.";
    $("checkVulns").checked = false; $("checkVulns").disabled = true; $("refreshFeeds").hidden = true; return;
  }
  const kev = feeds.feeds.find((f) => f.name === "CISA KEV");
  const nvd = feeds.feeds.filter((f) => f.name.startsWith("NVD"));
  dot.className = `dot ${feeds.offline ? "warn" : "ok"}`;
  text.textContent = feeds.offline ? "Feeds offline (cache)" : kev ? `Feeds online, KEV ${kev.updated.slice(0, 10)}` : "Feeds online";
  pill.title = [
    feeds.offline ? "Offline: cached feeds only." : "Live feeds: NVD, CISA KEV, FIRST EPSS.",
    kev ? `CISA KEV: ${kev.entries} entries, updated ${kev.updated}.` : "CISA KEV downloads on first analysis.",
    nvd.length ? `NVD cached for ${plural(nvd.length, "product")}.` : "NVD downloads per product on first analysis.",
    !feeds.nvd_api_key && !feeds.offline ? "No NVD API key: the first download per product takes about a minute." : "",
  ].filter(Boolean).join("\n");
  $("refreshFeeds").hidden = !!feeds.offline;
}

/* ---------------- intake ---------------- */
async function readFile(file, dev) {
  const head = new Uint8Array(await file.slice(0, 2).arrayBuffer());
  if (head[0] === 0x50 && head[1] === 0x4b) {               // "PK": zip (e.g. SonicWall export download)
    const buf = new Uint8Array(await file.arrayBuffer());
    let bin = "";
    for (let i = 0; i < buf.length; i += 0x8000) bin += String.fromCharCode.apply(null, buf.subarray(i, i + 0x8000));
    dev.content_b64 = btoa(bin);
  } else dev.content = await file.text();
}

async function addFiles(files) {
  if (!files.length) return;
  for (const file of files) {
    const dev = { id: ++uid, name: file.name, content: "", info: null, platform: "", version: "", cpe: "",
                  cpe_custom: false, result: null, error: "", editing: false, extra: {}, output: "" };
    state.devices.push(dev);
    if (!state.selected || state.selected === "overview") state.selected = dev.id;
    if (file.size > MAX_FILE) { dev.error = "This file is larger than 10 MB."; continue; }
    try { await readFile(file, dev); } catch { dev.error = "The file could not be read."; continue; }
    renderSidebar();
    try {
      const info = await api("/api/inspect", { name: file.name, content: dev.content, content_b64: dev.content_b64 });
      dev.info = info;
      if (!info.supported) dev.error = info.error;
      else Object.assign(dev, { platform: info.platform, version: info.version || "", cpe: info.cpe || "" });
    } catch (e) { dev.error = `Inspection failed: ${e.message}`; }
  }
  const ok = files.length - state.devices.slice(-files.length).filter((d) => d.error).length;
  toast(ok === files.length ? `Added ${plural(files.length, "file")}` : `Added ${ok} of ${files.length} files`);
  renderAll();
}

/* ---------------- sidebar ---------------- */
function fwStatus(dev) {
  const r = dev.result;
  if (!r) return { cls: "", text: "Firmware not checked" };
  const v = r.vulns || [];
  if (v.some((x) => x.kev)) return { cls: "kev", text: "Actively exploited CVEs in this firmware" };
  if (v.length) return { cls: "cve", text: `${plural(v.length, "known CVE")} in this firmware` };
  if (r.cpe && !/unknown|unavailable|skipped|returned no CVEs/i.test(r.feed_note || "")) return { cls: "clean", text: "No known CVEs for this firmware" };
  return { cls: "", text: "Firmware not checked" };
}

function renderSidebar() {
  const devs = state.devices;
  $("devCount").textContent = String(devs.length);
  $("drop").classList.toggle("compact", devs.length > 0);
  $("dropTitle").textContent = devs.length ? "Drop more files" : "Drop configuration files";

  const analysed = devs.filter((d) => d.result);
  const ov = $("overviewRow");
  ov.hidden = analysed.length < 1;
  ov.classList.toggle("selected", state.selected === "overview");
  const crit = analysed.reduce((n, d) => n + d.result.counts.critical, 0);
  ov.replaceChildren(icon("grid"), h("b", { text: "Fleet overview" }),
    h("small", { text: crit ? `${plural(crit, "critical finding")}` : `${plural(analysed.length, "device")} analysed` }));

  const rack = $("rack");
  rack.replaceChildren();
  for (const dev of devs) {
    const r = dev.result;
    const plat = state.platforms.find((p) => p.id === dev.platform);
    const name = r ? r.hostname : dev.info && dev.info.hostname && dev.info.hostname !== "unknown" ? dev.info.hostname : dev.name;
    const role = (r && r.role) || (dev.info && dev.info.role) || "";
    const sub = dev.error ? "Not analysable" : [plat ? plat.label : "", dev.version].filter(Boolean).join(", ") || dev.name;
    const side = h("span", { class: "unit-side" });
    if (r) {
      const fw = fwStatus(dev);
      const lamps = h("span", { class: "lamps", "aria-hidden": "true" }, h("span", { class: `lamp fw ${fw.cls}`, title: fw.text }));
      for (const s of ["critical", "high", "medium", "low"]) lamps.append(h("span", { class: `lamp ${r.counts[s] ? "on " + s : ""}` }));
      if (devNeeds(dev).length) side.append(h("span", { class: "need-tag", title: "More information needed", text: "Info" }));
      side.append(lamps, h("span", { class: `grade ${r.grade}`, title: `Score ${r.score}/100` }, r.grade));
    } else if (!dev.error) {
      side.append(h("span", { class: "pending-tag", text: "Not analysed" }));
    }
    const label = r ? `${name}: grade ${r.grade}, ${plural(openCount(r.counts), "finding")}` : `${name}: ${sub}`;
    const li = h("li", { class: `unit${state.selected === dev.id ? " selected" : ""}${dev.error ? " error" : ""}` },
      h("button", { class: "unit-head", type: "button", "aria-label": label, "aria-current": state.selected === dev.id ? "true" : null,
                    onclick: () => select(dev.id) },
        h("span", { class: "screw" }), roleIcon(role),
        h("span", { class: "unit-name" }, h("b", { text: name }), h("small", { text: sub })),
        side, h("span", { class: "screw" })));
    if (dev.error || !dev.result || dev.editing) li.append(unitBody(dev));
    rack.append(li);
  }
  const ready = devs.filter((d) => d.info && d.info.supported).length;
  const btn = $("analyze");
  btn.disabled = !ready || state.busy;
  btn.textContent = state.busy ? "Analysing…" : ready ? `Analyse ${plural(ready, "device")}` : "Analyse devices";
  $("progress").hidden = !state.busy;
}

function unitBody(dev) {
  const body = h("div", { class: "unit-body" });
  if (dev.error && !(dev.info && dev.info.supported)) {
    body.append(h("p", { class: "err", text: dev.error }));
  } else {
    const sel = h("select", { "aria-label": "Platform", onchange: (e) => { dev.platform = e.target.value; dev.result = null; renderAll(); } },
      state.platforms.map((p) => h("option", { value: p.id, selected: p.id === dev.platform, text: p.label })));
    const ver = h("input", { value: dev.version, placeholder: "e.g. 7.2.5 or 15.2(7)E8", spellcheck: "false",
      oninput: (e) => { dev.version = e.target.value.trim(); } });
    const cpe = h("input", { value: dev.cpe, placeholder: "vendor:product", spellcheck: "false",
      oninput: (e) => { dev.cpe = e.target.value.trim(); dev.cpe_custom = true; } });
    body.append(h("label", {}, "Platform", sel), h("label", {}, "Running firmware", ver),
      h("label", { class: "wide" }, "Vulnerability lookup as (NVD vendor:product)", cpe));
    if (dev.info && dev.info.version_hint && !dev.result) body.append(h("p", { class: "hint", text: dev.info.version_hint }));
  }
  const actions = h("div", { class: "unit-actions" });
  if (dev.result) actions.append(h("button", { class: "linkish", type: "button", text: "Done", onclick: () => { dev.editing = false; renderSidebar(); } }));
  actions.append(h("button", { class: "linkish", type: "button", text: "Remove", onclick: () => removeDevice(dev.id) }));
  body.append(actions);
  return body;
}

function removeDevice(id) {
  const dev = state.devices.find((d) => d.id === id);
  state.devices = state.devices.filter((d) => d.id !== id);
  if (state.selected === id) state.selected = state.devices.length ? state.devices[0].id : null;
  if (dev) toast(`Removed ${dev.result ? dev.result.hostname : dev.name}`);
  renderAll();
}

function select(id) {
  if (state.selected !== id) { state.tab = "findings"; state.query = ""; }
  state.selected = id;
  renderAll();
}

async function analyzeAll() {
  const devs = state.devices.filter((d) => d.info && d.info.supported);
  if (!devs.length) return;
  state.busy = true; renderSidebar();
  const vulns = $("checkVulns").checked;
  $("status").textContent = vulns ? "Checking configurations and firmware. The first lookup per product can take a minute." : "Checking configurations…";
  try {
    const res = await api("/api/analyze", { check_vulns: vulns, devices: devs.map(devPayload) });
    res.results.forEach((r, i) => { devs[i].result = r.error ? null : r; if (r.error) devs[i].error = r.error; devs[i].editing = false; });
    if (res.feeds) renderFeeds(res.feeds);
    const cves = res.results.reduce((n, r) => n + ((r.vulns || []).length), 0);
    const crit = res.results.reduce((n, r) => n + (r.counts ? r.counts.critical : 0), 0);
    $("status").textContent = `Analysed ${plural(devs.length, "device")}: ${plural(crit, "critical finding")}` + (vulns ? `, ${plural(cves, "firmware CVE")}.` : ".");
    if (devs.length > 1) state.selected = "overview";
    else state.selected = devs[0].id;
    state.tab = "findings";
  } catch (e) {
    $("status").textContent = ""; toast(`Analysis failed: ${e.message}`, "error");
  } finally {
    state.busy = false; renderAll();
  }
}

function devPayload(d) {
  return { name: d.name, content: d.content, content_b64: d.content_b64, platform: d.platform, version: d.version,
           cpe: d.cpe, cpe_custom: d.cpe_custom, extra: d.extra, output: d.output };
}

async function analyzeOne(dev) {
  state.busy = true; renderSidebar();
  const vulns = $("checkVulns").checked;
  $("status").textContent = `Analysing ${dev.result ? dev.result.hostname : dev.name} again…`;
  try {
    const res = await api("/api/analyze", { check_vulns: vulns, devices: [devPayload(dev)] });
    const r = res.results[0];
    if (r.error) { dev.error = r.error; dev.result = null; } else { dev.result = r; dev.error = ""; }
    if (res.feeds) renderFeeds(res.feeds);
    dev.editing = false;
    const left = r.needs ? r.needs.length : 0;
    const n = (r.vulns || []).length;
    $("status").textContent = left ? `Analysed again. ${plural(left, "detail")} still missing.` :
      !vulns ? "Analysed again with the details you added." :
      n || (r.cpe && !r.feed_note) ? `Analysed again with the details you added: ${plural(n, "firmware CVE")}.` :
      `Analysed again. Firmware check: ${(r.feed_note || "not completed").split(". ")[0]}.`;
    state.selected = dev.id;
  } catch (e) {
    $("status").textContent = ""; toast(`Analysis failed: ${e.message}`, "error");
  } finally {
    state.busy = false; renderAll();
  }
}

/* ---------------- before / after comparison ---------------- */
function compareControl(dev) {
  const others = state.devices.filter((d) => d !== dev && d.info && d.info.supported);
  if (!others.length) return null;
  const sel = h("select", { class: "btn small", "aria-label": "Compare with another export", onchange: async (e) => {
    const other = state.devices.find((d) => String(d.id) === e.target.value);
    e.target.value = "";
    if (other) await runCompare(other, dev);
  } }, h("option", { value: "", text: "Compare with…" }),
    others.map((d) => h("option", { value: String(d.id), text: `${d.result ? d.result.hostname : d.name} (${d.name})` })));
  return sel;
}

async function runCompare(before, after) {
  state.busy = true; renderSidebar();
  $("status").textContent = "Comparing the two exports…";
  try {
    const res = await api("/api/compare", { check_vulns: $("checkVulns").checked, before: devPayload(before), after: devPayload(after) });
    if (res.error) throw new Error(res.error);
    state.compare = { before, after, res };
    state.selected = "compare";
    $("status").textContent = `Compared: ${plural(res.fixed.length, "finding")} fixed, ${plural(res.new.length, "new finding")}.`;
  } catch (e) {
    $("status").textContent = ""; toast(`Comparison failed: ${e.message}`, "error");
  } finally {
    state.busy = false; renderAll();
  }
}

async function changePdf(before, after) {
  const customer = await askCustomer(customerName(), "the change report");
  if (customer === null) return;
  try { localStorage.setItem("netaudit.customer", customer); } catch { /* storage unavailable */ }
  try {
    toast("Preparing the change report…");
    const blob = await api("/api/compare.pdf", { check_vulns: $("checkVulns").checked, before: devPayload(before), after: devPayload(after), customer });
    download(`${(after.result && after.result.hostname) || "device"}-change-report.pdf`, blob);
  } catch (e) { toast(`Change report failed: ${e.message}`, "error"); }
}

function comparePane() {
  const { before, after, res } = state.compare;
  const side = (x, label) => h("div", { class: "cmp-side" }, h("small", { text: label }),
    h("b", { text: `${x.hostname}` }), h("span", { text: `${x.source}${x.version ? ` · firmware ${x.version}` : ""}` }),
    h("span", { class: `grade ${x.grade}`, text: `${x.grade} ${x.score}/100` }));
  const head = h("div", { class: "dhead" }, h("div", { class: "dtitle" }, icon("grid", "role-icon"),
    h("div", {}, h("h2", { text: "Before / after comparison" }),
      h("div", { class: "meta" }, res.same_device ? h("span", { class: "chip", text: "Same device" })
        : h("span", { class: "chip warn", text: "Different hostname or platform: check you picked the right files" })))),
    h("div", { class: "actions" },
      h("button", { class: "btn small", type: "button", onclick: () => runCompare(after, before) }, "Swap before and after"),
      h("button", { class: "btn small primary", type: "button", onclick: () => changePdf(before, after) }, icon("download"), "PDF"),
      h("button", { class: "btn small", type: "button", onclick: () => download("netaudit-comparison.json", JSON.stringify(res, null, 2), "application/json") }, icon("download"), "JSON"),
      h("button", { class: "btn small", type: "button", onclick: () => { state.selected = after.id; renderAll(); } }, "Close")));
  const sides = h("div", { class: "cmp-sides" }, side(res.before, "Before"), h("span", { class: "cmp-arrow", text: "→" }), side(res.after, "After"));
  const list = (title, items, cls, extra) => h("section", { class: `cmp-list ${cls}` },
    h("h3", {}, title, h("span", { class: "count", text: String(items.length) })),
    items.length ? h("ul", {}, items.map((f) => h("li", {}, h("span", { class: `sev ${f.severity}`, text: SEV_LABEL[f.severity] }),
      h("span", { text: f.title }), extra ? extra(f) : null, h("code", { class: "fid", text: f.check_id }))))
      : h("p", { class: "muted", text: "None" }));
  const cves = (res.cves_fixed.length || res.cves_new.length) ? h("p", { class: "note", text:
    `Firmware CVEs: ${res.cves_fixed.length} no longer apply, ${res.cves_new.length} new.` }) : null;
  const diff = h("details", { class: "cmp-diff" }, h("summary", { text: `Configuration changes: +${res.lines_added} / -${res.lines_removed} lines (secrets hidden)` }),
    h("pre", {}, res.config_diff.map((ln) => h("span", { class: ln.startsWith("+") ? "add" : ln.startsWith("-") ? "del" : ln.startsWith("@@") ? "hunk" : "", text: ln || " " }))),
    res.config_diff_truncated ? h("p", { class: "hint", text: "Showing the first 600 lines of the difference." }) : null);
  return [head, sides,
    h("div", { class: "pane" }, cves,
      list("Fixed since the earlier export", res.fixed, "fixed"),
      list("New in the later export", res.new, "new"),
      list("Severity changed", res.severity_changed, "changed", (f) => h("span", { class: "muted", text: `was ${f.before}` })),
      h("p", { class: "muted", text: `${plural(res.unchanged.length, "finding")} unchanged.` }), diff)];
}

function devNeeds(dev) {
  if (dev.error) return [];
  return (dev.result ? dev.result.needs : dev.info && dev.info.needs) || [];
}

/* "More information needed": details the config file doesn't hold, how to get them, and a re-analyse */
function moreInfoPanel(dev) {
  const needs = devNeeds(dev);
  if (!needs.length) return null;
  const found = h("p", { class: "mi-found", role: "status" });
  const inputs = {};
  const items = needs.map((n) => {
    const cur = n.key === "version" ? dev.version : (dev.extra[n.key] || n.value || "");
    const inp = h("input", { value: cur || "", placeholder: n.placeholder || "", spellcheck: "false", "aria-label": n.label,
      oninput: (e) => setDetail(dev, n.key, e.target.value) });
    inputs[n.key] = inp;
    const cmds = (n.commands || []).length ? h("div", { class: "mi-cmds" }, h("span", { text: "Command:" }),
      n.commands.map((c) => h("button", { class: "cmd", type: "button", title: "Copy command",
        onclick: () => { navigator.clipboard && navigator.clipboard.writeText(c); toast(`Copied "${c}"`); } }, h("code", { text: c })))) : null;
    return h("li", {},
      h("div", { class: "mi-head" }, h("b", { text: n.label }), h("span", { class: "tag", text: n.needed_for })),
      h("p", { text: n.why }), h("p", { class: "mi-how", text: n.how }), cmds,
      h("label", {}, `Enter ${n.label.toLowerCase()}`, inp));
  });
  const pasteHint = (needs.find((n) => n.paste_hint) || {}).paste_hint;
  const hasCmds = needs.some((n) => (n.commands || []).length);
  const ta = h("textarea", { rows: "5", spellcheck: "false", placeholder: hasCmds ? "Paste the command output here" : "Paste the page text here",
    "aria-label": "Command output", oninput: (e) => { dev.output = e.target.value; } });
  ta.value = dev.output || "";
  const read = h("button", { class: "btn small", type: "button", text: hasCmds ? "Read details from output" : "Read details from text", onclick: async () => {
    if (!ta.value.trim()) return toast("Paste the text first", "error");
    try {
      const got = await api("/api/extract", { platform: dev.platform, text: ta.value });
      const keys = Object.keys(got);
      if (!keys.length) { found.textContent = "Nothing recognised in that text. Check it's the output or page named above, or type the values instead."; return; }
      keys.forEach((k) => { setDetail(dev, k, got[k]); if (inputs[k]) inputs[k].value = got[k]; });
      found.textContent = "Found " + keys.map((k) => `${k} ${got[k]}`).join(" and ") + ".";
    } catch (e) { toast(`Couldn't read the output: ${e.message}`, "error"); }
  } });
  const go = h("button", { class: "btn primary small", type: "button", disabled: state.busy,
    text: dev.result ? "Apply and analyse again" : "Apply and analyse", onclick: () => analyzeOne(dev) });
  return h("section", { class: "moreinfo", "aria-labelledby": `mi-${dev.id}` },
    h("div", { class: "mi-title" }, icon("alert"), h("div", {},
      h("h3", { id: `mi-${dev.id}`, text: "More information needed" }),
      h("p", { text: "The configuration file doesn't contain everything needed for a complete analysis of this device. " +
        "Get these details from the device, add them here, and analyse again." }))),
    h("ol", { class: "mi-list" }, items),
    h("details", { class: "mi-paste", open: dev.output ? "" : null },
      h("summary", { text: hasCmds ? "Or paste the command output and let netaudit read it" : "Or paste the device's status page and let netaudit read it" }),
      h("p", { class: "hint", text: `${pasteHint ? pasteHint + " " : ""}Only the model, manufacturer and version are taken from it; the pasted text isn't stored.` }),
      ta, h("div", { class: "mi-row" }, read, found)),
    h("div", { class: "mi-actions" }, go));
}

function setDetail(dev, key, value) {
  value = String(value || "").trim();
  if (key === "version") dev.version = value;
  else if (value) dev.extra[key] = value; else delete dev.extra[key];
}

/* ---------------- detail ---------------- */
function renderAll() { renderSidebar(); renderDetail(); }

function renderDetail() {
  const pane = $("detail");
  if (state.selected === "overview") return pane.replaceChildren(...overviewPane());
  if (state.selected === "compare" && state.compare) return pane.replaceChildren(...comparePane());
  const dev = state.devices.find((d) => d.id === state.selected);
  if (!dev) return pane.replaceChildren(welcome());
  if (!dev.result) return pane.replaceChildren(pendingPane(dev));
  pane.replaceChildren(...devicePane(dev));
}

function welcome() {
  const list = h("details", { class: "platforms" }, h("summary", { text: `Supported platforms (${state.platforms.length})` }),
    h("div", { class: "chips" }, state.platforms.map((p) => h("span", { class: "chip", text: p.label }))));
  const art = h("div", { class: "empty-art", "aria-hidden": "true" });
  const ns = "http://www.w3.org/2000/svg", svg = document.createElementNS(ns, "svg");
  svg.setAttribute("viewBox", "0 0 260 220");
  [[20, 30], [20, 82], [20, 134]].forEach(([x, y], i) => {
    const r = document.createElementNS(ns, "rect");
    Object.entries({ x, y, width: 220, height: 40, rx: 5, fill: "none", stroke: "currentColor", "stroke-width": 1.5 }).forEach(([k, v]) => r.setAttribute(k, v));
    svg.append(r);
    [0, 1, 2].forEach((j) => { const c = document.createElementNS(ns, "circle");
      Object.entries({ cx: 196 + j * 12, cy: y + 20, r: 3.5, fill: i === 0 && j === 0 ? "var(--ok)" : "currentColor" }).forEach(([k, v]) => c.setAttribute(k, v)); svg.append(c); });
    const l = document.createElementNS(ns, "path"); l.setAttribute("d", `M${x + 18} ${y + 20}h${90 - i * 18}`);
    l.setAttribute("stroke", "currentColor"); l.setAttribute("stroke-width", "5"); l.setAttribute("stroke-linecap", "round"); svg.append(l);
  });
  art.append(svg);
  return h("div", { class: "empty" },
    h("div", {},
      h("h2", { text: "Review a device's configuration" }),
      h("p", { class: "lede", text: "Find misconfigurations, the corrected configuration for each one, and known vulnerabilities in the running firmware." }),
      h("ol", { class: "steps" },
        h("li", {}, h("div", {}, h("b", { text: "Export the configuration" }), h("span", { text: "A running config, backup file or export from the device." }))),
        h("li", {}, h("div", {}, h("b", { text: "Drop it into the devices panel" }), h("span", { text: "Each file becomes a unit in the rack, with its platform detected." }))),
        h("li", {}, h("div", {}, h("b", { text: "Confirm the firmware and analyse" }), h("span", { text: "Enter the exact running version so CVEs match your release." })))),
      list),
    art);
}

function pendingPane(dev) {
  const msg = dev.error ? dev.error : "Check the platform and the running firmware version in the devices panel, then choose Analyse.";
  return h("div", { class: "empty" }, h("div", {},
    h("h2", { text: dev.error ? `${dev.name} can't be analysed` : `${(dev.info && dev.info.hostname) || dev.name} is ready` }),
    h("p", { class: "lede", text: msg }),
    dev.error ? h("div", {},
      h("p", { class: "lede", text: "Supported platforms:" }),
      h("div", { class: "chips" }, state.platforms.map((p) => h("span", { class: "chip", text: p.label }))),
      h("p", {}, h("button", { class: "btn", type: "button", text: "Remove this file", onclick: () => removeDevice(dev.id) })))
              : devNeeds(dev).length ? h("div", {}, moreInfoPanel(dev),
                  h("button", { class: "linkish", type: "button", text: "Analyse without these details", disabled: state.busy, onclick: analyzeAll }))
              : h("button", { class: "btn primary", type: "button", text: "Analyse now", disabled: state.busy, onclick: analyzeAll })));
}

function sevBar(counts, cls = "sevbar") {
  const total = openCount(counts) || 1;
  const bar = h("div", { class: cls, role: "img",
    "aria-label": ["critical", "high", "medium", "low"].map((s) => `${counts[s]} ${s}`).join(", ") });
  for (const s of ["critical", "high", "medium", "low"]) if (counts[s]) {
    const seg = h("span", { class: s });
    seg.style.width = `${(counts[s] / total) * 100}%`;
    bar.append(seg);
  }
  return bar;
}

function devicePane(dev) {
  const r = dev.result, c = r.counts, fw = fwStatus(dev), v = r.vulns || [];
  const plat = state.platforms.find((p) => p.id === r.vendor);
  const head = h("div", { class: "dhead" },
    h("div", { class: "dtitle" }, roleIcon(r.role),
      h("div", {}, h("h2", { text: r.hostname }),
        h("div", { class: "meta" },
          plat ? h("span", { class: "chip", text: plat.label }) : null,
          r.role ? h("span", { class: "chip", text: r.role }) : null,
          r.model ? h("span", { class: "chip", text: r.model }) : null,
          h("span", { class: "chip", text: r.version ? `Firmware ${r.version}` : "Firmware unknown" })))),
    h("div", { class: "actions" },
      h("button", { class: "btn small", type: "button", onclick: () => { dev.editing = true; renderSidebar(); } }, "Edit details"),
      compareControl(dev),
      h("button", { class: "btn small", type: "button", onclick: () => download(`${r.hostname}-remediation.${r.script_ext}`, r.script) }, icon("download"), "Remediation script"),
      h("button", { class: "btn small", type: "button", onclick: () => downloadReport("pdf", r) }, icon("download"), "PDF report"),
      h("button", { class: "btn small", type: "button", onclick: () => downloadReport("html", r) }, icon("download"), "HTML"),
      h("button", { class: "btn small", type: "button", onclick: () => downloadReport("xlsx", r) }, icon("download"), "Excel")));

  const kev = v.filter((x) => x.kev).length;
  const fwTile = h("div", { class: `fw-tile ${kev ? "kev" : ""}` }, icon(kev || v.length ? "alert" : "shield", "role-icon"),
    h("div", {}, h("b", { text: v.length ? `${plural(v.length, "known CVE")}` : fw.cls === "clean" ? "No known CVEs" : "Firmware not checked" }),
      h("small", { text: kev ? `${kev} actively exploited (CISA KEV)` : v.length ? "None in CISA KEV"
        : devNeeds(dev).length ? "More information needed, see below" : r.version || "Enter the firmware version" })));
  const posture = h("div", { class: "posture" },
    h("div", { class: "score-tile" }, h("span", { class: `grade ${r.grade}`, text: r.grade }),
      h("p", {}, h("b", { text: `${r.score}/100` }), "Configuration score")),
    h("div", {}, sevBar(c), h("div", { class: "legend" },
      ["critical", "high", "medium", "low"].map((s) => h("span", {}, h("i", { class: s }), `${c[s]} ${s}`)))),
    fwTile);

  const gaps = (r.coverage || []).filter((x) => x.status === "limited" || x.status === "not_covered").length;
  const nctl = (r.compliance || []).reduce((n, fw) => n + fw.controls.length, 0);
  const tabs = [["findings", "Misconfigurations", openCount(c)], ["vulns", "Vulnerabilities", v.length],
    ["compliance", "Compliance", nctl ? (r.compliance.find((fw) => fw.id === (state.fw || "nist")) || r.compliance[0]).controls.length : 0],
    ["coverage", "Coverage", gaps || null], ["script", "Remediation script", null]];
  const tablist = h("div", { class: "tabs", role: "tablist", "aria-label": "Device results" });
  tabs.forEach(([id, label, n], i) => {
    const t = h("button", { class: "tab", role: "tab", type: "button", id: `tab-${id}`, "aria-selected": String(state.tab === id),
      "aria-controls": "tabpanel", tabindex: state.tab === id ? "0" : "-1", onclick: () => { state.tab = id; renderDetail(); } },
      label, n !== null ? h("span", { class: "count", text: String(n) }) : null);
    t.addEventListener("keydown", (e) => {
      if (e.key !== "ArrowRight" && e.key !== "ArrowLeft") return;
      const next = tabs[(i + (e.key === "ArrowRight" ? 1 : tabs.length - 1)) % tabs.length][0];
      state.tab = next; renderDetail(); $(`tab-${next}`).focus();
    });
    tablist.append(t);
  });
  const body = h("div", { class: "pane", role: "tabpanel", id: "tabpanel", "aria-labelledby": `tab-${state.tab}` });
  if (state.tab === "findings") body.append(...findingsPane(r));
  else if (state.tab === "vulns") body.append(...vulnsPane(r));
  else if (state.tab === "compliance") body.append(...compliancePane(r));
  else if (state.tab === "coverage") body.append(...coveragePane(r));
  else body.append(...scriptPane(r));
  return [head, posture, moreInfoPanel(dev), tablist, body].filter(Boolean);
}

function findingsPane(r) {
  const all = r.findings;
  const counts = {}; SEVS.forEach((s) => { counts[s] = all.filter((f) => f.severity === s).length; });
  const list = h("div");
  const draw = () => {
    const q = state.query.toLowerCase();
    const shown = all.filter((f) => state.sev.has(f.severity) &&
      (!q || [f.title, f.check_id, f.evidence, f.category, f.recommendation, ctlText(f)].join(" ").toLowerCase().includes(q)));
    list.replaceChildren();
    if (!shown.length) {
      list.append(h("p", { class: "nothing", text: all.length ? "No findings match these filters." : "No misconfigurations found by the current checks." }));
      return;
    }
    for (const s of SEVS) {
      const items = shown.filter((f) => f.severity === s);
      if (!items.length) continue;
      list.append(h("div", { class: "group-head" }, h("span", { class: `sev ${s}`, text: SEV_LABEL[s] }), plural(items.length, "finding")));
      for (const f of items) list.append(findingRow(f, s === "critical"));
    }
  };
  const toolbar = h("div", { class: "toolbar" });
  for (const s of SEVS) {
    if (!counts[s]) continue;
    toolbar.append(h("button", { class: `filter ${s}`, type: "button", "aria-pressed": String(state.sev.has(s)),
      onclick: (e) => { state.sev.has(s) ? state.sev.delete(s) : state.sev.add(s); e.currentTarget.setAttribute("aria-pressed", String(state.sev.has(s))); draw(); } },
      SEV_LABEL[s], h("b", { text: String(counts[s]) })));
  }
  const input = h("input", { type: "search", placeholder: "Search findings", value: state.query, "aria-label": "Search findings",
    oninput: (e) => { state.query = e.target.value; draw(); } });
  toolbar.append(h("div", { class: "search" }, icon("search"), input),
    h("button", { class: "btn small ghost", type: "button", text: "Expand all",
      onclick: (e) => { const open = e.currentTarget.textContent === "Expand all";
        list.querySelectorAll("details.finding").forEach((d) => { d.open = open; });
        e.currentTarget.textContent = open ? "Collapse all" : "Expand all"; } }));
  draw();
  return [toolbar, list];
}

const FW_SHORT = { nist: "NIST 800-53", pci: "PCI DSS", iso: "ISO 27001", cis: "CIS" };
const FW_NAME = { nist: "NIST SP 800-53 Rev. 5", pci: "PCI DSS v4.0.1", iso: "ISO/IEC 27001:2022 Annex A", cis: "CIS Controls v8.1" };
function ctlText(f) {
  return f.controls ? Object.entries(f.controls).map(([fw, ids]) => `${FW_SHORT[fw]} ${ids.join(" ")}`).join(" ") : "";
}

const COV_WORD = { issues: "Issues found", clean: "No issues", limited: "Not fully assessed", not_covered: "Not assessed" };
function coveragePane(r) {
  const cov = r.coverage || [];
  const gaps = cov.filter((c) => c.status === "limited" || c.status === "not_covered");
  const out = [h("p", { class: "rec", text: "What netaudit could check for this device. A report that only lists problems can't show " +
    "what wasn't looked at, so areas that couldn't be assessed are listed here and in the PDF." })];
  if (gaps.length) out.push(h("p", { class: "note", text: `${plural(gaps.length, "area")} not fully assessed: ` +
    gaps.map((g) => g.label).join(", ") + ". Review these manually or add the missing details." }));
  const tb = h("tbody", {}, cov.map((c) => h("tr", {},
    h("td", { text: c.label }), h("td", {}, h("span", { class: `cov ${c.status}`, text: COV_WORD[c.status] || c.status })),
    h("td", { text: c.detail }))));
  out.push(h("table", { class: "data" }, h("thead", {}, h("tr", {}, h("th", { text: "Area" }), h("th", { text: "Result" }),
    h("th", { text: "Detail" }))), tb));
  const chk = r.checks || [];
  if (chk.length) {
    const nIssue = chk.filter((c) => c.result === "issue").length;
    const mode = state.chkMode || "all";
    const shown = chk.filter((c) => mode === "all" || (mode === "issue") === (c.result === "issue"));
    const btn = (m, label, n) => h("button", { class: "filter toggle", type: "button", "aria-pressed": String(mode === m),
      onclick: () => { state.chkMode = m; renderDetail(); } }, label, h("span", { class: "count", text: String(n) }));
    out.push(h("h3", { class: "chk-head", text: "Checks performed" }),
      h("p", { class: "rec", text: "Every automated check run on this device. \u201cNo issue\u201d means the check ran and raised " +
        "nothing; for checks that only apply when a feature is configured (e.g. VPN policies) it can also mean the feature isn't used." }),
      h("div", { class: "toolbar" }, btn("all", "All", chk.length), btn("issue", "Issue", nIssue), btn("no_issue", "No issue", chk.length - nIssue)),
      h("table", { class: "data" }, h("thead", {}, h("tr", {}, h("th", { text: "Check" }), h("th", { text: "What it looks for" }),
        h("th", { text: "Result" }))), h("tbody", {}, shown.map((c) => h("tr", {},
          h("td", {}, h("code", { text: c.id })), h("td", { text: c.title }),
          h("td", {}, h("span", { class: `cov ${c.result === "issue" ? "issues" : "clean"}`, text: c.result === "issue" ? "Issue" : "No issue" })))))));
  }
  return out;
}

function compliancePane(r) {
  const fws = (r.compliance || []).filter((fw) => fw.controls.length);
  if (!fws.length) return [h("p", { class: "nothing", text: "No findings to map to compliance frameworks." })];
  if (!fws.some((fw) => fw.id === state.fw)) state.fw = fws[0].id;
  const fw = fws.find((x) => x.id === state.fw);
  const pick = h("div", { class: "toolbar" }, fws.map((x) => h("button", { class: "filter toggle", type: "button",
    "aria-pressed": String(x.id === state.fw), onclick: () => { state.fw = x.id; renderDetail(); } },
    x.name, h("span", { class: "count", text: String(x.controls.length) }))));
  const tb = h("tbody", {}, fw.controls.map((c) => h("tr", {},
    h("td", {}, h("code", { text: c.id })), h("td", { text: c.title }),
    h("td", {}, c.findings.map((i) => r.findings[i]).filter(Boolean).map((f) =>
      h("div", { class: "cref" }, h("span", { class: `sev ${f.severity}`, text: SEV_LABEL[f.severity] }), f.title))))));
  return [h("p", { class: "rec", text: "Controls each finding is evidence against, by framework. This is a mapping to help " +
    "auditors and owners, not a certification result." }), pick,
    h("table", { class: "data" }, h("thead", {}, h("tr", {}, h("th", { text: "Control" }), h("th", { text: "Requirement" }),
      h("th", { text: "Findings" }))), tb)];
}

function acceptRisk(dev, f) {
  const until = new Date(Date.now() + 90 * 864e5).toISOString().slice(0, 10);
  const max = new Date(Date.now() + 365 * 864e5).toISOString().slice(0, 10);
  const reason = h("textarea", { rows: "3", maxlength: "500", required: "", placeholder: "Why this is acceptable for now, and any compensating control" });
  const owner = h("input", { maxlength: "80", value: state.me || "", placeholder: "Name or team responsible" });
  const exp = h("input", { type: "date", value: until, min: new Date(Date.now() + 864e5).toISOString().slice(0, 10), max });
  const err = h("p", { class: "dlg-err", role: "alert" });
  const dlg = h("dialog", { class: "dlg" }, h("form", { method: "dialog" },
    h("h3", { text: "Accept this risk" }),
    h("p", { class: "hint", text: `${f.title} on ${dev.result.hostname}. The finding stays in every report, labelled as accepted, ` +
      "and stops lowering the score until the expiry date. It applies to later audits of this device too." }),
    h("label", {}, "Reason", reason), h("label", {}, "Owner", owner), h("label", {}, "Expires (at most one year)", exp), err,
    h("div", { class: "dlg-actions" },
      h("button", { class: "btn", value: "cancel", type: "submit", formnovalidate: "" }, "Cancel"),
      h("button", { class: "btn primary", type: "button", onclick: async () => {
        try {
          await api("/api/risks/accept", { hostname: dev.result.hostname, check_id: f.check_id, title: f.title,
            reason: reason.value, owner: owner.value, expires: exp.value });
          dlg.close(); dlg.remove(); toast("Risk accepted"); analyzeOne(dev);
        } catch (e) { err.textContent = e.message; }
      } }, "Accept risk"))));
  document.body.append(dlg);
  dlg.addEventListener("close", () => dlg.remove());
  dlg.showModal();
  reason.focus();
}

async function revokeRisk(dev, id) {
  try { await api("/api/risks/revoke", { id }); toast("Acceptance revoked"); if (dev) analyzeOne(dev); }
  catch (e) { toast(`Couldn't revoke: ${e.message}`, "error"); }
}

function findingRow(f, open) {
  const body = h("div", { class: "fbody" },
    h("div", {}, h("h4", { text: "Evidence" + (f.line ? ` (line ${f.line})` : "") }), h("div", { class: "evidence", text: f.evidence })));
  if (f.table && f.table.rows && f.table.rows.length) {
    const cols = f.table.columns || [];
    body.append(h("div", { class: "span-all" }, h("h4", { text: `Affected items (${f.table.rows.length})` }),
      h("div", { class: "items-wrap" }, h("table", { class: "items" },
        h("thead", {}, h("tr", {}, ...cols.map((c) => h("th", { text: c })))),
        h("tbody", {}, ...f.table.rows.map((row) => h("tr", {}, ...row.map((v, i) =>
          h("td", { class: cols[i] === "Status" && v === "Disabled" ? "off" : null, text: String(v) })))))))));
  }
  body.append(h("div", {}, h("h4", { text: "What to do" }), h("p", { class: "rec", text: f.recommendation })));
  if (f.fix) body.append(h("div", {}, h("h4", { text: "Suggested configuration" }), codebox(f.fix)));
  if (f.controls) body.append(h("div", { class: "span-all" }, h("h4", { text: "Standards" }),
    h("div", { class: "std" }, Object.entries(f.controls).map(([fw, ids]) =>
      h("span", { class: "stdchip", title: FW_NAME[fw] || fw }, h("b", { text: FW_SHORT[fw] || fw }), ids.join(", "))))));
  const dev = state.devices.find((d) => d.id === state.selected);
  const acc = f.accepted;
  if (acc) body.append(h("div", { class: "span-all accbox" + (acc.expired ? " expired" : "") },
    h("h4", { text: acc.expired ? "Risk acceptance expired" : "Risk accepted" }),
    h("p", { text: `${acc.owner} accepted this until ${acc.expires}: ${acc.reason.replace(/[.\s]*$/, ".")}` +
      (acc.expired ? " It has expired, so the finding counts again." : " It no longer lowers the score while the acceptance is valid.") }),
    h("button", { class: "btn small", type: "button", onclick: () => revokeRisk(dev, acc.id) }, "Revoke acceptance")));
  else if (dev && dev.result && f.severity !== "info") body.append(h("div", { class: "span-all" },
    h("button", { class: "linkish", type: "button", onclick: () => acceptRisk(dev, f) }, "Accept this risk…")));
  return h("details", { class: "finding" + (acc && !acc.expired ? " is-accepted" : ""), open },
    h("summary", {}, h("span", { class: `sev ${f.severity}`, text: SEV_LABEL[f.severity] }), h("span", { class: "ftitle", text: f.title }),
      /\((rule disabled|rules not in effect)\)/.test(f.title)
        ? h("span", { class: "tag", text: f.title.includes("disabled") ? "rule disabled" : "not in effect" }) : null,
      acc ? h("span", { class: "tag" + (acc.expired ? " warn" : ""), text: acc.expired ? "acceptance expired" : `accepted until ${acc.expires}` }) : null,
      h("span", { class: "fid", text: f.check_id }), icon("chevron", "chev")), body);
}

function vulnsPane(r) {
  const out = [];
  if (r.feed_note) out.push(h("p", { class: "note", text: r.feed_note }));
  const all = r.vulns || [];
  if (!all.length) {
    if (!r.feed_note) out.push(h("p", { class: "nothing", text: r.vendor === "aruba_instant_on"
      ? `No CVEs in NVD (${r.cpe || "no model"}) or HPE Instant On advisories match version ${r.version}.`
      : `No CVEs in NVD match ${r.cpe || "this product"} at version ${r.version}. Feeds can lag vendor advisories, so also check the vendor's security advisories.` }));
    return out;
  }
  const kev = all.filter((x) => x.kev), inUse = all.filter((x) => x.relevance === "in_use");
  const fixed = all.filter((x) => x.fixed_in).map((x) => x.fixed_in);
  const byModel = all.every((x) => x.match === "model");
  out.push(h("div", { class: "vsummary" },
    h("b", { text: byModel ? `${plural(all.length, "known CVE")} listed for ${r.model || "this model"}`
      : all.every((x) => x.match === "unassessed") ? `${plural(all.length, "known CVE")} not assessed by the vendor for ${r.version} (treat as affected)`
      : `${plural(all.length, "known CVE")} affect ${r.version}` }),
    kev.length ? h("span", { class: "kev", text: `${kev.length} actively exploited` }) : null,
    inUse.length ? h("span", { text: `${inUse.length} tied to features enabled in this config` }) : null,
    fixed.length ? h("span", { text: byModel ? `Manufacturer's fixed firmware: ${maxVersion(fixed)} (ask the ISP)` : `Upgrade target: ${maxVersion(fixed)} or later` }) : null));
  const table = h("table", { class: "data" });
  const tbody = h("tbody");
  const draw = () => {
    tbody.replaceChildren();
    const shown = all.filter((x) => (!state.kevOnly || x.kev) && (!state.inUseOnly || x.relevance === "in_use"));
    if (!shown.length) { tbody.append(h("tr", {}, h("td", { colspan: "8", class: "nothing", text: "No CVEs match these filters." }))); return; }
    for (const x of shown) {
      const prioCls = { "Patch now": "now", High: "high", Planned: "planned", Low: "low" }[x.priority];
      const more = h("tr", { class: "more", hidden: true }, h("td", { colspan: "8" }, h("div", { class: "vmore" },
        h("p", {}, h("strong", { text: "Remediation: " }), x.remediation),
        h("p", { text: x.summary }),
        x.source ? h("p", {}, h("strong", { text: "Matched from: " }), x.source + (x.affected_range ? ` (affected: ${x.affected_range})` : "")) : null,
        h("p", {}, "Sources: ", ...[x.nvd, ...(x.advisories || [])].flatMap((u, i) =>
          [i ? ", " : "", h("a", { href: u, target: "_blank", rel: "noopener noreferrer", text: i ? `advisory ${i}` : "NVD" })])))));
      const btn = h("button", { class: "linkish", type: "button", text: "Details", "aria-expanded": "false",
        onclick: () => { more.hidden = !more.hidden; btn.setAttribute("aria-expanded", String(!more.hidden)); btn.textContent = more.hidden ? "Details" : "Hide"; } });
      tbody.append(h("tr", {},
        h("td", {}, h("span", { class: `prio ${prioCls}`, text: x.priority })),
        h("td", {}, h("a", { href: x.nvd, target: "_blank", rel: "noopener noreferrer", class: "mono", text: x.id })),
        h("td", { text: x.score != null ? `${x.score} ${x.severity.toLowerCase()}` : "n/a" }),
        h("td", {}, x.kev ? h("span", { class: "kev", text: x.ransomware ? "KEV, ransomware" : "KEV" }) : "No"),
        h("td", { text: x.epss != null ? `${(x.epss * 100).toFixed(1)}%` : "n/a" }),
        h("td", { class: "mono", text: x.fixed_in || (x.last_affected ? `after ${x.last_affected}` : "advisory") }),
        h("td", { class: x.relevance === "in_use" ? "rel-in" : "rel-no", text: x.relevance_note || "Not determined" }),
        h("td", {}, btn)), more);
    }
  };
  const toolbar = h("div", { class: "toolbar" },
    h("button", { class: "filter toggle", type: "button", "aria-pressed": String(state.kevOnly),
      onclick: (e) => { state.kevOnly = !state.kevOnly; e.currentTarget.setAttribute("aria-pressed", String(state.kevOnly)); draw(); } },
      "Actively exploited only"),
    h("button", { class: "filter toggle", type: "button", "aria-pressed": String(state.inUseOnly),
      onclick: (e) => { state.inUseOnly = !state.inUseOnly; e.currentTarget.setAttribute("aria-pressed", String(state.inUseOnly)); draw(); } },
      "Enabled features only"));
  table.append(h("thead", {}, h("tr", {}, ["Priority", "CVE", "CVSS", "Exploited", "EPSS", "Fixed in", "In this config", ""].map((t) => h("th", { text: t })))), tbody);
  draw();
  out.push(toolbar, h("div", { class: "table-wrap" }, table));
  return out;
}

function scriptPane(r) {
  return [
    h("div", { class: "toolbar" },
      h("p", { class: "rec", text: "Firmware actions first, then fixes by severity. Replace every <PLACEHOLDER>, review each change, and apply in a maintenance window with console access." }),
      h("div", { class: "actions" },
        h("button", { class: "btn small", type: "button", onclick: () => copyText(r.script, "Script") }, icon("copy"), "Copy"),
        h("button", { class: "btn small primary", type: "button", onclick: () => download(`${r.hostname}-remediation.${r.script_ext}`, r.script) }, icon("download"), "Download"))),
    codebox(r.script, true),
  ];
}

function overviewPane() {
  const devs = state.devices.filter((d) => d.result);
  const sum = (s) => devs.reduce((n, d) => n + d.result.counts[s], 0);
  const exploited = devs.filter((d) => (d.result.vulns || []).some((x) => x.kev)).length;
  const head = h("div", { class: "dhead" }, h("div", { class: "dtitle" }, icon("grid", "role-icon"),
    h("div", {}, h("h2", { text: "Fleet overview" }), h("div", { class: "meta" }, h("span", { class: "chip", text: `${plural(devs.length, "device")} analysed` })))),
    h("div", { class: "actions" }, h("button", { class: "btn small primary", type: "button", onclick: () => downloadReport("pdf") }, icon("download"), "PDF report for all"),
      h("button", { class: "btn small", type: "button", onclick: () => downloadReport("html") }, icon("download"), "HTML"),
      h("button", { class: "btn small", type: "button", onclick: () => downloadReport("xlsx") }, icon("download"), "Excel"),
      h("button", { class: "btn small", type: "button", onclick: () => download("netaudit-results.json", JSON.stringify(devs.map((d) => d.result), null, 2), "application/json") }, icon("download"), "JSON")));
  const stats = h("div", { class: "stats" },
    h("div", { class: "stat" }, h("small", { text: "Critical findings" }), h("b", { class: sum("critical") ? "critical" : "", text: String(sum("critical")) })),
    h("div", { class: "stat" }, h("small", { text: "High findings" }), h("b", { text: String(sum("high")) })),
    h("div", { class: "stat" }, h("small", { text: "Devices with exploited CVEs" }), h("b", { class: exploited ? "critical" : "", text: String(exploited) })),
    h("div", { class: "stat" }, h("small", { text: "Lowest score" }), h("b", { text: devs.length ? String(Math.min(...devs.map((d) => d.result.score))) : "-" })));
  const rows = devs.slice().sort((a, b) => a.result.score - b.result.score).map((d) => {
    const r = d.result, v = r.vulns || [], kev = v.filter((x) => x.kev).length;
    const plat = state.platforms.find((p) => p.id === r.vendor);
    return h("tr", { class: "clickable", tabindex: "0", onclick: () => select(d.id), onkeydown: (e) => { if (e.key === "Enter") select(d.id); } },
      h("td", {}, h("span", { class: "dtitle" }, roleIcon(r.role, "role-icon mini"), h("b", { text: r.hostname }))),
      h("td", { text: plat ? plat.label : r.vendor }),
      h("td", { class: "mono", text: r.version || "unknown" }),
      h("td", {}, h("span", { class: `grade ${r.grade}`, text: r.grade }), ` ${r.score}`),
      h("td", {}, sevBar(r.counts, "mini-bar")),
      h("td", {}, String(v.length), kev ? " " : null, kev ? h("span", { class: "kev", text: `${kev} actively exploited` }) : null));
  });
  const table = h("div", { class: "table-wrap" }, h("table", { class: "data" },
    h("thead", {}, h("tr", {}, ["Device", "Platform", "Firmware", "Grade", "Findings", "CVEs"].map((t) => h("th", { text: t })))),
    h("tbody", {}, rows)));
  const reuse = devs.filter((d) => d.result.findings.some((f) => f.check_id === "FLEET-CRED-001" || f.check_id === "FLEET-SNMP-001"));
  const fleetNote = reuse.length ? h("p", { class: "note", text: `Credentials or SNMP communities are reused across ${plural(reuse.length, "device")}: ` +
    reuse.map((d) => d.result.hostname).join(", ") + ". See each device's Authentication and SNMP findings (values are never shown)." }) : null;
  const byName = {};
  devs.forEach((d) => { (byName[d.result.hostname] = byName[d.result.hostname] || []).push(d); });
  const twins = Object.entries(byName).filter(([, ds]) => ds.length > 1);
  const twinNote = twins.length ? h("p", { class: "note", text: twins.map(([n, ds]) => `${ds.length} files are exports of ${n}`).join("; ") +
    ". They are treated as versions of one device, not separate devices. Open one and use \u201cCompare with\u2026\u201d to see what changed." }) : null;
  return [head, h("div", { class: "pane" }, twinNote, fleetNote, stats, table)];
}

function maxVersion(list) {
  const tok = (s) => (s.toLowerCase().match(/\d+|[a-z]+/g) || []).map((t) => (/^\d+$/.test(t) ? +t : t));
  const cmp = (a, b) => { const x = tok(a), y = tok(b); for (let i = 0; i < Math.max(x.length, y.length); i++) {
    const p = x[i] ?? 0, q = y[i] ?? 0; if (p === q) continue;
    if (typeof p === typeof q) return p < q ? -1 : 1; return typeof p === "number" ? -1 : 1; } return 0; };
  return list.reduce((m, v) => (cmp(v, m) > 0 ? v : m));
}

function askCustomer(current, what) {
  return new Promise((resolve) => {
    const input = h("input", { id: "custName", maxlength: "120", value: current, placeholder: "e.g. Acme Pvt Ltd", autocomplete: "organization" });
    const dlg = h("dialog", { class: "dlg" },
      h("form", { method: "dialog" },
        h("h3", { text: "PDF report" }),
        h("p", { class: "dlg-text", text: `Report for ${what}. The customer name appears on the cover as "Prepared for"; leave it empty to omit it.` }),
        h("div", { class: "field" }, h("label", { for: "custName", text: "Customer name" }), h("div", { class: "input" }, input)),
        h("div", { class: "dlg-actions" },
          h("button", { class: "btn ghost", type: "button", text: "Cancel", onclick: () => { dlg.close(); resolve(null); } }),
          h("button", { class: "btn primary", type: "submit", text: "Download PDF" }))));
    dlg.querySelector("form").addEventListener("submit", (e) => { e.preventDefault(); dlg.close(); resolve(input.value.trim()); });
    dlg.addEventListener("cancel", () => resolve(null));
    dlg.addEventListener("close", () => dlg.remove());
    document.body.append(dlg);
    dlg.showModal();
    input.select();
  });
}

function customerName() {
  try { return localStorage.getItem("netaudit.customer") || ""; } catch { return ""; }
}

async function downloadReport(kind = "pdf", only = null) {
  const results = only ? [only] : state.devices.filter((d) => d.result).map((d) => d.result);
  const base = only ? `${only.hostname}-report` : "netaudit-report";
  let customer = customerName();
  if (kind === "pdf") {
    const asked = await askCustomer(customer, only ? only.hostname : `${results.length} devices`);
    if (asked === null) return;
    customer = asked;
    try { localStorage.setItem("netaudit.customer", customer); } catch { /* storage unavailable */ }
  }
  try {
    toast(kind === "pdf" ? "Preparing the PDF…" : "Preparing the report…");
    const blob = await api(kind === "pdf" ? "/api/report.pdf" : kind === "xlsx" ? "/api/report.xlsx" : "/api/report", { results, customer });
    download(`${base}.${kind}`, blob);
  } catch (e) { toast(`Report failed: ${e.message}`, "error"); }
}

/* ---------------- wiring ---------------- */
function wire() {
  $("dropIcon").replaceWith(icon("upload"));
  $("lockIcon").replaceWith(icon("lock"));
  $("refreshFeeds").append(icon("refresh"));
  const drop = $("drop");
  ["dragenter", "dragover"].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.add("over"); }));
  ["dragleave", "drop"].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.remove("over"); }));
  drop.addEventListener("drop", (e) => addFiles([...e.dataTransfer.files]));
  $("fileInput").addEventListener("change", (e) => { addFiles([...e.target.files]); e.target.value = ""; });
  $("addBtn").addEventListener("click", () => $("fileInput").click());
  $("analyze").addEventListener("click", analyzeAll);
  $("overviewRow").addEventListener("click", () => select("overview"));
  $("refreshFeeds").addEventListener("click", async () => {
    toast("Refreshing CISA KEV; NVD refreshes on the next analysis");
    try { const r = await api("/api/feeds/refresh", {}); renderFeeds(r.feeds);
      if (r.errors && r.errors.length) toast(`Feed refresh problem: ${r.errors.join("; ")}`, "error"); }
    catch (e) { toast(`Feed refresh failed: ${e.message}`, "error"); }
  });
  $("signOut").addEventListener("click", async () => {
    try { await fetch("/api/logout", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" }); } catch {}
    location.replace("/login");
  });
  window.addEventListener("beforeunload", (e) => { if (state.devices.some((d) => d.result)) { e.preventDefault(); e.returnValue = ""; } });
}

(async function init() {
  wire();
  try {
    const st = await api("/api/status");
    state.platforms = st.platforms;
    state.me = st.user || "";
    renderFeeds(st.feeds);
    if (st.ot) { $("otLink").hidden = false; $("otLink").prepend(icon("grid")); }
    if (st.auth && st.user) {
      $("userBox").hidden = false; $("userName").textContent = st.user;
      $("avatar").textContent = st.user.slice(0, 2).toUpperCase();
    }
    if (st.role) {   // admins manage users and branding; analysts can change their own password
      const admin = st.role === "admin";
      if (admin || st.auth) {
        $("adminLink").hidden = false;
        $("adminLink").href = admin ? "/admin" : "/admin#account";
        $("adminLink").append(icon(admin ? "gear" : "lock"), admin ? "Admin" : "Account");
      }
    }
  } catch (e) { $("feedText").textContent = "Server unreachable"; toast(`Cannot reach the server: ${e.message}`, "error"); }
  renderAll();
})();
