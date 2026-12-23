"use strict";
/* Admin panel: users, branding and the signed-in user's own password. Rendering uses DOM nodes only. */
(function () {
  const $ = (id) => document.getElementById(id);
  const HEX = /^#[0-9a-fA-F]{6}$/;
  const ROLE_LABEL = { admin: "Administrator", analyst: "Analyst" };
  const SWATCHES = ["#0e6ba8", "#1f6f5c", "#7a3fa8", "#b4321f", "#c26a00", "#2d3f8f", "#00796b", "#20262d"];
  const me = { name: null, role: null, auth: false, open: false };
  let brandSaved = null;   // last saved branding (server copy)
  let brandDraft = null;   // what the form currently says
  let images = { logo: null, favicon: null };   // pending: null | "remove" | {data, name, url}

  function h(tag, attrs, ...kids) {
    const el = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v === null || v === undefined || v === false) continue;
      if (k === "class") el.className = v;
      else if (k === "text") el.textContent = v;
      else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
      else el.setAttribute(k, v === true ? "" : v);
    }
    for (const kid of kids.flat()) if (kid !== null && kid !== undefined && kid !== false) el.append(kid instanceof Node ? kid : String(kid));
    return el;
  }
  function toast(msg, kind) {
    const t = h("div", { class: `toast${kind === "error" ? " error" : ""}`, text: msg });
    $("toasts").append(t);
    setTimeout(() => t.remove(), kind === "error" ? 7000 : 3500);
  }
  async function api(path, body) {
    const opt = body === undefined ? {} : { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) };
    let res;
    try { res = await fetch(path, opt); } catch { throw new Error("Cannot reach the server."); }
    if (res.status === 401) { location.replace("/login"); throw new Error("Signed out"); }
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
  }
  function busy(btn, on, text) {
    if (on) { btn.dataset.label = btn.textContent; btn.disabled = true; btn.textContent = text || "Saving…"; }
    else { btn.disabled = false; if (btn.dataset.label) btn.textContent = btn.dataset.label; }
  }
  async function copy(text) {
    try { await navigator.clipboard.writeText(text); toast("Password copied"); }
    catch { toast("Copy failed: select the password and copy it manually", "error"); }
  }

  /* ---------------- navigation ---------------- */
  function show() {
    const admin = me.role === "admin";
    let id = (location.hash || "").slice(1);
    if (!["users", "branding", "account"].includes(id) || (!admin && id !== "account")) id = admin ? "users" : "account";
    for (const s of document.querySelectorAll(".admin-section")) s.hidden = s.id !== id;
    for (const a of document.querySelectorAll(".nav-item")) {
      if (a.getAttribute("href") === `#${id}`) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
    }
    if (id === "branding" && !brandSaved) loadBranding();
  }
  window.addEventListener("hashchange", show);
  window.addEventListener("beforeunload", (e) => { if (isDirty()) { e.preventDefault(); e.returnValue = ""; } });

  /* ---------------- users ---------------- */
  async function loadUsers() {
    const d = await api("/api/admin/users");
    me.open = d.open_mode; me.auth = d.auth;
    $("openBanner").hidden = !d.open_mode || d.users.length > 0;
    $("userCount").textContent = d.users.length ? String(d.users.length) : "";
    $("noUsers").hidden = d.users.length > 0;
    const admins = d.users.filter((u) => u.role === "admin").length;
    if (!d.users.length) { $("newRole").value = "admin"; }
    $("userRows").replaceChildren(...d.users.map((u) => userRow(u, admins)));
  }
  function userRow(u, admins) {
    const lastAdmin = u.role === "admin" && admins <= 1;
    const role = h("select", { class: "select small", "aria-label": `Role of ${u.name}`, disabled: lastAdmin ? true : null,
      title: lastAdmin ? "There must be at least one administrator" : null });
    for (const r of ["admin", "analyst"]) role.append(h("option", { value: r, selected: u.role === r ? true : null, text: ROLE_LABEL[r] }));
    role.addEventListener("change", async () => {
      const to = role.value;
      if (u.you && to !== "admin" && !confirm("You will lose access to the admin panel. Continue?")) { role.value = u.role; return; }
      try { await api("/api/admin/users", { action: "role", name: u.name, role: to }); toast(`${u.name} is now ${ROLE_LABEL[to].toLowerCase()}`);
        if (u.you && to !== "admin") { location.replace("/"); return; } }
      catch (e) { role.value = u.role; toast(e.message, "error"); }
      loadUsers();
    });
    const sessions = u.sessions ? h("span", { class: "live" }, h("span", { class: "dot ok" }), `${u.sessions} active`) : h("span", { class: "muted", text: "—" });
    return h("tr", null,
      h("td", null, h("span", { class: "who" }, h("span", { class: "avatar", "aria-hidden": "true", text: u.name.slice(0, 2).toUpperCase() }),
        h("span", { class: "who-name", text: u.name }), u.you ? h("span", { class: "you", text: "you" }) : null)),
      h("td", null, role),
      h("td", null, sessions),
      h("td", { class: "row-actions" },
        h("button", { class: "btn small", type: "button", text: "Reset password", onclick: () => resetUser(u) }),
        h("button", { class: "btn small ghost danger-text", type: "button", text: "Remove", disabled: u.you || lastAdmin ? true : null,
          title: u.you ? "You can't remove your own account" : lastAdmin ? "There must be at least one administrator" : null,
          onclick: () => removeUser(u) })));
  }

  function resetUser(u) {
    const dlg = $("resetDlg"), pw = $("resetPass"), err = $("resetErr");
    $("resetText").textContent = u.you ? "Set a new password for your own account. Your other sessions are signed out."
      : `Set a new password for ${u.name}. Anyone signed in as ${u.name} is signed out.`;
    pw.value = window.generatePassword(); err.textContent = "";
    pw.dispatchEvent(new Event("input"));
    dlg.returnValue = "";
    dlg.showModal(); pw.select();
    dlg.onclose = null;
    $("resetForm").onsubmit = async (e) => {
      e.preventDefault();
      if (pw.value.length < 12) { err.textContent = "Use at least 12 characters."; pw.focus(); return; }
      busy($("resetOk"), true);
      try {
        await api("/api/admin/users", { action: "reset", name: u.name, password: pw.value });
        dlg.close(); toast(`Password for ${u.name} reset`); loadUsers();
      } catch (ex) { err.textContent = ex.message; }
      busy($("resetOk"), false);
    };
  }
  $("resetCancel").addEventListener("click", () => $("resetDlg").close());
  $("genReset").addEventListener("click", () => { $("resetPass").value = window.generatePassword(); $("resetPass").dispatchEvent(new Event("input")); });
  $("copyReset").addEventListener("click", () => copy($("resetPass").value));
  $("resetPass").addEventListener("input", () => window.strength($("resetPass").value, $("resetMeter"), $("resetFill"), $("resetText2")));

  function removeUser(u) {
    const dlg = $("removeDlg");
    $("removeText").textContent = `${u.name} will no longer be able to sign in, and any open session ends now.`;
    dlg.returnValue = "";
    dlg.onclose = async () => {
      if (dlg.returnValue !== "ok") return;
      try { await api("/api/admin/users", { action: "remove", name: u.name }); toast(`Removed ${u.name}`); }
      catch (e) { toast(e.message, "error"); }
      loadUsers();
    };
    dlg.showModal();
  }

  $("genNew").addEventListener("click", () => {
    const pw = $("newPass");
    pw.type = "text"; pw.value = window.generatePassword(); pw.dispatchEvent(new Event("input"));
    $("copyNew").hidden = false;
  });
  $("copyNew").addEventListener("click", () => copy($("newPass").value));
  $("newPass").addEventListener("input", () => window.strength($("newPass").value, $("newMeter"), $("newFill"), $("newText")));
  $("addForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const name = $("newName").value.trim(), role = $("newRole").value, pw = $("newPass").value;
    if (!/^[A-Za-z0-9._@-]{1,64}$/.test(name)) { toast("Username: use letters, digits and . _ @ -", "error"); $("newName").focus(); return; }
    if (pw.length < 12) { toast("Password: use at least 12 characters", "error"); $("newPass").focus(); return; }
    busy($("addBtn"), true, "Adding…");
    try {
      const r = await api("/api/admin/users", { action: "add", name, role, password: pw });
      if (r.signed_out) {
        toast(`Created ${name}. Sign-in is now on.`);
        setTimeout(() => location.replace("/login"), 1200);
        return;
      }
      toast(`Added ${name} (${ROLE_LABEL[role].toLowerCase()})`);
      $("addForm").reset(); $("newPass").type = "password"; $("copyNew").hidden = true;
      $("newPass").dispatchEvent(new Event("input"));
      loadUsers();
    } catch (ex) { toast(ex.message, "error"); }
    busy($("addBtn"), false);
  });

  /* ---------------- branding ---------------- */
  const FIELDS = { product_name: "bName", tagline: "bTagline", company: "bCompany", report_title: "bRTitle", report_footer: "bRFooter" };

  async function loadBranding() {
    const b = await api("/api/admin/branding");
    brandSaved = b;
    images = { logo: null, favicon: null };
    fillBrandForm(b);
  }
  function fillBrandForm(b) {
    for (const [k, id] of Object.entries(FIELDS)) $(id).value = b[k] || "";
    $("bAccentHex").value = b.accent || "#0e6ba8"; $("bAccent").value = b.accent || "#0e6ba8";
    $("bDarkHex").value = b.accent_dark || ""; $("bDark").value = b.accent_dark || b.accent || "#0e6ba8";
    updateBrand();
  }
  function readForm() {
    const d = {};
    for (const [k, id] of Object.entries(FIELDS)) d[k] = $(id).value.trim();
    d.accent = $("bAccentHex").value.trim(); d.accent_dark = $("bDarkHex").value.trim();
    return d;
  }
  function isDirty() {
    if (!brandSaved || !brandDraft) return false;
    const changed = Object.keys(brandDraft).some((k) => (brandSaved[k] || "") !== brandDraft[k]);
    return changed || images.logo !== null || images.favicon !== null;
  }
  function luminance(hex) {
    const ch = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255).map((c) => (c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4));
    return 0.2126 * ch[0] + 0.7152 * ch[1] + 0.0722 * ch[2];
  }
  const ratio = (a, b) => { const [x, y] = [luminance(a), luminance(b)].sort((m, n) => n - m); return (x + 0.05) / (y + 0.05); };

  function imageState(kind) {
    const p = images[kind];
    if (p === "remove") return null;
    if (p) return p.url;
    const has = kind === "logo" ? brandSaved && brandSaved.has_logo : brandSaved && brandSaved.has_favicon;
    return has ? `/brand/${kind}?v=${brandSaved._v || 0}` : null;
  }
  function setImg(img, empty, url) {
    if (url) { img.src = url; img.hidden = false; if (empty) empty.hidden = true; }
    else { img.hidden = true; img.removeAttribute("src"); if (empty) empty.hidden = false; }
  }

  function updateBrand() {
    brandDraft = readForm();
    const d = brandDraft;
    const okA = HEX.test(d.accent), okD = !d.accent_dark || HEX.test(d.accent_dark);
    $("bAccentHex").setAttribute("aria-invalid", String(!okA));
    $("bDarkHex").setAttribute("aria-invalid", String(!okD));
    const accent = okA ? d.accent : (brandSaved && brandSaved.accent) || "#0e6ba8";
    const pv = $("pv").style;
    pv.setProperty("--pv-accent", accent);
    pv.setProperty("--pv-ink", window.brandInk ? window.brandInk(accent) : "#fff");
    $("pvName").textContent = $("pvName2").textContent = d.product_name || "—";
    $("pvTag").textContent = d.tagline; $("pvTag2").textContent = d.tagline || "Sign in to continue";
    $("pvCompany").textContent = d.company;
    $("pvRTitle").textContent = d.report_title || "Network infrastructure security review";
    $("pvRFoot").textContent = [d.company, d.report_footer].filter(Boolean).join(" · ") || "Generated by " + (d.product_name || "netaudit");
    const logo = imageState("logo");
    setImg($("pvLogo"), null, logo); setImg($("pvLogo2"), null, logo); setImg($("logoPrev"), $("logoEmpty"), logo);
    setImg($("favPrev"), $("favEmpty"), imageState("favicon"));
    $("logoRemove").disabled = !logo; $("favRemove").disabled = !imageState("favicon");
    if (okA) {
      const r = ratio(accent, "#ffffff");
      $("contrast").textContent = r < 3 ? `Contrast against white is ${r.toFixed(1)}:1 – buttons and links may be hard to read. Aim for 4.5:1 or more.`
        : `Contrast against white: ${r.toFixed(1)}:1${r >= 4.5 ? " – good" : " – fine for buttons, borderline for small text"}.`;
      $("contrast").classList.toggle("warn", r < 3);
    } else $("contrast").textContent = "Enter a colour like #0e6ba8.";
    for (const s of document.querySelectorAll(".swatch")) s.setAttribute("aria-pressed", String(s.dataset.color.toLowerCase() === d.accent.toLowerCase()));
    const dirty = isDirty();
    $("dirty").hidden = !dirty; $("discard").disabled = !dirty;
    $("saveBrand").disabled = !dirty || !okA || !okD || !d.product_name;
  }

  for (const id of Object.values(FIELDS)) $(id).addEventListener("input", updateBrand);
  function pairColor(picker, text) {
    picker.addEventListener("input", () => { text.value = picker.value; updateBrand(); });
    text.addEventListener("input", () => { if (HEX.test(text.value.trim())) picker.value = text.value.trim(); updateBrand(); });
  }
  pairColor($("bAccent"), $("bAccentHex"));
  pairColor($("bDark"), $("bDarkHex"));
  $("bAccent").addEventListener("input", () => { if (!$("bDarkHex").value) $("bDark").value = $("bAccent").value; });
  $("swatches").append(...SWATCHES.map((c) => {
    const b = h("button", { class: "swatch", type: "button", "data-color": c, "aria-label": `Use ${c}`, title: c, "aria-pressed": "false" });
    b.style.setProperty("--sw", c);
    b.addEventListener("click", () => { $("bAccentHex").value = c; $("bAccent").value = c; updateBrand(); });
    return b;
  }));

  function pick(kind, input) {
    input.addEventListener("change", () => {
      const f = input.files[0]; input.value = "";
      if (!f) return;
      if (f.size > 512 * 1024) { toast(`${f.name} is ${Math.round(f.size / 1024)} KB; keep it under 512 KB`, "error"); return; }
      const r = new FileReader();
      r.onload = () => {
        const url = String(r.result);
        images[kind] = { data: url.slice(url.indexOf(",") + 1), name: f.name, url };
        updateBrand();
      };
      r.onerror = () => toast(`Could not read ${f.name}`, "error");
      r.readAsDataURL(f);
    });
  }
  pick("logo", $("logoFile"));
  pick("favicon", $("favFile"));
  $("logoRemove").addEventListener("click", () => { images.logo = brandSaved.has_logo ? "remove" : null; updateBrand(); });
  $("favRemove").addEventListener("click", () => { images.favicon = brandSaved.has_favicon ? "remove" : null; updateBrand(); });
  $("discard").addEventListener("click", () => { images = { logo: null, favicon: null }; fillBrandForm(brandSaved); });

  $("brandForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const body = { ...brandDraft };
    for (const k of ["logo", "favicon"]) {
      if (images[k] === "remove") body[k] = "remove";
      else if (images[k]) body[k] = { data: images[k].data, name: images[k].name };
    }
    busy($("saveBrand"), true);
    try {
      const r = await api("/api/admin/branding", body);
      const v = Date.now();
      brandSaved = { ...brandSaved, ...brandDraft, has_logo: r.brand.has_logo, has_favicon: r.brand.has_favicon, _v: v };
      images = { logo: null, favicon: null };
      window.applyBrand(r.brand, "administration", true);
      toast("Branding saved – it applies to every page and new reports");
    } catch (ex) { toast(ex.message, "error"); }
    busy($("saveBrand"), false);
    updateBrand();
  });

  /* ---------------- my account ---------------- */
  $("myPass").addEventListener("input", () => window.strength($("myPass").value, $("myMeter"), $("myFill"), $("myText")));
  $("pwForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const cur = $("curPass").value, pw = $("myPass").value;
    if (!cur) { toast("Enter your current password", "error"); $("curPass").focus(); return; }
    if (pw.length < 12) { toast("New password: use at least 12 characters", "error"); $("myPass").focus(); return; }
    if (pw !== $("myPass2").value) { toast("The new passwords don't match", "error"); $("myPass2").focus(); return; }
    busy($("pwBtn"), true);
    try { await api("/api/account/password", { current: cur, new: pw }); toast("Password changed"); $("pwForm").reset();
      $("myPass").dispatchEvent(new Event("input")); }
    catch (ex) { toast(ex.message, "error"); }
    busy($("pwBtn"), false);
  });

  /* ---------------- start ---------------- */
  $("signOut").addEventListener("click", async () => {
    try { await fetch("/api/logout", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" }); } catch {}
    location.replace("/login");
  });

  (async function init() {
    try {
      const st = await api("/api/me");
      me.name = st.user; me.role = st.role; me.auth = st.auth;
    } catch (e) { toast(e.message, "error"); return; }
    const admin = me.role === "admin";
    for (const el of document.querySelectorAll("[data-admin]")) el.hidden = !admin;
    if (me.auth) {
      $("userBox").hidden = false; $("userName").textContent = me.name;
      $("avatar").textContent = me.name.slice(0, 2).toUpperCase();
      $("userRole").textContent = ROLE_LABEL[me.role] || me.role;
    } else {
      $("accountLede").textContent = "Sign-in is off, so there is no account to change yet. Add an administrator under Users to turn sign-in on.";
      $("pwForm").hidden = true;
    }
    show();
    if (admin) loadUsers().catch((e) => toast(e.message, "error"));
  })();
})();
