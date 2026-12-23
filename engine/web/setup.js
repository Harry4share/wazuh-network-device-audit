"use strict";
/* First-run setup: one-time code from the server log + the first administrator account. */
(function () {
  const $ = (id) => document.getElementById(id);
  const form = $("setupForm"), btn = $("go"), label = $("goLabel"), err = $("setupError"), card = $("card");
  const code = $("code"), user = $("u"), pass = $("p"), pass2 = $("p2");

  code.addEventListener("input", () => {
    const raw = code.value.toUpperCase().replace(/[^A-Z0-9]/g, "").slice(0, 8);
    code.value = raw.length > 4 ? `${raw.slice(0, 4)}-${raw.slice(4)}` : raw;
  });

  $("reveal").addEventListener("click", () => {
    const show = pass.type === "password";
    pass.type = pass2.type = show ? "text" : "password";
    $("reveal").setAttribute("aria-pressed", String(show));
    $("reveal").setAttribute("aria-label", show ? "Hide password" : "Show password");
    pass.focus();
  });
  const caps = (e) => { if (e.getModifierState) $("caps").hidden = !e.getModifierState("CapsLock"); };
  for (const el of [pass, pass2]) { el.addEventListener("keydown", caps); el.addEventListener("keyup", caps); }
  pass.addEventListener("input", () => window.strength(pass.value, $("meter"), $("meterFill"), $("meterText")));

  function busy(on) {
    btn.disabled = on;
    btn.replaceChildren();
    if (on) {
      const s = document.createElement("span"); s.className = "spinner"; s.setAttribute("aria-hidden", "true");
      btn.append(s, document.createTextNode("Creating…"));
    } else btn.append(label);
  }
  function fail(msg, field) {
    err.textContent = msg;
    card.classList.remove("shake"); void card.offsetWidth; card.classList.add("shake");
    if (field) field.focus();
  }

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    err.textContent = "";
    if (code.value.replace("-", "").length !== 8) return fail("Enter the 8-character setup code from the server log.", code);
    if (!/^[A-Za-z0-9._@-]{1,64}$/.test(user.value.trim())) return fail("Choose a username using letters, digits and . _ @ -", user);
    if (pass.value.length < 12) return fail("Use a password of at least 12 characters.", pass);
    if (pass.value !== pass2.value) return fail("The two passwords don't match.", pass2);
    busy(true);
    try {
      const res = await fetch("/api/setup", { method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ code: code.value, username: user.value.trim(), password: pass.value }) });
      const data = await res.json().catch(() => ({}));
      if (res.ok) {
        card.classList.add("success");
        btn.replaceChildren(document.createTextNode("Administrator created"));
        setTimeout(() => location.replace("/admin#users"), 500);
        return;
      }
      busy(false);
      if (res.status === 409) { location.replace("/login"); return; }
      fail(data.error || `Setup failed (HTTP ${res.status}).`, res.status === 401 ? code : null);
    } catch {
      busy(false);
      fail("Cannot reach the server. Check the address and that the workbench is running.");
    }
  });
  code.focus();
})();
