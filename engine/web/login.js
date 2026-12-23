"use strict";
(function () {
  const $ = (id) => document.getElementById(id);
  const form = $("loginForm"), btn = $("signIn"), label = $("signInLabel"), err = $("loginError"), card = $("card");
  const user = $("u"), pass = $("p");

  // Tagline: keep "Sign in to continue" unless branding supplies one (brand.js fills #brandTagline).
  if (window.brandReady) window.brandReady.then((b) => {
    if (b && !b.tagline) $("brandTagline").textContent = "Sign in to continue";
  });

  $("reveal").addEventListener("click", () => {
    const show = pass.type === "password";
    pass.type = show ? "text" : "password";
    $("reveal").setAttribute("aria-pressed", String(show));
    $("reveal").setAttribute("aria-label", show ? "Hide password" : "Show password");
    pass.focus();
  });

  const caps = (e) => { if (e.getModifierState) $("caps").hidden = !e.getModifierState("CapsLock"); };
  pass.addEventListener("keydown", caps);
  pass.addEventListener("keyup", caps);
  pass.addEventListener("blur", () => { $("caps").hidden = true; });

  function busy(on) {
    btn.disabled = on;
    btn.replaceChildren();
    if (on) {
      const s = document.createElement("span"); s.className = "spinner"; s.setAttribute("aria-hidden", "true");
      btn.append(s, document.createTextNode("Signing in…"));
    } else {
      btn.append(label);
    }
  }

  function fail(msg) {
    err.textContent = msg;
    card.classList.remove("shake"); void card.offsetWidth; card.classList.add("shake");
  }

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!user.value.trim() || !pass.value) { fail("Enter your username and password."); (user.value.trim() ? pass : user).focus(); return; }
    err.textContent = ""; busy(true);
    try {
      const res = await fetch("/api/login", { method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username: user.value.trim(), password: pass.value }) });
      const data = await res.json().catch(() => ({}));
      if (res.ok) {
        card.classList.add("success");
        btn.replaceChildren(document.createTextNode("Signed in"));
        setTimeout(() => location.replace("/"), 350);
        return;
      }
      busy(false);
      fail(data.error || `Sign-in failed (HTTP ${res.status}).`);
      pass.value = ""; pass.focus();
    } catch {
      busy(false);
      fail("Cannot reach the server. Check the address and that the workbench is running.");
    }
  });
  user.focus();
})();
