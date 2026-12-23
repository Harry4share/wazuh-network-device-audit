"use strict";
/* Applies the configured branding (name, logo, favicon, accent colour) to whichever page loads it. */
(function () {
  const HEX = /^#[0-9a-fA-F]{6}$/;
  const SUFFIX = { login: "sign in", setup: "setup", admin: "administration" };
  let current = null;
  function ink(hex) {
    const [r, g, b] = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255);
    return 0.2126 * r + 0.7152 * g + 0.0722 * b < 0.55 ? "#ffffff" : "#111111";
  }
  window.brandInk = ink;
  function setAccent(b) {
    const dark = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches;
    const c = dark && HEX.test(b.accent_dark || "") ? b.accent_dark : b.accent;
    if (!HEX.test(c || "")) return;
    const root = document.documentElement.style;
    root.setProperty("--accent", c);
    root.setProperty("--focus", c);
    root.setProperty("--accent-ink", ink(c));
  }
  function text(id, value) {
    const el = document.getElementById(id);
    if (el && value) { el.textContent = value; el.hidden = false; }
    else if (el && el.dataset.optional !== undefined) el.hidden = true;
  }
  window.applyBrand = function (b, suffix, bust) {
    current = b;
    const q = bust ? `?v=${Date.now()}` : "";
    document.title = b.product_name + (suffix ? ` – ${suffix}` : "");
    text("brandName", b.product_name);
    text("brandTagline", b.tagline);
    text("brandCompany", b.company);
    const logo = document.getElementById("brandLogo");
    if (logo) {
      if (b.has_logo) { logo.src = "/brand/logo" + q; logo.alt = b.company || b.product_name; logo.hidden = false; }
      else { logo.hidden = true; logo.removeAttribute("src"); }
    }
    document.querySelectorAll("link[rel='icon']").forEach((l) => l.remove());
    if (b.has_favicon) {
      const link = document.createElement("link");
      link.rel = "icon"; link.href = "/brand/favicon" + q;
      document.head.append(link);
    }
    setAccent(b);
  };
  if (window.matchMedia) window.matchMedia("(prefers-color-scheme: dark)").addEventListener("change", () => current && setAccent(current));
  window.brandReady = fetch("/api/brand").then((r) => r.json()).then((b) => {
    window.applyBrand(b, SUFFIX[document.body.dataset.page] || "");
    return b;
  }).catch(() => null);
})();
