"use strict";
/* Password helpers shared by the setup page and the admin panel. */
(function () {
  window.strength = function (pw, meter, fill, label) {
    let score = 0;
    if (pw.length >= 12) score++;
    if (pw.length >= 16) score++;
    if (/[a-z]/.test(pw) && /[A-Z]/.test(pw)) score++;
    if (/\d/.test(pw)) score++;
    if (/[^A-Za-z0-9]/.test(pw)) score++;
    const level = pw.length < 12 ? 0 : Math.min(3, Math.ceil(score / 1.7));
    meter.dataset.level = String(level);
    fill.dataset.level = String(level);
    label.textContent = !pw ? "At least 12 characters"
      : pw.length < 12 ? `${12 - pw.length} more character${pw.length === 11 ? "" : "s"} needed`
      : ["", "Acceptable", "Good", "Strong"][level];
    return level;
  };
  window.generatePassword = function (n = 20) {
    const chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789-_.!@#%+=";
    const out = [];
    const buf = new Uint32Array(n);
    crypto.getRandomValues(buf);
    for (const v of buf) out.push(chars[v % chars.length]);
    return out.join("");
  };
})();
