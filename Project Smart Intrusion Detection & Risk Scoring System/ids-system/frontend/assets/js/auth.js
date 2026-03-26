/* ═══════════════════════════════════════════════════
   Aegis SOC — Auth  v1.0.0
   Mock session auth via localStorage.
   SESSION_KEY = "aegis_soc_session" (set in common.js)
   ═══════════════════════════════════════════════════ */

(function () {
  /* Already authenticated — go straight to dashboard */
  if (isLoggedIn()) {
    window.location.replace("dashboard.html");
    return;
  }

  var pwVisible = false;

  document.addEventListener("DOMContentLoaded", function () {
    var form    = document.getElementById("loginForm");
    var emailEl = document.getElementById("inputEmail");
    var passEl  = document.getElementById("inputPassword");
    var toggle  = document.getElementById("togglePw");
    var btn     = document.getElementById("btnSignIn");
    var errEl   = document.getElementById("loginError");

    if (!form) return;

    /* Show / hide password */
    if (toggle) {
      toggle.addEventListener("click", function () {
        pwVisible    = !pwVisible;
        passEl.type  = pwVisible ? "text" : "password";
        toggle.innerHTML = pwVisible ? eyeOffSvg() : eyeSvg();
      });
    }

    /* Submit */
    form.addEventListener("submit", function (e) {
      e.preventDefault();
      var email = (emailEl ? emailEl.value : "").trim();
      var pass  = (passEl  ? passEl.value  : "").trim();

      hideError(errEl);

      if (!email || !pass) {
        showError(errEl, "Please enter your email and password.");
        return;
      }
      if (email.indexOf("@") < 0) {
        showError(errEl, "Please enter a valid email address.");
        return;
      }

      setBusy(btn, true);

      /* Mock handshake — accepts any non-empty credentials */
      setTimeout(function () {
        setSession();
        try { localStorage.setItem("aegis_soc_last_view", "dashboard.html"); } catch (_) {}
        window.location.replace("dashboard.html");
      }, 700);
    });
  });

  /* ── Helpers ────────────────────────────────────── */
  function showError(el, msg) {
    if (!el) return;
    el.textContent = msg;
    el.classList.add("visible");
  }

  function hideError(el) {
    if (!el) return;
    el.textContent = "";
    el.classList.remove("visible");
  }

  function setBusy(btn, busy) {
    if (!btn) return;
    btn.disabled   = busy;
    btn.textContent = busy ? "Signing in..." : "Sign In";
  }

  function eyeSvg() {
    return '<svg fill="none" stroke="currentColor" stroke-width="1.8" viewBox="0 0 24 24">' +
      '<path stroke-linecap="round" stroke-linejoin="round" d="M2.458 12C3.732 7.943 7.523 5 12 5c4.478 0 8.268 2.943 9.542 7-1.274 4.057-5.064 7-9.542 7-4.477 0-8.268-2.943-9.542-7z"/>' +
      '<path stroke-linecap="round" stroke-linejoin="round" d="M15 12a3 3 0 11-6 0 3 3 0 016 0z"/></svg>';
  }

  function eyeOffSvg() {
    return '<svg fill="none" stroke="currentColor" stroke-width="1.8" viewBox="0 0 24 24">' +
      '<path stroke-linecap="round" stroke-linejoin="round" d="M13.875 18.825A10.05 10.05 0 0112 19c-4.478 0-8.268-2.943-9.543-7a9.97 9.97 0 011.563-3.029m5.858.908a3 3 0 114.243 4.243M9.878 9.878l4.242 4.242M9.88 9.88l-3.29-3.29m7.532 7.532l3.29 3.29M3 3l3.59 3.59m0 0A9.953 9.953 0 0112 5c4.478 0 8.268 2.943 9.543 7a10.025 10.025 0 01-4.132 5.411m0 0L21 21"/></svg>';
  }
})();
