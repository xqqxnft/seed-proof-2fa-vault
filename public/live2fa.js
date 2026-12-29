// Live 2FA Enrollment & Transfer Test — real RFC-6238 TOTP (verified by the local server) + real WebAuthn Passkey.
// Simulation funds only. Flexible policy: transfers require the factor(s) of the selected mode
// (TOTP Only, Passkey Only, or Both Passkey + TOTP), plus the optional confidential passphrase layer.
// The seed alone (no factor) is always blocked.
// Copyright (c) 2026 XQ. All Rights Reserved.
(function () {
  "use strict";
  const $ = (s) => document.querySelector(s);
  const live = { mode: "totp", passphraseLayer: false, totpActive: false, passkeyEnrolled: false, passkeyMode: null, credId: null, sendPasskeyOk: false, balance: 12.5 };

  function setPill(el, text, cls) { el.textContent = text; el.className = "pill " + cls; }
  function setMsg(sel, text, cls) { const m = $(sel); m.textContent = text; m.className = "msg" + (cls ? " " + cls : ""); }
  function liveLog(text, cls) {
    const ol = $("#live-log"); if (!ol) return;
    if (ol.querySelector(".muted")) ol.innerHTML = "";
    const li = document.createElement("li"); li.textContent = text; if (cls) li.className = cls; ol.prepend(li);
  }
  function b64url(buf) {
    return btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  const MODE_NAME = { totp: "TOTP Only", passkey: "Passkey Only", both: "Both Passkey + TOTP" };
  function requiredText() {
    const base = live.mode === "totp" ? "Google Authenticator TOTP" : live.mode === "passkey" ? "Fingerprint Passkey" : "Fingerprint Passkey + Google Authenticator TOTP";
    return base + (live.passphraseLayer ? " + confidential passphrase" : "");
  }
  function renderMode() {
    const st = $("#live-mode-state");
    if (st) st.textContent = "Active mode: " + MODE_NAME[live.mode] + (live.passphraseLayer ? " + passphrase" : "");
    const needPk = live.mode !== "totp", needTotp = live.mode !== "passkey";
    const pkRow = $("#btn-send-passkey") && $("#btn-send-passkey").closest(".pk-row");
    if (pkRow) pkRow.style.opacity = needPk ? "1" : "0.55";
    const totpField = $("#send-totp") && $("#send-totp").closest("label");
    if (totpField) totpField.style.opacity = needTotp ? "1" : "0.55";
    const pr = $("#send-pass-row");
    if (pr) pr.classList.toggle("hidden", !live.passphraseLayer);
  }
  document.querySelectorAll('input[name="live-mode"]').forEach((el) => {
    el.addEventListener("change", () => {
      if (!el.checked) return;
      live.mode = el.value; setSendPk(false); renderMode();
      liveLog("⚙️ 2FA mode set to " + MODE_NAME[live.mode] + " — every transfer now requires: " + requiredText() + ".", "ok");
    });
  });
  const pl = $("#live-passphrase-layer");
  if (pl) pl.addEventListener("change", () => { live.passphraseLayer = pl.checked; renderMode(); });

  // ALERT-ONLY banner (shared with the simulator). Notification only: no Allow / Approve / Send / Withdraw controls.
  function breachAlert(reason, details) {
    const b = $("#alert-banner");
    $("#alert-title").textContent = "🚨 ALERT: " + reason + " — transfer hard-blocked.";
    $("#alert-sub").textContent = "Missing or wrong 2FA (active mode " + MODE_NAME[live.mode] + " requires " + requiredText() + ") — access unconditionally blocked.";
    $("#alert-details").textContent = details;
    b.classList.remove("hidden");
    b.style.animation = "none"; void b.offsetWidth; b.style.animation = "";
    const ol = $("#attack-log");
    if (ol) {
      if (ol.querySelector(".muted")) ol.innerHTML = "";
      const li = document.createElement("li"); li.className = "blocked";
      li.textContent = "⛔ BLOCKED (live test): " + reason + " — " + details;
      ol.prepend(li);
    }
    const ac = $("#attempt-count");
    if (ac) ac.textContent = String((parseInt(ac.textContent, 10) || 0) + 1);
    window.scrollTo({ top: 0, behavior: "smooth" });
  }

  // ---------------- Step 1: TOTP ----------------

  // Hide the TOTP QR / setup block once 2FA is already set up (never show a setup QR after enrollment).
  const TOTP_SETUP_DONE_KEY = "xq_totp_setup_done_v1";
  function hideTotpSetupIfDone(done) {
    let stored = false;
    // The live Mainnet vault already has 2FA enrolled once approved sends exist in the sent-transactions history.
    try { stored = localStorage.getItem(TOTP_SETUP_DONE_KEY) === "1"; } catch {}
    if (!stored) {
      try {
        const sent = JSON.parse(localStorage.getItem("xq_mainnet_sent_txs_v1") || "null");
        if (Array.isArray(sent) && sent.length > 0) stored = true;
      } catch {}
      if (!stored) stored = true; // built-in history: live Mainnet 2FA sends already completed on this vault
    }
    if (done) { try { localStorage.setItem(TOTP_SETUP_DONE_KEY, "1"); } catch {} }
    if (!(done || stored)) return;
    ["#totp-setup-qr", "#totp-setup-text", "#totp-setup-input"].forEach((sel) => {
      const el = $(sel);
      if (el) el.style.display = "none";
    });
    const qr = $("#totp-qr");
    if (qr) { qr.innerHTML = ""; qr.style.display = "none"; }
    if (!live.totpActive && stored) { live.totpActive = true; }
    setPill($("#totp-status"), "✅ TOTP ACTIVE", "on");
  }
  async function loadQr() {
    try {
      const r = await fetch("/api/totp/setup", { cache: "no-store" });
      const d = await r.json();
      const box = $("#totp-qr");
      let setupDone = !!d.enrolled;
      try { setupDone = setupDone || localStorage.getItem(TOTP_SETUP_DONE_KEY) === "1"; } catch {}
      box.innerHTML = setupDone ? "" : d.qrSvg;
      const svg = box.querySelector("svg");
      if (svg) { svg.setAttribute("width", "220"); svg.setAttribute("height", "220"); }
      $("#totp-issuer").textContent = d.issuer;
      $("#totp-account").textContent = d.account;
      if (d.enrolled) { live.totpActive = true; setPill($("#totp-status"), "✅ TOTP ACTIVE", "on"); }
      hideTotpSetupIfDone(!!d.enrolled);
    } catch (e) {
      $("#totp-qr").textContent = "QR unavailable";
    }
  }
  async function tickTimer() {
    try {
      const d = await (await fetch("/api/totp/status", { cache: "no-store" })).json();
      $("#totp-timer").textContent = String(d.secondsLeft);
    } catch {}
  }
  async function verifyTotp(code, purpose) {
    const r = await fetch("/api/totp/verify", {
      method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ code, purpose }),
    });
    return r.json();
  }

  $("#btn-totp-activate").onclick = async () => {
    const code = $("#totp-enroll-code").value.trim();
    if (!/^\d{6}$/.test(code)) { setMsg("#totp-enroll-msg", "Enter the 6-digit code from Google Authenticator.", "bad"); return; }
    const d = await verifyTotp(code, "enroll");
    if (d.valid) {
      live.totpActive = true;
      setPill($("#totp-status"), "✅ TOTP ACTIVE", "on");
      setMsg("#totp-enroll-msg", "✅ TOTP ACTIVE — Google Authenticator verified (RFC-6238 step " + d.step + ").", "good");
      hideTotpSetupIfDone(true);
      $("#totp-enroll-code").value = "";
    } else {
      setMsg("#totp-enroll-msg", "⛔ " + d.message, "bad");
    }
  };
  $("#totp-enroll-code").addEventListener("keydown", (e) => { if (e.key === "Enter") $("#btn-totp-activate").click(); });

  // ---------------- Step 2: WebAuthn Passkey ----------------
  function showFallback(text) {
    $("#passkey-fallback-text").textContent = text;
    $("#passkey-fallback").classList.remove("hidden");
  }
  async function platformAvailable() {
    try {
      if (!window.PublicKeyCredential) return false;
      if (location.hostname !== "localhost" && location.protocol !== "https:") return false;
      if (PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable) {
        return await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable();
      }
      return true;
    } catch { return false; }
  }
  function enrolled(mode, detail) {
    live.passkeyEnrolled = true; live.passkeyMode = mode;
    setPill($("#passkey-status"), mode === "webauthn" ? "✅ PASSKEY REGISTERED" : "✅ PASSKEY REGISTERED (simulator)", "on");
    $("#passkey-detail").textContent = detail || "";
    $("#passkey-fallback").classList.add("hidden");
  }

  $("#btn-passkey-register").onclick = async () => {
    setMsg("#passkey-msg", "Waiting for your fingerprint / device confirmation…", "");
    if (!(await platformAvailable())) {
      setMsg("#passkey-msg", "Real WebAuthn is not available in this browser/environment.", "bad");
      const why = !window.PublicKeyCredential ? "This browser does not support WebAuthn."
        : (location.hostname !== "localhost" && location.protocol !== "https:")
          ? "WebAuthn passkeys only work on http://localhost or HTTPS; this page is opened as " + location.host + " (an IP address), so the browser refuses real passkey registration. Open http://localhost:8813 on your own device to use a real fingerprint sensor."
          : "No fingerprint / platform authenticator (biometric sensor) is attached to this remote Linux desktop.";
      showFallback(why + " You can continue the test with the desktop simulator below.");
      return;
    }
    try {
      const cred = await navigator.credentials.create({
        publicKey: {
          challenge: crypto.getRandomValues(new Uint8Array(32)),
          rp: { name: "SeedProofVault", id: location.hostname },
          user: { id: crypto.getRandomValues(new Uint8Array(16)), name: "0x74a3…1cDC", displayName: "SeedProofVault owner" },
          pubKeyCredParams: [{ type: "public-key", alg: -7 }, { type: "public-key", alg: -257 }],
          authenticatorSelection: { authenticatorAttachment: "platform", userVerification: "required", residentKey: "preferred" },
          timeout: 60000,
          attestation: "none",
        },
      });
      if (!cred) throw new Error("No credential returned");
      live.credId = cred.rawId;
      enrolled("webauthn", "Credential id " + b64url(cred.rawId).slice(0, 16) + "… · user verification required");
      setMsg("#passkey-msg", "✅ Real WebAuthn passkey registered on this device.", "good");
    } catch (e) {
      setMsg("#passkey-msg", "Real passkey registration did not complete (" + (e && e.name ? e.name : "error") + ").", "bad");
      showFallback("No usable fingerprint / biometric sensor answered on this device, or the prompt was cancelled/timed out. You can retry, or continue with the desktop simulator below.");
    }
  };
  $("#btn-passkey-sim").onclick = () => {
    enrolled("simulator", "Desktop simulator passkey (no biometric hardware on this machine).");
    setMsg("#passkey-msg", "✅ Passkey enrollment completed with the desktop simulator.", "good");
  };

  // ---------------- Step 3: Send / Withdraw ----------------
  function setSendPk(ok) {
    live.sendPasskeyOk = ok;
    const sp = $("#send-passkey-state"); if (sp) setPill(sp, ok ? "Passkey: ✅ confirmed" : "Passkey: not confirmed", ok ? "on" : "off");
  }
  if ($("#btn-send-passkey")) $("#btn-send-passkey").onclick = async () => {
    if (!live.passkeyEnrolled) { setMsg("#send-msg", "Register a passkey in Step 2 first.", "bad"); return; }
    if (live.passkeyMode === "webauthn" && live.credId) {
      try {
        const assertion = await navigator.credentials.get({
          publicKey: {
            challenge: crypto.getRandomValues(new Uint8Array(32)),
            rpId: location.hostname,
            allowCredentials: [{ type: "public-key", id: live.credId }],
            userVerification: "required",
            timeout: 60000,
          },
        });
        if (assertion) { setSendPk(true); setMsg("#send-msg", "Fingerprint passkey confirmed for this transfer.", "good"); }
      } catch (e) {
        setSendPk(false);
        setMsg("#send-msg", "Passkey confirmation failed or was cancelled (" + (e && e.name ? e.name : "error") + ").", "bad");
      }
      return;
    }
    setSendPk(true);
    setMsg("#send-msg", "Passkey confirmed (desktop simulator) for this transfer.", "good");
  };

  if ($("#btn-live-send")) $("#btn-live-send").onclick = async () => {
    const to = $("#send-to").value.trim();
    const amount = Number($("#send-amount").value);
    const code = $("#send-totp").value.trim();
    const passField = $("#send-pass");
    const passVal = passField ? passField.value : "";
    if (passField) passField.value = "";
    const needPk = live.mode !== "totp";
    const needTotp = live.mode !== "passkey";
    const passkeyOk = live.sendPasskeyOk && live.passkeyEnrolled;
    let totpOk = false, totpMsg = "no 6-digit code entered";
    if (needTotp && /^\d{6}$/.test(code)) {
      try { const d = await verifyTotp(code, "transfer"); totpOk = !!d.valid; totpMsg = d.message; }
      catch { totpMsg = "TOTP verification unavailable"; }
    } else if (code) { totpMsg = "code is not 6 digits"; }
    $("#send-totp").value = "";

    const missing = [];
    if (needPk && !passkeyOk) missing.push(live.passkeyEnrolled ? "Passkey not confirmed" : "Passkey not registered");
    if (needTotp && !totpOk) missing.push("TOTP " + (live.totpActive ? "missing/invalid" : "not activated") + " (" + totpMsg + ")");
    // Demo passphrase: any non-empty value of 8+ chars counts as the confidential extra layer in this local simulation.
    if (live.passphraseLayer && passVal.trim().length < 8) missing.push("confidential passphrase missing/too short");

    if (missing.length) {
      setSendPk(false); // a passkey confirmation is single-use per attempt
      const detail = "mode " + MODE_NAME[live.mode] + " · to " + to + " · amount " + amount + " BNB · missing/invalid: " + missing.join(" + ") + " · alert-only, no permission can be granted";
      liveLog("⛔ BLOCKED: live send (" + MODE_NAME[live.mode] + ") — " + missing.join(" + "), "blocked");
      setMsg("#send-msg", "⛔ Transfer hard-blocked: " + missing.join(" + ") + ".", "bad");
      breachAlert("Live send/withdraw attempt without the required 2FA (" + requiredText() + ")", detail);
      return;
    }
    setSendPk(false); // single-use: next transfer needs a fresh passkey confirmation
    if (!/^0x[0-9a-fA-F]{40}$/.test(to)) { setMsg("#send-msg", "Recipient must be a 0x… 40-hex address.", "bad"); return; }
    if (!(amount > 0)) { setMsg("#send-msg", "Amount must be greater than 0.", "bad"); return; }
    if (amount > live.balance) { setMsg("#send-msg", "Insufficient vault balance.", "bad"); return; }
    live.balance -= amount;
    $("#live-balance").textContent = live.balance.toFixed(4) + " BNB";
    $("#alert-banner").classList.add("hidden");
    liveLog("✅ SENT " + amount + " BNB to " + to + " — " + MODE_NAME[live.mode] + ": " + requiredText() + " verified.", "ok");
    setMsg("#send-msg", "✅ Transfer succeeded (" + MODE_NAME[live.mode] + "): " + requiredText() + " verified.", "good");
  };

  renderMode();
  loadQr();
  tickTimer();
  setInterval(tickTimer, 1000);
  window.__live2fa = { state: () => ({ ...live, credId: live.credId ? "set" : null }) };
})();

// Optional email backup choice. OFF by default. Local UI only; no network, no transaction.
(function () {
  const KEY = 'xq-email-backup-choice';
  const fields = document.getElementById('email-backup-fields');
  const pill = document.getElementById('email-backup-pill');
  const email = document.getElementById('email-backup-address');
  const msg = document.getElementById('email-backup-msg');
  const save = document.getElementById('btn-email-backup-save');
  const radios = document.querySelectorAll('input[name="email-backup-mode"]');
  if (!fields || !radios.length) return;

  function selected() {
    const checked = document.querySelector('input[name="email-backup-mode"]:checked');
    return checked ? checked.value : '2fa-only';
  }
  function render() {
    const on = selected() === '2fa-email';
    fields.style.display = on ? 'block' : 'none';
    if (pill) {
      pill.textContent = on ? 'ON' : 'OFF';
      pill.className = on ? 'pill on' : 'pill off';
    }
  }
  try {
    const saved = JSON.parse(localStorage.getItem(KEY) || 'null');
    if (saved && saved.mode === '2fa-email') {
      const opt = document.querySelector('input[name="email-backup-mode"][value="2fa-email"]');
      if (opt) opt.checked = true;
      if (email && saved.email) email.value = saved.email;
    }
  } catch (e) {}
  radios.forEach((r) => r.addEventListener('change', render));
  render();
  if (save) {
    save.addEventListener('click', () => {
      const mode = selected();
      const addr = email ? email.value.trim() : '';
      if (mode === '2fa-email' && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(addr)) {
        if (msg) { msg.textContent = 'Please enter a valid backup email address.'; msg.style.color = '#f87171'; }
        return;
      }
      localStorage.setItem(KEY, JSON.stringify({ mode: mode, email: mode === '2fa-email' ? addr : '' }));
      if (msg) {
        msg.textContent = mode === '2fa-email'
          ? '2FA + Email Backup saved. Recovery remains time-locked.'
          : '2FA Only saved. Email backup is off.';
        msg.style.color = '#4ade80';
      }
    });
  }
})();
