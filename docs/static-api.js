// Static GitHub Pages build of the Seed-Proof 2FA Locked Wallet Vault demo.
// Replaces the small local JSON API of src/server.ts with in-browser equivalents, so the
// demo runs without a server. Same RFC-6238 TOTP rules (HMAC-SHA1, 6 digits, 30 s, +/-1 step,
// replay protection). The TOTP secret is random, kept only in this browser's localStorage,
// and never sent anywhere. Site / signature checks use the same heuristics as src/security-guard.ts.
// Copyright (c) 2026 XQ. All Rights Reserved.
(function () {
  "use strict";
  var TOTP_ISSUER = "SeedProofVault";
  var TOTP_ACCOUNT = "0x1111\u20261111";
  var PERIOD = 30, DIGITS = 6;
  var B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  var K_SECRET = "xq_static_totp_secret_v1", K_ENROLLED = "xq_static_totp_enrolled_v1", K_USED = "xq_static_totp_used_v1";

  function b32encode(bytes) {
    var bits = 0, value = 0, out = "";
    for (var i = 0; i < bytes.length; i++) {
      value = (value << 8) | bytes[i]; bits += 8;
      while (bits >= 5) { out += B32[(value >>> (bits - 5)) & 31]; bits -= 5; }
    }
    if (bits > 0) out += B32[(value << (5 - bits)) & 31];
    return out;
  }
  function b32decode(s) {
    var bits = 0, value = 0, out = [];
    s = s.replace(/=+$/, "").toUpperCase();
    for (var i = 0; i < s.length; i++) {
      var idx = B32.indexOf(s[i]);
      if (idx < 0) throw new Error("bad base32");
      value = (value << 5) | idx; bits += 5;
      if (bits >= 8) { out.push((value >>> (bits - 8)) & 255); bits -= 8; }
    }
    return new Uint8Array(out);
  }
  function lsGet(k) { try { return localStorage.getItem(k); } catch (e) { return mem[k] || null; } }
  function lsSet(k, v) { try { localStorage.setItem(k, v); } catch (e) { mem[k] = v; } }
  var mem = {};

  function secret() {
    var s = lsGet(K_SECRET);
    if (!s || !/^[A-Z2-7]{32}$/.test(s)) {
      s = b32encode(crypto.getRandomValues(new Uint8Array(20)));
      lsSet(K_SECRET, s);
    }
    return s;
  }
  function enrolled() { return lsGet(K_ENROLLED) === "1"; }
  function usedSteps() { try { var a = JSON.parse(lsGet(K_USED) || "[]"); return Array.isArray(a) ? a : []; } catch (e) { return []; } }
  function currentStep() { return Math.floor(Date.now() / 1000 / PERIOD); }

  async function hotp(counter) {
    var msg = new Uint8Array(8);
    var c = counter;
    for (var i = 7; i >= 0; i--) { msg[i] = c & 0xff; c = Math.floor(c / 256); }
    var key = await crypto.subtle.importKey("raw", b32decode(secret()), { name: "HMAC", hash: "SHA-1" }, false, ["sign"]);
    var h = new Uint8Array(await crypto.subtle.sign("HMAC", key, msg));
    var off = h[h.length - 1] & 0x0f;
    var bin = ((h[off] & 0x7f) << 24) | (h[off + 1] << 16) | (h[off + 2] << 8) | h[off + 3];
    return String(bin % Math.pow(10, DIGITS)).padStart(DIGITS, "0");
  }

  async function verifyTotp(code) {
    var step = currentStep();
    if (typeof code !== "string" || !/^\d{6}$/.test(code.trim())) {
      return { valid: false, step: step, message: "Enter the 6-digit code shown in Google Authenticator." };
    }
    var c = code.trim();
    var matched = null;
    var candidates = [step, step - 1, step + 1];
    for (var i = 0; i < candidates.length; i++) {
      var expected = await hotp(candidates[i]);
      if (expected === c && matched === null) matched = candidates[i];
    }
    if (matched === null) return { valid: false, step: step, message: "Invalid code. Check Google Authenticator and try the current code." };
    var used = usedSteps();
    var lastUsed = used.length ? Math.max.apply(null, used) : -1;
    if (used.indexOf(matched) !== -1 || matched <= lastUsed) {
      return { valid: false, step: matched, message: "This code was already used (replay rejected). Wait for the next 30-second code." };
    }
    used.push(matched);
    lsSet(K_USED, JSON.stringify(used.slice(-20)));
    return { valid: true, step: matched, message: "TOTP code verified." };
  }

  function otpauthUri() {
    var label = encodeURIComponent(TOTP_ISSUER) + ":" + encodeURIComponent(TOTP_ACCOUNT);
    var q = new URLSearchParams({ secret: secret(), issuer: TOTP_ISSUER, algorithm: "SHA1", digits: String(DIGITS), period: String(PERIOD) });
    return "otpauth://totp/" + label + "?" + q.toString();
  }

  function resp(status, body) {
    return new Response(JSON.stringify(body, null, 2), { status: status, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" } });
  }

  async function handle(pathname, method, bodyText) {
    var body = {};
    if (bodyText) { try { body = JSON.parse(bodyText) || {}; } catch (e) { return resp(400, { ok: false, error: "Invalid JSON body" }); } }
    if (pathname === "/api/totp/setup" && method === "GET") {
      var qrSvg = await XQQR.toString(otpauthUri(), { type: "svg", errorCorrectionLevel: "M", margin: 4, width: 220, color: { dark: "#000000", light: "#ffffff" } });
      return resp(200, { qrSvg: qrSvg, issuer: TOTP_ISSUER, account: TOTP_ACCOUNT, period: PERIOD, digits: DIGITS, enrolled: enrolled() });
    }
    if (pathname === "/api/totp/verify" && method === "POST") {
      var purpose = body && body.purpose === "enroll" ? "enroll" : "transfer";
      if (purpose === "transfer" && !enrolled()) {
        return resp(200, { valid: false, step: currentStep(), message: "TOTP is not activated yet. Complete Step 1 first." });
      }
      var r = await verifyTotp(body && body.code);
      if (r.valid && purpose === "enroll") lsSet(K_ENROLLED, "1");
      r.enrolled = enrolled();
      return resp(200, r);
    }
    if (pathname === "/api/totp/status" && method === "GET") {
      return resp(200, { enrolled: enrolled(), step: currentStep(), secondsLeft: PERIOD - (Math.floor(Date.now() / 1000) % PERIOD) });
    }
    if (pathname === "/api/mainnet/execute-with-2fa") {
      return resp(200, { ok: false, disabled: true, error: "Live on-chain execution is disabled in this public demo. Nothing was signed or broadcast." });
    }
    if (pathname === "/api/guard/site-check" || pathname === "/api/guard/signature-check") {
      if (method !== "POST") return resp(405, { ok: false, error: "POST required" });
      try {
        if (pathname === "/api/guard/site-check") return resp(200, XQGuard.checkSite(body && body.url));
        return resp(200, XQGuard.checkSignature(body && body.method, body && body.payload, body && body.origin));
      } catch (e) { return resp(500, { ok: false, error: "guard error" }); }
    }
    if (pathname === "/api/guard/live-event") {
      if (method === "POST") return resp(200, { ok: true, eventId: 0 });
      return resp(200, { ok: true, latest: null, recent: [] });
    }
    if (pathname === "/api/health") return resp(200, { ok: true, simulationOnly: true });
    if (pathname === "/api/info") {
      var dep = null;
      try { dep = await nativeFetch("bsc-testnet-deployment.json", { cache: "no-store" }).then(function (x) { return x.json(); }); }
      catch (e) { dep = { network: "BSC Testnet", chainId: 97, status: "deployment record unavailable" }; }
      return resp(200, {
        project: "Seed-Proof 2FA Locked Wallet Vault",
        track: "BNB Privacy Hackathon \u2014 Zama Confidential Onchain Finance ($10,000 cUSDT, BSC Testnet)",
        license: "All Rights Reserved \u2014 Source-Available for Hackathon Judging & Non-Commercial Evaluation Only",
        copyright: "Copyright (c) 2026 XQ",
        demoOwner: "0x1111111111111111111111111111111111111111",
        compiler: null,
        deployedBytes: null,
        withdrawalRule: "Every withdrawal requires BOTH Fingerprint Passkey (P-256) AND Google Authenticator TOTP; optional Zama confidential passphrase is an extra layer only.",
        remoteAccess: "Alert-only. Remote / foreign attempts are unconditionally blocked; there is no allow/approve option.",
        bscTestnet: dep
      });
    }
    return resp(404, { error: "not found" });
  }

  var nativeFetch = window.fetch.bind(window);
  window.fetch = function (input, init) {
    var url = typeof input === "string" ? input : (input && input.url) || String(input);
    var path;
    try { path = new URL(url, location.href).pathname; } catch (e) { path = url; }
    if (path.indexOf("/api/") === 0) {
      var method = ((init && init.method) || (typeof input !== "string" && input && input.method) || "GET").toUpperCase();
      var b = init && init.body;
      var bodyText = typeof b === "string" ? b : "";
      return handle(path, method, bodyText).catch(function () { return resp(500, { error: "static api error" }); });
    }
    return nativeFetch(input, init);
  };
})();
