// XQ 2FA Smart Wallet — popup logic (watch-only, no private keys, no signing, no broadcast).
// Copyright (c) 2026 XQ. All Rights Reserved.
(() => {
  "use strict";

  const RPC = "https://bsc-testnet-rpc.publicnode.com";
  const PRICE = "https://api.coinbase.com/v2/prices/BNB-USD/spot";
  const LOCAL_BASES = ["http://127.0.0.1:8813", "http://localhost:8813"];
  const SMART = "0xC8f554FF40e5aEfA2BBc373DE7e872b648ae1b4C";
  const EOA = "0x74a3BAEDaA5AfD637E20A6cd4Fe8869982F41cDC";
  const VAULT = "0x1430d4e105B7936b6c05Fe4725d2d97D2d45E6b6";
  const SEL_ACTIVE_POLICY = "0xcf6a1fa0"; // activePolicy()
  const SEL_EXECUTE_WITH_2FA = "0x8296e56d"; // executeWith2FA(address,uint256,bytes,(...))
  const STORE_KEY = "xqWatchAddresses";
  const POLICY_NAMES = { 1: "Passkey Only", 2: "TOTP Only", 3: "Both Passkey + TOTP" };

  const $ = (s) => document.querySelector(s);
  const $$ = (s) => Array.from(document.querySelectorAll(s));

  // ---------- storage (chrome.storage.local, with localStorage fallback for plain-page preview) ----------
  const store = {
    async get() {
      try {
        if (globalThis.chrome && chrome.storage && chrome.storage.local) {
          const v = await chrome.storage.local.get(STORE_KEY);
          return Array.isArray(v[STORE_KEY]) ? v[STORE_KEY] : [];
        }
        const raw = localStorage.getItem(STORE_KEY);
        const arr = raw ? JSON.parse(raw) : [];
        return Array.isArray(arr) ? arr : [];
      } catch { return []; }
    },
    async set(list) {
      try {
        if (globalThis.chrome && chrome.storage && chrome.storage.local) { await chrome.storage.local.set({ [STORE_KEY]: list }); return; }
        localStorage.setItem(STORE_KEY, JSON.stringify(list));
      } catch { /* ignore */ }
    },
  };

  // ---------- helpers ----------
  const isAddr = (a) => /^0x[0-9a-fA-F]{40}$/.test(String(a || "").trim());
  const short = (a) => a.slice(0, 8) + "…" + a.slice(-6);
  const withTimeout = (ms) => { const c = new AbortController(); setTimeout(() => c.abort(), ms); return c.signal; };

  async function rpc(method, params) {
    const r = await fetch(RPC, {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }), signal: withTimeout(12000),
    });
    if (!r.ok) throw new Error("RPC HTTP " + r.status);
    const j = await r.json();
    if (j.error) throw new Error(j.error.message || "RPC error");
    return j.result;
  }
  const getBalance = async (addr) => BigInt(await rpc("eth_getBalance", [addr, "latest"]));

  async function getPrice() {
    const r = await fetch(PRICE, { cache: "no-store", signal: withTimeout(12000) });
    if (!r.ok) throw new Error("price HTTP " + r.status);
    const j = await r.json();
    const p = Number(j && j.data && j.data.amount);
    if (!Number.isFinite(p) || p <= 0) throw new Error("bad price");
    return p;
  }

  // wei -> decimal tBNB string (no floating point loss for display)
  function fmtEth(wei, dp = 6) {
    if (wei == null) return "— tBNB";
    const neg = wei < 0n; if (neg) wei = -wei;
    const base = 10n ** 18n;
    const whole = wei / base;
    let frac = (wei % base).toString().padStart(18, "0").slice(0, dp).replace(/0+$/, "");
    if (frac.length < 2) frac = frac.padEnd(2, "0");
    return (neg ? "-" : "") + whole.toString() + "." + frac + " tBNB";
  }
  function fmtUsd(wei, price) {
    if (wei == null || price == null) return "$—";
    const usd = (Number(wei) / 1e18) * price;
    return "$" + usd.toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 });
  }
  function ethToWei(s) {
    const t = String(s || "").trim();
    if (!/^\d*(\.\d*)?$/.test(t) || t === "" || t === ".") return null;
    const [w, f = ""] = t.split(".");
    if (f.length > 18) return null;
    return BigInt(w || "0") * 10n ** 18n + BigInt((f + "0".repeat(18)).slice(0, 18) || "0");
  }

  let toastTimer;
  function toast(text) {
    const t = $("#toast"); t.textContent = text; clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { t.textContent = ""; }, 1600);
  }
  async function copyText(text) {
    try { await navigator.clipboard.writeText(text); toast("Copied " + short(text)); }
    catch {
      const ta = document.createElement("textarea"); ta.value = text; document.body.appendChild(ta); ta.select();
      try { document.execCommand("copy"); toast("Copied " + short(text)); } catch { toast("Copy failed"); }
      ta.remove();
    }
  }

  // ---------- tabs ----------
  $$(".tab").forEach((b) => b.addEventListener("click", () => {
    $$(".tab").forEach((x) => x.classList.toggle("active", x === b));
    $$(".panel").forEach((p) => p.classList.toggle("active", p.id === "tab-" + b.dataset.tab));
    $("main").scrollTop = 0;
    if (b.dataset.tab === "security") loadPolicy();
  }));

  document.addEventListener("click", (e) => {
    const c = e.target.closest("[data-copy]");
    if (c) copyText(c.dataset.copy);
  });

  // ---------- portfolio ----------
  let watch = [];
  let lastPrice = null;

  function renderWatchList(balances) {
    const list = $("#watch-list");
    list.textContent = "";
    watch.forEach((a) => {
      const row = document.createElement("div"); row.className = "watch-item";
      const btn = document.createElement("button"); btn.className = "addr copy"; btn.dataset.copy = a; btn.textContent = short(a) + " copy"; btn.title = a;
      const bal = document.createElement("div"); bal.className = "w-bal";
      const wei = balances.get(a.toLowerCase());
      bal.innerHTML = "";
      const u = document.createElement("div"); u.textContent = fmtUsd(wei, lastPrice); u.style.fontWeight = "700";
      const e = document.createElement("div"); e.textContent = fmtEth(wei); e.className = "muted";
      bal.append(u, e);
      const rm = document.createElement("button"); rm.className = "rm"; rm.title = "Remove"; rm.textContent = "✕";
      rm.addEventListener("click", async () => { watch = watch.filter((x) => x.toLowerCase() !== a.toLowerCase()); await store.set(watch); refresh(); });
      row.append(btn, bal, rm);
      list.appendChild(row);
    });
  }

  async function refresh() {
    const btn = $("#btn-refresh"); btn.classList.add("spin");
    const status = $("#portfolio-status");
    status.textContent = "Refreshing live BSC Testnet data…";
    const balances = new Map();
    let priceErr = null, balErr = null;
    try { lastPrice = await getPrice(); } catch (e) { priceErr = e; }
    const addrs = [SMART, EOA, ...watch];
    await Promise.all(addrs.map(async (a) => {
      try { balances.set(a.toLowerCase(), await getBalance(a)); } catch (e) { balErr = e; }
    }));
    const sb = balances.get(SMART.toLowerCase());
    const eb = balances.get(EOA.toLowerCase());
    $("#bal-smart-eth").textContent = fmtEth(sb);
    $("#bal-smart-usd").textContent = fmtUsd(sb, lastPrice);
    $("#bal-eoa-eth").textContent = fmtEth(eb);
    $("#bal-eoa-usd").textContent = fmtUsd(eb, lastPrice);
    let total = 0n, complete = sb != null && eb != null;
    if (sb != null) total += sb;
    if (eb != null) total += eb;
    for (const a of watch) { const w = balances.get(a.toLowerCase()); if (w == null) complete = false; else total += w; }
    $("#total-usd").textContent = complete ? fmtUsd(total, lastPrice) : "$—";
    $("#total-eth").textContent = complete ? fmtEth(total, 8) : "— tBNB";
    $("#price-line").textContent = lastPrice != null
      ? "BNB/USD spot: $" + lastPrice.toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 }) + " · Coinbase (reference price; tBNB has no monetary value)"
      : "BNB/USD spot: unavailable";
    renderWatchList(balances);
    const now = new Date().toLocaleTimeString("en-GB", { hour12: false });
    status.textContent = balErr ? "Balance fetch failed — press Refresh to retry." : priceErr ? "Price fetch failed — tBNB balances shown. Updated " + now : "Live from BSC Testnet · updated " + now;
    btn.classList.remove("spin");
  }

  $("#btn-refresh").addEventListener("click", refresh);
  $("#watch-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const inp = $("#watch-input"); const msg = $("#watch-msg");
    const a = inp.value.trim();
    msg.className = "msg small";
    if (!isAddr(a)) { msg.textContent = "Enter a valid 0x address (42 characters)."; msg.classList.add("err"); return; }
    if ([SMART, EOA, ...watch].some((x) => x.toLowerCase() === a.toLowerCase())) { msg.textContent = "Already listed."; msg.classList.add("err"); return; }
    if (watch.length >= 10) { msg.textContent = "Up to 10 custom addresses."; msg.classList.add("err"); return; }
    watch.push(a); await store.set(watch);
    inp.value = ""; msg.textContent = "Added " + short(a); msg.classList.add("ok");
    refresh();
  });

  // ---------- send with 2FA ----------
  function showBlocked(sub) {
    const al = $("#send-alert");
    $("#send-result").classList.add("hidden");
    $("#send-alert-title").textContent = "Transfer Blocked — 2FA Required";
    $("#send-alert-sub").textContent = sub || "No valid 6-digit Google Authenticator code. The transfer is blocked. There is no allow / approve bypass.";
    al.classList.remove("hidden");
    $("#send-result").classList.add("hidden");
    $("#send-payload").classList.add("hidden");
  }
  function hideBlocked() { $("#send-alert").classList.add("hidden"); }

  function showResult(kind, title, text) {
    const r = $("#send-result");
    r.className = "result " + kind;
    r.textContent = "";
    const b = document.createElement("b"); b.textContent = title;
    const s = document.createElement("span"); s.textContent = text;
    r.append(b, s);
  }

  function payloadPreview(to, wei) {
    return JSON.stringify({
      note: "Preview only — not signed, not broadcast. No private key exists in this extension.",
      to: SMART,
      function: "executeWith2FA(address target, uint256 value, bytes data, FactorProof proof)",
      selector: SEL_EXECUTE_WITH_2FA,
      args: {
        target: to,
        value: wei.toString() + " wei (" + fmtEth(wei, 8) + ")",
        data: "0x",
        proof: { totpCode: "<6-digit code entered by owner>", totpSecret: "<never stored in extension>", passkey: "<not required: TOTP Only>" },
      },
      chainId: 97,
    }, null, 2);
  }

  async function verifyLocally(code) {
    // Returns { reachable: false } or { reachable: true, valid: boolean, message }
    for (const base of LOCAL_BASES) {
      // The local demo exposes RFC-6238 verification at /api/totp/verify (no /api/live-2fa route exists).
      for (const path of ["/api/totp/verify"]) {
        try {
          const r = await fetch(base + path, {
            method: "POST", headers: { "content-type": "application/json" },
            body: JSON.stringify({ code, purpose: "transfer" }), signal: withTimeout(4000),
          });
          if (r.status === 404) continue; // route not present on this server, try next
          if (!r.ok) continue;
          const j = await r.json();
          return { reachable: true, valid: j.valid === true, message: j.message || "", endpoint: base + path };
        } catch { /* try next */ }
      }
    }
    return { reachable: false };
  }

  $("#send-totp").addEventListener("input", (e) => { e.target.value = e.target.value.replace(/\D/g, "").slice(0, 6); });

  $("#send-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const to = $("#send-to").value.trim();
    const amt = $("#send-amount").value.trim();
    const code = $("#send-totp").value.trim();

    // 1) TOTP gate: missing / malformed code is blocked immediately (alert-only, no bypass).
    if (!/^\d{6}$/.test(code)) { showBlocked("No valid 6-digit Google Authenticator code. The transfer is blocked. There is no allow / approve bypass."); return; }
    hideBlocked();

    // 2) Basic input checks (after the 2FA gate).
    if (!isAddr(to)) { showResult("warn", "Check recipient", "Enter a valid 0x recipient address (42 characters)."); $("#send-payload").classList.add("hidden"); return; }
    const wei = ethToWei(amt);
    if (wei == null || wei <= 0n) { showResult("warn", "Check amount", "Enter a tBNB amount greater than 0."); $("#send-payload").classList.add("hidden"); return; }

    showResult("", "Verifying…", "Checking the TOTP code with the local 2FA verifier.");
    const v = await verifyLocally(code);
    const payload = $("#send-payload");
    if (v.reachable && !v.valid) {
      showBlocked("The Google Authenticator code was rejected by the 2FA verifier" + (v.message ? " (" + v.message + ")" : "") + ". The transfer is blocked. There is no allow / approve bypass.");
      return;
    }
    if (v.reachable && v.valid) {
      showResult("ok", "2FA Verified — TOTP accepted", "Verified by local demo " + v.endpoint + ". Prepared executeWith2FA for " + fmtEth(wei, 8) + " to " + short(to) + ". Watch-only extension: nothing was signed or broadcast (0 tBNB spent).");
    } else {
      showResult("warn", "6-digit code entered — local demo not reachable", "The local verifier at 127.0.0.1:8813 is not reachable, so the code could not be checked here. Showing the executeWith2FA payload preview. Onchain, Smart2FAAccount still enforces the TOTP policy. Nothing was signed or broadcast (0 tBNB spent).");
    }
    payload.textContent = payloadPreview(to, wei);
    payload.classList.remove("hidden");
  });

  // ---------- security / policy ----------
  async function loadPolicy() {
    const name = $("#policy-name"); const raw = $("#policy-raw");
    try {
      const res = await rpc("eth_call", [{ to: VAULT, data: SEL_ACTIVE_POLICY }, "latest"]);
      const p = Number(BigInt(res));
      const baseMode = p & 3;
      const pass = (p & 4) !== 0;
      const label = (POLICY_NAMES[baseMode] || "Unknown (" + p + ")") + (pass ? " + confidential passphrase" : "");
      name.textContent = label;
      raw.textContent = "activePolicy() = " + p + " · raw " + res.slice(0, 6) + "…" + res.slice(-2);
      $("#hdr-lock").textContent = (POLICY_NAMES[baseMode] || "2FA") + " · LOCKED";
      $$(".mode").forEach((m) => m.classList.toggle("active", Number(m.dataset.mode) === baseMode));
    } catch (e) {
      name.textContent = "Unavailable";
      raw.textContent = "activePolicy() read failed — press ⟳ to retry.";
    }
  }
  $("#btn-policy-refresh").addEventListener("click", loadPolicy);

  // ---------- init ----------
  (async () => {
    watch = (await store.get()).filter(isAddr);
    await Promise.all([refresh(), loadPolicy()]);
  })();
})();
