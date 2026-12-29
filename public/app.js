// Seed-Proof 2FA Locked Wallet Vault — local simulation of the Locked2FAVault.sol rules.
// Simulation only: no keys, no seed phrase, no network transactions.
// Copyright (c) 2026 XQ. All Rights Reserved.
(function () {
  "use strict";
  const DEMO_OWNER = "0x74a3BAEDaA5AfD637E20A6cd4Fe8869982F41cDC"; // BSC Testnet deployer burner and owner of the deployed contracts (address only)
  const CHAINS = [
    [56, "BNB Smart Chain"], [97, "BSC Testnet"], [1, "Ethereum"], [42161, "Arbitrum One"],
    [8453, "Base"], [137, "Polygon"], [10, "Optimism"],
  ];
  const $ = (s) => document.querySelector(s);

  const initial = () => ({
    balance: 12.5, twofa: true, mode: "both", passphraseLayer: false, frozen: false, attempts: 0,
    threshold: 1.0, clockH: 0, queue: [], eoaNonce: 42, trustedDevice: "owner-laptop · Chrome · TR",
  });
  let st = initial();

  // deterministic pseudo-ciphertext preview (models Zama FHE handles; not a real ciphertext)
  function handle(seed) {
    let h1 = 0x811c9dc5, h2 = 0x01000193 ^ seed, out = "";
    for (let i = 0; i < 8; i++) {
      h1 = Math.imul(h1 ^ (seed + i * 131), 16777619) >>> 0;
      h2 = Math.imul(h2 + h1 + i, 2246822519) >>> 0;
      out += (h1 ^ h2).toString(16).padStart(8, "0");
    }
    return "0x" + out;
  }

  function log(text, cls) {
    const ol = $("#attack-log");
    if (ol.querySelector(".muted")) ol.innerHTML = "";
    const li = document.createElement("li");
    li.textContent = text; if (cls) li.className = cls;
    ol.prepend(li);
  }

  // ALERT-ONLY: shows a notification. It never offers Allow / Approve / Send / Withdraw.
  function showAlert(reason, details) {
    const b = $("#alert-banner");
    $("#alert-title").textContent = "🚨 ALERT: Someone attempted to enter your 12-word seed / access your wallet from another location — Remote access is unconditionally blocked.";
    $("#alert-sub").textContent = "Someone tried to access your wallet / wrong 2FA — access unconditionally blocked.";
    $("#alert-details").textContent = reason + " · " + details;
    b.classList.remove("hidden");
    document.body.classList.add("alert-open");
  }

  function unauthorized(action, detail) {
    st.attempts++;
    st.eoaNonce++;
    log("⛔ BLOCKED: " + action + " — " + detail + " · onchain UnauthorizedAccessAttempt #" + st.attempts, "blocked");
    showAlert(action, detail + " · owner " + DEMO_OWNER + " · EOA nonce watchdog: nonce " + st.eoaNonce + " · failed-2FA counter " + st.attempts);
    render();
  }

  const MODE_NAME = { totp: "TOTP Only", passkey: "Passkey Only", both: "Both Passkey + TOTP" };
  function policyOk(p) {
    if (!st.twofa) return false; // 2FA off => seed-only can never withdraw
    if (st.mode !== "totp" && !p.passkey) return false;
    if (st.mode !== "passkey" && !p.totp) return false;
    if (st.passphraseLayer && !p.pass) return false;
    return true;
  }
  function requiredText() {
    return (st.mode === "totp" ? "TOTP" : st.mode === "passkey" ? "Passkey" : "Passkey + TOTP") + (st.passphraseLayer ? " + confidential passphrase" : "");
  }

  function withdraw(amount, proof, who, label) {
    if (st.frozen) { log("⛔ Vault is frozen (panic freeze active).", "blocked"); return; }
    if (!policyOk(proof)) {
      const missing = [];
      if (st.mode !== "totp" && !proof.passkey) missing.push("Passkey");
      if (st.mode !== "passkey" && !proof.totp) missing.push("TOTP");
      if (!st.twofa) missing.push("2FA disabled: seed-only can never withdraw");
      if (st.passphraseLayer && !proof.pass) missing.push("confidential passphrase");
      unauthorized(label, who + " · missing/invalid: " + (missing.join(" + ") || "2FA disabled attempt") + " · amount " + amount + " BNB");
      return;
    }
    if (amount > st.balance) { log("Insufficient vault balance.", "blocked"); return; }
    if (amount > st.threshold) {
      st.queue.push({ to: "owner", amount, unlockH: st.clockH + 24, status: "queued (24h timelock)" });
      log("⏳ Large withdrawal " + amount + " BNB authorized with " + requiredText() + " → queued for 24 hours.", "ok");
    } else {
      st.balance -= amount;
      log("✅ Withdrawal " + amount + " BNB succeeded with " + requiredText() + " (" + MODE_NAME[st.mode] + ").", "ok");
    }
    render();
  }

  function render() {
    $("#vault-balance").textContent = st.balance.toFixed(4) + " BNB";
    $("#owner-addr").textContent = DEMO_OWNER;
    $("#attempt-count").textContent = String(st.attempts);
    $("#vault-state").innerHTML = st.frozen ? '<span class="pill frozen">🧊 FROZEN · swept to recovery</span>' : '<span class="pill lock">🔒 LOCKED</span>';
    $("#toggle-2fa").checked = st.twofa;
    $("#twofa-state").textContent = st.twofa ? "ON — exchange-style protected toggle" : "OFF — withdrawals still impossible: the seed alone can never withdraw";
    $("#toggle-passphrase").checked = st.passphraseLayer;
    document.querySelectorAll('input[name="sim-mode"]').forEach((el) => { el.checked = el.value === st.mode; });
    const pkp = $("#sim-pk-pill"), tp = $("#sim-totp-pill");
    if (pkp) { pkp.textContent = st.mode !== "totp" ? "REQUIRED" : "NOT IN MODE"; pkp.className = "pill " + (st.mode !== "totp" ? "on" : "off"); }
    if (tp) { tp.textContent = st.mode !== "passkey" ? "REQUIRED" : "NOT IN MODE"; tp.className = "pill " + (st.mode !== "passkey" ? "on" : "off"); }
    const tb = $("#queue-table tbody");
    tb.innerHTML = st.queue.length ? "" : '<tr><td colspan="5" class="muted">Queue empty.</td></tr>';
    st.queue.forEach((q, i) => {
      const tr = document.createElement("tr");
      const left = Math.max(0, q.unlockH - st.clockH);
      tr.innerHTML = "<td>" + (i + 1) + "</td><td>" + q.to + "</td><td>" + q.amount + " BNB</td><td>" + (q.status.startsWith("queued") ? left + " h left" : "—") + "</td><td>" + q.status + "</td>";
      tb.appendChild(tr);
    });
    const cb = $("#chain-table tbody");
    cb.innerHTML = "";
    CHAINS.forEach(([id, name]) => {
      const tr = document.createElement("tr");
      tr.innerHTML = "<td>" + name + " <span class='muted'>(" + id + ")</span></td><td><span class='pill lock'>🔒 Locked &amp; encrypted</span></td><td class='mono'>" + handle(id * 7 + 1) + "</td><td class='mono'>" + handle(id * 13 + 5) + "</td>";
      cb.appendChild(tr);
    });
  }

  $("#btn-seed-small").onclick = () => withdraw(1e-18, {}, "stolen 12-word seed only", "Unauthorized withdrawal attempt");
  // Single-factor buttons act as the owner proving one factor: allowed only if that factor is the whole active policy.
  $("#btn-passkey-only").onclick = () => withdraw(0.1, { passkey: true, pass: true }, "Passkey only, no TOTP", st.mode === "passkey" ? "Passkey-only withdrawal (Passkey Only mode)" : "Passkey-only withdrawal attempt");
  $("#btn-totp-only").onclick = () => withdraw(0.1, { totp: true, pass: true }, "TOTP only, no Passkey", st.mode === "totp" ? "TOTP-only withdrawal (TOTP Only mode)" : "TOTP-only withdrawal attempt");
  document.querySelectorAll('input[name="sim-mode"]').forEach((el) => el.addEventListener("change", () => {
    if (!el.checked || el.value === st.mode) return;
    // Changing policy requires the currently active factor(s) in the real contract; the demo asks for the proof checkboxes.
    const proof = { passkey: $("#proof-passkey").checked, totp: $("#proof-totp").checked, pass: true };
    if (!policyOk(proof)) {
      unauthorized("Unauthorized 2FA policy change attempt", "switching to " + MODE_NAME[el.value] + " without the currently active factor(s): " + requiredText());
      render();
      return;
    }
    st.mode = el.value;
    log("⚙️ 2FA policy changed to " + MODE_NAME[st.mode] + " after verifying the previously active factor(s).", "ok");
    render();
  }));
  $("#btn-seed-disable").onclick = () => unauthorized("Unauthorized 2FA toggle attempt", "stolen 12-word seed tried to disable 2FA without Passkey + TOTP · 2FA stays " + (st.twofa ? "ON" : "unchanged"));
  $("#btn-foreign").onclick = () => {
    st.eoaNonce++;
    unauthorized("Foreign device connection", "device 'unknown-android · remote IP' ≠ trusted '" + st.trustedDevice + "' · session fingerprint mismatch · onchain ForeignDeviceConnected");
  };
  $("#btn-legit").onclick = () => withdraw(0.25, { passkey: true, totp: true, pass: true }, "owner", "Owner withdrawal");

  $("#btn-apply-toggle").onclick = () => {
    const want = $("#toggle-2fa").checked;
    const proof = { passkey: $("#proof-passkey").checked, totp: $("#proof-totp").checked, pass: true };
    const m = $("#toggle-msg");
    if (want === st.twofa) { m.textContent = "No change requested."; m.className = "msg"; return; }
    const proofOk = (st.mode === "totp" || proof.passkey) && (st.mode === "passkey" || proof.totp);
    if (!proofOk) {
      m.textContent = "Change rejected: enabling/disabling requires the currently active factor(s): " + requiredText() + "."; m.className = "msg bad";
      unauthorized("Unauthorized 2FA toggle attempt", "toggle change without valid " + requiredText());
      $("#toggle-2fa").checked = st.twofa;
      return;
    }
    st.twofa = want;
    m.textContent = "2FA protection " + (want ? "enabled" : "disabled") + " after verifying " + requiredText() + ". Withdrawals still require " + (want ? requiredText() : "2FA: the seed alone can never withdraw") + ".";
    m.className = "msg good";
    render();
  };
  $("#toggle-passphrase").onchange = (e) => {
    st.passphraseLayer = e.target.checked;
    log((st.passphraseLayer ? "🔐 Confidential passphrase extra layer enabled" : "Confidential passphrase extra layer disabled") + " (at least one strong factor, Passkey or TOTP, remains mandatory).", "ok");
  };

  $("#btn-large").onclick = () => withdraw(5, { passkey: true, totp: true, pass: true }, "owner", "Owner large withdrawal");
  $("#btn-advance").onclick = () => { st.clockH += 24; $("#timelock-msg").textContent = "Simulated clock: +" + st.clockH + " h"; render(); };
  $("#btn-execute").onclick = () => {
    const q = st.queue.find((x) => x.status.startsWith("queued"));
    const m = $("#timelock-msg");
    if (!q) { m.textContent = "No queued withdrawal."; return; }
    if (st.frozen) { m.textContent = "Vault frozen."; return; }
    if (st.clockH < q.unlockH) { m.textContent = "⛔ Still time-locked: " + (q.unlockH - st.clockH) + " h remaining."; m.className = "msg bad"; return; }
    q.status = "executed (Passkey + TOTP)"; st.balance -= q.amount;
    m.textContent = "✅ Queued withdrawal executed after 24 h with Passkey + TOTP."; m.className = "msg good";
    render();
  };
  $("#btn-panic").onclick = () => {
    if (st.frozen) return;
    st.frozen = true;
    st.queue.forEach((q) => { if (q.status.startsWith("queued")) q.status = "cancelled by panic freeze"; });
    log("🧊 PANIC FREEZE: vault frozen, " + st.balance.toFixed(4) + " BNB swept to the 2FA-guarded recovery address.", "ok");
    st.balance = 0;
    render();
  };
  $("#btn-reset").onclick = () => { st = initial(); $("#attack-log").innerHTML = '<li class="muted">No attempts yet.</li>'; $("#alert-banner").classList.add("hidden"); $("#timelock-msg").textContent = ""; $("#toggle-msg").textContent = ""; render(); };

  render();
  window.__vaultDemo = { state: () => st, withdraw };
})();
