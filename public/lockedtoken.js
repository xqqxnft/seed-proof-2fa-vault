// MetaMask-visible 2FA-ETH locked token + EIP-7702 rescue guard — local simulation card.
// Simulation only: no keys, no network transactions.
// Copyright (c) 2026 XQ. All Rights Reserved.
(() => {
  const $ = (s) => document.querySelector(s);
  if (!$("#locked-token-7702")) return;
  const st = { shares: 0, guardBal: 0.0003, delegated: "guard", alerts: 0 };
  const fmt = (n) => (Math.round(n * 1e9) / 1e9).toString();
  const mode = () => {
    const el = document.querySelector('input[name="live-mode"]:checked, input[name="mode"]:checked, #mode-select');
    const v = el ? el.value : "";
    return v === "passkey" || v === "1" ? "Passkey Only" : v === "both" || v === "3" ? "Both Passkey + TOTP" : "TOTP Only";
  };
  function log(msg, cls) {
    const ol = $("#lt-log");
    if (ol.querySelector(".muted")) ol.innerHTML = "";
    const li = document.createElement("li");
    li.className = cls || "";
    li.textContent = msg;
    ol.prepend(li);
  }
  function alertOnly(detail) {
    st.alerts++;
    const b = $("#alert-banner");
    if (b) {
      b.classList.remove("hidden");
      const d = $("#alert-details");
      if (d) d.textContent = detail;
    }
  }
  function render() {
    $("#lt-shares").textContent = fmt(st.shares) + " 2FA-ETH";
    $("#g-bal").textContent = fmt(st.guardBal) + " ETH";
    $("#g-deleg").textContent = st.delegated === "guard" ? "0xef0100‖EIP7702GuardDelegate" : st.delegated === "attacker" ? "0xef0100‖UNKNOWN delegate" : "no delegation";
    $("#g-status").textContent = st.delegated === "guard" ? "guard delegation OK" : "🚨 unexpected delegation change — alert-only, rescue prepared";
  }
  $("#lt-deposit").onclick = () => { st.shares += 0.0005; log("deposit(): minted 0.0005 2FA-ETH to 0x74a3…1cDC (balanceOf(owner) = " + fmt(st.shares) + ")", "ok"); render(); };
  const blockedMove = (what, sel) => () => {
    log("⛔ " + what + " → REVERTED TransferLockedBy2FA() — 2FA-ETH balance unchanged (" + fmt(st.shares) + ")", "blocked");
    alertOnly(what + " attempted with the 12-word seed only (" + sel + ") — blocked by the 2FA lock.");
  };
  $("#lt-send").onclick = blockedMove("MetaMask Send (transfer)", "0xa9059cbb");
  $("#lt-approve").onclick = blockedMove("MetaMask Approve (approve)", "0x095ea7b3");
  $("#lt-transferfrom").onclick = blockedMove("transferFrom", "0x23b872dd");
  $("#lt-redeem").onclick = () => {
    if (st.shares <= 0) return log("Nothing to redeem — deposit first.", "blocked");
    const amt = Math.min(0.0005, st.shares);
    st.shares -= amt;
    log("✅ redeemWith2FA: valid " + mode() + " proof → burned " + fmt(amt) + " 2FA-ETH, released " + fmt(amt) + " ETH", "ok");
    render();
  };
  $("#lt-redeem-bad").onclick = () => { log("⛔ redeemWith2FA with wrong / missing 2FA → BLOCKED, alert-only, balance unchanged", "blocked"); alertOnly("Redemption attempted without valid 2FA."); };
  $("#lt-panic").onclick = () => { const s = st.shares; st.shares = 0; log("panicRescue: burned " + fmt(s) + " 2FA-ETH and swept " + fmt(s) + " ETH strictly to the recovery address", "ok"); render(); };
  $("#g-exec").onclick = () => { log("⛔ Seed-only delegated execute → BLOCKED, event UnauthorizedDelegatedAttempt (alert-only)", "blocked"); alertOnly("Seed-only delegated execute on the EIP-7702 guarded EOA."); };
  $("#g-exec2fa").onclick = () => {
    if (st.delegated !== "guard") return log("Guard delegation not active — rescue first.", "blocked");
    if (st.guardBal < 0.0001) return log("Delegated balance too low.", "blocked");
    st.guardBal -= 0.0001;
    log("✅ executeWith2FA: valid " + mode() + " proof → delegated call executed (0.0001 ETH)", "ok");
    render();
  };
  $("#g-swap").onclick = () => { st.delegated = "attacker"; log("🚨 rescue-watcher: DELEGATION_REPLACED detected → alert-only notification; unsigned emergencyRescueToRecovery prepared for recovery address", "blocked"); alertOnly("Unexpected EIP-7702 delegation change on 0x74a3…1cDC."); render(); };
  $("#g-rescue").onclick = () => { const b = st.guardBal; st.guardBal = 0; log("emergencyRescueToRecovery: swept " + fmt(b) + " ETH strictly to vault.recoveryAddress()", "ok"); render(); };
  $("#g-reset").onclick = () => { st.delegated = "guard"; st.guardBal = 0.0003; $("#lt-log").innerHTML = '<li class="muted">No actions yet.</li>'; render(); };
  render();
  window.__lockedTokenDemo = { state: () => st };
})();
