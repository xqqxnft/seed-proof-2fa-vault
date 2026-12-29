// Copyright (c) 2026 XQ. All Rights Reserved.
// Companion UI controller for installing the local XQ 2FA Keyring Snap in MetaMask Flask,
// registering 0xC8f5…1b4C, and approving/rejecting pending MetaMask transfers with 6-digit TOTP
// right on this page (no "Go to site" redirect).

(function () {
  const SNAP_ID = 'local:http://localhost:8080';
  const SMART_ACCOUNT = '0xC8f554FF40e5aEfA2BBc373DE7e872b648ae1b4C';
  const VAULT_ADDRESS = '0x1430d4e105B7936b6c05Fe4725d2d97D2d45E6b6';

  const btnInstall = document.getElementById('btn-install-xq-snap');
  const btnAdd = document.getElementById('btn-add-smart-account');
  const statusEl = document.getElementById('xq-snap-status');

  const pendingBadge = document.getElementById('xq-pending-badge');
  const pendingEmpty = document.getElementById('xq-pending-empty');
  const pendingBox = document.getElementById('xq-pending-box');
  const pendingDetails = document.getElementById('xq-pending-details');
  const pendingTotp = document.getElementById('xq-pending-totp');
  const btnApprove = document.getElementById('btn-xq-approve');
  const btnReject = document.getElementById('btn-xq-reject');
  const pendingResult = document.getElementById('xq-pending-result');
  const btnSentToggle = document.getElementById('btn-xq-sent-toggle');
  const lastSentBanner = document.getElementById('xq-last-sent-banner');
  const sentListEl = document.getElementById('xq-sent-list');
  const SENT_STORAGE_KEY = 'xq_mainnet_sent_txs_v1';
  // Public demo build: recorded mainnet transaction hashes are omitted (they link to wallet addresses).
  const INITIAL_SENT_TXS = [];

  function loadSentTxs() {
    try {
      const raw = localStorage.getItem(SENT_STORAGE_KEY);
      if (raw) {
        const parsed = JSON.parse(raw);
        if (Array.isArray(parsed) && parsed.length > 0) return parsed.map((it) => (it && typeof it.time === 'string' ? Object.assign({}, it, { time: it.time.replace('TSİ', 'TRT') }) : it));
      }
    } catch {}
    return INITIAL_SENT_TXS.slice();
  }

  function saveSentTxs(items) {
    try { localStorage.setItem(SENT_STORAGE_KEY, JSON.stringify(items.slice(0, 10))); } catch {}
  }

  function renderSentTxs(showBannerForLatest) {
    const items = loadSentTxs().slice(0, 10);
    if (btnSentToggle) {
      btnSentToggle.textContent = '✅ Sent Transactions (Last 10 · ' + items.length + ')';
    }
    if (lastSentBanner && items.length > 0) {
      const latest = items[0];
      lastSentBanner.style.display = 'inline';
      lastSentBanner.textContent = '';
      const shortTo = latest.to.slice(0, 6) + '...' + latest.to.slice(-4);
      lastSentBanner.appendChild(document.createTextNode('Sent: ' + latest.ethAmount + ' ETH → ' + shortTo + ' (' + latest.time + ') · '));
      const a = document.createElement('a');
      a.href = latest.etherscanUrl;
      a.target = '_blank';
      a.rel = 'noopener noreferrer';
      a.textContent = 'Etherscan';
      a.style.color = '#4ade80';
      a.style.textDecoration = 'underline';
      lastSentBanner.appendChild(a);
    }
    if (sentListEl) {
      sentListEl.textContent = '';
      if (items.length === 0) {
        sentListEl.textContent = 'No sent transactions yet.';
      } else {
        items.forEach((item, idx) => {
          const row = document.createElement('div');
          row.className = 'mono';
          row.style.padding = '4px 0';
          if (idx > 0) row.style.borderTop = '1px solid rgba(34,197,94,0.18)';
          const shortTo = item.to.slice(0, 10) + '...' + item.to.slice(-6);
          row.appendChild(document.createTextNode('✅ ' + item.time + ' · ' + item.ethAmount + ' ETH → ' + shortTo + ' · '));
          const a = document.createElement('a');
          a.href = item.etherscanUrl;
          a.target = '_blank';
          a.rel = 'noopener noreferrer';
          a.textContent = item.txHash.slice(0, 12) + '...';
          a.style.color = '#4ade80';
          row.appendChild(a);
          sentListEl.appendChild(row);
        });
      }
    }
  }

  function recordSentTx(to, ethAmount, txHash, etherscanUrl) {
    const items = loadSentTxs();
    const now = new Date();
    const hh = String(now.getHours()).padStart(2, '0');
    const mm = String(now.getMinutes()).padStart(2, '0');
    items.unshift({
      to: String(to || ''),
      ethAmount: String(ethAmount || ''),
      txHash: String(txHash || ''),
      etherscanUrl: etherscanUrl || ('https://etherscan.io/tx/' + txHash),
      time: hh + ':' + mm + ' TRT'
    });
    saveSentTxs(items);
    renderSentTxs(true);
  }

  if (btnSentToggle && sentListEl) {
    btnSentToggle.addEventListener('click', () => {
      sentListEl.style.display = sentListEl.style.display === 'none' ? 'block' : 'none';
    });
  }

  let activePendingId = null;
  let activePendingReq = null;
  let holdPendingResult = false;
  let approveInFlight = false;

  const discovered = [];
  window.addEventListener('eip6963:announceProvider', (event) => {
    if (event && event.detail && event.detail.provider) {
      discovered.push(event.detail);
    }
  });
  window.dispatchEvent(new Event('eip6963:requestProvider'));

  function setStatus(msg, isError) {
    if (!statusEl) return;
    statusEl.textContent = msg;
    statusEl.style.color = isError ? '#f87171' : '#38bdf8';
  }

  function setPendingResult(msg, isError) {
    if (!pendingResult) return;
    pendingResult.textContent = msg;
    pendingResult.style.color = isError ? '#f87171' : '#4ade80';
  }

  async function getMetaMaskFlaskProvider() {
    window.dispatchEvent(new Event('eip6963:requestProvider'));
    await new Promise((r) => setTimeout(r, 120));

    const flask = discovered.find((d) => {
      const rdns = (d.info && d.info.rdns ? d.info.rdns : '').toLowerCase();
      const name = (d.info && d.info.name ? d.info.name : '').toLowerCase();
      return rdns.includes('metamask.flask') || name.includes('flask');
    });
    if (flask) return flask.provider;

    const mm = discovered.find((d) => {
      const rdns = (d.info && d.info.rdns ? d.info.rdns : '').toLowerCase();
      const name = (d.info && d.info.name ? d.info.name : '').toLowerCase();
      return rdns.includes('metamask') || name.includes('metamask');
    });
    if (mm) return mm.provider;

    if (window.ethereum && Array.isArray(window.ethereum.providers)) {
      const mmProv = window.ethereum.providers.find((p) => p && p.isMetaMask && !p.isRabby);
      if (mmProv) return mmProv;
    }

    if (window.ethereum && !window.ethereum.isRabby) {
      return window.ethereum;
    }

    throw new Error('MetaMask Flask provider not found via EIP-6963.');
  }

  if (btnInstall) {
    btnInstall.addEventListener('click', async () => {
      try {
        const ethereum = await getMetaMaskFlaskProvider();
        setStatus('Requesting MetaMask Flask to install ' + SNAP_ID + ' ...', false);
        await ethereum.request({
          method: 'wallet_requestSnaps',
          params: { [SNAP_ID]: {} },
        });
        setStatus('XQ 2FA Keyring Snap installed in MetaMask Flask! Now click "2. Add 0xC8f5…1b4C Account to MetaMask".', false);
      } catch (err) {
        setStatus('Install error: ' + (err && err.message ? err.message : String(err)), true);
      }
    });
  }

  if (btnAdd) {
    btnAdd.addEventListener('click', async () => {
      try {
        const ethereum = await getMetaMaskFlaskProvider();
        setStatus('Registering ' + SMART_ACCOUNT + ' inside MetaMask Flask Keyring...', false);
        const account = await ethereum.request({
          method: 'wallet_invokeSnap',
          params: {
            snapId: SNAP_ID,
            request: {
              method: 'xq_addSmartAccount',
              params: { address: SMART_ACCOUNT, vaultAddress: VAULT_ADDRESS },
            },
          },
        });
        setStatus('Added to MetaMask Flask! Account: ' + (account && account.address ? account.address : SMART_ACCOUNT), false);
      } catch (err) {
        setStatus('Add account error: ' + (err && err.message ? err.message : String(err)), true);
      }
    });
  }

  async function pollPendingRequests() {
    if (!pendingBadge || !pendingBox || !pendingEmpty) return;
    try {
      const ethereum = await getMetaMaskFlaskProvider();
      const list = await ethereum.request({
        method: 'wallet_invokeSnap',
        params: {
          snapId: SNAP_ID,
          request: { method: 'xq_listPendingRequests' },
        },
      });
      // Security guard: auto site-check of any Snap request origin + auto signature analysis.
      if (typeof window.xqGuardOnPendingRequests === 'function') {
        try { window.xqGuardOnPendingRequests(list); } catch {}
      }
      if (Array.isArray(list) && list.length > 0) {
        const req = list[list.length - 1];
        if (activePendingId !== req.id && pendingResult && !approveInFlight) {
          pendingResult.textContent = '';
        }
        activePendingId = req.id;
        activePendingReq = req;
        holdPendingResult = false;
        pendingBadge.textContent = '1 pending transaction detected';
        pendingBadge.style.color = '#fbbf24';
        pendingEmpty.style.display = 'none';
        pendingBox.style.display = 'block';
        pendingDetails.innerHTML =
          '<b>From (Smart Account):</b> ' + req.account + '<br>' +
          '<b>To:</b> ' + req.to + '<br>' +
          '<b>Amount:</b> ' + req.ethAmount + ' tBNB (BSC Testnet)';
      } else if (holdPendingResult) {
        pendingBox.style.display = 'block';
        pendingEmpty.style.display = 'none';
      } else {
        activePendingId = null;
        activePendingReq = null;
        pendingBadge.textContent = 'Connected · no pending transactions';
        pendingBadge.style.color = '#38bdf8';
        pendingEmpty.style.display = 'block';
        pendingBox.style.display = 'none';
      }
    } catch {
      pendingBadge.textContent = 'Waiting for Snap...';
    }
  }

  if (btnApprove) {
    btnApprove.addEventListener('click', async () => {
      if (!activePendingId || !activePendingReq || approveInFlight) return;
      const code = (pendingTotp ? pendingTotp.value : '').trim();
      if (!/^\d{6}$/.test(code)) {
        setPendingResult('Please enter a valid 6-digit Google Authenticator code.', true);
        return;
      }
      const req = activePendingReq;
      approveInFlight = true;
      btnApprove.disabled = true;
      try {
        setPendingResult('Verifying 2FA TOTP code...', false);
        const resp = await fetch('/api/mainnet/execute-with-2fa', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ to: req.to, ethAmount: req.ethAmount, totpCode: code }),
        });
        const ctype = resp.headers.get('content-type') || '';
        let finalMsg = null;
        if (!resp.ok || ctype.indexOf('ndjson') === -1) {
          let errBody = {};
          try { errBody = await resp.json(); } catch (e) {}
          setPendingResult(errBody.error || ('Approval error: HTTP ' + resp.status), true);
          return;
        }
        const reader = resp.body.getReader();
        const decoder = new TextDecoder();
        let buf = '';
        while (true) {
          const chunk = await reader.read();
          if (chunk.done) break;
          buf += decoder.decode(chunk.value, { stream: true });
          const lines = buf.split('\n');
          buf = lines.pop();
          for (const line of lines) {
            if (!line.trim()) continue;
            const msg = JSON.parse(line);
            if (msg.message) setPendingResult(msg.message, false);
            if (msg.stage === 'done' || msg.stage === 'error' || msg.ok === false || msg.ok === true) finalMsg = msg;
          }
        }
        if (buf.trim()) {
          const msg = JSON.parse(buf);
          if (msg.message) setPendingResult(msg.message, false);
          if (msg.stage === 'done' || msg.stage === 'error' || msg.ok === false || msg.ok === true) finalMsg = msg;
        }
        if (!finalMsg || finalMsg.ok !== true) {
          const err = (finalMsg && (finalMsg.error || finalMsg.message)) || 'Mainnet transfer did not complete.';
          setPendingResult(err, true);
          return;
        }
        try {
          const ethereum = await getMetaMaskFlaskProvider();
          await ethereum.request({
            method: 'wallet_invokeSnap',
            params: {
              snapId: SNAP_ID,
              request: {
                method: 'xq_approvePendingRequest',
                params: { id: activePendingId, totpCode: code },
              },
            },
          });
        } catch (snapErr) {
          // Chain transfer already confirmed; keep the receipt visible even if the Snap queue clear fails.
        }
        if (pendingTotp) pendingTotp.value = '';
        activePendingId = null;
        activePendingReq = null;
        holdPendingResult = true;
        if (pendingBadge) {
          pendingBadge.textContent = 'Sent · no pending transactions';
          pendingBadge.style.color = '#4ade80';
        }
        pendingBox.style.display = 'block';
        pendingEmpty.style.display = 'none';
        const link = finalMsg.etherscanUrl || ('https://etherscan.io/tx/' + finalMsg.txHash);
        recordSentTx(req.to, req.ethAmount, finalMsg.txHash, link);
        pendingResult.textContent = '';
        pendingResult.style.color = '#4ade80';
        const a = document.createElement('a');
        a.href = link;
        a.target = '_blank';
        a.rel = 'noopener noreferrer';
        a.textContent = 'Etherscan: ' + finalMsg.txHash;
        a.style.color = '#4ade80';
        pendingResult.appendChild(document.createTextNode('Sent. '));
        pendingResult.appendChild(a);
        pendingResult.appendChild(document.createTextNode(' · 0xC8f5…1b4C balance: ' + finalMsg.newBalanceEth + ' tBNB'));
        if (finalMsg.queuedForTimelock) {
          pendingResult.appendChild(document.createTextNode(' · Large amount placed under a 24-hour time lock.'));
        }
        setTimeout(() => {
          holdPendingResult = false;
          if (!activePendingId && pendingResult) pendingResult.textContent = '';
          pollPendingRequests();
        }, 4500);
      } catch (err) {
        setPendingResult('Approval error: ' + (err && err.message ? err.message : String(err)), true);
      } finally {
        approveInFlight = false;
        btnApprove.disabled = false;
      }
    });
  }

  if (btnReject) {
    btnReject.addEventListener('click', async () => {
      if (!activePendingId) return;
      try {
        const ethereum = await getMetaMaskFlaskProvider();
        await ethereum.request({
          method: 'wallet_invokeSnap',
          params: {
            snapId: SNAP_ID,
            request: {
              method: 'xq_rejectPendingRequest',
              params: { id: activePendingId },
            },
          },
        });
        setPendingResult('Transaction rejected and removed from the MetaMask pending queue.', false);
        renderSentTxs(false);
  setTimeout(pollPendingRequests, 600);
      } catch (err) {
        setPendingResult('Rejection error: ' + (err && err.message ? err.message : String(err)), true);
      }
    });
  }

  setInterval(pollPendingRequests, 2000);
  setTimeout(pollPendingRequests, 600);
})();
