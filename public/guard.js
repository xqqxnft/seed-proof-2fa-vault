// Copyright (c) 2026 XQ. All Rights Reserved.
// Site Security Check + Signature Security Check panels: two independent toggles next to "Sent Transactions".
// Talks only to the local /api/guard/* endpoints. Never signs, never sends transactions.

(function () {
  const COLORS = {
    safe: { bg: '#16a34a', fg: '#ffffff', soft: 'rgba(22,163,74,0.16)', border: '#22c55e', text: '#4ade80', label: 'SAFE' },
    caution: { bg: '#eab308', fg: '#1f2937', soft: 'rgba(234,179,8,0.16)', border: '#eab308', text: '#fde047', label: 'CAUTION' },
    danger: { bg: '#dc2626', fg: '#ffffff', soft: 'rgba(220,38,38,0.18)', border: '#ef4444', text: '#f87171', label: 'UNSAFE' },
  };
  const $ = (id) => document.getElementById(id);

  const wrap = $('xq-guard-panels');
  const sitePanel = $('xq-site-check-panel');
  const sigPanel = $('xq-sig-check-panel');
  const siteToggle = $('btn-xq-site-toggle');
  const sigToggle = $('btn-xq-sig-toggle');
  const siteToggleBadge = $('xq-site-toggle-badge');
  const sigToggleBadge = $('xq-sig-toggle-badge');

  function syncWrap() {
    if (!wrap) return;
    const anyOpen = (sitePanel && sitePanel.style.display !== 'none') || (sigPanel && sigPanel.style.display !== 'none');
    wrap.style.display = anyOpen ? 'grid' : 'none';
  }
  function setPanel(panel, toggle, open) {
    if (!panel) return;
    panel.style.display = open ? 'block' : 'none';
    if (toggle) toggle.setAttribute('aria-expanded', open ? 'true' : 'false');
    syncWrap();
  }
  function isOpen(panel) { return panel && panel.style.display !== 'none'; }

  function dismissBtn(btn, badge) {
    if (btn) btn.style.boxShadow = '';
    if (badge) { badge.style.display = 'none'; badge.textContent = ''; }
  }
  if (siteToggle) siteToggle.addEventListener('click', () => {
    const next = !isOpen(sitePanel);
    dismissBtn(siteToggle, siteToggleBadge);
    setPanel(sitePanel, siteToggle, next);
  });
  if (sigToggle) sigToggle.addEventListener('click', () => {
    const next = !isOpen(sigPanel);
    dismissBtn(sigToggle, sigToggleBadge);
    setPanel(sigPanel, sigToggle, next);
  });
  const siteClose = $('btn-xq-site-close');
  const sigClose = $('btn-xq-sig-close');
  if (siteClose) siteClose.addEventListener('click', () => { dismissBtn(siteToggle, siteToggleBadge); setPanel(sitePanel, siteToggle, false); });
  if (sigClose) sigClose.addEventListener('click', () => { dismissBtn(sigToggle, sigToggleBadge); setPanel(sigPanel, sigToggle, false); });

  function setToggleBadge(el, risk, text) {
    if (!el) return;
    if (!risk) { el.style.display = 'none'; el.textContent = ''; return; }
    const c = COLORS[risk] || COLORS.caution;
    el.style.display = 'inline-block';
    el.style.background = c.bg;
    el.style.color = c.fg;
    el.textContent = text || c.label;
  }

  function paintBadge(el, risk) {
    if (!el) return;
    const c = COLORS[risk] || COLORS.caution;
    el.textContent = c.label;
    el.style.background = c.bg;
    el.style.color = c.fg;
  }

  function fillReasons(ul, reasons) {
    if (!ul) return;
    ul.textContent = '';
    (Array.isArray(reasons) ? reasons : []).forEach((r) => {
      const li = document.createElement('li');
      li.textContent = String(r);
      ul.appendChild(li);
    });
  }

  async function postJson(url, body) {
    const res = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
    return res.json();
  }

  // ---------------- Site Security Check ----------------
  const siteInput = $('xq-site-url');
  function renderSite(data) {
    const box = $('xq-site-result');
    if (!box) return;
    box.style.display = 'block';
    paintBadge($('xq-site-badge'), data.risk);
    $('xq-site-host').textContent = data.normalizedHost ? 'Domain: ' + data.normalizedHost : '';
    $('xq-site-score').textContent = typeof data.score === 'number' ? 'Risk score: ' + data.score + '/100' : '';
    const why = $('xq-site-why');
    if (data.risk === 'caution' || data.risk === 'danger') {
      const c = COLORS[data.risk];
      why.style.display = 'block';
      why.style.background = c.soft;
      why.style.border = '1px solid ' + c.border;
      why.style.color = c.text;
      why.textContent = (data.risk === 'danger' ? '⛔ ' : '⚠️ ') + (data.why || 'This site does not look trustworthy; see details below.');
    } else {
      why.style.display = 'block';
      why.style.background = COLORS.safe.soft;
      why.style.border = '1px solid ' + COLORS.safe.border;
      why.style.color = COLORS.safe.text;
      why.textContent = '✅ ' + (data.why || 'No known risk indicators were found on this site.');
    }
    $('xq-site-verdict').textContent = data.verdict || '';
    fillReasons($('xq-site-reasons'), data.reasons);
    setToggleBadge(siteToggleBadge, data.risk);
  }

  async function runSiteCheck(url, auto) {
    const value = String(url || '').trim();
    if (!value) return null;
    try {
      const data = await postJson('/api/guard/site-check', { url: value });
      if (!data || data.ok !== true) throw new Error((data && data.error) || 'Check failed');
      renderSite(data);
      const note = $('xq-site-auto');
      if (note) {
        if (auto) { note.style.display = 'block'; note.textContent = 'Automatically checked the site that sent the Snap request: ' + value; }
        else note.style.display = 'none';
      }
      return data;
    } catch (err) {
      const box = $('xq-site-result');
      if (box) { box.style.display = 'block'; $('xq-site-verdict').textContent = 'Site check error: ' + (err && err.message ? err.message : String(err)); }
      return null;
    }
  }

  const btnSite = $('btn-xq-site-check');
  if (btnSite) btnSite.addEventListener('click', () => runSiteCheck(siteInput && siteInput.value, false));
  if (siteInput) siteInput.addEventListener('keydown', (e) => { if (e.key === 'Enter') runSiteCheck(siteInput.value, false); });
  document.querySelectorAll('.xq-site-preset').forEach((b) => {
    b.addEventListener('click', () => {
      const u = b.getAttribute('data-url') || '';
      if (siteInput) siteInput.value = u;
      runSiteCheck(u, false);
    });
  });

  // ---------------- Signature Security Check ----------------
  const sigMethod = $('xq-sig-method');
  const sigPayload = $('xq-sig-payload');
  const sigOrigin = $('xq-sig-origin');

  function renderSig(data) {
    const box = $('xq-sig-result');
    if (!box) return;
    box.style.display = 'block';
    paintBadge($('xq-sig-badge'), data.risk);
    $('xq-sig-type').textContent = data.detectedType ? 'Type: ' + data.detectedType : '';
    $('xq-sig-verdict').textContent = data.verdict || '';
    $('xq-sig-purpose-text').textContent = data.purpose || '';
    fillReasons($('xq-sig-reasons'), data.reasons);
    setToggleBadge(sigToggleBadge, data.risk);
  }

  async function runSigCheck(method, payload, origin, auto) {
    try {
      const body = { method: method || 'personal_sign', payload: typeof payload === 'string' ? payload : JSON.stringify(payload ?? '') };
      if (origin) body.origin = origin;
      const data = await postJson('/api/guard/signature-check', body);
      if (!data || data.ok !== true) throw new Error((data && data.error) || 'Check failed');
      renderSig(data);
      const note = $('xq-sig-auto');
      if (note) {
        if (auto) { note.style.display = 'block'; note.textContent = 'Automatically analyzed the incoming Snap signature request (' + body.method + ').'; }
        else note.style.display = 'none';
      }
      return data;
    } catch (err) {
      const box = $('xq-sig-result');
      if (box) { box.style.display = 'block'; $('xq-sig-verdict').textContent = 'Signature check error: ' + (err && err.message ? err.message : String(err)); }
      return null;
    }
  }

  const btnSig = $('btn-xq-sig-check');
  if (btnSig) btnSig.addEventListener('click', () => runSigCheck(sigMethod && sigMethod.value, sigPayload && sigPayload.value, sigOrigin && sigOrigin.value, false));

  const SIWE_PRESET = 'app.uniswap.org wants you to sign in with your Ethereum account:\n0x74a3BAEDaA5AfD637E20A6cd4Fe8869982F41cDC\n\nSign in to Uniswap.\n\nURI: https://app.uniswap.org\nVersion: 1\nChain ID: 1\nNonce: 32891756\nIssued At: 2026-12-25T21:00:00.000Z';
  const PERMIT_PRESET = JSON.stringify({
    types: {
      EIP712Domain: [{ name: 'name', type: 'string' }, { name: 'version', type: 'string' }, { name: 'chainId', type: 'uint256' }, { name: 'verifyingContract', type: 'address' }],
      Permit: [{ name: 'owner', type: 'address' }, { name: 'spender', type: 'address' }, { name: 'value', type: 'uint256' }, { name: 'nonce', type: 'uint256' }, { name: 'deadline', type: 'uint256' }],
    },
    primaryType: 'Permit',
    domain: { name: 'USD Coin', version: '2', chainId: 1, verifyingContract: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48' },
    message: { owner: '0x74a3BAEDaA5AfD637E20A6cd4Fe8869982F41cDC', spender: '0x7a250d5630B4cF539739dF2C5dAcb4c659F2488D', value: '115792089237316195423570985008687907853269984665640564039457584007913129639935', nonce: 0, deadline: 1893456000 },
  }, null, 2);
  document.querySelectorAll('.xq-sig-preset').forEach((b) => {
    b.addEventListener('click', () => {
      const kind = b.getAttribute('data-preset');
      const method = kind === 'permit' ? 'eth_signTypedData_v4' : 'personal_sign';
      const payload = kind === 'permit' ? PERMIT_PRESET : SIWE_PRESET;
      if (sigMethod) sigMethod.value = method;
      if (sigPayload) sigPayload.value = payload;
      runSigCheck(method, payload, sigOrigin && sigOrigin.value, false);
    });
  });


  // Both accounts (0xC8f5…1b4C Snap Account 1 and 0x74a3…1cDC Account 1) get the exact same site-trust and signature warnings.
  const SCOPE_TEXT = {
    both: 'Scope: 0xC8f5…1b4C (Snap Account 1) + 0x74a3…1cDC (Account 1)',
    smart: 'Scope: 0xC8f5…1b4C (Snap Account 1) + 0x74a3…1cDC (Account 1) — the same warnings apply to both accounts',
    owner: 'Scope: 0xC8f5…1b4C (Snap Account 1) + 0x74a3…1cDC (Account 1) — the same warnings apply to both accounts',
  };
  ['xq-site', 'xq-sig'].forEach((pid) => {
    const sel = $(pid + '-scope');
    const label = $(pid + '-scope-label');
    if (sel && label) sel.addEventListener('change', () => { label.textContent = SCOPE_TEXT[sel.value] || SCOPE_TEXT.both; });
  });

  // ---------------- Live Snap requests ----------------
  const SIG_METHODS = ['personal_sign', 'eth_sign', 'eth_signtypeddata', 'eth_signtypeddata_v1', 'eth_signtypeddata_v3', 'eth_signtypeddata_v4'];
  let lastOriginKey = '';
  let lastSigKey = '';

  function originOf(req) {
    return req.origin || req.site || req.dappOrigin || (req.originMetadata && req.originMetadata.selfReportedOrigin) || '';
  }
  function methodOf(req) {
    return String(req.method || req.rpcMethod || (req.request && req.request.method) || '');
  }
  function payloadOf(req) {
    let p = req.params !== undefined ? req.params : (req.payload !== undefined ? req.payload : (req.request && req.request.params));
    if (p === undefined || p === null) return '';
    if (typeof p === 'string') return p;
    if (Array.isArray(p)) {
      const m = methodOf(req).toLowerCase();
      // personal_sign: [data, address]; eth_sign: [address, data]; typed data: [address, data]
      const cand = p.find((x) => typeof x === 'object' && x !== null) ??
        p.find((x) => typeof x === 'string' && !/^0x[0-9a-f]{40}$/i.test(x));
      if (cand !== undefined) return typeof cand === 'string' ? cand : JSON.stringify(cand);
      return JSON.stringify(p);
    }
    return JSON.stringify(p);
  }

  window.xqGuardOnPendingRequests = function (list) {
    const reqs = Array.isArray(list) ? list : [];
    const withOrigin = reqs.filter((r) => r && originOf(r));
    if (withOrigin.length) {
      const r = withOrigin[withOrigin.length - 1];
      const origin = String(originOf(r));
      const key = String(r.id || '') + '|' + origin;
      if (key !== lastOriginKey) {
        lastOriginKey = key;
        if (siteInput) siteInput.value = origin;
        runSiteCheck(origin, true).then((data) => {
          if (data && data.risk !== 'safe') setPanel(sitePanel, siteToggle, true);
        });
      }
    }
    const sigs = reqs.filter((r) => r && SIG_METHODS.includes(methodOf(r).toLowerCase()));
    if (sigs.length) {
      const r = sigs[sigs.length - 1];
      const method = methodOf(r);
      const payload = payloadOf(r);
      const origin = String(originOf(r) || '');
      const key = String(r.id || '') + '|' + method + '|' + payload;
      if (key !== lastSigKey) {
        lastSigKey = key;
        if (sigMethod && Array.from(sigMethod.options).some((o) => o.value === method)) sigMethod.value = method;
        if (sigPayload) sigPayload.value = payload;
        if (sigOrigin && origin) sigOrigin.value = origin;
        setPanel(sigPanel, sigToggle, true);
        runSigCheck(method, payload, origin, true);
      }
    } else if (!sigs.length && lastSigKey && reqs.length === 0) {
      lastSigKey = '';
    }
  };

  // ---------------- Live mirror of MetaMask Snap insights (onSignature / onTransaction) ----------------
  // Polls /api/guard/live-event every 1500 ms; when a new eventId arrives, mirrors the Snap's
  // Site Security Check + Signature Security Check analysis into the panels. Read-only: never signs or sends.
  const LIVE_EMOJI = { safe: '🟢', caution: '🟡', danger: '🔴' };
  let lastLiveEventId = 0;
  let livePollBusy = false;
  let liveClearTimer = null;
  const LIVE_TTL_MS = 25000;
  const SITE_HIST_KEY = 'xq_site_history_v1';
  const siteHistoryEl = $('xq-site-history');

  function loadSiteHistory() {
    try {
      const raw = localStorage.getItem(SITE_HIST_KEY);
      const arr = raw ? JSON.parse(raw) : [];
      return Array.isArray(arr) ? arr.slice(0, 10) : [];
    } catch { return []; }
  }
  function renderSiteHistory() {
    if (!siteHistoryEl) return;
    const items = loadSiteHistory();
    siteHistoryEl.textContent = '';
    if (items.length === 0) {
      siteHistoryEl.textContent = 'No sites recorded yet.';
      return;
    }
    items.forEach((it, idx) => {
      const row = document.createElement('div');
      row.style.padding = '3px 0';
      if (idx > 0) row.style.borderTop = '1px solid rgba(139,92,246,0.16)';
      const risk = normRisk(it.risk);
      const label = risk === 'safe' ? '🟢 Safe' : risk === 'caution' ? '🟡 Caution' : '🔴 Unsafe';
      row.textContent = it.time + ' · ' + it.host + ' — ' + label;
      siteHistoryEl.appendChild(row);
    });
  }
  function recordSiteHistory(host, risk, ts) {
    if (!host) return;
    const items = loadSiteHistory();
    items.unshift({ host: String(host), risk: normRisk(risk), time: fmtTime(ts || Date.now()) });
    try { localStorage.setItem(SITE_HIST_KEY, JSON.stringify(items.slice(0, 10))); } catch {}
    renderSiteHistory();
  }

  function clearLiveHighlight() {
    if (siteToggle) siteToggle.style.boxShadow = '';
    if (sigToggle) sigToggle.style.boxShadow = '';
    if (siteToggleBadge) { siteToggleBadge.style.display = 'none'; siteToggleBadge.textContent = ''; }
    if (sigToggleBadge) { sigToggleBadge.style.display = 'none'; sigToggleBadge.textContent = ''; }
    setPanel(sitePanel, siteToggle, false);
    setPanel(sigPanel, sigToggle, false);
  }

  function normRisk(r) { return r === 'safe' || r === 'caution' || r === 'danger' ? r : 'caution'; }
  function hostOf(origin) {
    const o = String(origin || '').trim();
    if (!o) return '';
    try { return new URL(o.includes('://') ? o : 'https://' + o).hostname; } catch { return o; }
  }
  function accountLabel(addr) {
    const a = String(addr || '');
    const l = a.toLowerCase();
    if (l === '0xc8f554ff40e5aefa2bbc373de7e872b648ae1b4c' || l === '0xc8f5…1b4c') return a + ' (Snap Account 1)';
    if (l === '0x74a3baedaa5afd637e20a6cd4fe8869982f41cdc' || l === '0x74a3…1cdc') return a + ' (Account 1)';
    return a || 'unknown';
  }
  function fmtTime(ts) {
    try { return new Date(Number(ts) || Date.now()).toLocaleTimeString('en-GB', { hour12: false }); } catch { return ''; }
  }
  function highlight(btn, risk) {
    if (!btn) return;
    const c = COLORS[risk] || COLORS.caution;
    btn.style.boxShadow = '0 0 0 2px ' + c.border + ', 0 0 14px ' + c.border;
    btn.style.transition = 'box-shadow 0.3s';
  }

  function applyLiveEvent(ev) {
    if (!ev || typeof ev !== 'object') return;
    const isTx = ev.kind === 'transaction';
    const site = ev.siteResult && typeof ev.siteResult === 'object' ? ev.siteResult : {};
    const sig = ev.sigResult && typeof ev.sigResult === 'object' ? ev.sigResult : {};
    const siteRisk = normRisk(site.risk);
    const sigRisk = normRisk(sig.risk);
    const host = site.host || hostOf(ev.origin) || 'unknown site';
    const kindLabel = isTx ? 'transaction' : 'signature';

    // ---- Site Security Check ----
    if (siteInput && ev.origin) siteInput.value = String(ev.origin);
    const siteBox = $('xq-site-result');
    if (siteBox) {
      siteBox.style.display = 'block';
      paintBadge($('xq-site-badge'), siteRisk);
      $('xq-site-host').textContent = 'Domain: ' + host;
      $('xq-site-score').textContent = '';
      const why = $('xq-site-why');
      if (why) {
        const c = COLORS[siteRisk];
        why.style.display = 'block';
        why.style.background = c.soft;
        why.style.border = '1px solid ' + c.border;
        why.style.color = c.text;
        why.textContent = (siteRisk === 'danger' ? '⛔ ' : siteRisk === 'caution' ? '⚠️ ' : '✅ ') + (site.reason || 'Site assessment unavailable.');
      }
      $('xq-site-verdict').textContent = site.verdict || (COLORS[siteRisk].label);
      fillReasons($('xq-site-reasons'), []);
    }
    const siteNote = $('xq-site-auto');
    if (siteNote) {
      siteNote.style.display = 'block';
      siteNote.textContent = '🔴 LIVE · MetaMask ' + kindLabel + ' request #' + ev.eventId + ' · ' + host + ' · account ' + accountLabel(ev.account) + ' · ' + fmtTime(ev.timestamp);
    }
    recordSiteHistory(host, siteRisk, ev.timestamp);
    setToggleBadge(siteToggleBadge, siteRisk, (LIVE_EMOJI[siteRisk] || '') + ' ' + host);
    highlight(siteToggle, siteRisk);
    if (siteRisk === 'caution' || siteRisk === 'danger') setPanel(sitePanel, siteToggle, true);

    // ---- Signature Security Check ----
    if (sigMethod && ev.method && Array.from(sigMethod.options).some((o) => o.value === ev.method)) sigMethod.value = ev.method;
    if (sigOrigin && ev.origin) sigOrigin.value = String(ev.origin);
    const sigBox = $('xq-sig-result');
    if (sigBox) {
      sigBox.style.display = 'block';
      paintBadge($('xq-sig-badge'), sigRisk);
      $('xq-sig-type').textContent = (sig.detectedType ? 'Type: ' + sig.detectedType : '') + (ev.method ? (sig.detectedType ? ' · ' : '') + ev.method : '');
      $('xq-sig-verdict').textContent = (sig.verdict ? sig.verdict + ' — ' : '') + (sig.reason || '');
      const purposeBox = $('xq-sig-purpose');
      const purposeLabel = purposeBox ? purposeBox.querySelector('b') : null;
      if (purposeLabel) purposeLabel.textContent = isTx ? 'What does this transaction do?' : 'What does this signature do?';
      $('xq-sig-purpose-text').textContent = sig.purpose || '';
      const reasons = Array.isArray(sig.reasons) ? sig.reasons.slice() : [];
      reasons.push((isTx ? 'Sending account: ' : 'Signing account: ') + accountLabel(ev.account));
      if (isTx && ev.txSummary && typeof ev.txSummary === 'object') {
        const t = ev.txSummary;
        reasons.push('Transaction summary: target ' + (t.to || 'new contract') + ', value ' + (t.value || '0x0') + ', function ' + (t.selector || '0x'));
      }
      fillReasons($('xq-sig-reasons'), reasons);
    }
    const sigNote = $('xq-sig-auto');
    if (sigNote) {
      sigNote.style.display = 'block';
      sigNote.textContent = '🔴 LIVE · MetaMask ' + kindLabel + ' request #' + ev.eventId + ' automatically analyzed (' + (ev.method || kindLabel) + ') · ' + host + ' · ' + fmtTime(ev.timestamp);
    }
    setToggleBadge(sigToggleBadge, sigRisk, (LIVE_EMOJI[sigRisk] || '') + ' ' + (isTx ? 'Transaction' : 'Signature') + ' · ' + host);
    highlight(sigToggle, sigRisk);
    // Open the signature panel for any live request so the analysis is visible immediately.
    setPanel(sigPanel, sigToggle, true);
    if (liveClearTimer) clearTimeout(liveClearTimer);
    liveClearTimer = setTimeout(clearLiveHighlight, LIVE_TTL_MS);
  }

  async function pollLiveEvents() {
    if (livePollBusy) return;
    livePollBusy = true;
    try {
      const res = await fetch('/api/guard/live-event', { cache: 'no-store' });
      const data = await res.json();
      const latest = data && data.ok === true ? data.latest : null;
      if (latest && Number(latest.eventId) < lastLiveEventId) lastLiveEventId = 0; // server restarted, ids start over
      if (latest && Number(latest.eventId) > lastLiveEventId) {
        lastLiveEventId = Number(latest.eventId);
        const ageMs = Date.now() - Number(latest.receivedAt || latest.timestamp || 0);
        if (ageMs <= LIVE_TTL_MS) {
          applyLiveEvent(latest);
        }
      }
    } catch {
      /* server restarting; try again next tick */
    } finally {
      livePollBusy = false;
    }
  }
  renderSiteHistory();
  pollLiveEvents();
  setInterval(pollLiveEvents, 1500);
})();
