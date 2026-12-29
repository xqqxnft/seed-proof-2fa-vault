// Copyright (c) 2026 XQ. All Rights Reserved.
// Native MetaMask insight analysis for the XQ 2FA Keyring Snap.
// Site Security Check + Signature Security Check + Transaction Security Check, shown inside MetaMask's own
// signature / transaction confirmation for every account (Snap Account 1 0xC8f5…1b4C
// and Account 1 0x74a3…1cDC alike). Pure local heuristics: no network, no keys, no storage.

import type { Component } from '@metamask/snaps-sdk';
import { checkSignature, checkSite, type Risk } from '../../src/security-guard';

export interface InsightVerdict {
  risk: Risk;
  verdict: string;
  reason: string;
}

export interface SignatureInsight extends InsightVerdict {
  purpose: string;
  detectedType: string;
  reasons: string[];
}

export interface TransactionInsight extends InsightVerdict {
  purpose: string;
  reasons: string[];
  selector: string;
}

const EMOJI: Record<Risk, string> = { safe: '🟢', caution: '🟡', danger: '🔴' };
const LABEL: Record<Risk, string> = { safe: 'SAFE', caution: 'CAUTION', danger: 'DANGER' };
const RANK: Record<Risk, number> = { safe: 0, caution: 1, danger: 2 };

export function verdictLabel(risk: Risk): string {
  return `${EMOJI[risk]} ${LABEL[risk]}`;
}

function worst(a: Risk, b: Risk): Risk {
  return RANK[a] >= RANK[b] ? a : b;
}

function oneSentence(s: string): string {
  const t = s.trim();
  if (!t) return '';
  const m = t.match(/^.*?[.!?](?=\s|$)/);
  return (m ? m[0] : t).trim();
}

// ------------------------------------------------------------------ Site Security Check
export function analyzeSite(origin: string | undefined | null): InsightVerdict & { host: string } {
  const raw = typeof origin === 'string' ? origin.trim() : '';
  if (!raw) {
    return {
      risk: 'caution',
      verdict: verdictLabel('caution'),
      reason: 'Site trust could not be verified because MetaMask did not provide the address of the requesting site.',
      host: '',
    };
  }
  if (raw === 'metamask' || raw.startsWith('npm:') || raw.startsWith('local:')) {
    return {
      risk: 'safe',
      verdict: verdictLabel('safe'),
      reason: 'The request was started directly from the MetaMask wallet, not from a website.',
      host: raw,
    };
  }
  const site = checkSite(raw);
  let risk = site.risk;
  let reason = site.why;
  // Local development pages are fine over HTTP.
  if ((site.normalizedHost === 'localhost' || site.normalizedHost === '127.0.0.1') && risk !== 'danger') {
    risk = 'safe';
    reason = 'This request comes from a local development page (localhost).';
  }
  return { risk, verdict: verdictLabel(risk), reason: oneSentence(reason), host: site.normalizedHost };
}

// ------------------------------------------------------------------ Signature Security Check
function normalizeTypedData(data: unknown): unknown {
  if (typeof data === 'string') {
    try {
      return JSON.parse(data);
    } catch {
      return data;
    }
  }
  return data;
}

export function analyzeSignature(
  signature: { signatureMethod?: string; data?: unknown; from?: string } | undefined,
  origin: string | undefined | null,
): SignatureInsight {
  const method = String(signature?.signatureMethod ?? '');
  let data: unknown = signature?.data;
  if (method.toLowerCase().startsWith('eth_signtypeddata')) {
    data = normalizeTypedData(data);
  }
  const site = analyzeSite(origin);
  const res = checkSignature(method, data as never, site.host && !/^(metamask|npm:|local:)/.test(site.host) ? site.host : undefined);

  let risk: Risk = res.risk;
  let purpose = res.purpose;
  const reasons = [...res.reasons];

  // eth_sign is not part of the SDK union but some wallets still surface it.
  if (method.toLowerCase() === 'eth_sign') {
    risk = 'danger';
  }

  const text = typeof data === 'string' ? data : '';
  const isSiwe = /wants you to sign in with your (ethereum|bnb|smart) account/i.test(
    text.startsWith('0x') ? hexToUtf8Safe(text) : text,
  );
  if (risk === 'safe' && (isSiwe || method.toLowerCase() === 'personal_sign')) {
    if (isSiwe || /nonce|login|sign[ -]?in|giriş|oturum|welcome|verify/i.test(text.startsWith('0x') ? hexToUtf8Safe(text) : text) || !purpose) {
      purpose = 'Login / authentication signature for the site only — no funds or NFTs are moved.';
    }
  }

  // A dangerous site makes an otherwise harmless login signature suspicious.
  if (site.risk === 'danger' && risk !== 'danger') {
    risk = 'danger';
    reasons.push('The requesting site is unsafe: ' + site.reason);
  } else if (site.risk === 'caution') {
    risk = worst(risk, 'caution');
  }

  if (!purpose) purpose = 'The purpose of this signature could not be determined with certainty.';
  const reason =
    risk === 'danger'
      ? oneSentence(reasons.find((r) => /eth_sign|permit|seaport|approval|delegate|unlimited|unsafe|uint256/i.test(r)) ?? reasons[0] ?? 'This signature may grant authority over your assets.')
      : risk === 'caution'
        ? oneSentence(reasons[0] ?? 'The signature content could not be fully recognized; review it before approving.')
        : 'The signature is for authentication only; no funds or NFTs are moved.';

  return { risk, verdict: verdictLabel(risk), reason, purpose, detectedType: res.detectedType, reasons };
}

function hexToUtf8Safe(hex: string): string {
  const h = hex.replace(/^0x/i, '');
  if (!/^[0-9a-f]*$/i.test(h) || h.length % 2 !== 0) return hex;
  try {
    const bytes = Uint8Array.from(h.match(/../g)?.map((b) => parseInt(b, 16)) ?? []);
    return new TextDecoder('utf-8', { fatal: false }).decode(bytes);
  } catch {
    return hex;
  }
}

// ------------------------------------------------------------------ Transaction Security Check
const MAX_UINT = (1n << 256n) - 1n;
const UNLIMITED_THRESHOLD = 1n << 255n;

function word(data: string, index: number): string {
  const body = data.startsWith('0x') ? data.slice(2) : data;
  return body.slice(8 + index * 64, 8 + (index + 1) * 64);
}
function wordAddr(w: string): string {
  return '0x' + w.slice(24);
}
function wordBig(w: string): bigint {
  try {
    return w ? BigInt('0x' + w) : 0n;
  } catch {
    return 0n;
  }
}
function fmtEth(wei: bigint): string {
  const whole = wei / 10n ** 18n;
  const frac = (wei % 10n ** 18n).toString().padStart(18, '0').replace(/0+$/, '').slice(0, 6);
  return frac ? `${whole}.${frac}` : whole.toString();
}

export function analyzeTransaction(
  tx: { from?: string; to?: string; value?: string; data?: string } | undefined,
  origin: string | undefined | null,
): TransactionInsight {
  const site = analyzeSite(origin);
  const data = String(tx?.data ?? '0x').toLowerCase();
  const selector = data.length >= 10 ? data.slice(0, 10) : '0x';
  const to = String(tx?.to ?? '');
  let value = 0n;
  try {
    value = BigInt(tx?.value ?? '0x0');
  } catch {
    value = 0n;
  }
  const reasons: string[] = [];
  let risk: Risk = 'safe';
  let purpose = '';
  const flag = (r: Risk, reason: string) => {
    risk = worst(risk, r);
    reasons.push(reason);
  };

  switch (selector) {
    case '0x095ea7b3': {
      const spender = wordAddr(word(data, 0));
      const amount = wordBig(word(data, 1));
      purpose = `This transaction grants ${spender} permission to spend your tokens on your behalf (approve).`;
      if (amount >= UNLIMITED_THRESHOLD) {
        flag('danger', 'An unlimited (uint256.max) token spending approval is requested; the approved address could withdraw your entire token balance at any time.');
      } else {
        flag('caution', 'A token spending approval (approve) is being granted; only approve contracts you trust, and only for the amount needed.');
      }
      break;
    }
    case '0x39509351': {
      purpose = 'This transaction increases your existing token spending allowance (increaseAllowance).';
      const amount = wordBig(word(data, 1));
      flag(amount >= UNLIMITED_THRESHOLD ? 'danger' : 'caution', amount >= UNLIMITED_THRESHOLD ? 'An increase to an unlimited spending allowance is requested.' : 'The spending allowance is being increased.');
      break;
    }
    case '0xa22cb465': {
      const operator = wordAddr(word(data, 0));
      const approved = wordBig(word(data, 1)) !== 0n;
      if (approved) {
        purpose = `This transaction grants ${operator} permission to transfer ALL of your NFTs in this collection (setApprovalForAll).`;
        flag('danger', 'setApprovalForAll grants full control over all of your NFTs in the collection; it is the most common method used in NFT draining attacks.');
      } else {
        purpose = `This transaction revokes the NFT approval for ${operator}.`;
      }
      break;
    }
    case '0xa0712d68': {
      purpose = 'This transaction sends an NFT to another address (mint/transfer).';
      flag('caution', 'An NFT transfer is being made; check the recipient address.');
      break;
    }
    case '0x23b872dd': {
      const from = wordAddr(word(data, 0));
      purpose = `This transaction transfers tokens/NFTs from ${from} (transferFrom).`;
      flag('caution', 'transferFrom call; if it moves assets out of your own address, your assets will be transferred.');
      break;
    }
    case '0x42842e0e':
    case '0xb88d4fde': {
      purpose = 'This transaction transfers an NFT to another address (safeTransferFrom).';
      flag('caution', 'An NFT transfer is being made; check the recipient address.');
      break;
    }
    case '0xa9059cbb': {
      const recipient = wordAddr(word(data, 0));
      const amount = wordBig(word(data, 1));
      purpose = `This transaction sends tokens to ${recipient} (transfer, raw amount: ${amount.toString()}).`;
      break;
    }
    case '0xd505accf': {
      purpose = 'This transaction writes a signed Permit approval on-chain (permit).';
      flag('caution', 'A spending approval is being set via Permit.');
      break;
    }
    case '0x': {
      if (!to) {
        purpose = 'This transaction creates a new contract.';
        flag('caution', 'Contract creation transaction.');
      } else if (value > 0n) {
        purpose = `This transaction sends ${fmtEth(value)} ETH to ${to}.`;
      } else {
        purpose = 'This transaction contains no data and no value.';
      }
      break;
    }
    default: {
      purpose = `This transaction calls function ${selector} on the contract at ${to || 'an unknown address'}.`;
      if (data.includes('f'.repeat(64))) {
        flag('caution', 'The transaction data contains an unlimited (uint256.max) value; this may be a spending approval.');
      }
      break;
    }
  }

  if (site.risk === 'danger') {
    flag('danger', 'The requesting site is unsafe: ' + site.reason);
  } else if (site.risk === 'caution') {
    flag('caution', 'Requesting site: ' + site.reason);
  }

  const reason =
    risk === 'safe'
      ? 'No known risk indicators were found in this transaction; still, check the recipient address and amount.'
      : oneSentence(reasons[0]);
  return { risk, verdict: verdictLabel(risk), reason, purpose, reasons, selector };
}

// ------------------------------------------------------------------ UI
function headingNode(value: string): Component {
  return { type: 'heading', value } as Component;
}
function textNode(value: string): Component {
  return { type: 'text', value, markdown: true } as Component;
}
const DIVIDER = { type: 'divider' } as Component;

function siteSection(origin: string | undefined | null): Component[] {
  const s = analyzeSite(origin);
  return [
    headingNode('Site Security Check'),
    textNode(`**${s.verdict}**${s.host ? ' — ' + s.host : ''}`),
    textNode(s.reason),
  ];
}

export function buildSignatureInsightContent(
  signature: { signatureMethod?: string; data?: unknown; from?: string } | undefined,
  origin: string | undefined | null,
): { content: Component; risk: Risk } {
  const sig = analyzeSignature(signature, origin);
  const from = String(signature?.from ?? '');
  const children: Component[] = [
    ...siteSection(origin),
    DIVIDER,
    headingNode('Signature Security Check'),
    textNode(`**${sig.verdict}** — ${sig.detectedType}`),
    textNode(`**What does this signature do?** ${sig.purpose}`),
    textNode(sig.reason),
  ];
  if (from) children.push(textNode(`Signing account: ${from}`));
  children.push(DIVIDER, textNode('© 2026 XQ — All Rights Reserved'));
  return { content: { type: 'panel', children } as Component, risk: sig.risk };
}

export function buildTransactionInsightContent(
  tx: { from?: string; to?: string; value?: string; data?: string } | undefined,
  origin: string | undefined | null,
): { content: Component; risk: Risk } {
  const t = analyzeTransaction(tx, origin);
  const from = String(tx?.from ?? '');
  const children: Component[] = [
    ...siteSection(origin),
    DIVIDER,
    headingNode('Transaction Security Check'),
    textNode(`**${t.verdict}**`),
    textNode(`**What does this transaction do?** ${t.purpose}`),
    textNode(t.reason),
  ];
  if (from) children.push(textNode(`Sending account: ${from}`));
  children.push(DIVIDER, textNode('© 2026 XQ — All Rights Reserved'));
  return { content: { type: 'panel', children } as Component, risk: t.risk };
}

// ------------------------------------------------------------------ Live mirror to localhost:8813
// Structured copy of the same analysis shown inside MetaMask, mirrored to the
// Site Security Check / Signature Security Check panels on the local page.
export interface LiveInsightEvent {
  kind: 'signature' | 'transaction';
  origin: string;
  account: string;
  method: string;
  siteResult: InsightVerdict & { host: string };
  sigResult: {
    risk: Risk;
    verdict: string;
    reason: string;
    purpose: string;
    detectedType: string;
    reasons: string[];
  };
  txSummary: { to: string; value: string; selector: string; dataLength: number } | null;
  timestamp: number;
}

export function buildSignatureLiveEvent(
  signature: { signatureMethod?: string; data?: unknown; from?: string } | undefined,
  origin: string | undefined | null,
): LiveInsightEvent {
  const sig = analyzeSignature(signature, origin);
  return {
    kind: 'signature',
    origin: typeof origin === 'string' ? origin : '',
    account: String(signature?.from ?? ''),
    method: String(signature?.signatureMethod ?? ''),
    siteResult: analyzeSite(origin),
    sigResult: {
      risk: sig.risk,
      verdict: sig.verdict,
      reason: sig.reason,
      purpose: sig.purpose,
      detectedType: sig.detectedType,
      reasons: sig.reasons,
    },
    txSummary: null,
    timestamp: Date.now(),
  };
}

export function buildTransactionLiveEvent(
  tx: { from?: string; to?: string; value?: string; data?: string } | undefined,
  origin: string | undefined | null,
): LiveInsightEvent {
  const t = analyzeTransaction(tx, origin);
  const data = String(tx?.data ?? '0x');
  return {
    kind: 'transaction',
    origin: typeof origin === 'string' ? origin : '',
    account: String(tx?.from ?? ''),
    method: 'eth_sendTransaction',
    siteResult: analyzeSite(origin),
    sigResult: {
      risk: t.risk,
      verdict: t.verdict,
      reason: t.reason,
      purpose: t.purpose,
      detectedType: `Transaction · ${t.selector}`,
      reasons: t.reasons,
    },
    txSummary: {
      to: String(tx?.to ?? ''),
      value: String(tx?.value ?? '0x0'),
      selector: t.selector,
      dataLength: Math.max(0, (data.startsWith('0x') ? data.length - 2 : data.length) / 2),
    },
    timestamp: Date.now(),
  };
}

export const LIVE_MIRROR_URL = 'http://127.0.0.1:8813/api/guard/live-event';

// Fire-and-forget: never awaited, never throws, aborts after 1500 ms, so MetaMask's
// Insight rendering is never delayed or broken even if localhost:8813 is offline.
export function mirrorLiveEvent(event: LiveInsightEvent): void {
  try {
    const f: typeof fetch | undefined = typeof fetch === 'function' ? fetch : undefined;
    if (!f) return;
    let signal: AbortSignal | undefined;
    try {
      if (typeof AbortController === 'function') {
        const ctrl = new AbortController();
        signal = ctrl.signal;
        setTimeout(() => {
          try {
            ctrl.abort();
          } catch {
            /* ignore */
          }
        }, 1500);
      }
    } catch {
      signal = undefined;
    }
    const p = f(LIVE_MIRROR_URL, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(event),
      ...(signal ? { signal } : {}),
    });
    if (p && typeof (p as Promise<unknown>).catch === 'function') {
      (p as Promise<unknown>).catch(() => undefined);
    }
  } catch {
    /* never break the insight */
  }
}
