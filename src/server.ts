// Local demo server for the Seed-Proof 2FA Locked Wallet Vault.
// Serves the static UI in public/ and a small JSON API. No keys, no network calls.
// Live RFC-6238 TOTP (Google Authenticator) enrollment for the local demo: the secret is
// generated randomly in memory at startup, never persisted and never logged.
// Copyright (c) 2026 XQ. All Rights Reserved.
import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import QRCode from "qrcode";
import { checkSite, checkSignature } from "./security-guard.js";

const root = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..");
const PUBLIC = path.join(root, "public");
const PORT = Number(process.env.PORT ?? 8791);
const HOST = process.env.HOST ?? "127.0.0.1";

const MIME: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".json": "application/json; charset=utf-8",
  ".txt": "text/plain; charset=utf-8",
};

function json(res: http.ServerResponse, code: number, body: unknown) {
  res.writeHead(code, { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" });
  res.end(JSON.stringify(body, null, 2));
}

// ---------------- RFC 6238 TOTP (HMAC-SHA1, 6 digits, 30 s) ----------------
const TOTP_ISSUER = "SeedProofVault";
const TOTP_ACCOUNT = "0x1111…1111";
const TOTP_PERIOD = 30;
const TOTP_DIGITS = 6;
const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

function base32Encode(buf: Buffer): string {
  let bits = 0, value = 0, out = "";
  for (const b of buf) {
    value = (value << 8) | b; bits += 8;
    while (bits >= 5) { out += B32[(value >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}
function base32Decode(s: string): Buffer {
  let bits = 0, value = 0; const out: number[] = [];
  for (const ch of s.replace(/=+$/, "").toUpperCase()) {
    const idx = B32.indexOf(ch);
    if (idx < 0) throw new Error("bad base32");
    value = (value << 5) | idx; bits += 5;
    if (bits >= 8) { out.push((value >>> (bits - 8)) & 255); bits -= 8; }
  }
  return Buffer.from(out);
}

// 160-bit random secret, kept only in process memory.
const totpSecretB32 = base32Encode(crypto.randomBytes(20));
const totpKey = base32Decode(totpSecretB32);
let totpEnrolled = false;
const usedSteps = new Set<number>(); // replay protection: a step accepted once is never accepted again

function hotp(counter: number): string {
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(counter));
  const h = crypto.createHmac("sha1", totpKey).update(msg).digest();
  const off = h[h.length - 1] & 0x0f;
  const bin = ((h[off] & 0x7f) << 24) | (h[off + 1] << 16) | (h[off + 2] << 8) | h[off + 3];
  return String(bin % 10 ** TOTP_DIGITS).padStart(TOTP_DIGITS, "0");
}
const currentStep = () => Math.floor(Date.now() / 1000 / TOTP_PERIOD);

function verifyTotp(code: unknown): { valid: boolean; step: number; message: string } {
  const step = currentStep();
  if (typeof code !== "string" || !/^\d{6}$/.test(code.trim())) {
    return { valid: false, step, message: "Enter the 6-digit code shown in Google Authenticator." };
  }
  const c = code.trim();
  let matched: number | null = null;
  for (const s of [step, step - 1, step + 1]) {
    const expected = hotp(s);
    if (crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(c)) && matched === null) matched = s;
  }
  if (matched === null) return { valid: false, step, message: "Invalid code. Check Google Authenticator and try the current code." };
  // Replay protection: reject a step that was already used, or any step older than the last accepted one.
  const lastUsed = usedSteps.size ? Math.max(...usedSteps) : -1;
  if (usedSteps.has(matched) || matched <= lastUsed) {
    return { valid: false, step: matched, message: "This code was already used (replay rejected). Wait for the next 30-second code." };
  }
  usedSteps.add(matched);
  return { valid: true, step: matched, message: "TOTP code verified." };
}

function otpauthUri(): string {
  const label = encodeURIComponent(TOTP_ISSUER) + ":" + encodeURIComponent(TOTP_ACCOUNT);
  const q = new URLSearchParams({ secret: totpSecretB32, issuer: TOTP_ISSUER, algorithm: "SHA1", digits: String(TOTP_DIGITS), period: String(TOTP_PERIOD) });
  return "otpauth://totp/" + label + "?" + q.toString();
}

function readBody(req: http.IncomingMessage, limit = 4096): Promise<string> {
  return new Promise((resolve, reject) => {
    let data = "";
    req.on("data", (chunk) => { data += chunk; if (data.length > limit) { reject(new Error("too large")); req.destroy(); } });
    req.on("end", () => resolve(data));
    req.on("error", reject);
  });
}

async function handleTotp(req: http.IncomingMessage, res: http.ServerResponse, pathname: string): Promise<boolean> {
  if (pathname === "/api/totp/setup" && req.method === "GET") {
    const qrSvg = await QRCode.toString(otpauthUri(), {
      type: "svg", errorCorrectionLevel: "M", margin: 4, width: 220,
      color: { dark: "#000000", light: "#ffffff" },
    });
    json(res, 200, { qrSvg, issuer: TOTP_ISSUER, account: TOTP_ACCOUNT, period: TOTP_PERIOD, digits: TOTP_DIGITS, enrolled: totpEnrolled });
    return true;
  }
  if (pathname === "/api/totp/verify" && req.method === "POST") {
    let body: any = {};
    try { body = JSON.parse((await readBody(req)) || "{}"); } catch { body = {}; }
    const purpose = body?.purpose === "enroll" ? "enroll" : "transfer";
    if (purpose === "transfer" && !totpEnrolled) {
      json(res, 200, { valid: false, step: currentStep(), message: "TOTP is not activated yet. Complete Step 1 first." });
      return true;
    }
    const r = verifyTotp(body?.code);
    if (r.valid && purpose === "enroll") totpEnrolled = true;
    json(res, 200, { ...r, enrolled: totpEnrolled });
    return true;
  }
  if (pathname === "/api/totp/status" && req.method === "GET") {
    json(res, 200, { enrolled: totpEnrolled, step: currentStep(), secondsLeft: TOTP_PERIOD - (Math.floor(Date.now() / 1000) % TOTP_PERIOD) });
    return true;
  }
  return false;
}


// ---------------- Live mirror of MetaMask Snap insight events ----------------
// The Snap posts each onSignature / onTransaction analysis here (fire-and-forget);
// the localhost:8813 page polls GET /api/guard/live-event and mirrors it into the
// Site Security Check and Signature Security Check panels. In-memory only, last 10 events.
interface LiveGuardEvent {
  eventId: number;
  kind: "signature" | "transaction";
  origin: string;
  account: string;
  method: string;
  siteResult: unknown;
  sigResult: unknown;
  txSummary: unknown;
  timestamp: number;
  receivedAt: number;
}
const LIVE_EVENT_LIMIT = 10;
const liveEvents: LiveGuardEvent[] = [];
let liveEventSeq = 0;

const LIVE_CORS: Record<string, string> = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "content-type, Content-Type",
  "Access-Control-Max-Age": "600",
};

function liveJson(res: http.ServerResponse, code: number, body: unknown) {
  res.writeHead(code, { ...LIVE_CORS, "content-type": "application/json; charset=utf-8", "cache-control": "no-store" });
  res.end(JSON.stringify(body, null, 2));
}

function clip(v: unknown, max = 300): string {
  return typeof v === "string" ? v.slice(0, max) : v === undefined || v === null ? "" : String(v).slice(0, max);
}
function clipObj(v: unknown): unknown {
  if (v === undefined || v === null) return null;
  if (typeof v === "string") return v.slice(0, 2000);
  try {
    const s = JSON.stringify(v);
    return s.length > 8000 ? { truncated: true } : JSON.parse(s);
  } catch { return null; }
}

async function handleLiveEvent(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
  if (req.method === "OPTIONS") {
    res.writeHead(204, LIVE_CORS);
    res.end();
    return;
  }
  if (req.method === "GET") {
    const latest = liveEvents.length ? liveEvents[liveEvents.length - 1] : null;
    return liveJson(res, 200, { ok: true, latest, recent: [...liveEvents].reverse() });
  }
  if (req.method !== "POST") return liveJson(res, 405, { ok: false, error: "GET or POST required" });
  let body: any;
  try { body = JSON.parse((await readBody(req, 65536)) || "{}"); } catch { return liveJson(res, 400, { ok: false, error: "Invalid JSON body" }); }
  if (!body || typeof body !== "object") return liveJson(res, 400, { ok: false, error: "Invalid JSON body" });
  const kind = body.kind === "transaction" ? "transaction" : body.kind === "signature" ? "signature" : null;
  if (!kind) return liveJson(res, 400, { ok: false, error: 'kind must be "signature" or "transaction"' });
  const ts = Number(body.timestamp);
  const ev: LiveGuardEvent = {
    eventId: ++liveEventSeq,
    kind,
    origin: clip(body.origin),
    account: clip(body.account, 100),
    method: clip(body.method, 100),
    siteResult: clipObj(body.siteResult),
    sigResult: clipObj(body.sigResult),
    txSummary: clipObj(body.txSummary),
    timestamp: Number.isFinite(ts) && ts > 0 ? ts : Date.now(),
    receivedAt: Date.now(),
  };
  liveEvents.push(ev);
  while (liveEvents.length > LIVE_EVENT_LIMIT) liveEvents.shift();
  return liveJson(res, 200, { ok: true, eventId: ev.eventId });
}

export const server = http.createServer(async (req, res) => {
  const url = new URL(req.url ?? "/", "http://localhost");
  if (url.pathname.startsWith("/api/totp/")) {
    try { if (await handleTotp(req, res, url.pathname)) return; } catch { return json(res, 500, { error: "totp error" }); }
    return json(res, 404, { error: "not found" });
  }
  if (url.pathname === "/api/mainnet/execute-with-2fa") {
    // Public demo build: live mainnet execution is intentionally not included. Nothing is signed or broadcast.
    return json(res, 200, { ok: false, disabled: true, error: "Live on-chain execution is disabled in this public demo. Nothing was signed or broadcast." });
  }
  if (url.pathname === "/api/guard/site-check" || url.pathname === "/api/guard/signature-check") {
    if (req.method !== "POST") return json(res, 405, { ok: false, error: "POST required" });
    let body: any = {};
    try { body = JSON.parse((await readBody(req, 65536)) || "{}"); } catch { return json(res, 400, { ok: false, error: "Invalid JSON body" }); }
    try {
      if (url.pathname === "/api/guard/site-check") return json(res, 200, checkSite(body?.url));
      return json(res, 200, checkSignature(body?.method, body?.payload, body?.origin));
    } catch { return json(res, 500, { ok: false, error: "guard error" }); }
  }
  if (url.pathname === "/api/guard/live-event") {
    try { await handleLiveEvent(req, res); } catch { if (!res.headersSent) liveJson(res, 500, { ok: false, error: "live event error" }); }
    return;
  }
  if (url.pathname === "/api/health") return json(res, 200, { ok: true, simulationOnly: true });
  if (url.pathname === "/api/info") {
    let artifact: any = null;
    try { artifact = JSON.parse(fs.readFileSync(path.join(root, "artifacts", "Locked2FAVault.json"), "utf8")); } catch {}
    return json(res, 200, {
      project: "Seed-Proof 2FA Locked Wallet Vault",
      track: "BNB Privacy Hackathon — Zama Confidential Onchain Finance ($10,000 cUSDT, BSC Testnet)",
      license: "All Rights Reserved — Source-Available for Hackathon Judging & Non-Commercial Evaluation Only",
      copyright: "Copyright (c) 2026 XQ",
      demoOwner: "0x1111111111111111111111111111111111111111",
      compiler: artifact?.compiler ?? null,
      deployedBytes: artifact ? artifact.deployedBytecode.length / 2 - 1 : null,
      withdrawalRule: "Every withdrawal requires BOTH Fingerprint Passkey (P-256) AND Google Authenticator TOTP; optional Zama confidential passphrase is an extra layer only.",
      remoteAccess: "Alert-only. Remote / foreign attempts are unconditionally blocked; there is no allow/approve option.",
      bscTestnet: (() => {
        try { return JSON.parse(fs.readFileSync(path.join(root, "bsc-testnet-deployment.json"), "utf8")); }
        catch { return { network: "BSC Testnet", chainId: 97, status: "deployment record unavailable" }; }
      })(),
    });
  }
  if (url.pathname === "/LICENSE.txt") {
    res.writeHead(200, { "content-type": "text/plain; charset=utf-8" });
    return res.end(fs.readFileSync(path.join(root, "LICENSE")));
  }
  const rel = url.pathname === "/" ? "/index.html" : url.pathname;
  const file = path.normalize(path.join(PUBLIC, rel));
  if (!file.startsWith(PUBLIC) || !fs.existsSync(file) || fs.statSync(file).isDirectory()) {
    res.writeHead(404, { "content-type": "text/plain" });
    return res.end("Not found");
  }
  res.writeHead(200, { "content-type": MIME[path.extname(file)] ?? "application/octet-stream", "cache-control": "no-store" });
  res.end(fs.readFileSync(file));
});

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(new URL(import.meta.url).pathname)) {
  server.listen(PORT, HOST, () => console.log(`Vault demo: http://${HOST}:${PORT}`));
}
