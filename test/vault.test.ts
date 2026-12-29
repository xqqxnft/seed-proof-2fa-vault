// Tests for Locked2FAVault on a local in-memory EVM (@ethereumjs/vm).
// All signers are throwaway random keys generated in-process; no network, no real funds.
import { test, before } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { Interface, Wallet, HDNodeWallet, keccak256, toUtf8Bytes, AbiCoder, hexlify, randomBytes } from "ethers";
import { createVM, runTx } from "@ethereumjs/vm";
import { createBlock } from "@ethereumjs/block";
import { Common, Mainnet, Hardfork } from "@ethereumjs/common";
import { createAddressFromString, createAccount, hexToBytes, bytesToHex } from "@ethereumjs/util";
import { createLegacyTx } from "@ethereumjs/tx";

const root = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..");
const abi = AbiCoder.defaultAbiCoder();
const art = (n: string) => JSON.parse(fs.readFileSync(path.join(root, "artifacts", n + ".json"), "utf8"));

let vm: any;
let blockNumber = 10n;
let timestamp = 1_800_000_000n;
const nonces: Record<string, bigint> = {};

const owner = Wallet.createRandom(); // EOA controlled by the 12-word seed
const recovery = Wallet.createRandom();
const attackerDest = Wallet.createRandom();
const stranger = Wallet.createRandom();

const vaultArt = art("Locked2FAVault");
const iface = new Interface(vaultArt.abi);
let vault = "";
const CHAIN = 1n;

async function send(w: Wallet | HDNodeWallet, to: string | null, data: string, value = 0n) {
  const n = nonces[w.address] ?? 0n; nonces[w.address] = n + 1n;
  const tx = createLegacyTx({ nonce: n, gasPrice: 1_000_000_000n, gasLimit: 12_000_000n, to: to ? createAddressFromString(to) : undefined, data: hexToBytes(data as any), value }).sign(hexToBytes(w.privateKey as any));
  blockNumber++;
  const block = createBlock({ header: { number: blockNumber, timestamp } }, { common: vm.common });
  const res = await runTx(vm, { tx, block, skipBalance: true, skipNonce: false });
  const logs = (res.execResult.logs ?? []).map(([addr, topics, data]: any) => ({ addr: bytesToHex(addr), topics: topics.map(bytesToHex), data: bytesToHex(data) }));
  return { ok: !res.execResult.exceptionError, err: res.execResult.exceptionError?.error, ret: bytesToHex(res.execResult.returnValue), created: res.createdAddress ? res.createdAddress.toString() : null, logs };
}
async function call(i: Interface, to: string, sig: string, args: any[] = []) {
  const res = await vm.evm.runCall({ to: createAddressFromString(to), data: hexToBytes(i.encodeFunctionData(sig, args) as any), gasLimit: 12_000_000n, block: createBlock({ header: { number: blockNumber, timestamp } }, { common: vm.common }) });
  if (res.execResult.exceptionError) throw new Error("revert " + sig);
  return i.decodeFunctionResult(sig, bytesToHex(res.execResult.returnValue));
}
const v = (sig: string, args: any[] = []) => call(iface, vault, sig, args);
async function balance(a: string) { return (await vm.stateManager.getAccount(createAddressFromString(a)))?.balance ?? 0n; }
function events(logs: any[], name: string) {
  return logs.filter((l) => l.addr.toLowerCase() === vault.toLowerCase()).map((l) => { try { return iface.parseLog(l); } catch { return null; } }).filter((e: any) => e && e.name === name) as any[];
}
async function deploy(name: string, args: any[] = [], types: string[] = [], w = owner) {
  const a = art(name);
  let bc: string = a.bytecode;
  if (a.linkReferences) for (const file of Object.keys(a.linkReferences)) for (const lib of Object.keys(a.linkReferences[file])) {
    const d = await send(owner, null, art(lib).bytecode);
    for (const { start, length } of a.linkReferences[file][lib]) bc = bc.slice(0, 2 + start * 2) + d.created!.slice(2).toLowerCase() + bc.slice(2 + (start + length) * 2);
  }
  const data = bc + (types.length ? abi.encode(types, args).slice(2) : "");
  const r = await send(w, null, data);
  assert.ok(r.ok && r.created, "deploy " + name + " failed " + r.err);
  return r.created!;
}
const tx = (w: Wallet | HDNodeWallet, fn: string, args: any[] = [], value = 0n) => send(w, vault, iface.encodeFunctionData(fn, args), value);

// ------------------------------------------------------------------ 2FA material
const PASSKEY = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
const pkJwk: any = PASSKEY.publicKey.export({ format: "jwk" });
const PKX = BigInt("0x" + Buffer.from(pkJwk.x, "base64url").toString("hex"));
const PKY = BigInt("0x" + Buffer.from(pkJwk.y, "base64url").toString("hex"));
function passkeySignRaw(digest: string) {
  const sig = crypto.sign(null, Buffer.from(digest.slice(2), "hex"), { key: PASSKEY.privateKey, dsaEncoding: "ieee-p1363" });
  return { r: BigInt("0x" + sig.subarray(0, 32).toString("hex")), s: BigInt("0x" + sig.subarray(32).toString("hex")) };
}
const TOTP_SECRET_HANDLE = keccak256(toUtf8Bytes("zama-fhe-totp-secret"));
const TOTP_SALT = hexlify(randomBytes(32));
let fheVerifier = "";
let fheIface: Interface;
let totpSeq = 0;
let passIndex = 0;
const passSalt = (i: number) => keccak256(toUtf8Bytes("salt-" + i));
const passPhrase = (i: number) => "hidden-passphrase-" + i;
async function passCommit(i: number) { return keccak256(abi.encode(["address", "uint256", "bytes", "bytes32"], [vault, CHAIN, toUtf8Bytes(passPhrase(i)), passSalt(i)])); }

type O = { passkey?: boolean; totp?: boolean; pass?: boolean; badPasskey?: boolean; badTotp?: boolean; badPass?: boolean; sameBlock?: boolean; noCommit?: boolean };
const ZERO32 = "0x" + "00".repeat(32);
const EMPTY = () => ({ commitment: ZERO32, passkeyR: 0n, passkeyS: 0n, totpCode: 0, totpSecret: "0x", passphrase: "0x", passphraseSalt: ZERO32, nextPassphraseCommitment: ZERO32, useConfidential: false, encPassphraseHandle: ZERO32, encTotpHandle: ZERO32, inputProof: "0x" });
const tuple = (p: any) => [p.commitment, p.passkeyR, p.passkeyS, p.totpCode, p.totpSecret, p.passphrase, p.passphraseSalt, p.nextPassphraseCommitment, p.useConfidential, p.encPassphraseHandle, p.encTotpHandle, p.inputProof];

async function makeProof(action: number, token: string, to: string, amount: bigint, extra: string, o: O) {
  const p: any = EMPTY();
  if (o.passkey) {
    const d = (await v("actionDigest", [action, token, to, amount, extra]))[0];
    const s = passkeySignRaw(d);
    p.passkeyR = s.r; p.passkeyS = o.badPasskey ? s.s ^ 1n : s.s;
  }
  if (o.totp) {
    const d = (await v("actionDigest", [action, token, to, amount, extra]))[0];
    const h = keccak256(abi.encode(["string", "uint256"], ["fhe-totp-in", ++totpSeq]));
    await send(owner, fheVerifier, fheIface.encodeFunctionData("registerHandle", [h, o.badTotp ? 999999n : 123456n]));
    p.useConfidential = true;
    p.totpCode = o.badTotp ? 999999 : 123456;
    p.encTotpHandle = h;
    p.inputProof = keccak256(abi.encode(["bytes32", "bytes32"], [h, d]));
  }
  if (o.pass) {
    p.passphrase = hexlify(toUtf8Bytes(o.badPass ? "wrong" : passPhrase(passIndex)));
    p.passphraseSalt = passSalt(passIndex);
    p.nextPassphraseCommitment = await passCommit(passIndex + 1);
  }
  if (o.totp || o.pass) {
    const blind = hexlify(randomBytes(32));
    const c = (await v("computeCommitment", [action, token, to, amount, extra, p.totpCode, p.passphrase, p.passphraseSalt, p.nextPassphraseCommitment, blind]))[0];
    if (!o.noCommit) {
      await tx(owner, "commitFactorProof", [c]);
      if (o.sameBlock) blockNumber--;
    }
    p.commitment = blind;
  }
  return p;
}
const succeeded = (logs: any[]) => ["Withdrawn", "WithdrawalQueued", "TwoFactorEnabled", "TwoFactorUpdated", "QueuedWithdrawalExecuted", "PassphraseRotated"].some((n) => events(logs, n).length > 0);
function bump(o: O, logs: any[]) { if (o.pass && events(logs, "PassphraseRotated").length > 0) passIndex++; void succeeded; }

const A = { WITHDRAW: 1, ENABLE: 2, UPDATE: 3, EXEC: 4, THRESH: 5, RECOVERY: 6, UNFREEZE: 7, CALL: 8 };
const Z = "0x0000000000000000000000000000000000000000";
const THRESHOLD = 10n ** 18n;
const BOTH: O = { passkey: true, totp: true };

async function enable(mask: number, o: O) {
  const pc = mask & 4 ? await passCommit(passIndex) : ZERO32;
  const tsc = mask & 2 ? keccak256(abi.encode(["bytes32", "bytes32"], [TOTP_SECRET_HANDLE, TOTP_SALT])) : ZERO32;
  const x = mask & 1 ? PKX : 0n, y = mask & 1 ? PKY : 0n;
  const extra = keccak256(abi.encode(["uint8", "uint256", "uint256", "bytes32", "bytes32"], [mask, x, y, tsc, pc]));
  const p = await makeProof(A.ENABLE, Z, Z, BigInt(mask), extra, o);
  const r = await tx(owner, "enable2FA", [mask, x, y, mask & 2 ? TOTP_SECRET_HANDLE : ZERO32, TOTP_SALT, pc, tuple(p)]);
  bump(o, r.logs);
  return r;
}
async function update(mask: number, cur: O, added: O = {}) {
  const pc = await passCommit(passIndex + (cur.pass ? 1 : 0));
  const extra = keccak256(abi.encode(["uint8", "uint256", "uint256", "bytes32", "bytes32", "bytes32"], [mask, PKX, PKY, TOTP_SECRET_HANDLE, TOTP_SALT, pc]));
  const p1 = await makeProof(A.UPDATE, Z, Z, BigInt(mask), extra, cur);
  const p2 = await makeProof(A.UPDATE, Z, Z, BigInt(mask), extra, added);
  const r = await tx(owner, "update2FA", [mask, PKX, PKY, TOTP_SECRET_HANDLE, TOTP_SALT, pc, tuple(p1), tuple(p2)]);
  if (events(r.logs, "TwoFactorUpdated").length) { bump(cur, p1 && r.logs); if (added.pass) passIndex++; }
  return r;
}
async function withdraw(to: string, amount: bigint, o: O, token = Z) {
  const p = await makeProof(A.WITHDRAW, token, to, amount, ZERO32, o);
  const r = await tx(owner, "withdraw", [token, to, amount, tuple(p)]);
  bump(o, r.logs);
  return r;
}
const factors = async () => Number((await v("factors"))[0]);
const failed = async () => (await v("failed2FAAttempts"))[0] as bigint;
const nextStep = () => { timestamp += 30n; };
const scenario: Record<string, string> = {};

before(async () => {
  const common = new Common({ chain: Mainnet, hardfork: Hardfork.Cancun });
  vm = await createVM({ common });
  for (const w of [owner, recovery, attackerDest, stranger]) await vm.stateManager.putAccount(createAddressFromString(w.address), createAccount({ nonce: 0n, balance: 10n ** 20n }));
  vault = await deploy("Locked2FAVault", [recovery.address, THRESHOLD], ["address", "uint256"]);
  fheVerifier = await deploy("MockConfidentialVerifier");
  fheIface = new Interface(art("MockConfidentialVerifier").abi);
  await send(owner, fheVerifier, fheIface.encodeFunctionData("registerHandle", [TOTP_SECRET_HANDLE, 123456n]));
  await tx(owner, "setConfidentialVerifier", [fheVerifier, ZERO32, TOTP_SECRET_HANDLE, tuple(EMPTY())]);
  assert.ok((await send(owner, vault, "0x", 50n * 10n ** 18n)).ok);
});

test("deploy: owner + recovery set, remote access constant hard-blocked", async () => {
  assert.equal((await v("owner"))[0].toLowerCase(), owner.address.toLowerCase());
  assert.equal((await v("recoveryAddress"))[0].toLowerCase(), recovery.address.toLowerCase());
  assert.equal((await v("REMOTE_ACCESS_UNCONDITIONALLY_BLOCKED"))[0], true);
  assert.equal(Number((await v("WITHDRAW_REQUIRED_FACTORS"))[0]), 3);
});

test("SIM (a): 12-word seed entered -> all chains remain locked & encrypted by default (zero outflow/access)", async () => {
  const ids = (await v("defaultLockedChains"))[0] as bigint[];
  assert.deepEqual(ids.map(Number), [56, 97, 1, 42161, 8453, 137, 10]);
  for (const id of ids) {
    assert.equal((await v("isChainLocked", [id]))[0], true);
    assert.equal((await v("isChainEncrypted", [id]))[0], true);
    const h = await v("encryptedChainHandles", [id]);
    assert.notEqual(h[0], ZERO32);
  }
  // seed holder (owner key) tries to withdraw before dual 2FA is enrolled
  const vb = await balance(vault);
  const r = await withdraw(attackerDest.address, 1n, {});
  assert.equal(events(r.logs, "Withdrawn").length, 0);
  assert.equal(events(r.logs, "UnauthorizedAccessAttempt").length, 1);
  assert.equal(await balance(vault), vb);
  for (const id of ids) assert.equal((await v("isChainLocked", [id]))[0], true);
  scenario.a = "PASS";
});

test("flexible enable: 0 factors / passphrase-only rejected; initial proof required; Both mode enabled", async () => {
  for (const [m, o] of [[0, {}], [4, { pass: true }]] as any[]) {
    const r = await enable(m, o);
    assert.ok(!r.ok, "policy without a strong factor must revert");
    assert.equal(await factors(), 0);
  }
  // single-factor policies are valid but need their own proof: a wrong proof is rejected (alert) and leaves 2FA off
  const badSingle = await enable(2, { totp: true, badTotp: true });
  assert.equal(events(badSingle.logs, "TwoFactorEnabled").length, 0);
  assert.equal(await factors(), 0);
  nextStep();
  const bad = await enable(3, { passkey: true, totp: true, badTotp: true });
  assert.equal(await factors(), 0);
  assert.equal(events(bad.logs, "UnauthorizedAccessAttempt").length, 1);
  nextStep();
  const ok = await enable(3, BOTH); console.log("EN", ok.ok, ok.err, ok.logs.map((l:any)=>{try{return iface.parseLog(l)?.name}catch{return "?"}}), "gas?");
  assert.equal(events(ok.logs, "TwoFactorEnabled").length, 1, ok.err);
  assert.equal(await factors(), 3);
  assert.equal((await v("dualFactorsEnrolled"))[0], true);
});

test("stolen seed: cannot withdraw even 1 wei without 2FA; alert persisted", async () => {
  const vb = await balance(vault);
  const r = await withdraw(attackerDest.address, 1n, {});
  assert.ok(r.ok);
  assert.equal(await balance(vault), vb);
  assert.equal(events(r.logs, "UnauthorizedAccessAttempt").length, 1);
});

test("SIM (b): Fingerprint (Passkey) ONLY withdrawal -> BLOCKED", async () => {
  nextStep();
  const vb = await balance(vault);
  const r = await withdraw(attackerDest.address, 10n ** 15n, { passkey: true });
  assert.equal(events(r.logs, "Withdrawn").length, 0);
  assert.equal(events(r.logs, "UnauthorizedAccessAttempt").length, 1);
  assert.equal(await balance(vault), vb);
  scenario.b = "PASS";
});

test("SIM (c): Google Authenticator (TOTP) ONLY withdrawal -> BLOCKED (Both mode active)", async () => {
  assert.equal(await factors(), 3);
  nextStep();
  const vb = await balance(vault);
  const r = await withdraw(attackerDest.address, 10n ** 15n, { totp: true });
  assert.equal(events(r.logs, "Withdrawn").length, 0);
  assert.equal(events(r.logs, "UnauthorizedAccessAttempt").length, 1);
  assert.equal(await balance(vault), vb);
  // passphrase alone (confidential extra layer) also cannot replace the dual factors
  scenario.c = "PASS";
});

test("SIM (d): BOTH Passkey AND TOTP valid together -> withdrawal SUCCEEDS", async () => {
  nextStep();
  const ob = await balance(owner.address);
  const r = await withdraw(owner.address, 10n ** 15n, BOTH);
  assert.equal(events(r.logs, "Withdrawn").length, 1, r.err);
  assert.ok(ob + 10n ** 15n - (await balance(owner.address)) < 10n ** 17n, "owner received funds (minus gas)");
  scenario.d = "PASS";
});

test("dual factors with a wrong passkey or wrong TOTP is blocked", async () => {
  nextStep();
  const vb = await balance(vault);
  const r1 = await withdraw(owner.address, 10n ** 15n, { passkey: true, totp: true, badPasskey: true });
  const r2 = await withdraw(owner.address, 10n ** 15n, { passkey: true, totp: true, badTotp: true });
  assert.equal(events(r1.logs, "UnauthorizedAccessAttempt").length, 1);
  assert.equal(events(r2.logs, "UnauthorizedAccessAttempt").length, 1);
  assert.equal(await balance(vault), vb);
});

test("stolen seed: cannot disable or weaken 2FA without the currently active factors", async () => {
  const r = await update(0, {});
  assert.equal(await factors(), 3);
  assert.ok(!r.ok || events(r.logs, "UnauthorizedAccessAttempt").length === 1);
  nextStep();
  const w1 = await update(2, { totp: true });
  assert.equal(events(w1.logs, "TwoFactorUpdated").length, 0);
  const w2 = await update(1, { passkey: true });
  assert.equal(events(w2.logs, "TwoFactorUpdated").length, 0);
  assert.equal(await factors(), 3);
  // passphrase-only policy is never allowed, even with valid current 2FA
  assert.ok(!(await update(4, BOTH)).ok);
  assert.equal(await factors(), 3);
});

test("stolen seed: cannot change recovery address or threshold without 2FA", async () => {
  const r = await tx(owner, "setRecoveryAddress", [attackerDest.address, tuple(EMPTY())]);
  assert.equal((await v("recoveryAddress"))[0].toLowerCase(), recovery.address.toLowerCase());
  assert.equal(events(r.logs, "UnauthorizedAccessAttempt").length, 1);
  const r2 = await tx(owner, "setLargeWithdrawalThreshold", [10n ** 30n, tuple(EMPTY())]);
  assert.equal((await v("largeWithdrawalThreshold"))[0], THRESHOLD);
  assert.equal(events(r2.logs, "UnauthorizedAccessAttempt").length, 1);
});

test("commit-reveal: reveal in same block as commit rejected; missing commit rejected", async () => {
  nextStep();
  const vb = await balance(vault);
  const r = await withdraw(owner.address, 10n ** 15n, { ...BOTH, sameBlock: true });
  assert.equal(events(r.logs, "Withdrawn").length, 0);
  const r2 = await withdraw(owner.address, 10n ** 15n, { ...BOTH, noCommit: true });
  assert.equal(events(r2.logs, "Withdrawn").length, 0);
  assert.equal(await balance(vault), vb);
});

test("TOTP replay protection: same TOTP step cannot be reused", async () => {
  nextStep();
  const r1 = await withdraw(owner.address, 10n ** 15n, BOTH);
  assert.equal(events(r1.logs, "Withdrawn").length, 1);
  const r2 = await withdraw(owner.address, 10n ** 15n, BOTH);
  assert.equal(events(r2.logs, "Withdrawn").length, 0);
  assert.equal(events(r2.logs, "UnauthorizedAccessAttempt").length, 1);
});

test("commit-reveal commitment cannot be replayed", async () => {
  nextStep();
  const amount = 10n ** 15n;
  const p = await makeProof(A.WITHDRAW, Z, owner.address, amount, ZERO32, BOTH);
  const r1 = await tx(owner, "withdraw", [Z, owner.address, amount, tuple(p)]);
  assert.equal(events(r1.logs, "Withdrawn").length, 1);
  const r2 = await tx(owner, "withdraw", [Z, owner.address, amount, tuple(p)]);
  assert.equal(events(r2.logs, "Withdrawn").length, 0);
});

test("large withdrawal (> threshold) with dual 2FA enters 24h timelock; seed alone cannot queue", async () => {
  nextStep();
  const vb = await balance(vault);
  const s = await withdraw(attackerDest.address, 20n * 10n ** 18n, {});
  assert.equal(events(s.logs, "UnauthorizedAccessAttempt").length, 1);
  assert.equal((await v("queueLength"))[0], 0n);
  const r = await withdraw(owner.address, 5n * 10n ** 18n, BOTH);
  assert.equal(events(r.logs, "WithdrawalQueued").length, 1, r.err);
  assert.equal(await balance(vault), vb);
  assert.equal((await v("getQueued", [1]))[0][3], timestamp + 86400n);
});

test("queued withdrawal: blocked before 24h, blocked after 24h without dual 2FA, executes with both", async () => {
  const early = await tx(owner, "executeQueued", [1, tuple(EMPTY())]);
  assert.ok(!early.ok);
  timestamp += 86400n;
  const stolen = await tx(owner, "executeQueued", [1, tuple(EMPTY())]);
  assert.equal(events(stolen.logs, "QueuedWithdrawalExecuted").length, 0);
  assert.equal(events(stolen.logs, "UnauthorizedAccessAttempt").length, 1);
  const onlyPk = await makeProof(A.EXEC, Z, owner.address, 5n * 10n ** 18n, hexlify(abi.encode(["uint256"], [1n])), { passkey: true });
  const sp = await tx(owner, "executeQueued", [1, tuple(onlyPk)]);
  assert.equal(events(sp.logs, "QueuedWithdrawalExecuted").length, 0);
  const before = await balance(owner.address);
  const p = await makeProof(A.EXEC, Z, owner.address, 5n * 10n ** 18n, hexlify(abi.encode(["uint256"], [1n])), BOTH);
  const ok = await tx(owner, "executeQueued", [1, tuple(p)]);
  assert.equal(events(ok.logs, "QueuedWithdrawalExecuted").length, 1, ok.err);
  assert.ok(before + 5n * 10n ** 18n - (await balance(owner.address)) < 10n ** 17n);
});

test("optional confidential passphrase as 3rd layer: adding it needs current dual 2FA; then all 3 required", async () => {
  nextStep();
  const bad = await update(7, { passkey: true }, { pass: true });
  assert.equal(await factors(), 3);
  assert.equal(events(bad.logs, "UnauthorizedAccessAttempt").length, 1);
  nextStep();
  const ok = await update(7, BOTH, { pass: true });
  assert.equal(await factors(), 7, ok.err);
  nextStep();
  const vb = await balance(vault);
  const two = await withdraw(owner.address, 10n ** 15n, BOTH);
  assert.equal(events(two.logs, "Withdrawn").length, 0, "passphrase layer enabled => also required");
  assert.equal(await balance(vault), vb);
  nextStep();
  const three = await withdraw(owner.address, 10n ** 15n, { passkey: true, totp: true, pass: true });
  assert.equal(events(three.logs, "Withdrawn").length, 1);
  nextStep();
  const old = passIndex; passIndex--;
  const reuse = await withdraw(owner.address, 10n ** 15n, { passkey: true, totp: true, pass: true });
  passIndex = old;
  assert.equal(events(reuse.logs, "Withdrawn").length, 0, "rotated passphrase cannot be reused");
  nextStep();
  const passOnly = await withdraw(owner.address, 10n ** 15n, { pass: true });
  assert.equal(events(passOnly.logs, "Withdrawn").length, 0, "passphrase alone never withdraws");
});

test("SIM (e): remote/foreign 12-word seed attempt -> ALERT-ONLY, zero Allow/Approve/Send/Withdraw option", async () => {
  const dev = keccak256(toUtf8Bytes("owner-laptop"));
  const cur = await factors();
  const p = await makeProof(A.THRESH, Z, Z, 0n, dev, cur & 4 ? { passkey: true, totp: true, pass: true } : BOTH);
  const reg = await tx(owner, "registerTrustedDevice", [dev, tuple(p)]);
  bump({ pass: !!(cur & 4) }, reg.logs);
  assert.equal(events(reg.logs, "TrustedDeviceRegistered").length, 1, reg.err);
  const known = await tx(owner, "reportDeviceConnection", [dev]);
  assert.equal(events(known.logs, "ForeignDeviceConnected").length, 0);
  const foreign = keccak256(toUtf8Bytes("attacker-remote-device"));
  const vb = await balance(vault);
  const f0 = await failed();
  const r = await tx(owner, "reportDeviceConnection", [foreign]);
  assert.equal(events(r.logs, "ForeignDeviceConnected").length, 1);
  assert.equal(events(r.logs, "UnauthorizedAccessAttempt").length, 1);
  assert.equal(await failed(), f0 + 1n);
  assert.equal(await balance(vault), vb, "foreign device gets zero access");
  assert.equal((await v("trustedDevice", [foreign]))[0], false);
  const names = vaultArt.abi.filter((x: any) => x.type === "function").map((x: any) => x.name.toLowerCase());
  for (const n of names) assert.ok(!/(allow|approve|grant|permit)/.test(n), "no remote permission function: " + n);
  scenario.e = "PASS";
});

test("Zama confidential path: encrypted passphrase handle verified via IConfidentialVerifier; replay rejected", async () => {
  assert.equal(await factors(), 7);
  const mock = await deploy("MockConfidentialVerifier");
  const mi = new Interface(art("MockConfidentialVerifier").abi);
  const storedPass = keccak256(toUtf8Bytes("stored-pass"));
  await send(owner, mock, mi.encodeFunctionData("registerHandle", [storedPass, 42n]));
  await send(owner, mock, mi.encodeFunctionData("registerHandle", [TOTP_SECRET_HANDLE, 123456n]));
  nextStep();
  const extra = keccak256(abi.encode(["bytes32", "bytes32"], [storedPass, TOTP_SECRET_HANDLE]));
  const p = await makeProof(A.THRESH, mock, Z, 0n, extra, { passkey: true, totp: true, pass: true });
  const set = await tx(owner, "setConfidentialVerifier", [mock, storedPass, TOTP_SECRET_HANDLE, tuple(p)]);
  bump({ pass: true }, set.logs);
  assert.equal((await v("confidentialVerifier"))[0].toLowerCase(), mock.toLowerCase(), set.err);
  fheVerifier = mock; fheIface = mi;

  const mk = async (label: string) => {
    const input = keccak256(toUtf8Bytes(label));
    await send(owner, mock, mi.encodeFunctionData("registerHandle", [input, 42n]));
    const digest = (await v("actionDigest", [A.WITHDRAW, Z, owner.address, 10n ** 15n, ZERO32]))[0];
    const cp: any = await makeProof(A.WITHDRAW, Z, owner.address, 10n ** 15n, ZERO32, { ...BOTH, noCommit: true });
    cp.useConfidential = true; cp.encPassphraseHandle = input;
    const passProof = keccak256(abi.encode(["bytes32", "bytes32"], [input, digest]));
    cp.inputProof = cp.inputProof + passProof.slice(2);
    const blind = cp.commitment;
    const cm = (await v("computeCommitment", [A.WITHDRAW, Z, owner.address, 10n ** 15n, ZERO32, cp.totpCode, cp.passphrase, cp.passphraseSalt, cp.nextPassphraseCommitment, blind]))[0];
    await tx(owner, "commitFactorProof", [cm]);
    return cp;
  };
  nextStep();
  const cp = await mk("enc-input-1");
  const before = await balance(owner.address);
  const ok = await tx(owner, "withdraw", [Z, owner.address, 10n ** 15n, tuple(cp)]); console.log("ZAMA", JSON.stringify(ok.logs), ok.ok, ok.err, ok.logs.map((l:any)=>{try{const e=iface.parseLog(l); return e?.name + ":" + e?.args?.map(String).join(",")}catch{return "?"}}), "factors", await factors(), "thr", (await v("thresholdIsPrivate"))[0], "verifier", (await v("confidentialVerifier"))[0], "stored", (await v("encPassphraseHandle"))[0], "input", cp.encPassphraseHandle, "consumed", (await call(mi, mock, "consumed", [cp.encPassphraseHandle]))[0], "nonce", (await v("nonce"))[0]);
  assert.equal(events(ok.logs, "Withdrawn").length, 1, ok.err);
  assert.ok(before + 10n ** 15n - (await balance(owner.address)) < 10n ** 17n);
  const replay = await tx(owner, "withdraw", [Z, owner.address, 10n ** 15n, tuple(cp)]);
  assert.equal(events(replay.logs, "Withdrawn").length, 0);
  assert.equal(events(replay.logs, "UnauthorizedAccessAttempt").length, 1);
  // confidential proof without passkey/totp fails
  nextStep();
  const cp2 = await mk("enc-input-2");
  cp2.passkeyR = 0n; cp2.passkeyS = 0n;
  const noPk = await tx(owner, "withdraw", [Z, owner.address, 10n ** 15n, tuple(cp2)]);
  assert.equal(events(noPk.logs, "Withdrawn").length, 0);
});

test("panic freeze sweeps all funds (native + ERC20) to recovery and blocks withdrawals", async () => {
  const token = await deploy("MockERC20");
  const ti = new Interface(art("MockERC20").abi);
  await send(owner, token, ti.encodeFunctionData("mint", [owner.address, 1000n]));
  await send(owner, token, ti.encodeFunctionData("approve", [vault, 1000n]));
  assert.ok((await tx(owner, "depositToken", [token, 1000n])).ok);
  const vb = await balance(vault);
  const rb = await balance(recovery.address);
  const r = await tx(owner, "panicFreeze", []);
  assert.equal(events(r.logs, "PanicFreeze").length, 1, r.err);
  assert.equal(await balance(vault), 0n);
  assert.equal(await balance(recovery.address), rb + vb);
  assert.equal((await call(ti, token, "balanceOf", [recovery.address]))[0], 1000n);
  assert.equal((await v("frozen"))[0], true);
  const w = await tx(owner, "withdraw", [Z, owner.address, 1n, tuple(EMPTY())]);
  assert.ok(!w.ok, "frozen vault rejects withdrawals");
});

test("non-owner cannot withdraw, toggle or panic", async () => {
  for (const [fn, args] of [["withdraw", [Z, stranger.address, 1n, tuple(EMPTY())]], ["panicFreeze", []], ["update2FA", [7, 0, 0, ZERO32, ZERO32, ZERO32, tuple(EMPTY()), tuple(EMPTY())]]] as any[]) {
    const r = await tx(stranger, fn, args);
    assert.ok(!r.ok, fn + " must revert for non-owner");
  }
});

test("SIMULATION SUMMARY (a)-(e)", () => {
  for (const k of ["a", "b", "c", "d", "e"]) scenario[k] ??= "FAIL";
  console.log("SIMULATION RESULTS:", JSON.stringify(scenario));
  for (const k of ["a", "b", "c", "d", "e"]) assert.equal(scenario[k], "PASS", "scenario " + k);
});

test("Zama FHE enforcement: plaintext p.totpSecret in calldata is unconditionally rejected", async () => {
  const v2 = await deploy("Locked2FAVault", [recovery.address, THRESHOLD], ["address", "uint256"]);
  const m2 = await deploy("MockConfidentialVerifier");
  const m2i = new Interface(art("MockConfidentialVerifier").abi);
  await send(owner, m2, m2i.encodeFunctionData("registerHandle", [TOTP_SECRET_HANDLE, 123456n]));
  assert.ok((await send(owner, v2, "0x", 2n * 10n ** 18n)).ok);
  await send(owner, v2, iface.encodeFunctionData("setConfidentialVerifier", [m2, ZERO32, TOTP_SECRET_HANDLE, tuple(EMPTY())]));
  // Enable TOTP-only (mask 2) using Zama FHE
  nextStep();
  const tsc = keccak256(abi.encode(["bytes32", "bytes32"], [TOTP_SECRET_HANDLE, TOTP_SALT]));
  const extra = keccak256(abi.encode(["uint8", "uint256", "uint256", "bytes32", "bytes32"], [2, 0n, 0n, tsc, ZERO32]));
  const dEn = (await call(iface, v2, "actionDigest", [A.ENABLE, Z, Z, 2n, extra]))[0];
  const hEn = keccak256(abi.encode(["string", "uint256"], ["fhe-totp-en", ++totpSeq]));
  await send(owner, m2, m2i.encodeFunctionData("registerHandle", [hEn, 123456n]));
  const pEn: any = EMPTY();
  pEn.useConfidential = true; pEn.totpCode = 123456; pEn.encTotpHandle = hEn;
  pEn.inputProof = keccak256(abi.encode(["bytes32", "bytes32"], [hEn, dEn]));
  const blindEn = hexlify(randomBytes(32));
  const cEn = (await call(iface, v2, "computeCommitment", [A.ENABLE, Z, Z, 2n, extra, pEn.totpCode, pEn.passphrase, pEn.passphraseSalt, pEn.nextPassphraseCommitment, blindEn]))[0];
  await send(owner, v2, iface.encodeFunctionData("commitFactorProof", [cEn]));
  pEn.commitment = blindEn;
  const eventsV2 = (logs: any[], name: string) => logs.filter((l) => l.addr.toLowerCase() === v2.toLowerCase()).map((l) => { try { return iface.parseLog(l); } catch { return null; } }).filter((e) => e && e.name === name);
  const enRes = await send(owner, v2, iface.encodeFunctionData("enable2FA", [2, 0n, 0n, TOTP_SECRET_HANDLE, TOTP_SALT, ZERO32, tuple(pEn)]));
  assert.equal(eventsV2(enRes.logs, "TwoFactorEnabled").length, 1);

  // Attempt withdrawal with non-empty plaintext p.totpSecret -> MUST FAIL
  nextStep();
  const dW = (await call(iface, v2, "actionDigest", [A.WITHDRAW, Z, owner.address, 10n ** 15n, ZERO32]))[0];
  const hW = keccak256(abi.encode(["string", "uint256"], ["fhe-totp-w", ++totpSeq]));
  await send(owner, m2, m2i.encodeFunctionData("registerHandle", [hW, 123456n]));
  const pPlain: any = EMPTY();
  pPlain.useConfidential = true; pPlain.totpCode = 123456; pPlain.encTotpHandle = hW;
  pPlain.totpSecret = hexlify(randomBytes(20)); // forbidden plaintext secret!
  pPlain.inputProof = keccak256(abi.encode(["bytes32", "bytes32"], [hW, dW]));
  const blindW = hexlify(randomBytes(32));
  const cW = (await call(iface, v2, "computeCommitment", [A.WITHDRAW, Z, owner.address, 10n ** 15n, ZERO32, pPlain.totpCode, pPlain.passphrase, pPlain.passphraseSalt, pPlain.nextPassphraseCommitment, blindW]))[0];
  await send(owner, v2, iface.encodeFunctionData("commitFactorProof", [cW]));
  pPlain.commitment = blindW;
  const badRes = await send(owner, v2, iface.encodeFunctionData("withdraw", [Z, owner.address, 10n ** 15n, tuple(pPlain)]));
  assert.equal(eventsV2(badRes.logs, "Withdrawn").length, 0);
  assert.equal(eventsV2(badRes.logs, "UnauthorizedAccessAttempt").length, 1);

  // Clean Zama FHE TOTP withdrawal (empty p.totpSecret) -> SUCCEEDS
  nextStep();
  const hGood = keccak256(abi.encode(["string", "uint256"], ["fhe-totp-good", ++totpSeq]));
  await send(owner, m2, m2i.encodeFunctionData("registerHandle", [hGood, 123456n]));
  const pGood: any = EMPTY();
  pGood.useConfidential = true; pGood.totpCode = 123456; pGood.encTotpHandle = hGood;
  pGood.inputProof = keccak256(abi.encode(["bytes32", "bytes32"], [hGood, dW]));
  const blindGood = hexlify(randomBytes(32));
  const cGood = (await call(iface, v2, "computeCommitment", [A.WITHDRAW, Z, owner.address, 10n ** 15n, ZERO32, pGood.totpCode, pGood.passphrase, pGood.passphraseSalt, pGood.nextPassphraseCommitment, blindGood]))[0];
  await send(owner, v2, iface.encodeFunctionData("commitFactorProof", [cGood]));
  pGood.commitment = blindGood;
  const goodRes = await send(owner, v2, iface.encodeFunctionData("withdraw", [Z, owner.address, 10n ** 15n, tuple(pGood)]));
  assert.equal(eventsV2(goodRes.logs, "Withdrawn").length, 1);
});
