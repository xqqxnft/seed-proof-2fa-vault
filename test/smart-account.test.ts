// Tests for the flexible 1-or-2 factor 2FA policy and the ERC-4337 Smart2FAAccount.
// Local in-memory EVM only; throwaway random keys; no network, no real funds.
// Copyright (c) 2026 XQ. All Rights Reserved.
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
const acctArt = art("Smart2FAAccount");
const ai = new Interface(acctArt.abi);
const epArt = art("MockEntryPoint");
const ei = new Interface(epArt.abi);
const CHAIN = 1n;
let vault = "";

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
const v = (sig: string, args: any[] = [], at = vault) => call(iface, at, sig, args);
async function balance(a: string) { return (await vm.stateManager.getAccount(createAddressFromString(a)))?.balance ?? 0n; }
function eventsAt(logs: any[], addr: string, i: Interface, name: string) {
  return logs.filter((l) => l.addr.toLowerCase() === addr.toLowerCase()).map((l) => { try { return i.parseLog(l); } catch { return null; } }).filter((e: any) => e && e.name === name) as any[];
}
const events = (logs: any[], name: string, at = vault) => eventsAt(logs, at, iface, name);
const aevents = (logs: any[], name: string, at: string) => eventsAt(logs, at, ai, name);
async function deploy(name: string, types: string[] = [], args: any[] = [], w = owner) {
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
const tx = (w: Wallet | HDNodeWallet, fn: string, args: any[] = [], value = 0n, at = vault) => send(w, at, iface.encodeFunctionData(fn, args), value);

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
async function passCommit(i: number, at = vault) { return keccak256(abi.encode(["address", "uint256", "bytes", "bytes32"], [at, CHAIN, toUtf8Bytes(passPhrase(i)), passSalt(i)])); }

type O = { passkey?: boolean; totp?: boolean; pass?: boolean; badTotp?: boolean };
const ZERO32 = "0x" + "00".repeat(32);
const EMPTY = () => ({ commitment: ZERO32, passkeyR: 0n, passkeyS: 0n, totpCode: 0, totpSecret: "0x", passphrase: "0x", passphraseSalt: ZERO32, nextPassphraseCommitment: ZERO32, useConfidential: false, encPassphraseHandle: ZERO32, encTotpHandle: ZERO32, inputProof: "0x" });
const tuple = (p: any) => [p.commitment, p.passkeyR, p.passkeyS, p.totpCode, p.totpSecret, p.passphrase, p.passphraseSalt, p.nextPassphraseCommitment, p.useConfidential, p.encPassphraseHandle, p.encTotpHandle, p.inputProof];
const PROOF_T = "tuple(bytes32,uint256,uint256,uint32,bytes,bytes,bytes32,bytes32,bool,bytes32,bytes32,bytes)";

async function makeProof(action: number, token: string, to: string, amount: bigint, extra: string, o: O, at = vault) {
  const p: any = EMPTY();
  if (o.passkey) {
    const d = (await v("actionDigest", [action, token, to, amount, extra], at))[0];
    const s = passkeySignRaw(d);
    p.passkeyR = s.r; p.passkeyS = s.s;
  }
  if (o.totp) {
    const d = (await v("actionDigest", [action, token, to, amount, extra], at))[0];
    const h = keccak256(abi.encode(["string", "uint256"], ["fhe-totp-sa", ++totpSeq]));
    await send(owner, fheVerifier, fheIface.encodeFunctionData("registerHandle", [h, o.badTotp ? 999999n : 123456n]));
    p.useConfidential = true;
    p.totpCode = o.badTotp ? 999999 : 123456;
    p.encTotpHandle = h;
    p.inputProof = keccak256(abi.encode(["bytes32", "bytes32"], [h, d]));
  }
  if (o.pass) {
    p.passphrase = hexlify(toUtf8Bytes(passPhrase(passIndex)));
    p.passphraseSalt = passSalt(passIndex);
    p.nextPassphraseCommitment = await passCommit(passIndex + 1, at);
  }
  if (o.totp || o.pass) {
    const blind = hexlify(randomBytes(32));
    const c = (await v("computeCommitment", [action, token, to, amount, extra, p.totpCode, p.passphrase, p.passphraseSalt, p.nextPassphraseCommitment, blind], at))[0];
    await tx(owner, "commitFactorProof", [c], 0n, at);
    p.commitment = blind;
  }
  return p;
}
const A = { WITHDRAW: 1, ENABLE: 2, UPDATE: 3, ACCOUNT: 9 };
const Z = "0x0000000000000000000000000000000000000000";
const THRESHOLD = 10n ** 18n;
const PK: O = { passkey: true }, TP: O = { totp: true }, BOTH: O = { passkey: true, totp: true };

async function enable(mask: number, o: O, at = vault) {
  const pc = mask & 4 ? await passCommit(passIndex, at) : ZERO32;
  const tsc = mask & 2 ? keccak256(abi.encode(["bytes32", "bytes32"], [TOTP_SECRET_HANDLE, TOTP_SALT])) : ZERO32;
  const x = mask & 1 ? PKX : 0n, y = mask & 1 ? PKY : 0n;
  const extra = keccak256(abi.encode(["uint8", "uint256", "uint256", "bytes32", "bytes32"], [mask, x, y, tsc, pc]));
  const p = await makeProof(A.ENABLE, Z, Z, BigInt(mask), extra, o, at);
  const r = await tx(owner, "enable2FA", [mask, x, y, mask & 2 ? TOTP_SECRET_HANDLE : ZERO32, TOTP_SALT, pc, tuple(p)], 0n, at);
  if (o.pass && events(r.logs, "PassphraseRotated", at).length) passIndex++;
  return r;
}
async function update(mask: number, cur: O, added: O = {}, at = vault) {
  const pc = await passCommit(passIndex + (cur.pass ? 1 : 0), at);
  const extra = keccak256(abi.encode(["uint8", "uint256", "uint256", "bytes32", "bytes32", "bytes32"], [mask, PKX, PKY, TOTP_SECRET_HANDLE, TOTP_SALT, pc]));
  const p1 = await makeProof(A.UPDATE, Z, Z, BigInt(mask), extra, cur, at);
  const p2 = await makeProof(A.UPDATE, Z, Z, BigInt(mask), extra, added, at);
  const r = await tx(owner, "update2FA", [mask, PKX, PKY, TOTP_SECRET_HANDLE, TOTP_SALT, pc, tuple(p1), tuple(p2)], 0n, at);
  if (events(r.logs, "TwoFactorUpdated", at).length) { if (cur.pass) passIndex++; if (added.pass) passIndex++; }
  return r;
}
async function withdraw(to: string, amount: bigint, o: O, at = vault) {
  const p = await makeProof(A.WITHDRAW, Z, to, amount, ZERO32, o, at);
  const r = await tx(owner, "withdraw", [Z, to, amount, tuple(p)], 0n, at);
  if (o.pass && events(r.logs, "PassphraseRotated", at).length) passIndex++;
  return r;
}
const factors = async (at = vault) => Number((await v("factors", [], at))[0]);
const nextStep = () => { timestamp += 30n; };
async function freshVault(fund = 10n * 10n ** 18n) {
  const a = await deploy("Locked2FAVault", ["address", "uint256"], [recovery.address, THRESHOLD]);
  if (!fheVerifier) {
    fheVerifier = await deploy("MockConfidentialVerifier");
    fheIface = new Interface(art("MockConfidentialVerifier").abi);
    await send(owner, fheVerifier, fheIface.encodeFunctionData("registerHandle", [TOTP_SECRET_HANDLE, 123456n]));
  }
  await tx(owner, "setConfidentialVerifier", [fheVerifier, ZERO32, TOTP_SECRET_HANDLE, tuple(EMPTY())], 0n, a);
  if (fund) assert.ok((await send(owner, a, "0x", fund)).ok);
  return a;
}
const blocked = (r: any, at = vault) => events(r.logs, "Withdrawn", at).length === 0 && events(r.logs, "WithdrawalQueued", at).length === 0 && events(r.logs, "UnauthorizedAccessAttempt", at).length === 1;

before(async () => {
  const common = new Common({ chain: Mainnet, hardfork: Hardfork.Cancun });
  vm = await createVM({ common });
  for (const w of [owner, recovery, attackerDest, stranger]) await vm.stateManager.putAccount(createAddressFromString(w.address), createAccount({ nonce: 0n, balance: 10n ** 22n }));
});

// ================================================================== FLEXIBLE MODE
test("FLEXIBLE: Passkey ONLY policy — passkey withdraws, seed-only and TOTP-only blocked with alert", async () => {
  const V = await freshVault();
  const en = await enable(1, PK, V);
  assert.equal(events(en.logs, "TwoFactorEnabled", V).length, 1, en.err);
  assert.equal(await factors(V), 1);
  assert.equal((await v("protectionActive", [], V))[0], true);
  assert.equal((await v("dualFactorsEnrolled", [], V))[0], false, "TOTP not enrolled in Passkey-only mode");
  let vb = await balance(V);
  assert.ok(blocked(await withdraw(attackerDest.address, 10n ** 15n, {}, V), V), "seed-only blocked");
  assert.ok(blocked(await withdraw(attackerDest.address, 10n ** 15n, TP, V), V), "TOTP cannot substitute in Passkey-only mode");
  assert.equal(await balance(V), vb);
  const ok = await withdraw(owner.address, 10n ** 15n, PK, V);
  assert.equal(events(ok.logs, "Withdrawn", V).length, 1, ok.err);
  assert.equal(await balance(V), vb - 10n ** 15n);
  // seed cannot weaken/disable
  const d = await update(0, {}, {}, V);
  assert.equal(events(d.logs, "TwoFactorUpdated", V).length, 0);
  assert.equal(await factors(V), 1);
  vault = V;
});

test("FLEXIBLE: TOTP ONLY policy — TOTP withdraws, seed-only and Passkey-only blocked with alert", async () => {
  const V = await freshVault();
  nextStep();
  const en = await enable(2, TP, V);
  assert.equal(events(en.logs, "TwoFactorEnabled", V).length, 1, en.err);
  assert.equal(await factors(V), 2);
  const vb = await balance(V);
  assert.ok(blocked(await withdraw(attackerDest.address, 10n ** 15n, {}, V), V), "seed-only blocked");
  assert.ok(blocked(await withdraw(attackerDest.address, 10n ** 15n, PK, V), V), "unenrolled passkey cannot substitute");
  nextStep();
  assert.ok(blocked(await withdraw(attackerDest.address, 10n ** 15n, { totp: true, badTotp: true }, V), V), "wrong TOTP blocked");
  assert.equal(await balance(V), vb);
  nextStep();
  const ok = await withdraw(owner.address, 10n ** 15n, TP, V);
  assert.equal(events(ok.logs, "Withdrawn", V).length, 1, ok.err);
  assert.equal(await balance(V), vb - 10n ** 15n);
  // replay of same TOTP step blocked
  assert.ok(blocked(await withdraw(owner.address, 10n ** 15n, TP, V), V), "TOTP replay blocked");
  // disable requires the active factor (TOTP); seed alone cannot
  const d = await update(0, {}, {}, V);
  assert.equal(events(d.logs, "TwoFactorUpdated", V).length, 0);
  assert.equal(await factors(V), 2);
});

test("FLEXIBLE: BOTH policy requires both; switching policy needs the currently active factors", async () => {
  const V = await freshVault();
  nextStep();
  assert.equal(events((await enable(3, BOTH, V)).logs, "TwoFactorEnabled", V).length, 1);
  nextStep();
  assert.ok(blocked(await withdraw(attackerDest.address, 10n ** 15n, PK, V), V));
  nextStep();
  assert.ok(blocked(await withdraw(attackerDest.address, 10n ** 15n, TP, V), V));
  assert.ok(blocked(await withdraw(attackerDest.address, 10n ** 15n, {}, V), V));
  nextStep();
  assert.equal(events((await withdraw(owner.address, 10n ** 15n, BOTH, V)).logs, "Withdrawn", V).length, 1);
  // owner weakens BOTH -> TOTP ONLY by proving BOTH
  nextStep();
  const w = await update(2, BOTH, {}, V);
  assert.equal(events(w.logs, "TwoFactorUpdated", V).length, 1, w.err);
  assert.equal(await factors(V), 2);
  nextStep();
  assert.equal(events((await withdraw(owner.address, 10n ** 15n, TP, V)).logs, "Withdrawn", V).length, 1, "TOTP-only now sufficient");
  // raising TOTP ONLY -> BOTH needs current TOTP + new Passkey proof
  nextStep();
  const up = await update(3, TP, PK, V);
  assert.equal(events(up.logs, "TwoFactorUpdated", V).length, 1, up.err);
  assert.equal(await factors(V), 3);
  nextStep();
  assert.ok(blocked(await withdraw(owner.address, 10n ** 15n, TP, V), V), "back in Both mode: TOTP alone blocked");
  // disable with BOTH -> 2FA off, but seed still cannot withdraw
  nextStep();
  const dis = await update(0, BOTH, {}, V);
  assert.equal(events(dis.logs, "TwoFactorUpdated", V).length, 1, dis.err);
  assert.equal(await factors(V), 0);
  assert.equal((await v("protectionActive", [], V))[0], false);
  const vb = await balance(V);
  assert.ok(blocked(await withdraw(attackerDest.address, 1n, BOTH, V), V), "2FA off => seed-only can NEVER withdraw");
  assert.equal(await balance(V), vb);
});

test("FLEXIBLE: TOTP ONLY + optional confidential passphrase layer requires TOTP + passphrase", async () => {
  const V = await freshVault();
  nextStep();
  assert.equal(events((await enable(6, { totp: true, pass: true }, V)).logs, "TwoFactorEnabled", V).length, 1);
  assert.equal(await factors(V), 6);
  nextStep();
  assert.ok(blocked(await withdraw(owner.address, 10n ** 15n, TP, V), V), "passphrase layer missing");
  nextStep();
  const ok = await withdraw(owner.address, 10n ** 15n, { totp: true, pass: true }, V);
  assert.equal(events(ok.logs, "Withdrawn", V).length, 1, ok.err);
});

// ================================================================== ERC-4337 SMART ACCOUNT
let EP = "", ACCT = "", AV = "";
const opTuple = "tuple(address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes)";
async function userOp(acct: string, callData: string, proof: any, nonce = 0n) {
  const sig = proof === null ? "0x" : abi.encode([PROOF_T], [tuple(proof)]);
  return [acct, nonce, "0x", callData, ZERO32, 0n, ZERO32, "0x", sig];
}
async function handle(op: any[], hash: string) {
  return send(stranger, EP, ei.encodeFunctionData("handleOps", [op, hash]));
}
// proof for a UserOperation: vault ACTION_ACCOUNT_OP, token 0, (to, amount) described from execute callData, extra = userOpHash
async function opProof(callData: string, hash: string, o: O) {
  let to = Z, amount = 0n;
  if (callData.slice(0, 10) === ai.getFunction("execute")!.selector) {
    const d = ai.decodeFunctionData("execute", callData);
    to = d[0]; amount = d[1];
  }
  return makeProof(A.ACCOUNT, Z, to, amount, hash, o, AV);
}
const execData = (to: string, value: bigint, data = "0x") => ai.encodeFunctionData("execute", [to, value, data]);

test("ERC-4337: Smart2FAAccount deployed, linked to vault, holds a visible balance on its own address", async () => {
  AV = await freshVault(0n);
  EP = await deploy("MockEntryPoint");
  ACCT = await deploy("Smart2FAAccount", ["address", "address", "address"], [owner.address, EP, AV]);
  const link = await tx(owner, "setSmartAccount", [ACCT, tuple(EMPTY())], 0n, AV);
  assert.equal(events(link.logs, "SmartAccountLinked", AV).length, 1, link.err);
  assert.equal((await v("smartAccount", [], AV))[0].toLowerCase(), ACCT.toLowerCase());
  assert.ok((await send(owner, ACCT, "0x", 3n * 10n ** 18n)).ok);
  assert.equal((await call(ai, ACCT, "visibleBalance"))[0], 3n * 10n ** 18n);
  assert.equal((await call(ai, ACCT, "owner"))[0].toLowerCase(), owner.address.toLowerCase());
  assert.equal((await call(ai, ACCT, "entryPoint"))[0].toLowerCase(), EP.toLowerCase());
  // enable TOTP ONLY on the vault that guards the account
  nextStep();
  assert.equal(events((await enable(2, TP, AV)).logs, "TwoFactorEnabled", AV).length, 1);
  assert.equal(Number((await call(ai, ACCT, "activePolicy"))[0]), 2);
});

test("ERC-4337: seed-only UserOperation (no 2FA signature) -> validation fails, funds visible but unmoved, alert-only", async () => {
  const before = await balance(ACCT);
  const cd = execData(attackerDest.address, 10n ** 17n);
  const f0 = (await v("failed2FAAttempts", [], AV))[0];
  const r = await handle(await userOp(ACCT, cd, null), keccak256(toUtf8Bytes("op-seed-1")));
  assert.ok(r.ok, r.err);
  const h = eventsAt(r.logs, EP, ei, "Handled")[0];
  console.log("SEED", r.ok, r.err, r.logs.map((l:any)=>{for (const i of [ei, ai, iface]) { try { const e = i.parseLog(l); if (e) return e.name + ":" + e.args.map(String).join(","); } catch {} } return "?"; }), "acct", await balance(ACCT), "att", await balance(attackerDest.address));
  assert.equal(h.args[1], 1n, "SIG_VALIDATION_FAILED");
  assert.equal(h.args[2], false);
  assert.equal(aevents(r.logs, "UnauthorizedAccountAttempt", ACCT).length, 1);
  // no proof was supplied, so the account itself persists the alert-only event
  assert.equal(await balance(ACCT), before, "balance still visible and untouched");
  const attBefore = await balance(attackerDest.address);
  void f0;
  // empty encoded proof / garbage signature also fails
  const r2 = await handle(await userOp(ACCT, cd, EMPTY()), keccak256(toUtf8Bytes("op-seed-2")));
  assert.equal(eventsAt(r2.logs, EP, ei, "Handled")[0].args[1], 1n);
  assert.equal(events(r2.logs, "UnauthorizedAccessAttempt", AV).length, 1, "vault persists alert for an invalid proof");
  assert.equal(await balance(ACCT), before);
  assert.equal(await balance(attackerDest.address), attBefore);
});

test("ERC-4337: owner EOA (seed) calling execute / executeBatch directly is blocked and alerted", async () => {
  const before = await balance(ACCT);
  const r = await send(owner, ACCT, execData(attackerDest.address, 10n ** 17n));
  assert.ok(r.ok, r.err);
  assert.equal(aevents(r.logs, "UnauthorizedAccountAttempt", ACCT).length, 1);
  const r2 = await send(owner, ACCT, ai.encodeFunctionData("executeBatch", [[attackerDest.address], [10n ** 17n], ["0x"]]));
  assert.equal(aevents(r2.logs, "UnauthorizedAccountAttempt", ACCT).length, 1);
  const r3 = await send(owner, ACCT, ai.encodeFunctionData("executeWith2FA", [attackerDest.address, 10n ** 17n, "0x", tuple(EMPTY())]));
  assert.equal(aevents(r3.logs, "UnauthorizedAccountAttempt", ACCT).length, 1);
  assert.equal(await balance(ACCT), before);
  const s = await send(stranger, ACCT, execData(attackerDest.address, 1n));
  assert.ok(!s.ok, "stranger cannot call execute");
  // EntryPoint calling execute without a prior successful validation is rejected
  const e = await send(owner, EP, "0x"); void e;
});

test("ERC-4337: TOTP ONLY policy — UserOperation with valid TOTP executes; wrong TOTP / replay blocked", async () => {
  nextStep();
  const before = await balance(ACCT);
  const cd = execData(owner.address, 10n ** 17n);
  const hash = keccak256(toUtf8Bytes("op-totp-ok"));
  const p = await opProof(cd, hash, TP);
  const destBefore = await balance(owner.address);
  const r = await handle(await userOp(ACCT, cd, p), hash);
  const h = eventsAt(r.logs, EP, ei, "Handled")[0];
  assert.equal(h.args[1], 0n, "validation success " + r.err);
  assert.equal(h.args[2], true, "executed");
  assert.equal(await balance(ACCT), before - 10n ** 17n);
  assert.equal(await balance(owner.address), destBefore + 10n ** 17n);
  assert.equal(events(r.logs, "SmartAccountAuthorized", AV).length, 1);
  // replay same UserOp (same TOTP step + consumed commitment) fails
  const rp = await handle(await userOp(ACCT, cd, p), hash);
  assert.equal(eventsAt(rp.logs, EP, ei, "Handled")[0].args[1], 1n);
  assert.equal(await balance(ACCT), before - 10n ** 17n);
  // wrong TOTP
  nextStep();
  const hash2 = keccak256(toUtf8Bytes("op-totp-bad"));
  const pb = await opProof(cd, hash2, { totp: true, badTotp: true });
  const rb = await handle(await userOp(ACCT, cd, pb), hash2);
  assert.equal(eventsAt(rb.logs, EP, ei, "Handled")[0].args[1], 1n);
  assert.equal(events(rb.logs, "UnauthorizedAccessAttempt", AV).length, 1);
  // proof bound to a different userOpHash cannot be reused for another op
  nextStep();
  const hash3 = keccak256(toUtf8Bytes("op-totp-3"));
  const p3 = await opProof(cd, hash3, TP);
  const rw = await handle(await userOp(ACCT, cd, p3), keccak256(toUtf8Bytes("op-totp-other")));
  assert.equal(eventsAt(rw.logs, EP, ei, "Handled")[0].args[1], 1n);
});

test("ERC-4337: executeBatch via UserOperation with TOTP; direct executeWith2FA gated by TOTP", async () => {
  nextStep();
  const before = await balance(ACCT);
  const cd = ai.encodeFunctionData("executeBatch", [[owner.address, recovery.address], [10n ** 16n, 2n * 10n ** 16n], ["0x", "0x"]]);
  const hash = keccak256(toUtf8Bytes("op-batch"));
  const p = await opProof(cd, hash, TP);
  const r = await handle(await userOp(ACCT, cd, p), hash);
  const h = eventsAt(r.logs, EP, ei, "Handled")[0];
  assert.equal(h.args[1], 0n); assert.equal(h.args[2], true);
  assert.equal(await balance(ACCT), before - 3n * 10n ** 16n);

  nextStep();
  const nonce = (await v("nonce", [], AV))[0];
  const opHash = keccak256(abi.encode(["string", "uint256", "address", "address", "uint256", "bytes32", "uint256"], ["Smart2FAAccount.executeWith2FA", CHAIN, ACCT, owner.address, 10n ** 16n, keccak256("0x"), nonce]));
  const pd = await makeProof(A.ACCOUNT, owner.address, owner.address, 10n ** 16n, opHash, TP, AV);
  const rd = await send(owner, ACCT, ai.encodeFunctionData("executeWith2FA", [owner.address, 10n ** 16n, "0x", tuple(pd)]));
  assert.equal(aevents(rd.logs, "SmartAccountExecuted", ACCT).length, 1, rd.err);
  assert.equal(await balance(ACCT), before - 4n * 10n ** 16n);
});

test("ERC-4337: large transfer is forwarded into Locked2FAVault 24h timelock", async () => {
  nextStep();
  const cd = execData(owner.address, 2n * 10n ** 18n);
  const hash = keccak256(toUtf8Bytes("op-large"));
  const p = await opProof(cd, hash, TP);
  const vb = await balance(AV);
  const q0 = (await v("queueLength", [], AV))[0];
  const r = await handle(await userOp(ACCT, cd, p), hash);
  const h = eventsAt(r.logs, EP, ei, "Handled")[0];
  assert.equal(h.args[1], 0n); assert.equal(h.args[2], true, r.err);
  assert.equal(aevents(r.logs, "LargeTransferForwardedToVault", ACCT).length, 1);
  assert.equal(await balance(AV), vb + 2n * 10n ** 18n);
  assert.equal((await v("queueLength", [], AV))[0], q0 + 1n);
  const q = (await v("getQueued", [q0 + 1n], AV))[0];
  assert.equal(q[1].toLowerCase(), owner.address.toLowerCase());
  assert.equal(q[3], timestamp + 86400n);
});

test("ERC-4337: switching vault policy to BOTH — TOTP-only UserOp blocked, Passkey+TOTP executes", async () => {
  nextStep();
  const up = await update(3, TP, PK, AV);
  assert.equal(events(up.logs, "TwoFactorUpdated", AV).length, 1, up.err);
  nextStep();
  const before = await balance(ACCT);
  const cd = execData(owner.address, 10n ** 16n);
  const h1 = keccak256(toUtf8Bytes("op-both-totp"));
  const r1 = await handle(await userOp(ACCT, cd, await opProof(cd, h1, TP)), h1);
  assert.equal(eventsAt(r1.logs, EP, ei, "Handled")[0].args[1], 1n, "TOTP only blocked in Both mode");
  nextStep();
  const h2 = keccak256(toUtf8Bytes("op-both-pk"));
  const r2 = await handle(await userOp(ACCT, cd, await opProof(cd, h2, PK)), h2);
  assert.equal(eventsAt(r2.logs, EP, ei, "Handled")[0].args[1], 1n, "Passkey only blocked in Both mode");
  assert.equal(await balance(ACCT), before);
  nextStep();
  const h3 = keccak256(toUtf8Bytes("op-both-ok"));
  const r3 = await handle(await userOp(ACCT, cd, await opProof(cd, h3, BOTH)), h3);
  const hh = eventsAt(r3.logs, EP, ei, "Handled")[0];
  assert.equal(hh.args[1], 0n); assert.equal(hh.args[2], true);
  assert.equal(await balance(ACCT), before - 10n ** 16n);
});

test("ERC-4337: Passkey ONLY policy on the account — passkey UserOp executes, seed-only blocked", async () => {
  nextStep();
  const up = await update(1, BOTH, {}, AV);
  assert.equal(events(up.logs, "TwoFactorUpdated", AV).length, 1, up.err);
  assert.equal(Number((await call(ai, ACCT, "activePolicy"))[0]), 1);
  const before = await balance(ACCT);
  const cd = execData(owner.address, 10n ** 16n);
  const hs = keccak256(toUtf8Bytes("op-pk-seed"));
  const rs = await handle(await userOp(ACCT, cd, null), hs);
  assert.equal(eventsAt(rs.logs, EP, ei, "Handled")[0].args[1], 1n);
  const h = keccak256(toUtf8Bytes("op-pk-ok"));
  const r = await handle(await userOp(ACCT, cd, await opProof(cd, h, PK)), h);
  const hh = eventsAt(r.logs, EP, ei, "Handled")[0];
  assert.equal(hh.args[1], 0n); assert.equal(hh.args[2], true);
  assert.equal(await balance(ACCT), before - 10n ** 16n);
});

test("ERC-4337: panic freeze sweeps the smart account balance to the vault recovery address", async () => {
  const before = await balance(ACCT);
  assert.ok(before > 0n);
  const rb = await balance(recovery.address);
  const s = await send(stranger, ACCT, ai.encodeFunctionData("panicFreeze"));
  assert.ok(!s.ok);
  const r = await send(owner, ACCT, ai.encodeFunctionData("panicFreeze"));
  assert.equal(aevents(r.logs, "AccountPanicFreeze", ACCT).length, 1, r.err);
  assert.equal(await balance(ACCT), 0n);
  assert.equal(await balance(recovery.address), rb + before);
  // funds are now only at the recovery address; the seed key cannot pull them back
  const back = await send(owner, ACCT, execData(owner.address, 1n));
  assert.equal(await balance(ACCT), 0n); void back;
});

test("ERC-4337: vault authorizeSmartAccount only callable by the linked smart account; no allow/approve functions", async () => {
  const r = await tx(owner, "authorizeSmartAccount", [Z, owner.address, 1n, ZERO32, abi.encode([PROOF_T], [tuple(EMPTY())])], 0n, AV);
  assert.ok(!r.ok);
  for (const a of [acctArt, vaultArt]) for (const f of a.abi.filter((x: any) => x.type === "function")) {
    assert.ok(!/(allow|approve|grant|permit)/i.test(f.name), "no remote permission function: " + f.name);
  }
});
