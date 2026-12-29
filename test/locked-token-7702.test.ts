// Tests for the MetaMask-visible 2FA-locked share token (Locked2FAShareToken, 2FA-ETH),
// the defensive EIP-7702 guard delegate (EIP7702GuardDelegate) and the rescue watcher.
// Local in-memory EVM only; throwaway random keys; no network, no real funds.
// Copyright (c) 2026 XQ. All Rights Reserved.
import { test, before } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { Interface, Wallet, HDNodeWallet, keccak256, toUtf8Bytes, AbiCoder, hexlify, randomBytes, id } from "ethers";
import { createVM, runTx } from "@ethereumjs/vm";
import { createBlock } from "@ethereumjs/block";
import { Common, Mainnet, Hardfork } from "@ethereumjs/common";
import { createAddressFromString, createAccount, hexToBytes, bytesToHex } from "@ethereumjs/util";
import { createLegacyTx } from "@ethereumjs/tx";
import { RescueWatcher, parseDelegation, SELECTORS } from "../src/rescue-watcher.ts";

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
const tokArt = art("Locked2FAShareToken");
const ti = new Interface(tokArt.abi);
const grdArt = art("EIP7702GuardDelegate");
const gi = new Interface(grdArt.abi);
const ercArt = art("MockERC20");
const eri = new Interface(ercArt.abi);
const CHAIN = 1n;
let vault = "", account = "", token = "", guard = "";

async function send(w: Wallet | HDNodeWallet, to: string | null, data: string, value = 0n) {
  const n = nonces[w.address] ?? 0n; nonces[w.address] = n + 1n;
  const tx = createLegacyTx({ nonce: n, gasPrice: 1_000_000_000n, gasLimit: 12_000_000n, to: to ? createAddressFromString(to) : undefined, data: hexToBytes(data as any), value }).sign(hexToBytes(w.privateKey as any));
  blockNumber++;
  const block = createBlock({ header: { number: blockNumber, timestamp } }, { common: vm.common });
  const res = await runTx(vm, { tx, block, skipBalance: true, skipNonce: false });
  const logs = (res.execResult.logs ?? []).map(([addr, topics, data]: any) => ({ addr: bytesToHex(addr), topics: topics.map(bytesToHex), data: bytesToHex(data) }));
  let revertData = "";
  try { revertData = bytesToHex(res.execResult.returnValue); } catch {}
  return { ok: !res.execResult.exceptionError, err: res.execResult.exceptionError?.error, ret: revertData, created: res.createdAddress ? res.createdAddress.toString() : null, logs };
}
async function call(i: Interface, to: string, sig: string, args: any[] = []) {
  const res = await vm.evm.runCall({ to: createAddressFromString(to), data: hexToBytes(i.encodeFunctionData(sig, args) as any), gasLimit: 12_000_000n, block: createBlock({ header: { number: blockNumber, timestamp } }, { common: vm.common }) });
  if (res.execResult.exceptionError) throw new Error("revert " + sig);
  return i.decodeFunctionResult(sig, bytesToHex(res.execResult.returnValue));
}
async function balance(a: string) { return (await vm.stateManager.getAccount(createAddressFromString(a)))?.balance ?? 0n; }
async function codeOf(a: string) { return bytesToHex(await vm.stateManager.getCode(createAddressFromString(a))); }
function eventsAt(logs: any[], addr: string, i: Interface, name: string) {
  return logs.filter((l) => l.addr.toLowerCase() === addr.toLowerCase()).map((l) => { try { return i.parseLog(l); } catch { return null; } }).filter((e: any) => e && e.name === name) as any[];
}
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
const ZERO32 = "0x" + "00".repeat(32);
const EMPTY = () => ({ commitment: ZERO32, passkeyR: 0n, passkeyS: 0n, totpCode: 0, totpSecret: "0x", passphrase: "0x", passphraseSalt: ZERO32, nextPassphraseCommitment: ZERO32, useConfidential: false, encPassphraseHandle: ZERO32, encTotpHandle: ZERO32, inputProof: "0x" });
const tuple = (p: any) => [p.commitment, p.passkeyR, p.passkeyS, p.totpCode, p.totpSecret, p.passphrase, p.passphraseSalt, p.nextPassphraseCommitment, p.useConfidential, p.encPassphraseHandle, p.encTotpHandle, p.inputProof];
type O = { passkey?: boolean; totp?: boolean; badTotp?: boolean };
const PK: O = { passkey: true }, TP: O = { totp: true }, BOTH: O = { passkey: true, totp: true };
const Z = "0x0000000000000000000000000000000000000000";
const A_ACCOUNT = 9;

async function vcall(sig: string, args: any[] = []) { return call(iface, vault, sig, args); }
async function makeProof(action: number, tk: string, to: string, amount: bigint, extra: string, o: O) {
  const p: any = EMPTY();
  if (o.passkey) {
    const d = (await vcall("actionDigest", [action, tk, to, amount, extra]))[0];
    const s = passkeySignRaw(d);
    p.passkeyR = s.r; p.passkeyS = s.s;
  }
  if (o.totp) {
    const d = (await vcall("actionDigest", [action, tk, to, amount, extra]))[0];
    const h = keccak256(abi.encode(["string", "uint256"], ["fhe-totp-lt", ++totpSeq]));
    await send(owner, fheVerifier, fheIface.encodeFunctionData("registerHandle", [h, o.badTotp ? 999999n : 123456n]));
    p.useConfidential = true;
    p.totpCode = o.badTotp ? 999999 : 123456;
    p.encTotpHandle = h;
    p.inputProof = keccak256(abi.encode(["bytes32", "bytes32"], [h, d]));
  }
  if (o.totp) {
    const blind = hexlify(randomBytes(32));
    const c = (await vcall("computeCommitment", [action, tk, to, amount, extra, p.totpCode, p.passphrase, p.passphraseSalt, p.nextPassphraseCommitment, blind]))[0];
    assert.ok((await send(owner, vault, iface.encodeFunctionData("commitFactorProof", [c]))).ok);
    p.commitment = blind;
  }
  return p;
}
async function enable(mask: number, o: O) {
  const tsc = mask & 2 ? keccak256(abi.encode(["bytes32", "bytes32"], [TOTP_SECRET_HANDLE, TOTP_SALT])) : ZERO32;
  const x = mask & 1 ? PKX : 0n, y = mask & 1 ? PKY : 0n;
  const extra = keccak256(abi.encode(["uint8", "uint256", "uint256", "bytes32", "bytes32"], [mask, x, y, tsc, ZERO32]));
  const p = await makeProof(2, Z, Z, BigInt(mask), extra, o);
  const r = await send(owner, vault, iface.encodeFunctionData("enable2FA", [mask, x, y, mask & 2 ? TOTP_SECRET_HANDLE : ZERO32, TOTP_SALT, ZERO32, tuple(p)]));
  assert.equal(eventsAt(r.logs, vault, iface, "TwoFactorEnabled").length, 1, "enable2FA " + r.err);
}
async function update(mask: number, cur: O, added: O = {}) {
  const extra = keccak256(abi.encode(["uint8", "uint256", "uint256", "bytes32", "bytes32", "bytes32"], [mask, PKX, PKY, TOTP_SECRET_HANDLE, TOTP_SALT, ZERO32]));
  const p1 = await makeProof(3, Z, Z, BigInt(mask), extra, cur);
  const p2 = await makeProof(3, Z, Z, BigInt(mask), extra, added);
  const r = await send(owner, vault, iface.encodeFunctionData("update2FA", [mask, PKX, PKY, TOTP_SECRET_HANDLE, TOTP_SALT, ZERO32, tuple(p1), tuple(p2)]));
  assert.equal(eventsAt(r.logs, vault, iface, "TwoFactorUpdated").length, 1, "update2FA " + r.err);
}
const nextStep = () => { timestamp += 30n; };
const shares = async (who = owner.address) => (await call(ti, token, "balanceOf", [who]))[0] as bigint;

// redeemWith2FA proof: vault sees ACTION_ACCOUNT_OP with token = share token, to, amount, extra = redeemOpHash
async function redeem(to: string, amount: bigint, o: O, w = owner) {
  const opHash = (await call(ti, token, "redeemOpHash", [to, amount]))[0];
  const p = await makeProof(A_ACCOUNT, token, to, amount, opHash, o);
  return send(w, token, ti.encodeFunctionData("redeemWith2FA", [to, amount, tuple(p)]));
}

before(async () => {
  const common = new Common({ chain: Mainnet, hardfork: Hardfork.Prague });
  vm = await createVM({ common });
  for (const w of [owner, recovery, attackerDest, stranger]) await vm.stateManager.putAccount(createAddressFromString(w.address), createAccount({ nonce: 0n, balance: 10n ** 22n }));
  vault = await deploy("Locked2FAVault", ["address", "uint256"], [recovery.address, 10n ** 18n]);
  fheVerifier = await deploy("MockConfidentialVerifier");
  fheIface = new Interface(art("MockConfidentialVerifier").abi);
  await send(owner, fheVerifier, fheIface.encodeFunctionData("registerHandle", [TOTP_SECRET_HANDLE, 123456n]));
  await send(owner, vault, iface.encodeFunctionData("setConfidentialVerifier", [fheVerifier, ZERO32, TOTP_SECRET_HANDLE, tuple(EMPTY())]));
  account = await deploy("Smart2FAAccount", ["address", "address", "address"], [owner.address, stranger.address, vault]);
  assert.ok((await send(owner, vault, iface.encodeFunctionData("setSmartAccount", [account, tuple(EMPTY())]))).ok);
  token = await deploy("Locked2FAShareToken", ["address", "address"], [vault, account]);
  assert.ok((await send(owner, account, ai.encodeFunctionData("linkShareToken", [token]))).ok);
  guard = await deploy("EIP7702GuardDelegate", ["address", "address", "address"], [owner.address, vault, account]);
});

// ================================================================== share token
test("TOKEN: metadata is ERC-20 '2FA Locked ETH' / 2FA-ETH / 18 decimals, linked to vault owner + recovery", async () => {
  assert.equal((await call(ti, token, "name"))[0], "2FA Locked ETH");
  assert.equal((await call(ti, token, "symbol"))[0], "2FA-ETH");
  assert.equal(Number((await call(ti, token, "decimals"))[0]), 18);
  assert.equal(lc((await call(ti, token, "owner"))[0]), lc(owner.address));
  assert.equal(lc((await call(ti, token, "recoveryAddress"))[0]), lc(recovery.address));
  assert.equal(lc((await call(ti, token, "vault"))[0]), lc(vault));
});
function lc(s: string) { return s.toLowerCase(); }

test("TOKEN: deposit ETH -> balanceOf(owner) on the owner's EOA equals deposited ETH 1:1 (MetaMask-visible)", async () => {
  const dep = 5n * 10n ** 14n; // 0.0005 ETH
  const r = await send(owner, token, ti.encodeFunctionData("deposit()"), dep);
  assert.ok(r.ok, r.err);
  assert.equal(await shares(), dep);
  const r2 = await send(stranger, token, "0x", 10n ** 14n); // receive()
  assert.ok(r2.ok, r2.err);
  assert.equal(await shares(), dep + 10n ** 14n);
  assert.equal(await shares(stranger.address), 0n, "shares always credited to the owner EOA");
  assert.equal((await call(ti, token, "visibleLockedBalance"))[0], dep + 10n ** 14n);
  assert.equal(await balance(token), dep + 10n ** 14n);
  assert.equal((await call(ti, token, "totalSupply"))[0], await balance(token));
});

test("TOKEN: attacker with the 12-word seed calls transfer / approve / transferFrom -> all REVERT TransferLockedBy2FA, balance unchanged", async () => {
  const before = await shares();
  const errSel = id("TransferLockedBy2FA()").slice(0, 10);
  for (const [fn, args] of [["transfer", [attackerDest.address, before]], ["approve", [attackerDest.address, before]], ["transferFrom", [owner.address, attackerDest.address, before]]] as any[]) {
    const r = await send(owner, token, ti.encodeFunctionData(fn, args));
    assert.equal(r.ok, false, fn + " must revert");
    assert.ok(r.ret.startsWith(errSel), fn + " revert data " + r.ret);
  }
  // even the recovery address or a stranger cannot move shares
  assert.equal((await send(stranger, token, ti.encodeFunctionData("transfer", [stranger.address, 1n]))).ok, false);
  assert.equal(await shares(), before);
  assert.equal((await call(ti, token, "allowance", [owner.address, attackerDest.address]))[0], 0n);
  const rep = await send(owner, token, ti.encodeFunctionData("reportLockedAttempt", [SELECTORS.transfer]));
  assert.equal(eventsAt(rep.logs, token, ti, "LockedTransferAttempt").length, 1);
  assert.equal((await call(ti, token, "lockedAttemptCount"))[0], 1n);
});

test("TOKEN: redeemWith2FA blocked while 2FA is off (seed alone never redeems)", async () => {
  const before = await shares();
  const r = await redeem(attackerDest.address, 10n ** 14n, {});
  assert.equal(eventsAt(r.logs, token, ti, "RedeemedWith2FA").length, 0);
  assert.equal(await shares(), before);
});

test("TOKEN: TOTP ONLY policy — missing / wrong 2FA blocked with alert; valid TOTP redeems ETH", async () => {
  nextStep();
  await enable(2, TP);
  assert.equal(Number((await call(ti, token, "activePolicy"))[0]), 2);
  const before = await shares();
  const amt = 10n ** 14n;
  let r = await redeem(attackerDest.address, amt, {});
  assert.equal(eventsAt(r.logs, token, ti, "UnauthorizedRedeemAttempt").length, 1, "seed-only redeem alert " + r.err);
  nextStep();
  r = await redeem(attackerDest.address, amt, PK);
  assert.equal(eventsAt(r.logs, token, ti, "UnauthorizedRedeemAttempt").length, 1, "passkey cannot substitute");
  nextStep();
  r = await redeem(attackerDest.address, amt, { totp: true, badTotp: true });
  assert.equal(eventsAt(r.logs, token, ti, "UnauthorizedRedeemAttempt").length, 1, "wrong TOTP blocked");
  assert.equal(await shares(), before);
  // stranger cannot redeem even with... (no proof) -> NotOwner revert
  assert.equal((await send(stranger, token, ti.encodeFunctionData("redeemWith2FA", [stranger.address, amt, tuple(EMPTY())]))).ok, false);
  nextStep();
  const destBefore = await balance(owner.address);
  r = await redeem(owner.address, amt, TP);
  assert.equal(eventsAt(r.logs, token, ti, "RedeemedWith2FA").length, 1, "valid TOTP redeem " + r.err);
  assert.equal(await shares(), before - amt);
  assert.ok((await balance(owner.address)) > destBefore - 10n ** 16n);
  assert.equal(await balance(token), before - amt);
});

test("TOKEN: passkey signature is bound to the exact redemption (recipient + amount)", async () => {
  nextStep();
  await update(1, TP, PK);
  const opHash = (await call(ti, token, "redeemOpHash", [owner.address, 10n ** 13n]))[0];
  const p = await makeProof(A_ACCOUNT, token, owner.address, 10n ** 13n, opHash, PK);
  const before = await shares();
  // reuse the proof for a different recipient
  const r = await send(owner, token, ti.encodeFunctionData("redeemWith2FA", [attackerDest.address, 10n ** 13n, tuple(p)]));
  assert.equal(eventsAt(r.logs, token, ti, "RedeemedWith2FA").length, 0);
  assert.equal(await shares(), before);
});

test("TOKEN: PASSKEY ONLY policy — valid passkey redeems, seed-only blocked", async () => {
  assert.equal(Number((await call(ti, token, "activePolicy"))[0]), 1);
  const before = await shares();
  let r = await redeem(attackerDest.address, 10n ** 13n, {});
  assert.equal(eventsAt(r.logs, token, ti, "UnauthorizedRedeemAttempt").length, 1);
  const d0 = await balance(attackerDest.address);
  r = await redeem(attackerDest.address, 10n ** 13n, PK);
  assert.equal(eventsAt(r.logs, token, ti, "RedeemedWith2FA").length, 1, r.err);
  assert.equal(await balance(attackerDest.address), d0 + 10n ** 13n);
  assert.equal(await shares(), before - 10n ** 13n);
});

test("TOKEN: BOTH policy — one factor blocked, Passkey + TOTP redeems", async () => {
  nextStep();
  await update(3, PK, TP);
  assert.equal(Number((await call(ti, token, "activePolicy"))[0]), 3);
  const before = await shares();
  let r = await redeem(owner.address, 10n ** 13n, PK);
  assert.equal(eventsAt(r.logs, token, ti, "UnauthorizedRedeemAttempt").length, 1, "passkey only blocked");
  nextStep();
  r = await redeem(owner.address, 10n ** 13n, TP);
  assert.equal(eventsAt(r.logs, token, ti, "UnauthorizedRedeemAttempt").length, 1, "TOTP only blocked");
  assert.equal(await shares(), before);
  nextStep();
  r = await redeem(owner.address, 10n ** 13n, BOTH);
  assert.equal(eventsAt(r.logs, token, ti, "RedeemedWith2FA").length, 1, r.err);
  assert.equal(await shares(), before - 10n ** 13n);
});

test("TOKEN: panicRescue (recovery) burns locked shares and sweeps ETH strictly to recoveryAddress", async () => {
  const locked = await balance(token);
  assert.ok(locked > 0n);
  assert.equal(await shares(), locked);
  assert.equal((await send(stranger, token, ti.encodeFunctionData("panicRescue"))).ok, false, "stranger cannot rescue");
  const recBefore = await balance(recovery.address);
  const ownBefore = await balance(owner.address);
  const r = await send(recovery, token, ti.encodeFunctionData("panicRescue"));
  assert.ok(r.ok, r.err);
  const ev = eventsAt(r.logs, token, ti, "PanicRescue");
  assert.equal(ev.length, 1);
  assert.equal(lc(ev[0].args.recovery), lc(recovery.address));
  assert.equal(ev[0].args.swept, locked);
  assert.ok((await balance(recovery.address)) > recBefore + locked - 10n ** 15n, "recovery received sweep");
  assert.equal(await balance(token), 0n);
  assert.equal(await shares(), 0n);
  assert.equal((await call(ti, token, "totalSupply"))[0], 0n);
  assert.ok((await balance(owner.address)) <= ownBefore);
});

// ================================================================== EIP-7702 guard
async function delegateOwnerTo(target: string | null) {
  const code = target ? "0xef0100" + target.slice(2).toLowerCase() : "0x";
  await vm.stateManager.putCode(createAddressFromString(owner.address), hexToBytes(code as any));
}
const gexec = (to: string, fn: string, args: any[], value = 0n, w = owner) => send(w, to, gi.encodeFunctionData(fn, args), value);

test("7702: owner EOA delegated to EIP7702GuardDelegate (code = 0xef0100 || delegate)", async () => {
  await delegateOwnerTo(guard);
  const code = await codeOf(owner.address);
  assert.deepEqual(parseDelegation(code), { delegated: true, target: lc(guard) });
  assert.equal(lc(bytesToHex(await vm.stateManager.getCode(createAddressFromString(owner.address)))), lc((await call(gi, guard, "delegationDesignator"))[0]));
  assert.ok((await send(stranger, owner.address, "0x", 3n * 10n ** 14n)).ok);
});

test("7702: seed-only execute / executeBatch on the delegated EOA are blocked, alert-only", async () => {
  const d0 = await balance(attackerDest.address);
  let r = await gexec(owner.address, "execute", [attackerDest.address, 10n ** 14n, "0x"]);
  assert.ok(r.ok, r.err);
  let ev = eventsAt(r.logs, owner.address, gi, "UnauthorizedDelegatedAttempt");
  assert.equal(ev.length, 1, "alert emitted on the EOA");
  assert.equal(eventsAt(r.logs, owner.address, gi, "DelegatedExecuted").length, 0);
  r = await gexec(owner.address, "executeBatch", [[attackerDest.address], [10n ** 14n], ["0x"]]);
  assert.equal(eventsAt(r.logs, owner.address, gi, "UnauthorizedDelegatedAttempt").length, 1);
  // unknown selector probe -> fallback alert
  r = await send(owner, owner.address, "0xdeadbeef");
  assert.equal(eventsAt(r.logs, owner.address, gi, "UnauthorizedDelegatedAttempt").length, 1);
  // stranger cannot call
  assert.equal((await gexec(owner.address, "execute", [attackerDest.address, 1n, "0x"], 0n, stranger)).ok, false);
  assert.equal(await balance(attackerDest.address), d0, "nothing sent");
});

test("7702: executeWith2FA with missing / wrong 2FA blocked; valid BOTH policy executes", async () => {
  const amt = 10n ** 14n;
  const mk = async (o: O, to = attackerDest.address) => {
    const opHash = (await call(gi, owner.address, "executeOpHash", [to, amt, "0x"]))[0];
    return makeProof(A_ACCOUNT, owner.address, to, amt, opHash, o);
  };
  let p = await mk({});
  let r = await gexec(owner.address, "executeWith2FA", [attackerDest.address, amt, "0x", tuple(p)]);
  assert.equal(eventsAt(r.logs, owner.address, gi, "UnauthorizedDelegatedAttempt").length, 1, "missing 2FA " + r.err);
  nextStep();
  p = await mk(PK);
  r = await gexec(owner.address, "executeWith2FA", [attackerDest.address, amt, "0x", tuple(p)]);
  assert.equal(eventsAt(r.logs, owner.address, gi, "UnauthorizedDelegatedAttempt").length, 1, "passkey only blocked under BOTH");
  const d0 = await balance(attackerDest.address);
  nextStep();
  p = await mk(BOTH);
  r = await gexec(owner.address, "executeWith2FA", [attackerDest.address, amt, "0x", tuple(p)]);
  assert.equal(eventsAt(r.logs, owner.address, gi, "DelegatedExecuted").length, 1, "valid 2FA executes " + r.err);
  assert.equal(await balance(attackerDest.address), d0 + amt);
});

test("7702: executeBatchWith2FA with valid 2FA executes; replay of the same proof is rejected", async () => {
  nextStep();
  const amt = 10n ** 13n;
  const targets = [attackerDest.address, recovery.address];
  const values = [amt, 0n];
  const datas = ["0x", "0x"];
  const opHash = (await call(gi, owner.address, "executeBatchOpHash", [targets, values, datas]))[0];
  const p = await makeProof(A_ACCOUNT, owner.address, owner.address, 0n, opHash, BOTH);
  const d0 = await balance(attackerDest.address);
  let r = await gexec(owner.address, "executeBatchWith2FA", [targets, values, datas, tuple(p)]);
  assert.equal(eventsAt(r.logs, owner.address, gi, "DelegatedExecuted").length, 2, "batch " + r.err);
  assert.equal(await balance(attackerDest.address), d0 + amt);
  r = await gexec(owner.address, "executeBatchWith2FA", [targets, values, datas, tuple(p)]);
  assert.equal(eventsAt(r.logs, owner.address, gi, "DelegatedExecuted").length, 0, "replay rejected");
  assert.equal(eventsAt(r.logs, owner.address, gi, "UnauthorizedDelegatedAttempt").length, 1);
});

test("7702: TOTP ONLY and PASSKEY ONLY policies gate delegated execution", async () => {
  nextStep();
  await update(2, BOTH);
  const amt = 10n ** 13n;
  const mk = async (o: O) => {
    const opHash = (await call(gi, owner.address, "executeOpHash", [attackerDest.address, amt, "0x"]))[0];
    return makeProof(A_ACCOUNT, owner.address, attackerDest.address, amt, opHash, o);
  };
  let r = await gexec(owner.address, "executeWith2FA", [attackerDest.address, amt, "0x", tuple(await mk(PK))]);
  assert.equal(eventsAt(r.logs, owner.address, gi, "DelegatedExecuted").length, 0);
  nextStep();
  r = await gexec(owner.address, "executeWith2FA", [attackerDest.address, amt, "0x", tuple(await mk(TP))]);
  assert.equal(eventsAt(r.logs, owner.address, gi, "DelegatedExecuted").length, 1, "TOTP only " + r.err);
  nextStep();
  await update(1, TP, PK);
  r = await gexec(owner.address, "executeWith2FA", [attackerDest.address, amt, "0x", tuple(await mk(TP))]);
  assert.equal(eventsAt(r.logs, owner.address, gi, "DelegatedExecuted").length, 0, "TOTP cannot substitute under Passkey only");
  r = await gexec(owner.address, "executeWith2FA", [attackerDest.address, amt, "0x", tuple(await mk(PK))]);
  assert.equal(eventsAt(r.logs, owner.address, gi, "DelegatedExecuted").length, 1, "Passkey only " + r.err);
});

test("7702: emergencyRescueToRecovery sweeps ETH + ERC-20 strictly to vault.recoveryAddress()", async () => {
  const erc = await deploy("MockERC20");
  assert.ok((await send(owner, erc, eri.encodeFunctionData("mint", [owner.address, 777n]))).ok);
  const native = await balance(owner.address);
  assert.ok(native > 0n);
  assert.equal((await gexec(owner.address, "emergencyRescueToRecovery(address[])", [[erc]], 0n, stranger)).ok, false, "stranger cannot rescue");
  const recBefore = await balance(recovery.address);
  const r = await gexec(owner.address, "emergencyRescueToRecovery(address[])", [[erc]], 0n, recovery);
  assert.ok(r.ok, r.err);
  const ev = eventsAt(r.logs, owner.address, gi, "EmergencyRescue");
  assert.equal(ev.length, 1);
  assert.equal(lc(ev[0].args.recovery), lc(recovery.address));
  assert.equal(ev[0].args.nativeSwept, native);
  assert.ok((await balance(recovery.address)) > recBefore + native - 10n ** 15n, "recovery received sweep");
  assert.ok((await balance(owner.address)) < 10n ** 14n, "owner EOA swept (gas dust only if sender)");
  assert.equal((await call(eri, erc, "balanceOf", [recovery.address]))[0], 777n);
  assert.equal((await call(eri, erc, "balanceOf", [owner.address]))[0], 0n);
});

test("7702 honest limit: a plain seed-signed native send does not run delegated code (documented)", async () => {
  assert.ok((await send(stranger, owner.address, "0x", 10n ** 14n)).ok);
  const d0 = await balance(attackerDest.address);
  const r = await send(owner, attackerDest.address, "0x", 10n ** 13n);
  assert.ok(r.ok);
  assert.equal(await balance(attackerDest.address), d0 + 10n ** 13n, "protocol: EOA-initiated plain sends bypass delegated code");
});

// ================================================================== rescue watcher
test("WATCHER: detects unexpected EIP-7702 delegation change / removal and raises alert-only events", async () => {
  const w = new RescueWatcher({ owner: owner.address, expectedDelegate: guard, lockedToken: token });
  assert.equal(w.observeCode("0xef0100" + guard.slice(2)), null, "expected delegation is fine");
  const a = w.observeCode("0xef0100" + attackerDest.address.slice(2));
  assert.ok(a && a.alertOnly && a.kind === "DELEGATION_REPLACED" && a.recommendRescue);
  assert.equal(a!.controls.length, 0, "alert-only: no Allow/Approve/Send controls");
  assert.match(a!.message, /Remote access is unconditionally blocked/);
  const b = w.observeCode("0x");
  assert.equal(b?.kind, "DELEGATION_REMOVED");
  const w2 = new RescueWatcher({ owner: owner.address, expectedDelegate: guard });
  assert.equal(w2.observeCode("0xef0100" + stranger.address.slice(2))?.kind, "UNEXPECTED_DELEGATION");
});

test("WATCHER: detects unauthorized delegated calls, locked-token move attempts, seed-signed sends, and prepares unsigned rescue", async () => {
  const w = new RescueWatcher({ owner: owner.address, expectedDelegate: guard, lockedToken: token });
  const u = w.observeTx({ from: owner.address, to: owner.address, data: gi.encodeFunctionData("execute", [attackerDest.address, 1n, "0x"]) });
  assert.equal(u?.kind, "UNAUTHORIZED_DELEGATED_CALL");
  const l = w.observeTx({ from: owner.address, to: token, data: ti.encodeFunctionData("transfer", [attackerDest.address, 1n]) });
  assert.equal(l?.kind, "LOCKED_TOKEN_MOVE_ATTEMPT");
  const s = w.observeTx({ from: owner.address, to: attackerDest.address, value: 5n, data: "0x" });
  assert.equal(s?.kind, "SEED_SIGNED_NATIVE_SEND");
  const z = w.observeTx({ from: stranger.address, to: owner.address, value: 5n, data: "0x", authorizationList: [{ address: attackerDest.address }] });
  assert.equal(z?.kind, "UNEXPECTED_DELEGATION");
  assert.equal(w.observeTx({ from: stranger.address, to: owner.address, value: 5n, data: "0x" }), null, "incoming deposit is not an alert");
  assert.equal(w.alerts.length, 4);
  for (const a of w.alerts) { assert.equal(a.alertOnly, true); assert.equal(a.controls.length, 0); }
  const p = w.prepareRecoverySweep([token]);
  assert.equal(p.signed, false);
  assert.equal(lc(p.to), lc(owner.address));
  assert.equal(p.data.slice(0, 10), gi.getFunction("emergencyRescueToRecovery(address[])")!.selector);
  assert.equal(w.prepareRecoverySweep().data, gi.getFunction("emergencyRescueToRecovery()")!.selector);
});
