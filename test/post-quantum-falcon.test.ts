// Post-quantum Falcon-512 (ZKNox ETHFALCON) layer tests for Smart2FAAccount.
// Real on-chain ETHFALCON verification with real KAT vectors and real ETHFALCON signatures over the
// account's domain-separated transfer digest (signed offline by the ZKNox Python reference signer).
// Local in-memory EVM only; throwaway random keys; no network, no real funds.
// Copyright (c) 2026 XQ. All Rights Reserved.
import { test, before } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { execFileSync } from "node:child_process";
import { Interface, Wallet, HDNodeWallet, keccak256, toUtf8Bytes, AbiCoder, hexlify, randomBytes } from "ethers";
import { createVM, runTx } from "@ethereumjs/vm";
import { createBlock } from "@ethereumjs/block";
import { Common, Mainnet, Hardfork } from "@ethereumjs/common";
import { createAddressFromString, createAccount, hexToBytes, bytesToHex } from "@ethereumjs/util";
import { createLegacyTx } from "@ethereumjs/tx";

const root = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..");
const abi = AbiCoder.defaultAbiCoder();
const art = (n: string) => JSON.parse(fs.readFileSync(path.join(root, "artifacts", n + ".json"), "utf8"));
const PY = "/workspace/pq-falcon-work/ETHFALCON/pythonref/myenv/bin/python";
const SIGNER = path.join(root, "test", "fixtures", "sign_ethfalcon.py");
const KAT: { count: number; message: string; signature: string; publicKey: string }[] =
  JSON.parse(fs.readFileSync(path.join(root, "test", "fixtures", "ethfalcon512-kat-vectors.json"), "utf8"));

let vm: any;
let blockNumber = 10n;
let timestamp = 1_800_000_000n;
const nonces: Record<string, bigint> = {};
const owner = Wallet.createRandom(); // EOA controlled by the 12-word seed
const recovery = Wallet.createRandom();
const recipient = Wallet.createRandom();
const attackerDest = Wallet.createRandom();
const stranger = Wallet.createRandom(); // anyone (Falcon-only mode submitter / quantum forger stand-in)
const vaultArt = art("Locked2FAVault");
const iface = new Interface(vaultArt.abi);
const acctArt = art("Smart2FAAccount");
const ai = new Interface(acctArt.abi);
const adArt = art("EthFalconVerifierAdapter");
const adi = new Interface(adArt.abi);
const CHAIN = 1n;
let vault = "";

async function send(w: Wallet | HDNodeWallet, to: string | null, data: string, value = 0n) {
  const n = nonces[w.address] ?? 0n; nonces[w.address] = n + 1n;
  const tx = createLegacyTx({ nonce: n, gasPrice: 1_000_000_000n, gasLimit: 12_000_000n, to: to ? createAddressFromString(to) : undefined, data: hexToBytes(data as any), value }).sign(hexToBytes(w.privateKey as any));
  blockNumber++;
  const block = createBlock({ header: { number: blockNumber, timestamp } }, { common: vm.common });
  const res = await runTx(vm, { tx, block, skipBalance: true, skipNonce: false });
  const logs = (res.execResult.logs ?? []).map(([addr, topics, data]: any) => ({ addr: bytesToHex(addr), topics: topics.map(bytesToHex), data: bytesToHex(data) }));
  return { ok: !res.execResult.exceptionError, err: res.execResult.exceptionError?.error, ret: bytesToHex(res.execResult.returnValue), created: res.createdAddress ? res.createdAddress.toString() : null, logs, gas: res.totalGasSpent as bigint, execGas: res.execResult.executionGasUsed as bigint };
}
async function call(i: Interface, to: string, sig: string, args: any[] = []) {
  const res = await vm.evm.runCall({ to: createAddressFromString(to), data: hexToBytes(i.encodeFunctionData(sig, args) as any), gasLimit: 12_000_000n, block: createBlock({ header: { number: blockNumber, timestamp } }, { common: vm.common }) });
  if (res.execResult.exceptionError) throw new Error("revert " + sig);
  return i.decodeFunctionResult(sig, bytesToHex(res.execResult.returnValue));
}
async function callGas(i: Interface, to: string, sig: string, args: any[] = []) {
  const res = await vm.evm.runCall({ to: createAddressFromString(to), data: hexToBytes(i.encodeFunctionData(sig, args) as any), gasLimit: 12_000_000n, block: createBlock({ header: { number: blockNumber, timestamp } }, { common: vm.common }) });
  if (res.execResult.exceptionError) throw new Error("revert " + sig);
  return { value: i.decodeFunctionResult(sig, bytesToHex(res.execResult.returnValue)), gas: res.execResult.executionGasUsed as bigint };
}
const v = (sig: string, args: any[] = [], at = vault) => call(iface, at, sig, args);
async function balance(a: string) { return (await vm.stateManager.getAccount(createAddressFromString(a)))?.balance ?? 0n; }
function eventsAt(logs: any[], addr: string, i: Interface, name: string) {
  return logs.filter((l) => l.addr.toLowerCase() === addr.toLowerCase()).map((l) => { try { return i.parseLog(l); } catch { return null; } }).filter((e: any) => e && e.name === name) as any[];
}
const aevents = (logs: any[], name: string, at: string) => eventsAt(logs, at, ai, name);
function revertName(r: any, i: Interface = ai) { try { return i.parseError(r.ret)?.name ?? r.err; } catch { return r.err; } }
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
const atx = (w: Wallet | HDNodeWallet, at: string, fn: string, args: any[] = []) => send(w, at, ai.encodeFunctionData(fn, args));

// ------------------------------------------------------------------ 2FA material (TOTP via mock Zama FHE verifier)
const TOTP_SECRET_HANDLE = keccak256(toUtf8Bytes("zama-fhe-totp-secret"));
const TOTP_SALT = hexlify(randomBytes(32));
let fheVerifier = "";
let fheIface: Interface;
let totpSeq = 0;
const ZERO32 = "0x" + "00".repeat(32);
const EMPTY = () => ({ commitment: ZERO32, passkeyR: 0n, passkeyS: 0n, totpCode: 0, totpSecret: "0x", passphrase: "0x", passphraseSalt: ZERO32, nextPassphraseCommitment: ZERO32, useConfidential: false, encPassphraseHandle: ZERO32, encTotpHandle: ZERO32, inputProof: "0x" });
const tuple = (p: any) => [p.commitment, p.passkeyR, p.passkeyS, p.totpCode, p.totpSecret, p.passphrase, p.passphraseSalt, p.nextPassphraseCommitment, p.useConfidential, p.encPassphraseHandle, p.encTotpHandle, p.inputProof];
const A = { ENABLE: 2, ACCOUNT: 9 };
const Z = "0x0000000000000000000000000000000000000000";
const THRESHOLD = 10n ** 18n;
type O = { totp?: boolean };
async function makeProof(action: number, token: string, to: string, amount: bigint, extra: string, o: O, at = vault) {
  const p: any = EMPTY();
  if (o.totp) {
    const d = (await v("actionDigest", [action, token, to, amount, extra], at))[0];
    const h = keccak256(abi.encode(["string", "uint256"], ["fhe-totp-pq", ++totpSeq]));
    await send(owner, fheVerifier, fheIface.encodeFunctionData("registerHandle", [h, 123456n]));
    p.useConfidential = true;
    p.totpCode = 123456;
    p.encTotpHandle = h;
    p.inputProof = keccak256(abi.encode(["bytes32", "bytes32"], [h, d]));
    const blind = hexlify(randomBytes(32));
    const c = (await v("computeCommitment", [action, token, to, amount, extra, p.totpCode, p.passphrase, p.passphraseSalt, p.nextPassphraseCommitment, blind], at))[0];
    await tx(owner, "commitFactorProof", [c], 0n, at);
    p.commitment = blind;
  }
  return p;
}
async function enableTotp(at: string) {
  const tsc = keccak256(abi.encode(["bytes32", "bytes32"], [TOTP_SECRET_HANDLE, TOTP_SALT]));
  const extra = keccak256(abi.encode(["uint8", "uint256", "uint256", "bytes32", "bytes32"], [2, 0n, 0n, tsc, ZERO32]));
  const p = await makeProof(A.ENABLE, Z, Z, 2n, extra, { totp: true }, at);
  return tx(owner, "enable2FA", [2, 0n, 0n, TOTP_SECRET_HANDLE, TOTP_SALT, ZERO32, tuple(p)], 0n, at);
}
async function freshVault() {
  const a = await deploy("Locked2FAVault", ["address", "uint256"], [recovery.address, THRESHOLD]);
  if (!fheVerifier) {
    fheVerifier = await deploy("MockConfidentialVerifier");
    fheIface = new Interface(art("MockConfidentialVerifier").abi);
    await send(owner, fheVerifier, fheIface.encodeFunctionData("registerHandle", [TOTP_SECRET_HANDLE, 123456n]));
  }
  await tx(owner, "setConfidentialVerifier", [fheVerifier, ZERO32, TOTP_SECRET_HANDLE, tuple(EMPTY())], 0n, a);
  return a;
}
const nextStep = () => { timestamp += 30n; };

// ------------------------------------------------------------------ ETHFALCON signing (offline, test only)
type Sig = { message: string; signature: string; publicKey: string };
function signDigests(digests: string[]): Sig[] {
  const f = path.join("/tmp", "pq-msgs-" + crypto.randomUUID() + ".json");
  fs.writeFileSync(f, JSON.stringify(digests));
  const out = execFileSync(PY, [SIGNER, f], { encoding: "utf8", maxBuffer: 64 << 20 });
  fs.unlinkSync(f);
  return JSON.parse(out);
}
const flip = (hex: string, byteIndex: number) => { const b = hexToBytes(hex as any); b[byteIndex] ^= 0x01; return bytesToHex(b); };

let EF = "", ADAPTER = "", PK = "";
const GAS: Record<string, string> = {};

before(async () => {
  const common = new Common({ chain: Mainnet, hardfork: Hardfork.Cancun });
  vm = await createVM({ common });
  for (const w of [owner, recovery, recipient, attackerDest, stranger]) await vm.stateManager.putAccount(createAddressFromString(w.address), createAccount({ nonce: 0n, balance: 10n ** 22n }));
  EF = await deploy("ZKNOX_ethfalcon");
  ADAPTER = await deploy("EthFalconVerifierAdapter", ["address"], [EF]);
  PK = signDigests(["0x" + "00".repeat(32)])[0].publicKey;
});

test("PQ: vendored ZKNox ETHFALCON verifier + adapter deployed; scheme is ETHFALCON-512", async () => {
  assert.equal((await call(adi, ADAPTER, "scheme"))[0], "ETHFALCON-512");
  assert.equal((await call(adi, ADAPTER, "ethfalcon"))[0].toLowerCase(), EF.toLowerCase());
});

test("PQ: real ETHFALCON KAT vectors 0..2 verify on-chain; tampered signature / message / key fail", async () => {
  for (const k of KAT) {
    const r = await callGas(adi, ADAPTER, "verify", [k.message, k.signature, k.publicKey]);
    assert.equal(r.value[0], true, "KAT " + k.count + " must verify");
    if (k.count === 0) GAS["adapter.verify (KAT 0, eth_call execution gas)"] = r.gas.toString();
    // tampered signature (flip one bit inside s2)
    assert.equal((await call(adi, ADAPTER, "verify", [k.message, flip(k.signature, 100), k.publicKey]))[0], false, "tampered signature rejected");
    // tampered salt
    assert.equal((await call(adi, ADAPTER, "verify", [k.message, flip(k.signature, 3), k.publicKey]))[0], false, "tampered salt rejected");
    // tampered message
    assert.equal((await call(adi, ADAPTER, "verify", [flip(k.message, 0), k.signature, k.publicKey]))[0], false, "tampered message rejected");
    // wrong public key (another KAT key)
    const other = KAT[(k.count + 1) % KAT.length].publicKey;
    assert.equal((await call(adi, ADAPTER, "verify", [k.message, k.signature, other]))[0], false, "wrong public key rejected");
    // malformed lengths return false, never revert
    assert.equal((await call(adi, ADAPTER, "verify", [k.message, k.signature.slice(0, -2), k.publicKey]))[0], false, "short signature -> false");
    assert.equal((await call(adi, ADAPTER, "verify", [k.message, k.signature, "0x"]))[0], false, "empty key -> false");
  }
  // pure upstream verify() gas (transaction execution gas, excluding intrinsic + calldata)
  const efi = new Interface(art("ZKNOX_ethfalcon").abi);
  const k0 = KAT[0];
  const dec = abi.decode(["uint256[]"], k0.publicKey)[0] as bigint[];
  const salt = "0x" + k0.signature.slice(2, 2 + 80);
  const s2: bigint[] = [];
  for (let i = 0; i < 32; i++) s2.push(BigInt("0x" + k0.signature.slice(2 + 80 + 64 * i, 2 + 80 + 64 * (i + 1))));
  const r = await send(owner, EF, efi.encodeFunctionData("verify(bytes,bytes,uint256[],uint256[])", [k0.message, salt, s2, dec]));
  assert.ok(r.ok, r.err);
  assert.equal(BigInt(r.ret), 1n);
  GAS["ZKNOX_ethfalcon.verify (KAT 0, tx execution gas excl. intrinsic)"] = r.execGas.toString();
  GAS["ZKNOX_ethfalcon.verify (KAT 0, tx total gas incl. intrinsic + calldata)"] = r.gas.toString();
  const ra = await send(owner, ADAPTER, adi.encodeFunctionData("verify", [k0.message, k0.signature, k0.publicKey]));
  GAS["EthFalconVerifierAdapter.verify (KAT 0, tx total gas)"] = ra.gas.toString();
});

// ------------------------------------------------------------------ account setup helpers
async function setupAccount(mode: number) {
  const AV = await freshVault();
  const EP = await deploy("MockEntryPoint");
  const ACCT = await deploy("Smart2FAAccount", ["address", "address", "address"], [owner.address, EP, AV]);
  await tx(owner, "setSmartAccount", [ACCT, tuple(EMPTY())], 0n, AV);
  assert.ok((await send(owner, ACCT, "0x", 5n * 10n ** 18n)).ok);
  if (mode !== 0) {
    // setup phase (2FA not yet active): owner registers the Falcon-512 key
    const c = await atx(owner, ACCT, "configurePostQuantum", [ADAPTER, PK, mode, tuple(EMPTY())]);
    assert.ok(c.ok, "configure PQ " + c.err);
    GAS["configurePostQuantum (register Falcon key, tx total gas)"] = c.gas.toString();
  }
  nextStep();
  assert.equal(eventsAt((await enableTotp(AV)).logs, AV, iface, "TwoFactorEnabled").length, 1);
  return { AV, EP, ACCT };
}
async function pqDigest(ACCT: string, to: string, value: bigint, data = "0x") {
  return (await call(ai, ACCT, "pqTransferDigest", [to, value, data]))[0] as string;
}
async function proofFor(AV: string, digest: string, to: string, value: bigint, o: O) {
  nextStep();
  return makeProof(A.ACCOUNT, to, to, value, digest, o, AV);
}
async function execPQ(w: Wallet | HDNodeWallet, ACCT: string, to: string, value: bigint, proof: any, sig: string, pk: string, data = "0x") {
  return atx(w, ACCT, "executeWith2FAAndPQ", [to, value, data, tuple(proof), sig, pk]);
}

for (const mode of [1, 2]) {
  const label = mode === 1 ? "HYBRID (ECDSA owner + Falcon-512 + 2FA)" : "FALCON-ONLY (Falcon-512 + 2FA)";

  test(`PQ ${label}: valid Falcon-512 signature + valid 2FA proof moves funds`, async () => {
    const { AV, ACCT } = await setupAccount(mode);
    assert.equal(Number((await call(ai, ACCT, "pqMode"))[0]), mode);
    assert.equal((await call(ai, ACCT, "pqPubKeyHash"))[0], keccak256(PK));
    const value = 10n ** 17n;
    const d = await pqDigest(ACCT, recipient.address, value);
    const s = signDigests([d])[0];
    assert.equal(s.publicKey, PK);
    const p = await proofFor(AV, d, recipient.address, value, { totp: true });
    const before = await balance(recipient.address);
    const submitter = mode === 2 ? stranger : owner;
    const r = await execPQ(submitter, ACCT, recipient.address, value, p, s.signature, PK);
    assert.ok(r.ok, r.err);
    assert.equal(aevents(r.logs, "SmartAccountExecuted", ACCT).length, 1, "executed");
    assert.equal(aevents(r.logs, "PostQuantumExecuted", ACCT).length, 1, "PQ executed");
    assert.equal(await balance(recipient.address), before + value);
    GAS[`executeWith2FAAndPQ mode ${mode} (Falcon-512 + TOTP 2FA, tx total gas)`] = r.gas.toString();
    GAS[`executeWith2FAAndPQ mode ${mode} (execution gas excl. intrinsic)`] = r.execGas.toString();
    // replay of the same Falcon signature + proof fails (vault nonce advanced, digest changed)
    nextStep();
    const rp = await execPQ(submitter, ACCT, recipient.address, value, p, s.signature, PK);
    assert.ok(!rp.ok, "replay must revert");
    assert.equal(revertName(rp), "InvalidPostQuantumSignature");
    assert.equal(await balance(recipient.address), before + value);
  });

  test(`PQ ${label}: tampered Falcon signature reverts even with valid ECDSA owner + valid 2FA`, async () => {
    const { AV, ACCT } = await setupAccount(mode);
    const value = 10n ** 17n;
    const d = await pqDigest(ACCT, recipient.address, value);
    const s = signDigests([d])[0];
    const p = await proofFor(AV, d, recipient.address, value, { totp: true });
    const b0 = await balance(ACCT);
    const r = await execPQ(owner, ACCT, recipient.address, value, p, flip(s.signature, 200), PK);
    assert.ok(!r.ok);
    assert.equal(revertName(r), "InvalidPostQuantumSignature");
    assert.equal(await balance(ACCT), b0);
  });

  test(`PQ ${label}: Falcon signature bound to recipient/amount — tampered recipient reverts`, async () => {
    const { AV, ACCT } = await setupAccount(mode);
    const value = 10n ** 17n;
    const d = await pqDigest(ACCT, recipient.address, value);
    const s = signDigests([d])[0]; // signed for recipient
    const dAtt = await pqDigest(ACCT, attackerDest.address, value);
    const p = await proofFor(AV, dAtt, attackerDest.address, value, { totp: true });
    const r = await execPQ(owner, ACCT, attackerDest.address, value, p, s.signature, PK);
    assert.ok(!r.ok);
    assert.equal(revertName(r), "InvalidPostQuantumSignature");
    assert.equal(await balance(attackerDest.address), 10n ** 22n, "attacker received nothing");
    // tampered amount
    const dAmt = await pqDigest(ACCT, recipient.address, value * 2n);
    const p2 = await proofFor(AV, dAmt, recipient.address, value * 2n, { totp: true });
    const r2 = await execPQ(owner, ACCT, recipient.address, value * 2n, p2, s.signature, PK);
    assert.ok(!r2.ok);
    assert.equal(revertName(r2), "InvalidPostQuantumSignature");
  });

  test(`PQ ${label}: valid Falcon signature but missing/invalid 2FA proof -> no funds move`, async () => {
    const { AV, ACCT } = await setupAccount(mode);
    const value = 10n ** 17n;
    const d = await pqDigest(ACCT, attackerDest.address, value);
    const s = signDigests([d])[0];
    const b0 = await balance(ACCT);
    const r = await execPQ(owner, ACCT, attackerDest.address, value, EMPTY(), s.signature, PK);
    assert.ok(r.ok, "alert-only path does not revert");
    assert.equal(aevents(r.logs, "SmartAccountExecuted", ACCT).length, 0);
    assert.equal(aevents(r.logs, "UnauthorizedAccountAttempt", ACCT).length, 1);
    assert.equal(await balance(ACCT), b0);
  });

  test(`PQ ${label}: seed-only attack (ECDSA owner, no Falcon, with or without 2FA) reverts`, async () => {
    const { AV, ACCT } = await setupAccount(mode);
    const value = 10n ** 17n;
    const b0 = await balance(ACCT);
    // legacy executeWith2FA with a VALID 2FA proof: still reverted because Falcon is required
    const nonce = (await v("nonce", [], AV))[0];
    const legacy = keccak256(abi.encode(["string", "uint256", "address", "address", "uint256", "bytes32", "uint256"], ["Smart2FAAccount.executeWith2FA", CHAIN, ACCT, attackerDest.address, value, keccak256("0x"), nonce]));
    const p = await proofFor(AV, legacy, attackerDest.address, value, { totp: true });
    const r = await atx(owner, ACCT, "executeWith2FA", [attackerDest.address, value, "0x", tuple(p)]);
    assert.ok(!r.ok);
    assert.equal(revertName(r), "PostQuantumSignatureRequired");
    // legacy with empty proof
    const r2 = await atx(owner, ACCT, "executeWith2FA", [attackerDest.address, value, "0x", tuple(EMPTY())]);
    assert.ok(!r2.ok);
    assert.equal(revertName(r2), "PostQuantumSignatureRequired");
    // batch path
    const r3 = await atx(owner, ACCT, "executeBatchWith2FA", [[attackerDest.address], [value], ["0x"], tuple(EMPTY())]);
    assert.ok(!r3.ok);
    assert.equal(revertName(r3), "PostQuantumSignatureRequired");
    // direct execute by the seed
    const r4 = await atx(owner, ACCT, "execute", [attackerDest.address, value, "0x"]);
    assert.equal(aevents(r4.logs, "SmartAccountExecuted", ACCT).length, 0);
    // PQ path with empty Falcon signature
    const r5 = await execPQ(owner, ACCT, attackerDest.address, value, p, "0x", PK);
    assert.ok(!r5.ok);
    assert.equal(revertName(r5), "PostQuantumSignatureRequired");
    // PQ path with a garbage Falcon signature of the right length
    const r6 = await execPQ(owner, ACCT, attackerDest.address, value, p, "0x" + "11".repeat(1064), PK);
    assert.ok(!r6.ok);
    assert.equal(revertName(r6), "InvalidPostQuantumSignature");
    assert.equal(await balance(ACCT), b0);
    assert.equal(await balance(attackerDest.address), 10n ** 22n, "attacker received nothing");
  });

  test(`PQ ${label}: stolen seed cannot disable, weaken or replace the Falcon-512 key without 2FA`, async () => {
    const { AV, ACCT } = await setupAccount(mode);
    const hash0 = (await call(ai, ACCT, "pqPubKeyHash"))[0];
    const otherKey = KAT[1].publicKey;
    // disable without proof
    const d1 = await atx(owner, ACCT, "configurePostQuantum", [Z, "0x", 0, tuple(EMPTY())]);
    assert.ok(!d1.ok);
    assert.equal(revertName(d1), "PostQuantumConfigRejected");
    // replace key without proof
    const d2 = await atx(owner, ACCT, "configurePostQuantum", [ADAPTER, otherKey, mode, tuple(EMPTY())]);
    assert.ok(!d2.ok);
    // switch mode without proof
    const d3 = await atx(owner, ACCT, "configurePostQuantum", [ADAPTER, PK, mode === 1 ? 2 : 1, tuple(EMPTY())]);
    assert.ok(!d3.ok);
    // non-owner cannot configure even with anything
    const d4 = await atx(stranger, ACCT, "configurePostQuantum", [Z, "0x", 0, tuple(EMPTY())]);
    assert.ok(!d4.ok);
    assert.equal(revertName(d4), "NotOwner");
    assert.equal(Number((await call(ai, ACCT, "pqMode"))[0]), mode);
    assert.equal((await call(ai, ACCT, "pqPubKeyHash"))[0], hash0);
    // with a valid 2FA proof bound to the config digest, the owner CAN rotate / disable
    const opHash = (await call(ai, ACCT, "configurePostQuantumOpHash", [Z, keccak256("0x"), 0]))[0];
    nextStep();
    const p = await makeProof(A.ACCOUNT, Z, ACCT, 0n, opHash, { totp: true }, AV);
    const ok = await atx(owner, ACCT, "configurePostQuantum", [Z, "0x", 0, tuple(p)]);
    assert.ok(ok.ok, ok.err);
    assert.equal(Number((await call(ai, ACCT, "pqMode"))[0]), 0);
  });
}

test("PQ HYBRID: non-owner submitter rejected even with valid Falcon + 2FA; FALCON-ONLY accepts anyone", async () => {
  const { AV, ACCT } = await setupAccount(1);
  const value = 10n ** 16n;
  const d = await pqDigest(ACCT, recipient.address, value);
  const s = signDigests([d])[0];
  const p = await proofFor(AV, d, recipient.address, value, { totp: true });
  const r = await execPQ(stranger, ACCT, recipient.address, value, p, s.signature, PK);
  assert.ok(!r.ok);
  assert.equal(revertName(r), "NotOwner");
});

test("PQ: wrong public key supplied by caller is rejected (key hash pinned)", async () => {
  const { AV, ACCT } = await setupAccount(2);
  const value = 10n ** 16n;
  const d = await pqDigest(ACCT, recipient.address, value);
  const s = signDigests([d])[0];
  const p = await proofFor(AV, d, recipient.address, value, { totp: true });
  const r = await execPQ(stranger, ACCT, recipient.address, value, p, s.signature, KAT[2].publicKey);
  assert.ok(!r.ok);
  assert.equal(revertName(r), "InvalidPostQuantumSignature");
  // empty public key -> stored key is used
  const ok = await execPQ(stranger, ACCT, recipient.address, value, p, s.signature, "0x");
  assert.ok(ok.ok, ok.err);
  assert.equal(aevents(ok.logs, "PostQuantumExecuted", ACCT).length, 1);
});

test("PQ disabled (mode 0): legacy ECDSA owner + 2FA executeWith2FA unchanged; baseline gas measured", async () => {
  const { AV, ACCT } = await setupAccount(0);
  assert.equal(Number((await call(ai, ACCT, "pqMode"))[0]), 0);
  const value = 10n ** 17n;
  const nonce = (await v("nonce", [], AV))[0];
  const legacy = keccak256(abi.encode(["string", "uint256", "address", "address", "uint256", "bytes32", "uint256"], ["Smart2FAAccount.executeWith2FA", CHAIN, ACCT, recipient.address, value, keccak256("0x"), nonce]));
  const p = await proofFor(AV, legacy, recipient.address, value, { totp: true });
  const before = await balance(recipient.address);
  const r = await atx(owner, ACCT, "executeWith2FA", [recipient.address, value, "0x", tuple(p)]);
  assert.ok(r.ok, r.err);
  assert.equal(aevents(r.logs, "SmartAccountExecuted", ACCT).length, 1);
  assert.equal(await balance(recipient.address), before + value);
  GAS["executeWith2FA baseline (ECDSA owner + TOTP 2FA, tx total gas)"] = r.gas.toString();
  GAS["executeWith2FA baseline (execution gas excl. intrinsic)"] = r.execGas.toString();
});

test("PQ: ERC-4337 validateUserOp requires the Falcon signature envelope while PQ is enabled", async () => {
  const { AV, EP, ACCT } = await setupAccount(2);
  const ei = new Interface(art("MockEntryPoint").abi);
  const value = 10n ** 16n;
  const callData = ai.encodeFunctionData("execute", [recipient.address, value, "0x"]);
  const hash = keccak256(toUtf8Bytes("pq-userop-1")); // MockEntryPoint forwards the supplied userOpHash
  const mk = (sig: string) => [ACCT, 0n, "0x", callData, ZERO32, 0n, ZERO32, "0x", sig];
  // legacy envelope (proof only) -> validation fails, nothing executes
  nextStep();
  let p = await makeProof(A.ACCOUNT, Z, recipient.address, value, hash, { totp: true }, AV);
  const op = mk(abi.encode(["tuple(bytes32,uint256,uint256,uint32,bytes,bytes,bytes32,bytes32,bool,bytes32,bytes32,bytes)"], [tuple(p)]));
  const b0 = await balance(recipient.address);
  let r = await send(stranger, EP, ei.encodeFunctionData("handleOps", [op, hash]));
  assert.equal(await balance(recipient.address), b0, "no PQ signature -> not executed");
  // PQ envelope with valid Falcon signature + valid 2FA proof -> executes
  const pd = (await call(ai, ACCT, "pqUserOpDigest", [hash]))[0] as string;
  const s = signDigests([pd])[0];
  const env = abi.encode(["bytes", "bytes", "bytes"], [abi.encode(["tuple(bytes32,uint256,uint256,uint32,bytes,bytes,bytes32,bytes32,bool,bytes32,bytes32,bytes)"], [tuple(p)]), s.signature, PK]);
  r = await send(stranger, EP, ei.encodeFunctionData("handleOps", [mk(env), hash]));
  assert.ok(r.ok, r.err);
  assert.equal(await balance(recipient.address), b0 + value, "PQ envelope executes");
});

test("PQ GAS SUMMARY", async () => {
  for (const [k, val] of Object.entries(GAS)) console.log(`  [gas] ${k}: ${val}`);
  assert.ok(Object.keys(GAS).length >= 6);
});
