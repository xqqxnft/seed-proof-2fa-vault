// BSC Testnet (chain 97) deployment + live verification for the Seed-Proof 2FA Locked Wallet Vault.
// Deploys: P256 library, Locked2FAVault (linked to P256), Smart2FAAccount (linked to canonical
// ERC-4337 EntryPoint v0.7), links the account to the vault, enables 2FA (Passkey-only policy),
// then runs a live check: a seed-only / no-proof attempt is blocked (alert-only) and a valid
// passkey-2FA transfer succeeds.
//
// SAFETY
//  - Refuses to run on any chain other than 97. Never touches Ethereum Mainnet or mainnet funds.
//  - Uses free faucet tBNB only.
//  - The deployer key is read from the BSC_TESTNET_PRIVATE_KEY environment variable and is never
//    printed or written. Only the public deployer address is logged.
//  - Fresh throwaway passkey + recovery address are generated per run; the passkey private key is
//    kept only in memory.
//
// Usage:
//   npx tsx scripts/deploy-bsc-testnet.ts --dry-run     # connect, estimate gas, stop before any tx
//   BSC_TESTNET_PRIVATE_KEY=... npx tsx scripts/deploy-bsc-testnet.ts
//   (optional) BSC_TESTNET_RPC=https://...   DEPLOY_OUT=deployments/bsc-testnet.json
//
// Copyright (c) 2026 XQ. All Rights Reserved.
import { ethers } from "ethers";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";

const CHAIN_ID = 97n;
const ENTRYPOINT_V07 = "0x0000000071727De22E5E9d8BAf0edAc6f37da032";
const RPCS = process.env.BSC_TESTNET_RPC
  ? [process.env.BSC_TESTNET_RPC]
  : ["https://bsc-testnet-rpc.publicnode.com", "https://data-seed-prebsc-1-s1.binance.org:8545/"];
const EXPLORER = "https://testnet.bscscan.com";
const DRY = process.argv.includes("--dry-run");
const ACCOUNT_FUND = ethers.parseEther(process.env.ACCOUNT_FUND_TBNB ?? "0.001");
const TEST_TRANSFER = ethers.parseEther("0.0001");
const LARGE_THRESHOLD = ethers.parseEther("1");
const POLICY_PASSKEY_ONLY = 1;
const ACTION_ENABLE_2FA = 2;
const ACTION_ACCOUNT_OP = 9;

const root = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..");
const OUT = path.resolve(root, process.env.DEPLOY_OUT ?? "deployments/bsc-testnet.json");

const log = (o: Record<string, unknown>) => console.log(JSON.stringify(o, (_, v) => (typeof v === "bigint" ? v.toString() : v)));

function art(name: string) {
  return JSON.parse(fs.readFileSync(path.join(root, "artifacts", name + ".json"), "utf8"));
}

async function getProvider() {
  for (const url of RPCS) {
    try {
      const p = new ethers.JsonRpcProvider(url, Number(CHAIN_ID), { staticNetwork: true });
      const n = await p.getNetwork();
      if (n.chainId !== CHAIN_ID) throw new Error(`RPC ${url} is chain ${n.chainId}, not 97`);
      await p.getBlockNumber();
      return { provider: p, url };
    } catch (e) {
      console.error("rpc failed:", url, (e as Error).message);
    }
  }
  throw new Error("no BSC Testnet RPC reachable");
}

function linkBytecode(bytecode: string, lib: string, refs: { start: number; length: number }[]) {
  let hex = bytecode.startsWith("0x") ? bytecode.slice(2) : bytecode;
  const addr = lib.toLowerCase().replace(/^0x/, "");
  if (addr.length !== 40) throw new Error("bad library address");
  for (const ref of [...refs].sort((a, b) => b.start - a.start)) {
    hex = hex.slice(0, ref.start * 2) + addr + hex.slice(ref.start * 2 + ref.length * 2);
  }
  if (hex.includes("__")) throw new Error("unlinked library placeholder remains");
  return "0x" + hex;
}

// ---- throwaway P-256 passkey (second factor), in memory only ----
function makePasskey() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const jwk = publicKey.export({ format: "jwk" }) as crypto.JsonWebKey;
  const x = BigInt("0x" + Buffer.from(jwk.x!, "base64url").toString("hex"));
  const y = BigInt("0x" + Buffer.from(jwk.y!, "base64url").toString("hex"));
  return { privateKey, x, y };
}
// The P256 library verifies a signature over the 32-byte action digest itself (same as the local tests).
function passkeySign(privateKey: crypto.KeyObject, digest: string) {
  const sig = crypto.sign(null, Buffer.from(digest.slice(2), "hex"), { key: privateKey, dsaEncoding: "ieee-p1363" });
  return { r: BigInt("0x" + sig.subarray(0, 32).toString("hex")), s: BigInt("0x" + sig.subarray(32).toString("hex")) };
}

const ZERO32 = ethers.ZeroHash;
type Proof = {
  commitment: string; passkeyR: bigint; passkeyS: bigint; totpCode: number; totpSecret: string;
  passphrase: string; passphraseSalt: string; nextPassphraseCommitment: string; useConfidential: boolean;
  encPassphraseHandle: string; encTotpHandle: string; inputProof: string;
};
const emptyProof = (): Proof => ({
  commitment: ZERO32, passkeyR: 0n, passkeyS: 0n, totpCode: 0, totpSecret: "0x", passphrase: "0x",
  passphraseSalt: ZERO32, nextPassphraseCommitment: ZERO32, useConfidential: false,
  encPassphraseHandle: ZERO32, encTotpHandle: ZERO32, inputProof: "0x",
});
const tuple = (p: Proof) => [
  p.commitment, p.passkeyR, p.passkeyS, p.totpCode, p.totpSecret, p.passphrase, p.passphraseSalt,
  p.nextPassphraseCommitment, p.useConfidential, p.encPassphraseHandle, p.encTotpHandle, p.inputProof,
];

function loadDeployer(provider: ethers.JsonRpcProvider) {
  const raw = (process.env.BSC_TESTNET_PRIVATE_KEY ?? "").trim();
  if (!raw) return null;
  const key = raw.startsWith("0x") ? raw : "0x" + raw;
  if (!/^0x[0-9a-fA-F]{64}$/.test(key)) throw new Error("BSC_TESTNET_PRIVATE_KEY is not a 32-byte hex key");
  return new ethers.Wallet(key, provider);
}

async function main() {
  const { provider, url } = await getProvider();
  const chainId = (await provider.getNetwork()).chainId;
  if (chainId !== CHAIN_ID) throw new Error("refusing: not BSC Testnet (chain 97)");
  const epCode = await provider.getCode(ENTRYPOINT_V07);
  if (epCode === "0x") throw new Error("canonical EntryPoint v0.7 has no code on this RPC");

  const p256Art = art("P256");
  const vaultArt = art("Locked2FAVault");
  const acctArt = art("Smart2FAAccount");
  const vaultRefs = vaultArt.linkReferences["Locked2FAVault.sol"]["P256"] as { start: number; length: number }[];
  const fee = await provider.getFeeData();
  const gasPrice = fee.gasPrice && fee.gasPrice > 0n ? fee.gasPrice : 100_000_000n;

  const wallet = loadDeployer(provider);
  const from = wallet?.address ?? ethers.ZeroAddress;
  log({ network: "bsc-testnet", chainId, rpc: url, dryRun: DRY, deployer: wallet ? wallet.address : "(no BSC_TESTNET_PRIVATE_KEY set)", entryPointV07: ENTRYPOINT_V07, gasPriceGwei: ethers.formatUnits(gasPrice, "gwei") });

  // Gas estimate (deployment sizes are deterministic; use a funded-looking estimate when possible).
  const estFrom = wallet ? wallet.address : ENTRYPOINT_V07;
  let est = { p256: 800_000n, vault: 5_000_000n, account: 4_200_000n };
  try {
    const p256Gas = await provider.estimateGas({ from: estFrom, data: p256Art.bytecode });
    const dummy = linkBytecode(vaultArt.bytecode, "0xD02d9F89D6b9bde89693b90dF94f9eDA6eCC1187", vaultRefs);
    const vaultGas = await provider.estimateGas({ from: estFrom, data: ethers.concat([dummy, new ethers.Interface(vaultArt.abi).encodeDeploy([ethers.Wallet.createRandom().address, LARGE_THRESHOLD])]) });
    est = { p256: p256Gas, vault: vaultGas, account: est.account };
  } catch { /* keep conservative defaults */ }
  const totalGas = est.p256 + est.vault + est.account + 3_000_000n; // + link, enable, funding, 2 verification txs
  const needed = (totalGas * gasPrice * 13n) / 10n + ACCOUNT_FUND;
  const balance = wallet ? await provider.getBalance(wallet.address) : 0n;
  log({ estimatedGas: est, budgetGasInclSetup: totalGas, accountFundTbnb: ethers.formatEther(ACCOUNT_FUND), neededTbnb: ethers.formatEther(needed), balanceTbnb: wallet ? ethers.formatEther(balance) : "n/a" });

  if (DRY) { console.log("dry-run: stopping before any transaction"); return; }
  if (!wallet) throw new Error("set BSC_TESTNET_PRIVATE_KEY (burner key for BSC Testnet) to deploy");
  if (balance < needed) {
    console.log(`INSUFFICIENT tBNB: fund ${wallet.address} with free BSC Testnet tBNB (need about ${ethers.formatEther(needed)} tBNB). No transaction sent.`);
    process.exitCode = 3;
    return;
  }

  // Explicit, sequential nonces: some RPCs return a stale "pending" nonce right after a
  // receipt, which makes the next transaction reuse a nonce and never get mined.
  let nextNonce = await provider.getTransactionCount(wallet.address, "latest");
  const fees = { gasPrice, type: 0, nonce: 0 } as { gasPrice: bigint; type: number; nonce: number };
  const txs: Record<string, string> = {};
  const send = async (label: string, txp: Promise<ethers.TransactionResponse>) => {
    const tx = await txp;
    let rc: ethers.TransactionReceipt | null = null;
    for (let i = 0; i < 90 && !rc; i++) {
      rc = await provider.getTransactionReceipt(tx.hash);
      if (!rc) await new Promise((r) => setTimeout(r, 2000));
    }
    if (!rc || rc.status !== 1) throw new Error(label + " failed: " + tx.hash);
    txs[label] = rc.hash;
    nextNonce++;
    log({ step: label, tx: rc.hash, link: `${EXPLORER}/tx/${rc.hash}`, gasUsed: rc.gasUsed, block: rc.blockNumber });
    return rc;
  };

  // 1. P256 library
  fees.nonce = nextNonce;
  const libRc = await send("deployP256", wallet.sendTransaction({ data: p256Art.bytecode, gasLimit: (est.p256 * 13n) / 10n, ...fees }));
  const p256 = libRc.contractAddress!;

  // 2. Locked2FAVault linked to P256, fresh random recovery address
  const recovery = ethers.Wallet.createRandom().address;
  const linked = linkBytecode(vaultArt.bytecode, p256, vaultRefs);
  const vaultFactory = new ethers.ContractFactory(vaultArt.abi, linked, wallet);
  fees.nonce = nextNonce;
  const vaultC = await vaultFactory.deploy(recovery, LARGE_THRESHOLD, { gasLimit: (est.vault * 13n) / 10n, ...fees });
  const vaultRc = await send("deployLocked2FAVault", Promise.resolve(vaultC.deploymentTransaction()!));
  const vaultAddr = vaultRc.contractAddress!;
  if (!vaultAddr) throw new Error("vault address missing from receipt");
  const vault = new ethers.Contract(vaultAddr, vaultArt.abi, wallet);

  // 3. Smart2FAAccount(owner, EntryPoint v0.7, vault)
  const acctFactory = new ethers.ContractFactory(acctArt.abi, acctArt.bytecode, wallet);
  fees.nonce = nextNonce;
  const acctC = await acctFactory.deploy(wallet.address, ENTRYPOINT_V07, vaultAddr, { gasLimit: 6_000_000n, ...fees });
  const acctRc = await send("deploySmart2FAAccount", Promise.resolve(acctC.deploymentTransaction()!));
  const acctAddr = acctRc.contractAddress!;
  if (!acctAddr) throw new Error("account address missing from receipt");
  const acct = new ethers.Contract(acctAddr, acctArt.abi, wallet);
  const acctIface = new ethers.Interface(acctArt.abi);
  const vaultIface = new ethers.Interface(vaultArt.abi);

  // 4. Link account to vault (allowed without proof while 2FA is still off)
  fees.nonce = nextNonce;
  await send("setSmartAccount", vault.setSmartAccount(acctAddr, tuple(emptyProof()), { gasLimit: 300_000n, ...fees }));
  const linkedAccount = await vault.smartAccount();
  if (linkedAccount.toLowerCase() !== acctAddr.toLowerCase()) throw new Error("smart account not linked");

  // 5. Enable 2FA, Passkey-only policy (mask 1). TOTP policies need a Zama FHE verifier, not wired yet.
  const passkey = makePasskey();
  const extra = ethers.keccak256(ethers.AbiCoder.defaultAbiCoder().encode(
    ["uint8", "uint256", "uint256", "bytes32", "bytes32"], [POLICY_PASSKEY_ONLY, passkey.x, passkey.y, ZERO32, ZERO32]));
  const enableDigest: string = await vault.actionDigest(ACTION_ENABLE_2FA, ethers.ZeroAddress, ethers.ZeroAddress, BigInt(POLICY_PASSKEY_ONLY), extra);
  const es = passkeySign(passkey.privateKey, enableDigest);
  const enableProof: Proof = { ...emptyProof(), passkeyR: es.r, passkeyS: es.s };
  fees.nonce = nextNonce;
  await send("enable2FA", vault.enable2FA(POLICY_PASSKEY_ONLY, passkey.x, passkey.y, ZERO32, ZERO32, ZERO32, tuple(enableProof), { gasLimit: 1_500_000n, ...fees }));
  const factors: bigint = await vault.factors();
  const protection: boolean = await vault.protectionActive();
  log({ factors, protectionActive: protection, owner: await vault.owner(), recovery: await vault.recoveryAddress(), accountEntryPoint: await acct.entryPoint() });
  if (factors !== 1n || !protection) throw new Error("2FA not enabled");

  // 6. Fund the smart account with a little faucet tBNB
  fees.nonce = nextNonce;
  await send("fundSmartAccount", wallet.sendTransaction({ to: acctAddr, value: ACCOUNT_FUND, gasLimit: 100_000n, ...fees }));

  const recipient = ethers.Wallet.createRandom().address;
  const eventsOf = (rc: ethers.TransactionReceipt, iface: ethers.Interface, addr: string, name: string) =>
    rc.logs.filter((l) => l.address.toLowerCase() === addr.toLowerCase()).map((l) => { try { return iface.parseLog(l); } catch { return null; } }).filter((e) => e && e.name === name);

  // 7a. Blocked: owner EOA (seed holder) calls execute() directly, no 2FA -> alert-only, nothing moves
  const balBefore = await provider.getBalance(acctAddr);
  fees.nonce = nextNonce;
  const rcDirect = await send("blockedDirectExecute", acct.execute(recipient, TEST_TRANSFER, "0x", { gasLimit: 600_000n, ...fees }));
  const directAlerts = eventsOf(rcDirect, acctIface, acctAddr, "UnauthorizedAccountAttempt").length;
  const balAfterDirect = await provider.getBalance(acctAddr);

  // 7b. Blocked: executeWith2FA with an empty proof (seed only) -> alert-only, nothing moves
  fees.nonce = nextNonce;
  const rcEmpty = await send("blockedEmptyProof", acct.executeWith2FA(recipient, TEST_TRANSFER, "0x", tuple(emptyProof()), { gasLimit: 3_000_000n, ...fees }));
  const emptyAlerts = eventsOf(rcEmpty, acctIface, acctAddr, "UnauthorizedAccountAttempt").length;
  const vaultAlertsEmpty = eventsOf(rcEmpty, vaultIface, vaultAddr, "UnauthorizedAccessAttempt").length;
  const balAfterEmpty = await provider.getBalance(acctAddr);

  // 7c. Blocked: executeWith2FA with a WRONG passkey signature -> alert-only
  const wrongKey = makePasskey();
  const nonceNow: bigint = await vault.nonce();
  const opHashFor = (n: bigint) => ethers.keccak256(ethers.AbiCoder.defaultAbiCoder().encode(
    ["string", "uint256", "address", "address", "uint256", "bytes32", "uint256"],
    ["Smart2FAAccount.executeWith2FA", CHAIN_ID, acctAddr, recipient, TEST_TRANSFER, ethers.keccak256("0x"), n]));
  const digestWrong: string = await vault.actionDigest(ACTION_ACCOUNT_OP, recipient, recipient, TEST_TRANSFER, opHashFor(nonceNow));
  const ws = passkeySign(wrongKey.privateKey, digestWrong);
  fees.nonce = nextNonce;
  const rcWrong = await send("blockedWrongPasskey", acct.executeWith2FA(recipient, TEST_TRANSFER, "0x", tuple({ ...emptyProof(), passkeyR: ws.r, passkeyS: ws.s }), { gasLimit: 3_000_000n, ...fees }));
  const wrongAlerts = eventsOf(rcWrong, vaultIface, vaultAddr, "UnauthorizedAccessAttempt").length + eventsOf(rcWrong, acctIface, acctAddr, "UnauthorizedAccountAttempt").length;
  const balAfterWrong = await provider.getBalance(acctAddr);

  // 8. Valid: executeWith2FA with the enrolled passkey -> transfer succeeds
  const nonceValid: bigint = await vault.nonce();
  const digestOk: string = await vault.actionDigest(ACTION_ACCOUNT_OP, recipient, recipient, TEST_TRANSFER, opHashFor(nonceValid));
  const os = passkeySign(passkey.privateKey, digestOk);
  fees.nonce = nextNonce;
  const rcOk = await send("valid2FATransfer", acct.executeWith2FA(recipient, TEST_TRANSFER, "0x", tuple({ ...emptyProof(), passkeyR: os.r, passkeyS: os.s }), { gasLimit: 3_000_000n, ...fees }));
  const executed = eventsOf(rcOk, acctIface, acctAddr, "SmartAccountExecuted").length;
  const balAfterOk = await provider.getBalance(acctAddr);
  const recipientBal = await provider.getBalance(recipient);

  const blockedOk = balAfterDirect === balBefore && balAfterEmpty === balBefore && balAfterWrong === balBefore && directAlerts >= 1 && (emptyAlerts + vaultAlertsEmpty) >= 1 && wrongAlerts >= 1;
  const validOk = executed === 1 && balAfterOk === balBefore - TEST_TRANSFER && recipientBal === TEST_TRANSFER;
  const result = {
    network: "bsc-testnet", chainId: 97, deployer: wallet.address, recovery,
    entryPointV07: ENTRYPOINT_V07, p256, locked2FAVault: vaultAddr, smart2FAAccount: acctAddr,
    policy: "Passkey only (mask 1)", recipient,
    verification: {
      blockedDirectExecuteAlerts: directAlerts, blockedEmptyProofAlerts: emptyAlerts + vaultAlertsEmpty, blockedWrongPasskeyAlerts: wrongAlerts,
      accountBalanceBefore: ethers.formatEther(balBefore), accountBalanceAfterBlocked: ethers.formatEther(balAfterWrong),
      accountBalanceAfterValid: ethers.formatEther(balAfterOk), recipientReceived: ethers.formatEther(recipientBal),
      blockedChecksPassed: blockedOk, validTransferPassed: validOk,
    },
    transactions: Object.fromEntries(Object.entries(txs).map(([k, h]) => [k, { hash: h, link: `${EXPLORER}/tx/${h}` }])),
    contracts: {
      p256: `${EXPLORER}/address/${p256}`, locked2FAVault: `${EXPLORER}/address/${vaultAddr}`, smart2FAAccount: `${EXPLORER}/address/${acctAddr}`,
    },
    note: "Throwaway passkey generated for this deployment; its private key was not stored. Faucet tBNB only.",
    deployedAt: new Date().toISOString(),
  };
  fs.mkdirSync(path.dirname(OUT), { recursive: true });
  fs.writeFileSync(OUT, JSON.stringify(result, null, 2));
  console.log(JSON.stringify(result, null, 2));
  if (!blockedOk || !validOk) { console.error("VERIFICATION FAILED"); process.exitCode = 4; }
}

main().catch((e) => {
  // Never echo environment or key material.
  console.error("ERROR", e && (e as any).shortMessage ? (e as any).shortMessage : (e as Error).message);
  process.exit(1);
});
