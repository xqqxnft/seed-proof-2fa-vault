# Seed-Proof 2FA Locked Wallet Vault

**BNB Privacy Hackathon — Zama Confidential Onchain Finance track ($10,000 cUSDT, BSC Testnet)**

© 2026 XQ — All Rights Reserved. **Source-Available for Hackathon Judging & Non-Commercial Evaluation Only.**
See [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). No MIT, Apache or other permissive/open-source license applies to the XQ files.

## Demo video

90-second demo (1920x1080, English captions, background music): [demo/seed-proof-2fa-vault-demo-90s.mp4](demo/seed-proof-2fa-vault-demo-90s.mp4)

https://github.com/xqqxnft/seed-proof-2fa-vault/raw/main/demo/seed-proof-2fa-vault-demo-90s.mp4

## Live demo

Static web demo (GitHub Pages): https://xqqxnft.github.io/seed-proof-2fa-vault/

The `docs/` folder is a static build of the demo UI in `public/`. The small local JSON API of `src/server.ts` (RFC-6238 TOTP setup/verify, site and signature security checks) runs in the browser instead (`docs/static-api.js`); the TOTP secret is generated randomly in your own browser and never leaves it. The page links the BSC Testnet (chain 97) deployment. As in the local demo, live on-chain execution is disabled and nothing is signed or broadcast.

## At a glance (for judges)

### The problem
- **The 12-word seed phrase is a single point of failure.** Anyone who phishes, leaks or steals it controls every asset on every chain, forever, with no second check.
- **Sweeper bots.** Once a seed is compromised, automated sweeper bots watch the address and drain any incoming funds within seconds, so the victim often cannot even rescue what is left.
- **Phishing sites and malicious signatures.** Unlimited `approve`, `setApprovalForAll`, Permit2 and blind `eth_sign` requests drain wallets even when the seed never leaves the device.
- **The quantum threat.** A future cryptographically relevant quantum computer breaks the ECDSA keys behind today's EOAs, so a wallet secured only by one elliptic-curve key has no long-term guarantee.

### The solution: layered, confidential 2FA custody
| Layer | What it does | Where |
|---|---|---|
| **Zama FHE encrypted TOTP** | The Google Authenticator (TOTP) factor is verified through the Zama FHEVM-compatible confidential verifier (`IConfidentialVerifier.verifyEncryptedTotp`, `bytes32` ciphertext handles + input proofs). A plaintext `totpSecret` in calldata is unconditionally rejected. Only success/failure becomes public. | `contracts/Locked2FAVault.sol` |
| **Selectable 2FA policy** | **TOTP Only**, **Passkey Only** (fingerprint / Face ID, P-256 / WebAuthn) or **Both**, each optionally plus a Zama-encrypted passphrase layer. Changing or disabling the policy needs the currently active factor(s), so a stolen seed cannot switch protection off. An optional **Email Backup** choice exists in the demo UI (off by default; local UI only, not enforced on-chain). | `Locked2FAVault.sol`, `public/` |
| **MetaMask Keyring Snap** | Exposes the ERC-4337 `Smart2FAAccount` `0x3333…3333` as a native MetaMask account. Outgoing transfers are held pending until the 6-digit TOTP is entered on the XQ 2FA page. `onTransaction` / `onSignature` insight handlers run a **Site Security Check** and a **Signature Security Check** with pure local heuristics (phishing / typosquat / punycode / IP hosts, unlimited approvals, Permit2, Seaport, blind `eth_sign`) and show the risk inside MetaMask's own confirmation. | `metamask-snap/` |
| **Modular post-quantum Falcon-512** | Opt-in `pqMode`: `0` off, `1` hybrid (owner ECDSA + Falcon-512 + 2FA), `2` Falcon-only. `executeWith2FAAndPQ(...)` verifies a Falcon-512 signature on-chain through the ZKNox ETHFALCON verifier behind `IPostQuantumVerifier` (future ML-DSA / SLH-DSA adapters can plug in). Configuring PQ needs a 2FA proof. | `Smart2FAAccount.sol`, `EthFalconVerifierAdapter.sol`, `contracts/vendor/` (see `THIRD_PARTY_NOTICES.md`) |
| **Sweeper-bot-resistant recovery** | Funds live on contract addresses (vault, ERC-4337 account, 2FA-ETH token), not on a seed-controlled EOA, so a seed thief cannot move them. `panicFreeze` / `panicRescue` sweep only to the pre-set recovery address, which itself can only be changed with 2FA. ERC-4337 `validateUserOp` pays the account's `missingAccountFunds` prefund from the account balance, so operations can be relayed by a bundler/paymaster without the owner EOA holding gas. | `Smart2FAAccount.sol`, `Locked2FAShareToken.sol` |
| **Zero frontend lock-in** | Every exit path is a plain contract call (`withdraw`, `executeWith2FA`, `redeemWith2FA`, `executeQueued`, `panicFreeze`) that the owner can send from any wallet, block explorer "Write contract" page or script. No XQ server or frontend is needed to get funds out. | all contracts |
| **Roadmap: post-Hegotá** | After Ethereum's Hegotá upgrade (**EIP-7851** / **EIP-8151**), existing EOA wallets can retire their 12-word key and move to native 2FA smart-contract protection without changing address. | see Roadmap |

### Verified test metrics (local, 26 December 2026)
| Suite | Result |
|---|---|
| Solidity contracts (`npm test`: `vault` 22, `smart-account` 14, `locked-token-7702` 18, `post-quantum-falcon` 7) | **73 / 73 passing** |
| MetaMask Snap (`metamask-snap`: `insight` 10, `keyring` 3) | **13 / 13 passing** |
| Falcon-512 gas (Cancun in-memory EVM, solc 0.8.28) | `ZKNOX_ethfalcon.verify` ≈ 1.31M execution gas; `executeWith2FAAndPQ` ≈ 1.59M tx gas vs 119k for the legacy `executeWith2FA` (details below) |

### Honest status notes
- The Zama confidential path is exercised in tests through `MockConfidentialVerifier` (`contracts/TestHelpers.sol`), a local stand-in for the Zama coprocessor. The contracts are **deployed on BSC Testnet** (chain 97, 26 Dec 2026; see [BSC Testnet deployment](#bsc-testnet-deployment-chain-97) below), and a real Zama FHEVM verifier adapter for BSC Testnet is still to be wired in.
- Not audited. Hackathon prototype.

---

## What it does


A smart-contract vault (`contracts/Locked2FAVault.sol`, Solidity `^0.8.24`) whose funds stay locked **even if an attacker steals the owner's 12-word seed phrase / EOA private key**.

| Requirement | Implementation |
|---|---|
| Flexible 1-or-2 factor withdrawal | Every outgoing transfer (native BNB, ERC-20 `withdraw`, `executeTokenCall`, queued execution, `withdrawConfidential`, and ERC-4337 smart-account operations), even 1 wei, requires the factor(s) of the owner's **chosen** policy. The seed alone (0 factors) can never withdraw, even while 2FA is switched off. |
| Selectable factors | Bitmask `FACTOR_PASSKEY = 1`, `FACTOR_TOTP = 2`, `FACTOR_PASSPHRASE = 4`. Policies: **Passkey ONLY** (1), **TOTP ONLY** (2), **BOTH Passkey + TOTP** (3), each optionally `+ FACTOR_PASSPHRASE` (4) as an extra layer. A policy must contain at least one strong factor: 0 and passphrase-only (4) are rejected by `enable2FA`. `protectionActive()` / `activePolicy()` expose the state. |
| Exchange-style protected toggle | `enable2FA` needs an initial valid proof of the selected factors. `update2FA` (disable, weaken BOTH to one factor, switch, or raise) needs a valid proof of the **currently active** factor(s). A stolen seed cannot switch protection off or weaken it. |
| Zama FHE privacy layer | `IConfidentialVerifier` uses Zama FHEVM-compatible `bytes32` ciphertext handles + input proofs for encrypted passphrase verification and a private large-withdrawal threshold. BSC Testnet fallback: commit-reveal (commit mined in an earlier block, reveal later) with passphrase rotation after each use. |
| 24 h time-lock | Withdrawals above `largeWithdrawalThreshold` are queued for 24 hours; execution after 24 h needs Passkey + TOTP again. The owner can cancel during the window. |
| Panic freeze | `panicFreeze()` freezes the vault and sweeps native + tracked ERC-20 balances to the pre-set recovery address (never the owner key; changing it is 2FA-guarded). |
| Foreign device / stolen seed alert | Failed 2FA attempts do **not** revert; they persist `UnauthorizedAccessAttempt` and increment `failed2FAAttempts`. `reportDeviceConnection` emits `ForeignDeviceConnected` for unregistered device fingerprints. |
| All chains locked by default | `isChainLocked` / `isChainEncrypted` are always true; `defaultLockedChains()` lists BNB Smart Chain, BSC Testnet, Ethereum, Arbitrum, Base, Polygon, Optimism; `encryptedChainHandles` returns modeled Zama balance/policy handles. Entering the seed unlocks nothing. |

### Alert-only, zero remote access
Any remote 12-word-seed attempt, foreign device connection, or failed Passkey / TOTP / passphrase check only produces an alert so the owner knows they are being targeted:
**"🚨 ALERT: Someone attempted to enter your 12-word seed / access your wallet from another location — Remote access is unconditionally blocked."**
There is no Allow, Approve, Send or Withdraw option for any remote attempt, onchain or in the UI. `REMOTE_ACCESS_UNCONDITIONALLY_BLOCKED` is `true`.

### Honest detection note
Importing a seed phrase offline leaves no blockchain trace. Detection starts the instant another device connects with the same wallet address (device/session fingerprint mismatch + EOA nonce watchdog) or the instant an attacker with the stolen seed triggers any unauthorized withdrawal/toggle attempt on the vault.

### Honest privacy note
In the BSC Testnet commit-reveal fallback the TOTP secret is kept in contract storage (readable onchain). Production privacy for TOTP secrets, passphrases and private thresholds relies on the Zama FHE path. The `MockConfidentialVerifier` in `contracts/TestHelpers.sol` is a local stand-in for the Zama coprocessor, for tests only.

The P-256 passkey check uses the RIP-7212 precompile (0x100) when present and a pure-Solidity fallback otherwise (BSC Testnet / local EVM). Standard ECDSA clients (WebCrypto, Node) SHA-256-hash the message, so the contract verifies `sha256(actionDigest)`.

## ERC-4337 Account Abstraction + EIP-7702 smart wallet

### ERC-4337 Smart Account (`contracts/Smart2FAAccount.sol`) — seed-proof by construction
- ERC-4337 **v0.7** compatible: implements `IAccount.validateUserOp(PackedUserOperation, bytes32 userOpHash, uint256 missingAccountFunds)`, `execute(target, value, data)`, `executeBatch(targets, values, datas)`, immutable `entryPoint`, `getNonce()`, `addDeposit()`.
- The account address **is** the smart contract. It has no private key and no seed phrase, so there is no 12-word seed that could control it. ETH and tokens sit **directly and visibly** on the account address (`visibleBalance()`, `visibleTokenBalance(token)`).
- Every outgoing UserOperation carries the ABI-encoded `FactorProof` as its `signature`. `validateUserOp` asks the linked `Locked2FAVault.authorizeSmartAccount(...)` to verify the owner's **active flexible policy** (Passkey only, TOTP only, or both, plus optional Zama confidential passphrase), bound to `userOpHash`. A missing or wrong proof returns `SIG_VALIDATION_FAILED` (1) without reverting, and the alert is persisted (`UnauthorizedAccountAttempt` on the account, `UnauthorizedAccessAttempt` on the vault).
- `execute` / `executeBatch` only run when called by the EntryPoint **and** only for the exact callData authorized by the preceding `validateUserOp` (single use). If the owner EOA (seed) calls them directly, nothing moves and an alert is stored.
- Direct owner path with proof: `executeWith2FA` / `executeBatchWith2FA` (proof bound to chain, account, call and vault nonce).
- Vault integration: large native transfers and large ERC-20 `transfer`s are forwarded into `Locked2FAVault` and queued for the **24 h timelock** (`queueFromSmartAccount`); confidential passphrase / TOTP verification uses the vault's Zama FHE verifier path; `panicFreeze()` sweeps the account balance to the vault's 2FA-guarded recovery address.
- Linking: deploy the vault, deploy the account `(ownerEOA, entryPoint, vault)`, then the vault owner calls `setSmartAccount(account)` (2FA-guarded once 2FA is on), then enable the chosen policy with `enable2FA`.
- Canonical EntryPoint v0.7: `0x0000000071727De22E5E9d8BAf0edAc6f37da032` (same address on Ethereum and BSC). Tests use `MockEntryPoint` from `contracts/TestHelpers.sol`.

### EIP-7702 EOA delegation — keeps the existing MetaMask address (honest caveat)
EIP-7702 lets an existing EOA (for example the user's MetaMask address) set its code to a delegation designator pointing at smart-account logic, so the **same address** gains 2FA-gated execution. Caveat: the EOA private key (the 12-word seed) remains the authority that signs EIP-7702 authorizations. A thief holding the seed can sign a **new authorization that re-delegates the EOA to attacker code or clears the delegation**, and so remove the 2FA gate. EIP-7702 therefore improves UX and keeps the address, but it is **not** seed-proof against a stolen seed. The **ERC-4337 `Smart2FAAccount` + `Locked2FAVault`** design is seed-proof because the address itself is the contract and no EOA key can re-point it. Recommended: keep funds on the ERC-4337 account / vault; treat EIP-7702 only as an optional convenience for the existing address.

### BSC Testnet deployment (chain 97)
Deployed on 26 Dec 2026 with free faucet tBNB only, using `scripts/deploy-bsc-testnet.ts`. Full record: [`bsc-testnet-deployment.json`](bsc-testnet-deployment.json).

| Contract | Address | BscScan Testnet |
|---|---|---|
| `P256` library | `0xD02d9F89D6b9bde89693b90dF94f9eDA6eCC1187` | [address](https://testnet.bscscan.com/address/0xD02d9F89D6b9bde89693b90dF94f9eDA6eCC1187) |
| `Locked2FAVault` | `0x1430d4e105B7936b6c05Fe4725d2d97D2d45E6b6` | [address](https://testnet.bscscan.com/address/0x1430d4e105B7936b6c05Fe4725d2d97D2d45E6b6) |
| `Smart2FAAccount` (EntryPoint v0.7 `0x0000000071727De22E5E9d8BAf0edAc6f37da032`) | `0xC8f554FF40e5aEfA2BBc373DE7e872b648ae1b4C` | [address](https://testnet.bscscan.com/address/0xC8f554FF40e5aEfA2BBc373DE7e872b648ae1b4C) |

Live verification on BSC Testnet (all transactions status 1):
- Link account to vault: [setSmartAccount](https://testnet.bscscan.com/tx/0xd8b437b57bf9032c1320d6d0485480aa0c8b30bdab88b5eeed60c40598d3a954)
- Enable 2FA, Passkey-only policy: [enable2FA](https://testnet.bscscan.com/tx/0xbf1cca1c955909c237faf8e05fd4898cc138c95f41423ad6d513515ba41c291a)
- Fund smart account with 0.001 tBNB: [fundSmartAccount](https://testnet.bscscan.com/tx/0x78224433159e6573c97a4f18fea859e6ee6f8761fd25f45b990459542041afae)
- Blocked, alert-only: [direct execute](https://testnet.bscscan.com/tx/0x383edc4f4b8d25253db714d5f0af619c70876330bb0de64dc07f83ae10fa3e6c), [empty proof](https://testnet.bscscan.com/tx/0x7898a3049e5583bb7d9587c4e6ac6ddd5dca4d471e9ab0e3abe3a485d5a50a32), [wrong passkey](https://testnet.bscscan.com/tx/0xdaf6396da5244f4682693c2ae00a052da8539e6154622eceb6beaf174b80d424) (smart account balance stayed 0.001 tBNB)
- Valid Passkey `executeWith2FA` transfer of 0.0001 tBNB: [valid2FATransfer](https://testnet.bscscan.com/tx/0xb53dabe576886852f94e248ee1061793d95633fb42bc572ddc5e1dcff2f122ca)

The demo server exposes this record at `/api/info` (`bscTestnet`) and `/bsc-testnet-deployment.json`.

### Ethereum Mainnet & BSC Testnet Deployment Plan
| Step | BSC Testnet (chain 97) — free faucet tBNB, zero real-money risk | Ethereum Mainnet (chain 1) |
|---|---|---|
| 1 | Deploy `P256` library, then `Locked2FAVault(recovery, largeThreshold)` linked to it | Same; estimate gas first and confirm with the owner before any spend |
| 2 | Deploy `Smart2FAAccount(ownerEOA, 0x0000000071727De22E5E9d8BAf0edAc6f37da032, vault)` | Same |
| 3 | `vault.setSmartAccount(account)` | Same |
| 4 | `vault.enable2FA(policy, ...)` with policy 1 (Passkey only), 2 (TOTP only) or 3 (both) | Same |
| 5 | Fund the account / vault with faucet tBNB and test seed-only (blocked), chosen-factor transfer (succeeds), large transfer (timelock), panic freeze | Only with the owner's explicit approval and a small amount |
| Note | P-256 uses the pure-Solidity fallback (no RIP-7212 needed) | RIP-7212 / EIP-7951 precompile at `0x100` is used when present |

No deployment is performed by the test suite; it runs on a local in-memory EVM.

## Defensive wallet-locking layers: MetaMask-visible 2FA-ETH token + EIP-7702 rescue guard

### Layer 1 — `contracts/Locked2FAShareToken.sol` (MetaMask-visible 2FA-locked balance)
- Standard ERC-20 receipt token: `name = "2FA Locked ETH"`, `symbol = "2FA-ETH"`, `decimals = 18`. Linked to `Locked2FAVault` (owner + recovery address) and to the `Smart2FAAccount` relay.
- `deposit()` (payable), `deposit(assets, receiver)` and `receive()` hold the ETH in the token contract and mint **1:1 2FA-ETH to the owner's EOA**, so `balanceOf(owner)` shows the locked balance on the user's own address (MetaMask displays it once the 2FA-ETH token is imported). ERC-4626-style views: `asset()` (native ETH = `address(0)`), `totalAssets()`, `convertToShares`, `convertToAssets`, `visibleLockedBalance()`.
- **Seed-proof lock:** `transfer`, `transferFrom` and `approve` **always revert** with `TransferLockedBy2FA()`, whoever calls (including the owner key / stolen 12-word seed). `allowance` is always 0. A reverting call cannot store an event, so `reportLockedAttempt(selector)` records the alert-only `LockedTransferAttempt` and the UI / watcher raises the alert.
- `redeemWith2FA(to, amount, proof)` (owner): verifies the vault's active flexible policy (TOTP Only, Passkey Only, or Both) through `Smart2FAAccount.authorizeShareRedemption` → `Locked2FAVault.authorizeSmartAccount`. The proof is bound to the token, recipient, amount and vault nonce. On success it burns `amount` 2FA-ETH and sends `amount` ETH to `to`. A missing or invalid proof moves nothing and emits the alert-only `UnauthorizedRedeemAttempt`.
- `panicRescue()` (owner or recovery): burns all locked shares and sweeps the underlying ETH strictly to `vault.recoveryAddress()`.
- Vault size: `Locked2FAVault` was **not modified** (still 24,450 bytes). The vault only accepts authorization requests from its linked smart account, so `Smart2FAAccount` gained a one-time `linkShareToken(token)` (owner, set right after deployment) and the relay `authorizeShareRedemption(...)`, callable by the linked token or by the owner EOA (the EIP-7702 delegated code runs in the EOA context). The relay never moves funds and still requires a valid 2FA proof.

### Layer 2 — `contracts/EIP7702GuardDelegate.sol` + `src/rescue-watcher.ts`
- EIP-7702 delegation target (all configuration `immutable`, because storage would be the EOA's storage). `executeWith2FA` / `executeBatchWith2FA` enforce the vault's flexible 2FA policy. Seed-only `execute` / `executeBatch` and unknown selectors never move funds; they only emit the alert-only `UnauthorizedDelegatedAttempt` (no Allow / Approve / Send controls).
- `emergencyRescueToRecovery()` / `emergencyRescueToRecovery(address[] tokens)` (owner or recovery): sweeps ETH and the listed ERC-20 balances strictly to `vault.recoveryAddress()`.
- `src/rescue-watcher.ts`: `RescueWatcher` parses the EOA code (`0xef0100 || delegate`), raises alert-only events for unexpected / replaced / removed delegations, pending type-4 authorizations, seed-only delegated `execute` calls, 2FA-ETH transfer/approve attempts and plain seed-signed native sends, and **prepares** (never signs or sends) the unsigned `emergencyRescueToRecovery` transaction.
- **Honest protocol limit:** EIP-7702 code runs only when the EOA is *called*. A plain transaction signed by the EOA key (a normal MetaMask "Send" of native ETH) does not execute delegated code, and the seed holder can replace or clear the delegation. The guard therefore protects delegated-call paths and enables detection + rescue; it cannot by itself stop a seed holder from sending native ETH that sits on the EOA. Likewise, native ETH left on the EOA is not locked by the 2FA-ETH token: only ETH deposited into the token contract (shown as 2FA-ETH) is seed-proof. For seed-proof custody use the 2FA-ETH token, `Smart2FAAccount` or `Locked2FAVault`.

### Tests
`test/locked-token-7702.test.ts` (18 tests, local Prague in-memory EVM with the EOA code set to the EIP-7702 designator): deposit → `balanceOf(owner)` 1:1; seed-only `transfer` / `approve` / `transferFrom` revert `TransferLockedBy2FA`; redeem blocked while 2FA is off, with missing/wrong 2FA, and with a proof bound to another recipient; redeem succeeds under TOTP Only, Passkey Only and Both; `panicRescue` sweeps to recovery; delegated seed-only `execute` / `executeBatch` alert-only; `executeWith2FA` / `executeBatchWith2FA` gated by each policy, replay rejected; `emergencyRescueToRecovery` sweeps ETH + ERC-20 to recovery; watcher detection tests.

## Run

```bash
npm install
npm test        # compiles with solc 0.8.28 and runs the test suite on an in-memory EVM
npm start       # demo UI at http://127.0.0.1:8791
```

## Demo UI (`public/` + `src/server.ts`)
- Live 2FA Enrollment & Transfer Test with a **2FA mode selector: TOTP Only / Passkey Only / Both Passkey + TOTP**, plus an optional confidential-passphrase extra layer. Default mode is TOTP Only, so a live transfer succeeds with just a fresh Google Authenticator code once TOTP is active.
- Selectable 2FA control panel with simulated policy (Passkey Only, TOTP Only, Both); changing it requires proving the currently active factor(s); exchange-style protected toggle.
- Stolen 12-word seed attack simulator: seed-only, Passkey-only and TOTP-only withdrawals and disable attempts are blocked and raise the red alert-only banner; "Simulate Foreign Device Connection" does the same.
- 24-hour time-lock & panic freeze demo.
- Multi-Chain Encrypted Vault Status panel (all chains locked & encrypted by default).
- Zama FHE / BSC Testnet privacy architecture panel and the All Rights Reserved ownership badge.
- MetaMask-Visible 2FA-ETH Locked Token + EIP-7702 Rescue Guard card: deposit mints 2FA-ETH on 0x1111…1111; simulated MetaMask Send / Approve / transferFrom show REVERTED TransferLockedBy2FA; redeem with the selected 2FA; seed-only delegated execute blocked; delegation-replacement alert and rescue to recovery.
- The demo's default owner address is the disposable simulation-only test wallet `0x1111111111111111111111111111111111111111` (address only; no seed phrase is stored or shown).

## Tests
`test/vault.test.ts` covers compilation/deployment, simulation scenarios (a) seed entered → all chains locked, (b) Passkey-only blocked, (c) TOTP-only blocked, (d) Passkey + TOTP succeeds, (e) foreign/remote seed attempt → alert-only with no permission function, plus flexible Passkey-only / TOTP-only / Both policies and policy switching, ERC-4337 `Smart2FAAccount` `validateUserOp` / `execute` / `executeBatch` gated by the flexible policy, vault timelock forwarding, panic sweep and alert-only unauthorized attempts (`test/smart-account.test.ts`), toggle protection, commit-reveal, TOTP replay, passphrase rotation, 24 h timelock, Zama confidential path, panic freeze and non-owner rejection.

Not audited. Hackathon prototype.

## Roadmap

- **Today (Now):** Immediate protection, no waiting — real seed-proof 2FA via the ERC-4337 `Smart2FAAccount` + MetaMask Keyring Snap.
- **After Hegotá (EIP-7851 + EIP-8151):** Once the upgrade ships, existing standard EOA wallets (e.g. Account 1) will permanently retire their 12-word key and move directly to native 2FA smart-contract protection without changing the address.


## Post-Quantum layer: Falcon-512 (ZKNox ETHFALCON), optional

Copyright (c) 2026 XQ. All Rights Reserved.

- `contracts/IPostQuantumVerifier.sol` — modular verifier interface `verify(bytes message, bytes signature, bytes publicKey) view returns (bool)` (future ML-DSA / SLH-DSA adapters can plug in).
- `contracts/EthFalconVerifierAdapter.sol` — wraps the unmodified vendored ZKNox `ZKNOX_ethfalcon` verifier (`contracts/vendor/`, MIT, see `THIRD_PARTY_NOTICES.md`). Verification is pure Solidity on-chain: no server, no oracle.
- `contracts/Smart2FAAccount.sol` — opt-in `pqMode`: `0` disabled (legacy ECDSA owner + 2FA, unchanged), `1` hybrid (owner ECDSA + Falcon-512 + 2FA), `2` Falcon-only (Falcon-512 + 2FA, any submitter).
  - `configurePostQuantum(verifier, pubKey, mode, proof)`: once 2FA is active or PQ is already on, enabling, rotating or disabling the Falcon key/mode needs a valid vault 2FA proof bound to `configurePostQuantumOpHash`; a stolen seed alone reverts `PostQuantumConfigRejected`.
  - `executeWith2FAAndPQ(target, value, data, proof, pqSignature, pqPublicKey)`: checks the Falcon-512 signature over `pqTransferDigest` (binds chain, account, target, value, calldata, vault nonce, mode, key hash) and then the vault 2FA proof bound to the same digest.
  - While PQ is on, legacy `executeWith2FA` / `executeBatchWith2FA` revert `PostQuantumSignatureRequired`; ERC-4337 `validateUserOp` needs the envelope `abi.encode(bytes proof, bytes pqSignature, bytes pqPublicKey)`; the share-token / EIP-7702 relay `authorizeShareRedemption` returns false.
- Measured locally (Cancun in-memory EVM, solc 0.8.28, optimizer 50 runs, viaIR), TOTP-only 2FA via mock FHE verifier:

| Call | Gas |
|---|---:|
| `ZKNOX_ethfalcon.verify` (KAT 0), execution gas excl. intrinsic | 1,310,762 |
| `ZKNOX_ethfalcon.verify` (KAT 0), tx total incl. intrinsic + calldata | 1,364,426 |
| `EthFalconVerifierAdapter.verify` (KAT 0), tx total | 1,400,740 |
| `executeWith2FA` baseline (owner + TOTP 2FA), tx total | 119,122 |
| `executeWith2FAAndPQ` hybrid, tx total | ~1,592,400 |
| `executeWith2FAAndPQ` Falcon-only, tx total | ~1,592,600 |
| `configurePostQuantum` (store 1088-byte key), tx total | 894,445 |

  The Falcon transfer costs about 1.47M gas more than the legacy transfer. That fits easily in BSC, Base and Arbitrum blocks; at low L2/BSC gas prices it is cents or less, but it is well above the ~370k figure quoted earlier for ZKNox's experimental optimized `falcon8` verifier (NIST SHAKE variant on branch `exp/pq-verifier-gas`, not ETHFALCON `main`).
- Tests: `test/post-quantum-falcon.test.ts` (real KAT vectors 0–2 and real ETHFALCON signatures from the ZKNox Python reference signer).
- Caveat: ZKNox marks ETHFALCON experimental and unaudited. `panicFreeze` stays seed-only by design but only sweeps to the vault's 2FA-guarded recovery address.

---

© 2026 XQ — All Rights Reserved.
