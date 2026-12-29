# Third-Party Notices

Copyright (c) 2026 XQ. All Rights Reserved.

The XQ project files of this repository are licensed under the "All Rights Reserved — Source-Available
for Hackathon Judging & Non-Commercial Evaluation Only" license in `LICENSE`. The files listed below are
third-party code vendored **unmodified** under `contracts/vendor/`; their original license headers are
kept only inside those vendor files. Their MIT terms apply to those files only and do not change the
license of any XQ file.

| Vendored file(s) | Upstream | License | Used for |
|---|---|---|---|
| `contracts/vendor/ethfalcon/ZKNOX_ethfalcon.sol`, `ZKNOX_falcon_core.sol`, `ZKNOX_falcon_utils.sol`, `ZKNOX_NTT_falcon.sol`, `ZKNOX_HashToPoint.sol`, `ZKNOX_shake.sol`, `ZKNOX_common.sol` | ZKNox ETHFALCON — https://github.com/ZKNoxHQ/ETHFALCON (commit `70ba38a006fd1d4b7cb916cdc6cc13b898fe02a3`, `main`, 13 Dec 2026) | MIT, Copyright (c) 2025 ZKNOX (see `contracts/vendor/ethfalcon/LICENSE-ZKNOX.txt`) | Pure on-chain Falcon-512 (ETHFALCON, Keccak-CTR hash-to-point) signature verification |
| `contracts/vendor/InterfaceVerifier/IVerifier.sol` | https://github.com/ZKNOXHQ/InterfaceVerifier (commit `5ec0596c7fad2fcdde8bdb2dd50565858c84007c`) | MIT, Copyright (c) 2026 ZKNoxHQ (see `contracts/vendor/InterfaceVerifier/LICENSE-InterfaceVerifier.txt`) | ERC-7913 `ISigVerifier` interface imported by `ZKNOX_ethfalcon` |
| `contracts/vendor/sstore2/SSTORE2.sol`, `contracts/vendor/sstore2/utils/Bytecode.sol` | 0xSequence SSTORE2 — https://github.com/0xsequence/sstore2 | MIT, Copyright (c) 2018 Ismael Ramos Silvan (see `contracts/vendor/sstore2/LICENSE-sstore2.md`) | Imported by `ZKNOX_ethfalcon` (ERC-7913 `setKey` path; not used by the vault flow) |

Test-only: `test/fixtures/ethfalcon512-kat-vectors.json` is decoded from ZKNox `test/ethfalcon512-KAT.rsp`
(ETHFALCON Falcon-512 KAT, counts 0–2). `test/fixtures/sign_ethfalcon.py` calls the ZKNox Python reference
signer (MIT) to produce real ETHFALCON signatures offline for the tests; it is not deployed.

Upstream notice: ZKNox marks ETHFALCON as **experimental and not audited** ("DO NOT USE IN PRODUCTION").

Static demo bundle: `docs/qrcode-browser.js` (GitHub Pages build) bundles the `qrcode` npm package
(MIT, Copyright (c) 2012 Ryan Day) and its dependency `dijkstrajs` (MIT). Their license texts are in
`docs/LICENSE-qrcode.txt`. `docs/guard-core.js` is a browser build of the XQ file `src/security-guard.ts`.
