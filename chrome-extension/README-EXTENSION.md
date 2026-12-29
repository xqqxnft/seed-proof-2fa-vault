# XQ 2FA Smart Wallet — Chrome Extension

Copyright (c) 2026 XQ — All Rights Reserved.

A Manifest V3 Chrome extension that works like a MetaMask / Rabby popup for the Seed-Proof 2FA vault:

- **Portfolio**: live Ethereum Mainnet balances (`eth_getBalance` via `https://ethereum-rpc.publicnode.com`) and live ETH/USD spot price (Coinbase) for
  - Smart Account (2FA Locked): `0x3333333333333333333333333333333333333333`
  - EOA Gas Wallet: `0x1111111111111111111111111111111111111111`
  - plus optional custom watch addresses saved in `chrome.storage.local`.
- **Send with 2FA (TOTP Gate)**: recipient, amount and 6-digit Google Authenticator code. Without a valid 6-digit code the send is blocked immediately with the red alert-only banner **Transfer Blocked — 2FA Required** (no allow / approve bypass). With a 6-digit code it asks the local demo verifier at `http://127.0.0.1:8813` (`/api/totp/verify` (the local demo's RFC-6238 verifier)); if the local demo is not reachable it shows the `executeWith2FA` payload preview.
- **2FA Policy**: reads `activePolicy()` live from the Locked2FAVault `0x2222222222222222222222222222222222222222` via `eth_call`, shows the flexible modes (TOTP Only, Passkey Only, Both) and the EIP-7851 (Hegotá) readiness note.

**Watch-only and safe:** the extension never stores, asks for or displays a private key or seed phrase. It never signs or broadcasts a transaction, so it spends 0 ETH.

## Install in 3 steps

1. Open `chrome://extensions` in Chrome (or Brave / Edge: `edge://extensions`).
2. Turn on **Developer mode** (top-right toggle).
3. Click **Load unpacked** and select the `chrome-extension` folder.

Then click the puzzle icon in the toolbar and pin **XQ 2FA Smart Wallet**. Click it to open the 360×580 popup.

## Files

| File | Purpose |
| --- | --- |
| `manifest.json` | Manifest V3, permissions `storage`, host permissions for the public RPC, Coinbase price API and the local demo on port 8813 |
| `popup.html`, `popup.css`, `popup.js` | Popup UI and logic |
| `icon16.png`, `icon48.png`, `icon128.png` | Dark-mode shield icons |
