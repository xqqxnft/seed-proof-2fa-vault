// Copyright (c) 2026 XQ. All Rights Reserved.
import test from 'node:test';
import assert from 'node:assert/strict';
import { EthAccountType, EthMethod, EthScope } from '@metamask/keyring-api';
import {
  DEFAULT_SMART_ACCOUNT,
  DEFAULT_VAULT_ADDRESS,
  XQ2FAKeyring,
  type SnapRpcProvider,
} from '../src/keyring';
import { EXECUTE_WITH_2FA_SELECTOR } from '../src/encoding';

function createMockSnap(dialogResponse: unknown): {
  provider: SnapRpcProvider;
  dialogCalls: unknown[];
  events: unknown[];
} {
  let state: unknown = null;
  const dialogCalls: unknown[] = [];
  const events: unknown[] = [];

  const provider: SnapRpcProvider = {
    async request({ method, params }) {
      if (method === 'snap_manageState') {
        const p = params as { operation: string; newState?: unknown };
        if (p.operation === 'get') return state;
        if (p.operation === 'update') {
          state = p.newState;
          return null;
        }
        if (p.operation === 'clear') {
          state = null;
          return null;
        }
      }
      if (method === 'snap_dialog') {
        dialogCalls.push(params);
        return dialogResponse;
      }
      if (method === 'snap_manageAccounts') {
        events.push(params);
        return null;
      }
      return null;
    },
  };

  return { provider, dialogCalls, events };
}

const RECIPIENT = '0xD99D1c33F9fC3444f8101754aBC46c52416550D1'; // PancakeSwap V2 Router, BSC Testnet

function transferRequest(id: string, account: string, method: string, origin = 'https://app.example') {
  return {
    id,
    scope: EthScope.Mainnet,
    account,
    origin,
    request: {
      method,
      params: [
        {
          from: DEFAULT_SMART_ACCOUNT,
          to: RECIPIENT,
          value: '0x38d7ea4c68000', // 0.001 ETH
        },
      ],
    },
  };
}

test('listAccounts returns live 0xC8f5…1b4C ERC-4337 Smart2FAAccount after createAccount', async () => {
  const { provider } = createMockSnap('123456');
  const keyring = new XQ2FAKeyring(provider);

  const created = await keyring.createAccount();
  assert.equal(created.address, DEFAULT_SMART_ACCOUNT);
  assert.equal(created.type, EthAccountType.Eoa);
  // Multichain EOA scope (eip155:0) so the account is listed on every EVM network in MetaMask.
  assert.deepEqual(created.scopes, [EthScope.Eoa]);
  assert.deepEqual(created.scopes, ['eip155:0']);
  assert.equal(created.options.vaultAddress, DEFAULT_VAULT_ADDRESS);

  const accounts = await keyring.listAccounts();
  assert.equal(accounts.length, 1);
  assert.equal(accounts[0].address, DEFAULT_SMART_ACCOUNT);

  // Idempotent on second call
  const second = await keyring.createAccount();
  assert.equal(second.id, created.id);
  assert.equal((await keyring.listAccounts()).length, 1);
});

test('submitRequest holds ETH transfer as pending (no dialog) and blocks it when rejected or given an invalid TOTP', async () => {
  // Case 1: request is parked as pending on the XQ 2FA page; the user rejects it there.
  const mockReject = createMockSnap(null);
  const keyringReject = new XQ2FAKeyring(mockReject.provider);
  const acc1 = await keyringReject.createAccount();
  const id1 = '11111111-1111-4111-8111-111111111111';

  const res1 = await keyringReject.submitRequest(transferRequest(id1, acc1.id, 'eth_sendTransaction'));
  assert.equal(res1.pending, true);
  assert.equal(mockReject.dialogCalls.length, 0);
  const pending1 = await keyringReject.listPendingSummaries();
  assert.equal(pending1.length, 1);
  assert.equal(pending1[0].to.toLowerCase(), RECIPIENT.toLowerCase());
  assert.equal(pending1[0].ethAmount, '0.001');

  const rejected = await keyringReject.rejectPending(id1);
  assert.equal(rejected.rejected, true);
  assert.equal((await keyringReject.listPendingSummaries()).length, 0);
  // A rejected request can no longer be approved, even with a well-formed code.
  await assert.rejects(
    () => keyringReject.approvePendingWithTotp(id1, '482913'),
    /Pending request .* not found/,
  );

  // Case 2: invalid / missing 6-digit code on a pending request -> approval refused, request stays pending.
  const mockBad = createMockSnap('12ab');
  const keyringBad = new XQ2FAKeyring(mockBad.provider);
  const acc2 = await keyringBad.createAccount();
  const id2 = '22222222-2222-4222-8222-222222222222';

  const res2 = await keyringBad.submitRequest(transferRequest(id2, acc2.id, EthMethod.SignTransaction));
  assert.equal(res2.pending, true);
  assert.equal(mockBad.dialogCalls.length, 0);
  for (const bad of ['12ab', '', '12345', '1234567']) {
    await assert.rejects(
      () => keyringBad.approvePendingWithTotp(id2, bad),
      /Invalid 6-digit Google Authenticator TOTP code/,
    );
  }
  assert.equal((await keyringBad.listPendingSummaries()).length, 1);
});

test('submitRequest approves ETH transfer with valid 6-digit TOTP and encodes executeWith2FA', async () => {
  const { provider, dialogCalls } = createMockSnap('482913');
  const keyring = new XQ2FAKeyring(provider);
  const acc = await keyring.createAccount();
  const id = '33333333-3333-4333-8333-333333333333';

  const res = await keyring.submitRequest(transferRequest(id, acc.id, 'eth_sendTransaction', 'https://metamask.io'));

  // New UX: no snap dialog; the request waits for the 6-digit TOTP on the XQ 2FA page.
  assert.equal(res.pending, true);
  assert.equal(dialogCalls.length, 0);
  assert.equal((await keyring.listPendingSummaries()).length, 1);

  const payload = (await keyring.approvePendingWithTotp(id, '482913')) as Record<string, unknown>;
  assert.equal(payload.approved, true);
  assert.equal(String(payload.smartAccount).toLowerCase(), DEFAULT_SMART_ACCOUNT.toLowerCase());
  assert.equal(String(payload.to).toLowerCase(), RECIPIENT.toLowerCase());
  assert.equal(payload.ethAmount, '0.001');
  assert.equal(typeof payload.executeWith2FACalldata, 'string');
  const data = payload.executeWith2FACalldata as string;
  assert.ok(data.startsWith(EXECUTE_WITH_2FA_SELECTOR));
  // Recipient address must appear in the first ABI word after 4-byte selector
  assert.ok(data.toLowerCase().includes(RECIPIENT.slice(2).toLowerCase()));
  // TOTP code 482913 = 0x75e61 must appear encoded in the FactorProof tuple
  assert.ok(data.toLowerCase().includes((482913).toString(16)));
  assert.equal((await keyring.listPendingSummaries()).length, 0);

  // Approved request cannot be approved twice.
  await assert.rejects(() => keyring.approvePendingWithTotp(id, '482913'), /Pending request .* not found/);
});
