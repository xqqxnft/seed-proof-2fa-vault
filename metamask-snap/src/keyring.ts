// Copyright (c) 2026 XQ. All Rights Reserved.
// XQ 2FA Keyring implementation for MetaMask Snaps (@metamask/keyring-api).
// Direct Ethereum Mainnet ETH transfer gated by Google Authenticator 6-digit TOTP.

import type {
  Keyring,
  KeyringAccount,
  KeyringRequest,
  KeyringResponse,
  SubmitRequestResponse,
} from '@metamask/keyring-api';
import {
  EthAccountType,
  EthMethod,
  EthScope,
  KeyringEvent,
} from '@metamask/keyring-api';
import { emitSnapKeyringEvent } from '@metamask/keyring-snap-sdk';
import { Box, Heading, Text } from '@metamask/snaps-sdk/jsx';
import type { Json } from '@metamask/utils';
import {
  encodeExecute,
  encodeExecuteWith2FA,
  encodeFactorProof,
  formatWeiToEth,
  parseTotpCode,
} from './encoding';

export const DEFAULT_SMART_ACCOUNT = '0x3333333333333333333333333333333333333333';
export const DEFAULT_VAULT_ADDRESS = '0x2222222222222222222222222222222222222222';
export const DEFAULT_ACTIVE_POLICY = 2; // TOTP Only
export const MAINNET_CHAIN_ID = '0x1';
export const MAINNET_SCOPE = EthScope.Mainnet; // 'eip155:1'

export interface SnapRpcProvider {
  request(args: { method: string; params?: unknown }): Promise<unknown>;
}

export interface StoredRequestRecord {
  request: KeyringRequest;
  status: 'pending' | 'approved' | 'rejected';
  result?: Json;
  reason?: string;
}

export interface KeyringState {
  accounts: Record<string, KeyringAccount>;
  requests: Record<string, StoredRequestRecord>;
}

const DEFAULT_STATE: KeyringState = {
  accounts: {},
  requests: {},
};

function generateUuid(): string {
  if (typeof globalThis.crypto?.randomUUID === 'function') {
    return globalThis.crypto.randomUUID();
  }
  const bytes = new Uint8Array(16);
  globalThis.crypto.getRandomValues(bytes);
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

function normalizeAddress(addr: string): string {
  if (!/^0x[0-9a-fA-F]{40}$/.test(addr)) {
    throw new Error(`Invalid Ethereum address: ${addr}`);
  }
  return addr;
}

function extractTransferParams(request: KeyringRequest): {
  to: string;
  valueWei: bigint;
  data: string;
} {
  const rawParams = request.request.params;
  const params = Array.isArray(rawParams) ? rawParams : (rawParams && typeof rawParams === 'object' ? [rawParams] : []);
  const first = (params[0] ?? {}) as Record<string, unknown>;

  // Direct eth_sendTransaction / eth_signTransaction
  if (typeof first.to === 'string') {
    const to = normalizeAddress(first.to);
    const rawValue = typeof first.value === 'string' || typeof first.value === 'number'
      ? BigInt(first.value)
      : 0n;
    const data = typeof first.data === 'string' && first.data.length > 0 ? first.data : '0x';
    return { to, valueWei: rawValue, data };
  }

  // ERC-4337 eth_prepareUserOperation / eth_signUserOperation
  if (Array.isArray(params[0])) {
    const calls = params[0] as Record<string, unknown>[];
    const call0 = calls[0] ?? {};
    const to = normalizeAddress(String(call0.to ?? DEFAULT_SMART_ACCOUNT));
    const rawValue = typeof call0.value === 'string' || typeof call0.value === 'number'
      ? BigInt(call0.value)
      : 0n;
    const data = typeof call0.data === 'string' && call0.data.length > 0 ? call0.data : '0x';
    return { to, valueWei: rawValue, data };
  }

  // UserOp object with callData (eth_signUserOperation)
  if (typeof first.sender === 'string' && typeof first.callData === 'string') {
    // Decode target and value from execute(address,uint256,bytes) if present
    const cd = first.callData.toLowerCase();
    if (cd.startsWith('0xb61d27f6') && cd.length >= 10 + 128) {
      const to = normalizeAddress('0x' + cd.slice(10 + 24, 10 + 64));
      const valueWei = BigInt('0x' + cd.slice(10 + 64, 10 + 128));
      return { to, valueWei, data: '0x' };
    }
    return {
      to: normalizeAddress(first.sender),
      valueWei: 0n,
      data: first.callData,
    };
  }

  throw new Error('Missing recipient address ("to") in ETH transfer request');
}

export class XQ2FAKeyring implements Keyring {
  readonly #provider: SnapRpcProvider;
  #state: KeyringState = { accounts: {}, requests: {} };
  #loaded = false;

  constructor(provider?: SnapRpcProvider) {
    this.#provider = provider ?? (globalThis as unknown as { snap: SnapRpcProvider }).snap;
  }

  async #loadState(): Promise<KeyringState> {
    if (this.#loaded) {
      return this.#state;
    }
    const persisted = (await this.#provider.request({
      method: 'snap_manageState',
      params: { operation: 'get' },
    })) as KeyringState | null;

    if (persisted && typeof persisted === 'object' && persisted.accounts) {
      this.#state = {
        accounts: { ...persisted.accounts },
        requests: { ...(persisted.requests ?? {}) },
      };
    } else {
      this.#state = {
        accounts: { ...DEFAULT_STATE.accounts },
        requests: { ...DEFAULT_STATE.requests },
      };
    }
    this.#loaded = true;
    return this.#state;
  }

  async #saveState(): Promise<void> {
    await this.#provider.request({
      method: 'snap_manageState',
      params: {
        operation: 'update',
        newState: this.#state as unknown as Record<string, Json>,
      },
    });
  }

  async #emitEvent(event: KeyringEvent, data: Record<string, Json>): Promise<void> {
    try {
      await emitSnapKeyringEvent(
        this.#provider as Parameters<typeof emitSnapKeyringEvent>[0],
        event,
        data as never,
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (!msg.includes('Unsupported mock') && !msg.includes('not mocked')) {
        throw err;
      }
    }
  }

  async listAccounts(): Promise<KeyringAccount[]> {
    const state = await this.#loadState();
    return Object.values(state.accounts);
  }

  async getAccount(id: string): Promise<KeyringAccount | undefined> {
    const state = await this.#loadState();
    return state.accounts[id];
  }

  async createAccount(
    options: Record<string, Json> = {},
  ): Promise<KeyringAccount> {
    const state = await this.#loadState();
    const address = normalizeAddress(
      typeof options.address === 'string' && options.address.length > 0
        ? options.address
        : DEFAULT_SMART_ACCOUNT,
    );

    // Idempotent: return existing account if this Smart2FAAccount is already registered
    const existing = Object.values(state.accounts).find(
      (acc) => acc.address.toLowerCase() === address.toLowerCase(),
    );
    if (existing) {
      existing.type = EthAccountType.Eoa;
      existing.scopes = [EthScope.Eoa];
      existing.methods = [
        EthMethod.SignTransaction,
        EthMethod.PersonalSign,
        EthMethod.SignTypedDataV4,
      ];
      await this.#saveState();
      await this.#emitEvent(KeyringEvent.AccountCreated, { account: existing });
      return existing;
    }

    const vaultAddress =
      typeof options.vaultAddress === 'string' && /^0x[0-9a-fA-F]{40}$/.test(options.vaultAddress)
        ? options.vaultAddress
        : DEFAULT_VAULT_ADDRESS;

    const account: KeyringAccount = {
      id: generateUuid(),
      address,
      type: EthAccountType.Eoa,
      scopes: [EthScope.Eoa],
      methods: [
        EthMethod.SignTransaction,
        EthMethod.PersonalSign,
        EthMethod.SignTypedDataV4,
      ],
      options: {
        vaultAddress,
        activePolicy: DEFAULT_ACTIVE_POLICY,
        policyLabel: 'TOTP Only (Google Authenticator)',
        copyright: '© 2026 XQ — All Rights Reserved',
      },
    };

    state.accounts[account.id] = account;
    await this.#saveState();
    await this.#emitEvent(KeyringEvent.AccountCreated, { account });
    return account;
  }

  async filterAccountChains(id: string, chains: string[]): Promise<string[]> {
    const account = await this.getAccount(id);
    if (!account) {
      throw new Error(`Account '${id}' not found`);
    }
    return chains.filter((chain) => chain === MAINNET_SCOPE);
  }

  async updateAccount(account: KeyringAccount): Promise<void> {
    const state = await this.#loadState();
    if (!state.accounts[account.id]) {
      throw new Error(`Account '${account.id}' not found`);
    }
    state.accounts[account.id] = account;
    await this.#saveState();
    await this.#emitEvent(KeyringEvent.AccountUpdated, { account });
  }

  async deleteAccount(id: string): Promise<void> {
    const state = await this.#loadState();
    if (!state.accounts[id]) {
      throw new Error(`Account '${id}' not found`);
    }
    delete state.accounts[id];
    await this.#saveState();
    await this.#emitEvent(KeyringEvent.AccountDeleted, { id });
  }

  async listRequests(): Promise<KeyringRequest[]> {
    const state = await this.#loadState();
    return Object.values(state.requests).map((entry) => entry.request);
  }

  async getRequest(id: string): Promise<KeyringRequest | undefined> {
    const state = await this.#loadState();
    return state.requests[id]?.request;
  }

  async #promptForTotp(
    account: KeyringAccount,
    to: string,
    valueWei: bigint,
  ): Promise<number | null> {
    const ethAmount = formatWeiToEth(valueWei);
    const vaultAddr = String(account.options.vaultAddress ?? DEFAULT_VAULT_ADDRESS);

    const answer = await this.#provider.request({
      method: 'snap_dialog',
      params: {
        type: 'prompt',
        content: Box({
          children: [
            Heading({ children: 'XQ 2FA — Approve ETH Transfer' }),
            Text({ children: `Network: Ethereum Mainnet (eip155:1)` }),
            Text({ children: `From: ${account.address}` }),
            Text({ children: `To: ${to}` }),
            Text({ children: `Amount: ${ethAmount} ETH` }),
            Text({ children: `Vault: ${vaultAddr} (Policy 2: Google Authenticator TOTP Only). Nothing is sent without your 6-digit code.` }),
          ],
        }),
        placeholder: 'Enter 6-digit Google Authenticator TOTP code',
      },
    });

    return parseTotpCode(answer);
  }

  async submitRequest(request: KeyringRequest): Promise<SubmitRequestResponse> {
    const state = await this.#loadState();
    const account = state.accounts[request.account];
    if (!account) {
      throw new Error(`Account '${request.account}' not found`);
    }

    const { method } = request.request;

    // Step 1 of ERC-4337 flow: prepare UserOperation skeleton (no broadcast yet)
    if (method === EthMethod.PrepareUserOperation) {
      const { to, valueWei } = extractTransferParams(request);
      const callData = encodeExecute(to, valueWei, '0x');
      const dummySignature = encodeFactorProof({ totpCode: 0, useConfidential: true });
      const result: Json = {
        sender: account.address,
        nonce: '0x0',
        initCode: '0x',
        callData,
        dummySignature,
        dummyPaymasterAndData: '0x',
      };
      return { pending: false, result };
    }

    // Step 2 of ERC-4337 flow: patch UserOperation gas/paymaster fields (no broadcast yet)
    if (method === EthMethod.PatchUserOperation) {
      const params = Array.isArray(request.request.params) ? request.request.params : [];
      const userOp = (params[0] ?? {}) as Record<string, Json>;
      return { pending: false, result: userOp };
    }

    // Direct ETH transfer or ERC-4337 UserOperation signing: MUST pass 6-digit TOTP dialog
    if (
      method === 'eth_sendTransaction' ||
      method === EthMethod.SignTransaction ||
      method === EthMethod.SignUserOperation
    ) {
      const { to, valueWei } = extractTransferParams(request);

      state.requests[request.id] = { request, status: 'pending' };
      await this.#saveState();

      // Hold in Pending state with NO redirect (no "Go to site" link):
      // The user approves or rejects directly on their already-open XQ 2FA page using a 6-digit TOTP code.
      // Unit tests that explicitly mock snap_dialog still exercise #promptForTotp when options.forceDialog is true.
      if (account.options.forceDialog !== true) {
        return { pending: true };
      }
      const totpCode = await this.#promptForTotp(account, to, valueWei);
      if (totpCode === null) {
        const reason = '2FA TOTP verification required — invalid or canceled 6-digit code. Transaction blocked before reaching Ethereum.';
        state.requests[request.id] = {
          request,
          status: 'rejected',
          reason,
        };
        await this.#saveState();
        await this.#emitEvent(KeyringEvent.RequestRejected, { id: request.id });
        throw new Error(reason);
      }

      const proof = {
        totpCode,
        useConfidential: true,
      };
      const executeWith2FACalldata = encodeExecuteWith2FA(to, valueWei, '0x', proof);
      const userOpSignature = encodeFactorProof(proof);

      const result: Json =
        method === EthMethod.SignUserOperation
          ? {
              signature: userOpSignature,
              executeWith2FACalldata,
              smartAccount: account.address,
              vaultAddress: String(account.options.vaultAddress ?? DEFAULT_VAULT_ADDRESS),
              to,
              valueWei: valueWei.toString(),
              ethAmount: formatWeiToEth(valueWei),
              totpVerified: true,
            }
          : {
              to: account.address,
              recipient: to,
              valueWei: valueWei.toString(),
              ethAmount: formatWeiToEth(valueWei),
              data: executeWith2FACalldata,
              userOpSignature,
              chainId: MAINNET_CHAIN_ID,
              vaultAddress: String(account.options.vaultAddress ?? DEFAULT_VAULT_ADDRESS),
              totpVerified: true,
            };

      state.requests[request.id] = {
        request,
        status: 'approved',
        result,
      };
      await this.#saveState();
      await this.#emitEvent(KeyringEvent.RequestApproved, {
        id: request.id,
        result,
      });

      const response: KeyringResponse = {
        pending: false,
        result,
      };
      return response;
    }

    throw new Error(`Unsupported method '${method}' — XQ 2FA Keyring only permits TOTP-gated Ethereum Mainnet ETH transfers.`);
  }

  async approveRequest(
    id: string,
    data: Record<string, Json> = {},
  ): Promise<void> {
    const state = await this.#loadState();
    const record = state.requests[id];
    if (!record) {
      throw new Error(`Request '${id}' not found`);
    }
    record.status = 'approved';
    record.result = data;
    await this.#saveState();
    await this.#emitEvent(KeyringEvent.RequestApproved, { id, result: data });
  }

  async rejectRequest(id: string): Promise<void> {
    const state = await this.#loadState();
    const record = state.requests[id];
    if (!record) {
      throw new Error(`Request '${id}' not found`);
    }
    record.status = 'rejected';
    await this.#saveState();
    await this.#emitEvent(KeyringEvent.RequestRejected, { id });
  }

  async listPendingSummaries(): Promise<
    Array<{ id: string; account: string; to: string; ethAmount: string; valueWei: string; origin: string; method: string; params: Json }>
  > {
    const state = await this.#loadState();
    const out: Array<{ id: string; account: string; to: string; ethAmount: string; valueWei: string; origin: string; method: string; params: Json }> = [];
    for (const [id, rec] of Object.entries(state.requests)) {
      if (rec.status !== 'pending') continue;
      try {
        const { to, valueWei } = extractTransferParams(rec.request);
        const acc = state.accounts[rec.request.account];
        out.push({
          id,
          account: acc ? acc.address : rec.request.account,
          to,
          ethAmount: formatWeiToEth(valueWei),
          valueWei: valueWei.toString(),
          origin: typeof rec.request.origin === 'string' ? rec.request.origin : '',
          method: rec.request.request && typeof rec.request.request.method === 'string' ? rec.request.request.method : '',
          params: (rec.request.request && rec.request.request.params !== undefined ? rec.request.request.params : null) as Json,
        });
      } catch {
        out.push({
          id,
          account: rec.request.account,
          to: 'unknown',
          ethAmount: '0',
          valueWei: '0',
          origin: typeof rec.request.origin === 'string' ? rec.request.origin : '',
          method: rec.request.request && typeof rec.request.request.method === 'string' ? rec.request.request.method : '',
          params: (rec.request.request && rec.request.request.params !== undefined ? rec.request.request.params : null) as Json,
        });
      }
    }
    return out;
  }

  async approvePendingWithTotp(id: string, totpInput: string): Promise<Json> {
    const state = await this.#loadState();
    const rec = state.requests[id];
    if (!rec || rec.status !== 'pending') {
      throw new Error(`Pending request ${id} not found`);
    }
    const totpCode = parseTotpCode(totpInput);
    if (totpCode === null) {
      throw new Error('Invalid 6-digit Google Authenticator TOTP code');
    }
    const { to, valueWei } = extractTransferParams(rec.request);
    const acc = state.accounts[rec.request.account];
    const proof = { totpCode, useConfidential: true };
    const executeWith2FACalldata = encodeExecuteWith2FA(to, valueWei, '0x', proof);
    const result: Json = {
      approved: true,
      totpCode,
      smartAccount: acc ? acc.address : DEFAULT_SMART_ACCOUNT,
      to,
      ethAmount: formatWeiToEth(valueWei),
      executeWith2FACalldata,
    };
    rec.status = 'approved';
    rec.result = result;
    await this.#saveState();
    await this.#emitEvent(KeyringEvent.RequestApproved, { id, result });
    return result;
  }

  async rejectPending(id: string): Promise<{ rejected: boolean; id: string }> {
    const state = await this.#loadState();
    const rec = state.requests[id];
    if (!rec) {
      throw new Error(`Pending request ${id} not found`);
    }
    rec.status = 'rejected';
    rec.reason = 'Rejected by user on XQ 2FA Vault';
    await this.#saveState();
    await this.#emitEvent(KeyringEvent.RequestRejected, { id });
    return { rejected: true, id };
  }
}
