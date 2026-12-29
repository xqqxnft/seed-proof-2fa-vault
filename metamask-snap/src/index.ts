// Copyright (c) 2026 XQ. All Rights Reserved.
// MetaMask Snap entry point for XQ 2FA Keyring Snap.

import { handleKeyringRequest } from '@metamask/keyring-snap-sdk';
import {
  SeverityLevel,
  type OnKeyringRequestHandler,
  type OnRpcRequestHandler,
  type OnSignatureHandler,
  type OnTransactionHandler,
  type Component,
} from '@metamask/snaps-sdk';
import {
  buildSignatureInsightContent,
  buildTransactionInsightContent,
  buildSignatureLiveEvent,
  buildTransactionLiveEvent,
  mirrorLiveEvent,
} from './insight';
import type { Json } from '@metamask/utils';
import {
  DEFAULT_ACTIVE_POLICY,
  DEFAULT_SMART_ACCOUNT,
  DEFAULT_VAULT_ADDRESS,
  MAINNET_SCOPE,
  XQ2FAKeyring,
} from './keyring';

let keyringInstance: XQ2FAKeyring | undefined;

function getKeyring(): XQ2FAKeyring {
  if (!keyringInstance) {
    keyringInstance = new XQ2FAKeyring();
  }
  return keyringInstance;
}

export const onKeyringRequest: OnKeyringRequestHandler = async ({
  request,
}) => {
  return (await handleKeyringRequest(getKeyring(), request)) as Json;
};

export const onRpcRequest: OnRpcRequestHandler = async ({ request }) => {
  const keyring = getKeyring();
  switch (request.method) {
    case 'xq_addSmartAccount': {
      const params = (request.params ?? {}) as Record<string, Json>;
      const account = await keyring.createAccount({
        address:
          typeof params.address === 'string'
            ? params.address
            : DEFAULT_SMART_ACCOUNT,
        vaultAddress:
          typeof params.vaultAddress === 'string'
            ? params.vaultAddress
            : DEFAULT_VAULT_ADDRESS,
      });
      return account as unknown as Json;
    }
    case 'xq_listAccounts': {
      return (await keyring.listAccounts()) as unknown as Json;
    }
    case 'xq_getStatus': {
      const accounts = await keyring.listAccounts();
      return {
        name: 'XQ 2FA Keyring Snap',
        copyright: '© 2026 XQ — All Rights Reserved',
        scope: MAINNET_SCOPE,
        defaultSmartAccount: DEFAULT_SMART_ACCOUNT,
        vaultAddress: DEFAULT_VAULT_ADDRESS,
        activePolicy: DEFAULT_ACTIVE_POLICY,
        accountCount: accounts.length,
        accounts: accounts.map((a) => ({ id: a.id, address: a.address, type: a.type })),
      } as unknown as Json;
    }
    case 'xq_listPendingRequests': {
      return (await keyring.listPendingSummaries()) as unknown as Json;
    }
    case 'xq_approvePendingRequest': {
      const params = (request.params ?? {}) as Record<string, Json>;
      return await keyring.approvePendingWithTotp(String(params.id ?? ''), String(params.totpCode ?? ''));
    }
    case 'xq_rejectPendingRequest': {
      const params = (request.params ?? {}) as Record<string, Json>;
      return (await keyring.rejectPending(String(params.id ?? ''))) as unknown as Json;
    }
    default:
      throw new Error(`Method '${request.method}' not supported by XQ 2FA Keyring Snap.`);
  }
};

// Native MetaMask insights: shown automatically inside MetaMask's signature /
// transaction confirmation for every account (Snap Account 1 0xC8f5…1b4C and
// Account 1 0x74a3…1cDC), before the user presses Confirm.
export const onSignature: OnSignatureHandler = async ({ signature, signatureOrigin }) => {
  try {
    const { content, risk } = buildSignatureInsightContent(
      signature as unknown as { signatureMethod?: string; data?: unknown; from?: string },
      signatureOrigin,
    );
    try {
      mirrorLiveEvent(
        buildSignatureLiveEvent(
          signature as unknown as { signatureMethod?: string; data?: unknown; from?: string },
          signatureOrigin,
        ),
      );
    } catch {
      /* mirroring must never affect the insight */
    }
    return risk === 'danger' ? { content, severity: SeverityLevel.Critical } : { content };
  } catch {
    return {
      content: {
        type: 'panel',
        children: [
          { type: 'heading', value: 'Signature Security Check' },
          { type: 'text', value: '🟡 CAUTION — The signature could not be analyzed automatically; review its content carefully before approving.' },
        ],
      } as Component,
    };
  }
};

export const onTransaction: OnTransactionHandler = async ({ transaction, transactionOrigin }) => {
  try {
    const { content, risk } = buildTransactionInsightContent(transaction, transactionOrigin);
    try {
      mirrorLiveEvent(buildTransactionLiveEvent(transaction, transactionOrigin));
    } catch {
      /* mirroring must never affect the insight */
    }
    return risk === 'danger' ? { content, severity: SeverityLevel.Critical } : { content };
  } catch {
    return {
      content: {
        type: 'panel',
        children: [
          { type: 'heading', value: 'Transaction Security Check' },
          { type: 'text', value: '🟡 CAUTION — The transaction could not be analyzed automatically; review its content carefully before approving.' },
        ],
      } as Component,
    };
  }
};
