// Copyright (c) 2026 XQ. All Rights Reserved.
// Pure-TypeScript, SES-safe ABI encoder for Smart2FAAccount direct ETH transfers.

export const EXECUTE_WITH_2FA_SELECTOR = '0xe05715b7';
export const EXECUTE_SELECTOR = '0xb61d27f6';

export interface FactorProofInput {
  commitment?: string;
  passkeyR?: bigint;
  passkeyS?: bigint;
  totpCode: number;
  totpSecret?: string;
  passphrase?: string;
  passphraseSalt?: string;
  nextPassphraseCommitment?: string;
  useConfidential?: boolean;
  encPassphraseHandle?: string;
  encTotpHandle?: string;
  inputProof?: string;
}

const ZERO_WORD = '0'.repeat(64);

function strip0x(hex: string): string {
  return hex.startsWith('0x') || hex.startsWith('0X') ? hex.slice(2) : hex;
}

export function padWord(hexWithout0x: string): string {
  const clean = hexWithout0x.toLowerCase();
  if (clean.length > 64) {
    throw new Error(`ABI word overflow: ${clean.length} hex chars`);
  }
  return clean.padStart(64, '0');
}

export function encodeUint256(value: bigint | number | string): string {
  const bi = typeof value === 'bigint' ? value : BigInt(value);
  if (bi < 0n) {
    throw new Error('uint256 cannot be negative');
  }
  return padWord(bi.toString(16));
}

export function encodeAddress(addr: string): string {
  const clean = strip0x(addr).toLowerCase();
  if (!/^[0-9a-f]{40}$/.test(clean)) {
    throw new Error(`Invalid Ethereum address: ${addr}`);
  }
  return clean.padStart(64, '0');
}

export function encodeBytes32(hex?: string): string {
  if (!hex) return ZERO_WORD;
  const clean = strip0x(hex).toLowerCase();
  if (!/^[0-9a-f]{0,64}$/.test(clean)) {
    throw new Error(`Invalid bytes32 value: ${hex}`);
  }
  return clean.padStart(64, '0');
}

export function encodeDynamicBytes(hex?: string): string {
  const clean = strip0x(hex ?? '').toLowerCase();
  if (clean.length % 2 !== 0 || !/^[0-9a-f]*$/.test(clean)) {
    throw new Error(`Invalid hex bytes: ${hex}`);
  }
  const byteLen = clean.length / 2;
  const lenWord = encodeUint256(byteLen);
  if (byteLen === 0) {
    return lenWord;
  }
  const paddedLen = Math.ceil(clean.length / 64) * 64;
  return lenWord + clean.padEnd(paddedLen, '0');
}

/**
 * ABI-encodes FactorProof tuple body (12 fields: 8 static + 4 dynamic bytes).
 * Fields:
 *   0: bytes32 commitment
 *   1: uint256 passkeyR
 *   2: uint256 passkeyS
 *   3: uint32  totpCode
 *   4: bytes   totpSecret (dynamic, empty when Zama FHE handle is used)
 *   5: bytes   passphrase (dynamic)
 *   6: bytes32 passphraseSalt
 *   7: bytes32 nextPassphraseCommitment
 *   8: bool    useConfidential
 *   9: bytes32 encPassphraseHandle
 *  10: bytes32 encTotpHandle
 *  11: bytes   inputProof (dynamic)
 */
export function encodeFactorProofBody(proof: FactorProofInput): string {
  const totpSecretEncoded = encodeDynamicBytes(proof.totpSecret ?? '0x');
  const passphraseEncoded = encodeDynamicBytes(proof.passphrase ?? '0x');
  const inputProofEncoded = encodeDynamicBytes(proof.inputProof ?? '0x');

  const headBytes = 12 * 32;
  const offsetTotpSecret = headBytes;
  const offsetPassphrase = offsetTotpSecret + totpSecretEncoded.length / 2;
  const offsetInputProof = offsetPassphrase + passphraseEncoded.length / 2;

  const head = [
    encodeBytes32(proof.commitment),
    encodeUint256(proof.passkeyR ?? 0n),
    encodeUint256(proof.passkeyS ?? 0n),
    encodeUint256(proof.totpCode),
    encodeUint256(offsetTotpSecret),
    encodeUint256(offsetPassphrase),
    encodeBytes32(proof.passphraseSalt),
    encodeBytes32(proof.nextPassphraseCommitment),
    encodeUint256(proof.useConfidential ? 1n : 0n),
    encodeBytes32(proof.encPassphraseHandle),
    encodeBytes32(proof.encTotpHandle),
    encodeUint256(offsetInputProof),
  ].join('');

  return head + totpSecretEncoded + passphraseEncoded + inputProofEncoded;
}

/**
 * ABI-encodes standalone FactorProof (for ERC-4337 userOp.signature).
 */
export function encodeFactorProof(proof: FactorProofInput): string {
  const body = encodeFactorProofBody(proof);
  return '0x' + encodeUint256(32) + body;
}

/**
 * ABI-encodes Smart2FAAccount.execute(address target, uint256 value, bytes data).
 */
export function encodeExecute(target: string, valueWei: bigint, data = '0x'): string {
  const dataEncoded = encodeDynamicBytes(data);
  const head = [
    encodeAddress(target),
    encodeUint256(valueWei),
    encodeUint256(3 * 32),
  ].join('');
  return EXECUTE_SELECTOR + head + dataEncoded;
}

/**
 * ABI-encodes Smart2FAAccount.executeWith2FA(address target, uint256 value, bytes data, FactorProof proof).
 */
export function encodeExecuteWith2FA(
  target: string,
  valueWei: bigint,
  data: string,
  proof: FactorProofInput,
): string {
  const dataEncoded = encodeDynamicBytes(data);
  const proofBody = encodeFactorProofBody(proof);

  const headBytes = 4 * 32;
  const offsetData = headBytes;
  const offsetProof = offsetData + dataEncoded.length / 2;

  const head = [
    encodeAddress(target),
    encodeUint256(valueWei),
    encodeUint256(offsetData),
    encodeUint256(offsetProof),
  ].join('');

  return EXECUTE_WITH_2FA_SELECTOR + head + dataEncoded + proofBody;
}

/**
 * Validates that a user-entered Google Authenticator TOTP code is strictly 6 numeric digits.
 */
export function parseTotpCode(input: unknown): number | null {
  if (typeof input !== 'string') {
    return null;
  }
  const trimmed = input.trim();
  if (!/^\d{6}$/.test(trimmed)) {
    return null;
  }
  return Number.parseInt(trimmed, 10);
}

/**
 * Formats wei (bigint or hex/decimal string) into a human-readable ETH string.
 */
export function formatWeiToEth(value: bigint | string | undefined): string {
  const wei = value === undefined || value === '' ? 0n : BigInt(value);
  const whole = wei / 10n ** 18n;
  const frac = (wei % 10n ** 18n).toString().padStart(18, '0').replace(/0+$/, '');
  return frac.length > 0 ? `${whole}.${frac.slice(0, 8)}` : `${whole}.0`;
}
