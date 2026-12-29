// Defensive EIP-7702 rescue watcher (helper library).
// Watches the owner EOA's code for unexpected EIP-7702 delegation changes and scans transactions
// for unauthorized delegated calls or plain seed-signed sends. It only raises ALERT-ONLY
// notifications and PREPARES (never sends) an unsigned emergencyRescueToRecovery transaction
// to be reviewed and signed by the owner / recovery address.
// No network access, no keys, no signing.
// Copyright (c) 2026 XQ. All Rights Reserved.
import { Interface, id } from "ethers";

export const DELEGATION_PREFIX = "0xef0100";
export const ZERO_ADDRESS = "0x" + "0".repeat(40);
export const ALERT_TEXT =
  "🚨 ALERT: Someone attempted to enter your 12-word seed / access your wallet from another location — Remote access is unconditionally blocked.";

const sel = (sig: string) => id(sig).slice(0, 10);
export const SELECTORS = {
  execute: sel("execute(address,uint256,bytes)"),
  executeBatch: sel("executeBatch(address[],uint256[],bytes[])"),
  transfer: sel("transfer(address,uint256)"),
  approve: sel("approve(address,uint256)"),
  transferFrom: sel("transferFrom(address,address,uint256)"),
} as const;

const rescueIface = new Interface([
  "function emergencyRescueToRecovery()",
  "function emergencyRescueToRecovery(address[] tokens)",
]);

export interface DelegationState {
  delegated: boolean;
  target: string | null;
}

export type AlertKind =
  | "UNEXPECTED_DELEGATION"
  | "DELEGATION_REMOVED"
  | "DELEGATION_REPLACED"
  | "UNAUTHORIZED_DELEGATED_CALL"
  | "SEED_SIGNED_NATIVE_SEND"
  | "LOCKED_TOKEN_MOVE_ATTEMPT";

export interface AlertOnlyEvent {
  alertOnly: true;
  kind: AlertKind;
  message: string;
  detail: string;
  /** Always empty: an alert never offers Allow / Approve / Send controls. */
  controls: readonly never[];
  recommendRescue: boolean;
  at: number;
}

export interface WatchTx {
  hash?: string;
  from: string;
  to: string | null;
  value?: bigint | string | number;
  data?: string;
  type?: number;
  authorizationList?: { address: string }[];
}

export interface WatcherConfig {
  owner: string;
  expectedDelegate: string;
  lockedToken?: string;
  now?: () => number;
}

const lc = (s: string | null | undefined) => (s ?? "").toLowerCase();

/** Parse an account's code: an EIP-7702 delegation designator is 0xef0100 || 20-byte address (23 bytes). */
export function parseDelegation(code: string | null | undefined): DelegationState {
  const c = lc(code);
  if (c.startsWith(DELEGATION_PREFIX) && c.length === 2 + 23 * 2) {
    return { delegated: true, target: "0x" + c.slice(8) };
  }
  return { delegated: false, target: null };
}

function alert(kind: AlertKind, detail: string, recommendRescue: boolean, at: number): AlertOnlyEvent {
  return { alertOnly: true, kind, message: ALERT_TEXT, detail, controls: [], recommendRescue, at };
}

export class RescueWatcher {
  readonly owner: string;
  readonly expectedDelegate: string;
  readonly lockedToken?: string;
  private last: DelegationState | null = null;
  private readonly now: () => number;
  readonly alerts: AlertOnlyEvent[] = [];

  constructor(cfg: WatcherConfig) {
    this.owner = lc(cfg.owner);
    this.expectedDelegate = lc(cfg.expectedDelegate);
    this.lockedToken = cfg.lockedToken ? lc(cfg.lockedToken) : undefined;
    this.now = cfg.now ?? (() => Date.now());
  }

  get lastDelegation(): DelegationState | null {
    return this.last;
  }

  /** Feed the latest code of the owner EOA (e.g. eth_getCode). Returns an alert if the delegation is unexpected. */
  observeCode(code: string): AlertOnlyEvent | null {
    const cur = parseDelegation(code);
    const prev = this.last;
    this.last = cur;
    let a: AlertOnlyEvent | null = null;
    if (cur.delegated && cur.target !== this.expectedDelegate) {
      const replaced = !!prev?.delegated && prev.target === this.expectedDelegate;
      a = alert(replaced ? "DELEGATION_REPLACED" : "UNEXPECTED_DELEGATION",
        `Owner EOA code delegates to ${cur.target}, expected ${this.expectedDelegate}`, true, this.now());
    } else if (!cur.delegated && !!prev?.delegated) {
      a = alert("DELEGATION_REMOVED", "Expected EIP-7702 guard delegation was cleared from the owner EOA", true, this.now());
    }
    if (a) this.alerts.push(a);
    return a;
  }

  /** Inspect a pending / mined transaction touching the owner EOA. Alert-only; never blocks or approves anything. */
  observeTx(tx: WatchTx): AlertOnlyEvent | null {
    const from = lc(tx.from);
    const to = lc(tx.to);
    const data = lc(tx.data ?? "0x");
    const value = BigInt(tx.value ?? 0);
    let a: AlertOnlyEvent | null = null;

    if (tx.authorizationList?.length) {
      const targets = tx.authorizationList.map((x) => lc(x.address));
      const bad = targets.find((t) => t !== this.expectedDelegate && t !== ZERO_ADDRESS);
      if (bad) a = alert("UNEXPECTED_DELEGATION", `EIP-7702 authorization delegates to ${bad}`, true, this.now());
      else if (targets.includes(ZERO_ADDRESS)) a = alert("DELEGATION_REMOVED", "EIP-7702 authorization clears the delegation", true, this.now());
    }

    if (!a && to === this.owner && data.length >= 10) {
      const s = data.slice(0, 10);
      if (s === SELECTORS.execute || s === SELECTORS.executeBatch) {
        a = alert("UNAUTHORIZED_DELEGATED_CALL", `Seed-only delegated ${s === SELECTORS.execute ? "execute" : "executeBatch"} call from ${from}`, true, this.now());
      }
    }

    if (!a && this.lockedToken && to === this.lockedToken && data.length >= 10) {
      const s = data.slice(0, 10);
      if (s === SELECTORS.transfer || s === SELECTORS.approve || s === SELECTORS.transferFrom) {
        a = alert("LOCKED_TOKEN_MOVE_ATTEMPT", `2FA-ETH transfer/approve attempt from ${from} (reverts with TransferLockedBy2FA)`, false, this.now());
      }
    }

    // Plain value transfer signed by the owner key: delegated code does not run for it.
    if (!a && from === this.owner && value > 0n && (data === "0x" || data === "")) {
      a = alert("SEED_SIGNED_NATIVE_SEND", `Native send of ${value} wei signed by the owner key to ${to}`, true, this.now());
    }

    if (a) this.alerts.push(a);
    return a;
  }

  /**
   * Prepare (do NOT send or sign) the emergency rescue transaction. The contract itself sends
   * ETH / ERC-20 strictly to the vault recovery address.
   */
  prepareRecoverySweep(tokens: string[] = []): { to: string; data: string; value: "0x0"; signed: false; note: string } {
    const data = tokens.length
      ? rescueIface.encodeFunctionData("emergencyRescueToRecovery(address[])", [tokens])
      : rescueIface.encodeFunctionData("emergencyRescueToRecovery()", []);
    return {
      to: this.owner,
      data,
      value: "0x0",
      signed: false,
      note: "Unsigned rescue call to the delegated owner EOA; sweeps strictly to vault.recoveryAddress(). Must be reviewed and signed by the owner or recovery address.",
    };
  }
}
