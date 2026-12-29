// SPDX-License-Identifier: LicenseRef-AllRightsReserved
// Copyright (c) 2026 XQ. All Rights Reserved.
// Licensed under the "All Rights Reserved - Source-Available for Hackathon Judging &
// Non-Commercial Evaluation Only" license in the LICENSE file. No MIT / Apache / permissive license.
pragma solidity ^0.8.24;

import {Locked2FAVault} from "./Locked2FAVault.sol";

/// @dev Same layout as Locked2FAVault.FactorProof (identical ABI encoding).
struct FactorProof {
    bytes32 commitment;
    uint256 passkeyR;
    uint256 passkeyS;
    uint32 totpCode;
    bytes totpSecret;
    bytes passphrase;
    bytes32 passphraseSalt;
    bytes32 nextPassphraseCommitment;
    bool useConfidential;
    bytes32 encPassphraseHandle;
    bytes32 encTotpHandle;
    bytes inputProof;
}

interface ISmart2FARelay {
    function authorizeShareRedemption(address token, address to, uint256 amount, bytes32 opHash, bytes calldata encodedProof)
        external
        returns (bool);
}

/// @title EIP7702GuardDelegate - defensive EIP-7702 delegation target + anti-sweeper rescue guard
/// @notice Delegation target for the owner's EOA (EIP-7702 sets the EOA code to 0xef0100 || this address).
///         Calls that go THROUGH the delegated code are gated by the linked Locked2FAVault's flexible 2FA
///         policy: executeWith2FA / executeBatchWith2FA need a valid proof; seed-only execute / executeBatch
///         never move funds and only emit the alert-only UnauthorizedDelegatedAttempt event (there is no
///         Allow / Approve / Send control). emergencyRescueToRecovery() sweeps ETH and listed ERC-20 tokens
///         strictly to vault.recoveryAddress().
/// @dev Honest protocol limit: EIP-7702 code only runs when the EOA is CALLED. A plain transaction signed by
///      the EOA key (a normal MetaMask "Send" of native ETH) does not execute delegated code, and the EOA key
///      can replace or clear its own delegation. So this guard protects delegated-call paths and gives the
///      rescue watcher (src/rescue-watcher.ts) a way to detect delegation changes and sweep to recovery; it
///      cannot by itself stop a seed holder from sending native ETH. Use Locked2FAShareToken / Smart2FAAccount
///      for seed-proof custody. All configuration is immutable (stored in this contract's code), because under
///      EIP-7702 storage reads would hit the EOA's storage. Hackathon prototype. Not audited.
contract EIP7702GuardDelegate {
    address public immutable owner;
    Locked2FAVault public immutable vault;
    ISmart2FARelay public immutable smartAccount;
    address public immutable recoveryAddress;

    event DelegatedExecuted(address indexed target, uint256 value, bytes4 selector);
    /// @notice Alert-only: a seed-only or invalid-2FA delegated call was blocked. No permission exists.
    event UnauthorizedDelegatedAttempt(address indexed caller, bytes4 indexed selector, bytes32 opHash, uint8 activeFactors, uint256 vaultFailedAttempts);
    event EmergencyRescue(address indexed caller, address indexed recovery, uint256 nativeSwept, uint256 tokensSwept);
    event Received(address indexed from, uint256 amount);

    error NotOwner();
    error NotOwnerOrRecovery();
    error ZeroAddress();
    error LengthMismatch();
    error CallFailed(uint256 index);

    constructor(address owner_, Locked2FAVault vault_, ISmart2FARelay smartAccount_) {
        if (owner_ == address(0) || address(vault_) == address(0) || address(smartAccount_) == address(0)) revert ZeroAddress();
        owner = owner_;
        vault = vault_;
        smartAccount = smartAccount_;
        recoveryAddress = vault_.recoveryAddress();
    }

    receive() external payable {
        emit Received(msg.sender, msg.value);
    }

    // ---------------------------------------------------------------- seed-only paths: blocked, alert-only
    /// @notice Seed-only delegated call: never executes, emits alert-only UnauthorizedDelegatedAttempt.
    function execute(address, uint256, bytes calldata) external {
        if (msg.sender != owner) revert NotOwner();
        _alert(this.execute.selector, keccak256(msg.data));
    }

    function executeBatch(address[] calldata, uint256[] calldata, bytes[] calldata) external {
        if (msg.sender != owner) revert NotOwner();
        _alert(this.executeBatch.selector, keccak256(msg.data));
    }

    /// @dev Any other selector sent to the delegated EOA (e.g. a sweeper probe) is alerted, never executed.
    fallback() external payable {
        emit UnauthorizedDelegatedAttempt(msg.sender, _selector(msg.data), keccak256(msg.data), vault.factors(), vault.failed2FAAttempts());
    }

    // ---------------------------------------------------------------- 2FA-gated delegated execution
    function executeOpHash(address target, uint256 value, bytes calldata data) public view returns (bytes32) {
        return keccak256(abi.encode("EIP7702GuardDelegate.executeWith2FA", block.chainid, owner, target, value, keccak256(data), vault.nonce()));
    }

    function executeBatchOpHash(address[] calldata targets, uint256[] calldata values, bytes[] calldata datas) public view returns (bytes32) {
        return keccak256(abi.encode("EIP7702GuardDelegate.executeBatchWith2FA", block.chainid, owner, keccak256(abi.encode(targets)), keccak256(abi.encode(values)), keccak256(abi.encode(datas)), vault.nonce()));
    }

    function executeWith2FA(address target, uint256 value, bytes calldata data, FactorProof calldata proof) external {
        if (msg.sender != owner) revert NotOwner();
        bytes32 opHash = executeOpHash(target, value, data);
        if (!_authorized(target, value, opHash, proof)) {
            _alert(this.executeWith2FA.selector, opHash);
            return;
        }
        _call(0, target, value, data);
        emit DelegatedExecuted(target, value, _selector(data));
    }

    function executeBatchWith2FA(
        address[] calldata targets,
        uint256[] calldata values,
        bytes[] calldata datas,
        FactorProof calldata proof
    ) external {
        if (msg.sender != owner) revert NotOwner();
        if (targets.length != values.length || targets.length != datas.length) revert LengthMismatch();
        bytes32 opHash = executeBatchOpHash(targets, values, datas);
        if (!_authorized(address(this), 0, opHash, proof)) {
            _alert(this.executeBatchWith2FA.selector, opHash);
            return;
        }
        for (uint256 i = 0; i < targets.length; i++) {
            _call(i, targets[i], values[i], datas[i]);
            emit DelegatedExecuted(targets[i], values[i], _selector(datas[i]));
        }
    }

    // ---------------------------------------------------------------- rescue
    /// @notice Owner or recovery address: sweeps the delegated EOA's ETH and the listed ERC-20 balances
    ///         strictly to vault.recoveryAddress(). Callable even when frozen (protective action).
    function emergencyRescueToRecovery(address[] calldata tokens) external returns (uint256 nativeSwept) {
        if (msg.sender != owner && msg.sender != recoveryAddress) revert NotOwnerOrRecovery();
        address rec = vault.recoveryAddress();
        nativeSwept = address(this).balance;
        if (nativeSwept != 0) {
            (bool sent,) = payable(rec).call{value: nativeSwept}("");
            if (!sent) revert CallFailed(0);
        }
        uint256 sweptTokens = 0;
        for (uint256 i = 0; i < tokens.length; i++) {
            uint256 bal = _tokenBalance(tokens[i]);
            if (bal == 0) continue;
            (bool ok, bytes memory ret) = tokens[i].call(abi.encodeWithSelector(0xa9059cbb, rec, bal));
            if (!ok || (ret.length != 0 && !abi.decode(ret, (bool)))) revert CallFailed(i + 1);
            sweptTokens++;
        }
        emit EmergencyRescue(msg.sender, rec, nativeSwept, sweptTokens);
    }

    /// @notice ETH-only rescue to the vault's recovery address.
    function emergencyRescueToRecovery() external returns (uint256 nativeSwept) {
        if (msg.sender != owner && msg.sender != recoveryAddress) revert NotOwnerOrRecovery();
        address rec = vault.recoveryAddress();
        nativeSwept = address(this).balance;
        if (nativeSwept != 0) {
            (bool sent,) = payable(rec).call{value: nativeSwept}("");
            if (!sent) revert CallFailed(0);
        }
        emit EmergencyRescue(msg.sender, rec, nativeSwept, 0);
    }

    // ---------------------------------------------------------------- views
    function activePolicy() external view returns (uint8) {
        return vault.factors();
    }

    /// @notice The EIP-7702 delegation designator (0xef0100 || this) expected on the owner EOA.
    function delegationDesignator() external view returns (bytes memory) {
        return abi.encodePacked(hex"ef0100", address(this));
    }

    // ---------------------------------------------------------------- internal
    function _authorized(address to, uint256 amount, bytes32 opHash, FactorProof calldata proof) private returns (bool) {
        if (vault.frozen()) return false;
        try smartAccount.authorizeShareRedemption(address(this), to, amount, opHash, abi.encode(proof)) returns (bool granted) {
            return granted;
        } catch {
            return false;
        }
    }

    function _alert(bytes4 selector, bytes32 opHash) private {
        emit UnauthorizedDelegatedAttempt(msg.sender, selector, opHash, vault.factors(), vault.failed2FAAttempts());
    }

    function _call(uint256 index, address target, uint256 value, bytes memory data) private {
        (bool ok, bytes memory ret) = target.call{value: value}(data);
        if (!ok) {
            ret;
            revert CallFailed(index);
        }
    }

    function _tokenBalance(address token) private view returns (uint256) {
        (bool ok, bytes memory ret) = token.staticcall(abi.encodeWithSelector(0x70a08231, address(this)));
        if (!ok || ret.length < 32) return 0;
        return abi.decode(ret, (uint256));
    }

    function _selector(bytes calldata data) private pure returns (bytes4) {
        return data.length >= 4 ? bytes4(data[:4]) : bytes4(0);
    }
}
