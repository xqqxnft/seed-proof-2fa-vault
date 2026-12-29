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

/// @title Locked2FAShareToken - MetaMask-visible 2FA-locked balance token ("2FA Locked ETH", 2FA-ETH)
/// @notice ERC-20 / ERC-4626-style receipt token. ETH deposited with deposit() / receive() is held by this
///         contract and 1:1 "2FA-ETH" shares are minted to the owner's EOA, so the locked balance is
///         visible on the owner's own address (MetaMask shows it once the 2FA-ETH token is imported).
///         The shares are non-transferable and non-approvable: transfer, transferFrom and approve ALWAYS
///         revert with TransferLockedBy2FA(), even when called by the owner key (stolen 12-word seed).
///         Shares can only be redeemed for ETH through redeemWith2FA with a valid proof of the vault's
///         active flexible 2FA policy (TOTP only, Passkey only, or both), or rescued to the vault's
///         recovery address through panicRescue().
/// @dev Honest limits: the underlying asset is the ETH held by this contract, not native ETH on the EOA.
///      Native ETH that stays on the EOA is still controlled by the EOA key. A reverting ERC-20 call
///      cannot persist an event, so blocked attempts are counted by lockedAttemptCount() only through
///      reportLockedAttempt(), and the UI / watcher raises the alert-only notification.
///      Hackathon prototype. Not audited.
contract Locked2FAShareToken {
    string public constant name = "2FA Locked ETH";
    string public constant symbol = "2FA-ETH";
    uint8 public constant decimals = 18;

    Locked2FAVault public immutable vault;
    ISmart2FARelay public immutable smartAccount;
    address public immutable owner;
    address public immutable recoveryAddress;

    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;
    /// @notice Always 0: approvals are disabled, so no spender can ever be authorized.
    mapping(address => mapping(address => uint256)) public allowance;

    /// @notice Number of blocked seed-only attempts reported through reportLockedAttempt().
    uint256 public lockedAttemptCount;
    uint256 private _lock = 1;

    event Transfer(address indexed from, address indexed to, uint256 value);
    event Approval(address indexed owner, address indexed spender, uint256 value);
    event Deposit(address indexed sender, address indexed owner, uint256 assets, uint256 shares);
    event RedeemedWith2FA(address indexed to, uint256 amount, uint8 policy);
    event UnauthorizedRedeemAttempt(address indexed caller, address indexed to, uint256 amount, uint8 activeFactors, uint256 vaultFailedAttempts);
    /// @notice Alert-only record of a blocked transfer / approve attempt. No permission can be granted.
    event LockedTransferAttempt(address indexed caller, bytes4 indexed selector, uint256 attemptCount);
    event PanicRescue(address indexed caller, address indexed recovery, uint256 swept, uint256 sharesBurned);

    error TransferLockedBy2FA();
    error NotOwner();
    error NotOwnerOrRecovery();
    error ZeroAmount();
    error ZeroAddress();
    error InsufficientShares();
    error TransferFailed();
    error Reentrancy();

    modifier nonReentrant() {
        if (_lock != 1) revert Reentrancy();
        _lock = 2;
        _;
        _lock = 1;
    }

    constructor(Locked2FAVault vault_, ISmart2FARelay smartAccount_) {
        if (address(vault_) == address(0) || address(smartAccount_) == address(0)) revert ZeroAddress();
        vault = vault_;
        smartAccount = smartAccount_;
        owner = vault_.owner();
        recoveryAddress = vault_.recoveryAddress();
    }

    // ---------------------------------------------------------------- deposits (mint 1:1 to the owner EOA)
    receive() external payable {
        _mintToOwner(msg.value);
    }

    /// @notice Deposit ETH; mints the same amount of 2FA-ETH to the owner's EOA address.
    function deposit() external payable returns (uint256 shares) {
        return _mintToOwner(msg.value);
    }

    /// @dev ERC-4626-style deposit(assets) with value; receiver must be the owner (shares are owner-bound).
    function deposit(uint256 assets, address receiver) external payable returns (uint256 shares) {
        if (assets != msg.value) revert ZeroAmount();
        if (receiver != owner) revert NotOwner();
        return _mintToOwner(msg.value);
    }

    function _mintToOwner(uint256 amount) private returns (uint256) {
        if (amount == 0) revert ZeroAmount();
        totalSupply += amount;
        balanceOf[owner] += amount;
        emit Transfer(address(0), owner, amount);
        emit Deposit(msg.sender, owner, amount, amount);
        return amount;
    }

    // ---------------------------------------------------------------- seed-proof lock
    /// @notice Always reverts with TransferLockedBy2FA(): 2FA-ETH cannot be moved with the seed alone.
    function transfer(address, uint256) external pure returns (bool) {
        revert TransferLockedBy2FA();
    }

    /// @notice Always reverts with TransferLockedBy2FA(): no spender can move 2FA-ETH.
    function transferFrom(address, address, uint256) external pure returns (bool) {
        revert TransferLockedBy2FA();
    }

    /// @notice Always reverts with TransferLockedBy2FA(): approvals are disabled.
    function approve(address, uint256) external pure returns (bool) {
        revert TransferLockedBy2FA();
    }

    /// @notice Alert-only helper: records a blocked MetaMask Send / Approve attempt (no funds move,
    ///         no permission is granted). Anyone may report; it only increments a counter and emits an alert.
    function reportLockedAttempt(bytes4 selector) external returns (uint256) {
        lockedAttemptCount++;
        emit LockedTransferAttempt(msg.sender, selector, lockedAttemptCount);
        return lockedAttemptCount;
    }

    // ---------------------------------------------------------------- 2FA redemption
    /// @notice Digest-binding hash for a redemption; the passkey signs the vault's actionDigest over it.
    function redeemOpHash(address to, uint256 amount) public view returns (bytes32) {
        return keccak256(abi.encode("Locked2FAShareToken.redeemWith2FA", block.chainid, address(this), to, amount, vault.nonce()));
    }

    /// @notice Burn `amount` 2FA-ETH and send `amount` ETH to `to`, only with a valid proof of the
    ///         vault's active flexible 2FA policy. A missing / invalid proof moves nothing and emits an
    ///         alert-only UnauthorizedRedeemAttempt (the vault also persists UnauthorizedAccessAttempt).
    function redeemWith2FA(address to, uint256 amount, FactorProof calldata proof) external nonReentrant returns (bool) {
        if (msg.sender != owner) revert NotOwner();
        if (to == address(0)) revert ZeroAddress();
        if (amount == 0) revert ZeroAmount();
        if (amount > balanceOf[owner]) revert InsufficientShares();
        bytes32 opHash = redeemOpHash(to, amount);
        bool ok = false;
        if (!vault.frozen()) {
            try smartAccount.authorizeShareRedemption(address(this), to, amount, opHash, abi.encode(proof)) returns (bool granted) {
                ok = granted;
            } catch {
                ok = false;
            }
        }
        if (!ok) {
            emit UnauthorizedRedeemAttempt(msg.sender, to, amount, vault.factors(), vault.failed2FAAttempts());
            return false;
        }
        balanceOf[owner] -= amount;
        totalSupply -= amount;
        emit Transfer(owner, address(0), amount);
        (bool sent,) = payable(to).call{value: amount}("");
        if (!sent) revert TransferFailed();
        emit RedeemedWith2FA(to, amount, vault.factors());
        return true;
    }

    // ---------------------------------------------------------------- panic rescue
    /// @notice Owner or recovery address: burns all locked shares and sweeps the underlying ETH
    ///         strictly to the vault's recovery address (never to the owner key or any other address).
    function panicRescue() external nonReentrant returns (uint256 swept) {
        if (msg.sender != owner && msg.sender != recoveryAddress) revert NotOwnerOrRecovery();
        uint256 shares = balanceOf[owner];
        if (shares != 0) {
            balanceOf[owner] = 0;
            totalSupply -= shares;
            emit Transfer(owner, address(0), shares);
        }
        swept = address(this).balance;
        address rec = vault.recoveryAddress();
        if (swept != 0) {
            (bool sent,) = payable(rec).call{value: swept}("");
            if (!sent) revert TransferFailed();
        }
        emit PanicRescue(msg.sender, rec, swept, shares);
    }

    // ---------------------------------------------------------------- ERC-4626-style views
    function asset() external pure returns (address) {
        return address(0); // native ETH
    }

    function totalAssets() external view returns (uint256) {
        return address(this).balance;
    }

    function convertToShares(uint256 assets) external pure returns (uint256) {
        return assets;
    }

    function convertToAssets(uint256 shares) external pure returns (uint256) {
        return shares;
    }

    /// @notice Locked 2FA-ETH balance displayed on the owner's EOA address.
    function visibleLockedBalance() external view returns (uint256) {
        return balanceOf[owner];
    }

    function activePolicy() external view returns (uint8) {
        return vault.factors();
    }
}
