// SPDX-License-Identifier: LicenseRef-AllRightsReserved
// Copyright (c) 2026 XQ. All Rights Reserved.
// Licensed under the "All Rights Reserved - Source-Available for Hackathon Judging &
// Non-Commercial Evaluation Only" license in the LICENSE file. No MIT / Apache / permissive license.
pragma solidity ^0.8.24;

import {Locked2FAVault} from "./Locked2FAVault.sol";
import {IPostQuantumVerifier} from "./IPostQuantumVerifier.sol";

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

/// @notice ERC-4337 v0.7 PackedUserOperation.
struct PackedUserOperation {
    address sender;
    uint256 nonce;
    bytes initCode;
    bytes callData;
    bytes32 accountGasLimits;
    uint256 preVerificationGas;
    bytes32 gasFees;
    bytes paymasterAndData;
    bytes signature;
}

interface IAccount {
    /// @return validationData 0 = success, 1 = signature / 2FA validation failed.
    function validateUserOp(PackedUserOperation calldata userOp, bytes32 userOpHash, uint256 missingAccountFunds)
        external
        returns (uint256 validationData);
}

interface IEntryPoint {
    function getNonce(address sender, uint192 key) external view returns (uint256 nonce);
    function depositTo(address account) external payable;
    function balanceOf(address account) external view returns (uint256);
}

/// @title Smart2FAAccount - ERC-4337 v0.7 smart account gated by flexible 2FA
/// @notice The account address itself IS a smart contract, so it has no private key and no seed
///         phrase: balances are publicly visible on this address, but every outgoing execute /
///         executeBatch / UserOperation must carry a valid proof of the owner's chosen 2FA policy
///         stored in the linked Locked2FAVault (Passkey only, TOTP only, or both, plus optional
///         Zama confidential passphrase). Even the owner EOA key (12-word seed) cannot move funds
///         without that 2FA. Large transfers are forwarded into the vault's 24 h timelock; panic
///         freeze sweeps the account to the vault's 2FA-guarded recovery address.
/// @dev Hackathon prototype. Not audited.
contract Smart2FAAccount is IAccount {
    uint256 internal constant SIG_VALIDATION_FAILED = 1;
    uint256 internal constant SIG_VALIDATION_SUCCESS = 0;

    address public immutable owner; // controlling EOA (seed). Cannot move funds without 2FA.
    IEntryPoint public immutable entryPoint;
    Locked2FAVault public immutable vault;

    /// @dev keccak256 of the callData authorized by the last successful validateUserOp (single use).
    bytes32 private _authorizedCall;
    uint256 private _lock = 1;

    /// @notice Linked Locked2FAShareToken allowed to ask this account to verify the vault's 2FA policy.
    ///         Set once by the owner right after deployment (before funds are locked); immutable afterwards,
    ///         so a stolen seed cannot swap in a fake token later.
    address public shareToken;

    event SmartAccountExecuted(address indexed target, uint256 value, bytes4 selector, bool viaEntryPoint);
    event LargeTransferForwardedToVault(address indexed token, address indexed to, uint256 amount, uint256 queuedId);
    event UnauthorizedAccountAttempt(address indexed caller, bytes32 indexed opHash, uint8 activeFactors, uint256 vaultFailedAttempts);
    event AccountPanicFreeze(address indexed recovery, uint256 nativeSwept);
    event Received(address indexed from, uint256 amount);

    error NotEntryPoint();
    error NotOwnerOrEntryPoint();
    error NotOwner();
    error NotAuthorized();
    error AccountFrozen();
    error CallFailed(uint256 index);
    error LengthMismatch();
    error ZeroAddress();
    error Reentrancy();
    error AlreadyLinked();

    event ShareTokenLinked(address indexed token);

    // ---------------------------------------------------------------- post-quantum (Falcon-512 / ETHFALCON)
    uint8 public constant PQ_DISABLED = 0; // ECDSA (owner EOA) + 2FA, unchanged legacy behaviour
    uint8 public constant PQ_HYBRID = 1; // ECDSA (owner EOA) + Falcon-512 + 2FA
    uint8 public constant PQ_ONLY = 2; // Falcon-512 + 2FA (any submitter; the seed / ECDSA is not a factor)

    /// @notice Optional post-quantum verifier (EthFalconVerifierAdapter or a future ML-DSA / SLH-DSA adapter).
    IPostQuantumVerifier public pqVerifier;
    /// @notice keccak256 of the registered post-quantum public key (ETHFALCON: abi.encode(uint256[] ntth)).
    bytes32 public pqPubKeyHash;
    /// @notice 0 = disabled, 1 = hybrid ECDSA + Falcon-512, 2 = Falcon-512 post-quantum only.
    uint8 public pqMode;
    bytes private _pqPubKey;

    event PostQuantumConfigured(address indexed verifier, bytes32 indexed pubKeyHash, uint8 mode);
    event PostQuantumExecuted(address indexed target, uint256 value, bytes4 selector, uint8 mode, address indexed submitter);

    error PostQuantumSignatureRequired();
    error InvalidPostQuantumSignature();
    error InvalidPostQuantumConfig();
    error PostQuantumConfigRejected();

    /// @notice Registered post-quantum public key bytes.
    function pqPubKey() external view returns (bytes memory) {
        return _pqPubKey;
    }

    modifier nonReentrant() {
        if (_lock != 1) revert Reentrancy();
        _lock = 2;
        _;
        _lock = 1;
    }

    constructor(address owner_, IEntryPoint entryPoint_, Locked2FAVault vault_) {
        if (owner_ == address(0) || address(entryPoint_) == address(0) || address(vault_) == address(0)) revert ZeroAddress();
        owner = owner_;
        entryPoint = entryPoint_;
        vault = vault_;
    }

    receive() external payable {
        emit Received(msg.sender, msg.value);
    }

    // ---------------------------------------------------------------- ERC-4337 validation
    /// @notice Called by the EntryPoint. The UserOperation signature is the ABI-encoded FactorProof.
    ///         The proof is verified by the vault against the owner's active flexible 2FA policy and
    ///         bound to userOpHash. A missing / wrong proof does NOT revert: it returns
    ///         SIG_VALIDATION_FAILED and the vault persists an alert-only UnauthorizedAccessAttempt.
    function validateUserOp(PackedUserOperation calldata userOp, bytes32 userOpHash, uint256 missingAccountFunds)
        external
        returns (uint256 validationData)
    {
        if (msg.sender != address(entryPoint)) revert NotEntryPoint();
        _authorizedCall = bytes32(0);
        bool ok = false;
        if (!vault.frozen() && userOp.signature.length >= 32 * 12) {
            bytes memory proofBytes = userOp.signature;
            bool pqOk = true;
            if (pqMode != PQ_DISABLED) {
                // PQ modes: userOp.signature = abi.encode(bytes proofBytes, bytes pqSignature, bytes pqPublicKey)
                pqOk = false;
                try this.decodePQEnvelope(userOp.signature) returns (
                    bytes memory pb, bytes memory pqSig, bytes memory pqPk
                ) {
                    proofBytes = pb;
                    pqOk = _pqVerify(pqUserOpDigest(userOpHash), pqSig, pqPk);
                } catch {
                    pqOk = false;
                }
            }
            if (pqOk) {
                try this.decodeProof(proofBytes) returns (FactorProof memory p) {
                    (address to, uint256 amount) = _describe(userOp.callData);
                    ok = vault.authorizeSmartAccount(address(0), to, amount, userOpHash, abi.encode(p));
                } catch {
                    ok = false;
                }
            }
        }
        if (ok) {
            _authorizedCall = keccak256(userOp.callData);
        } else {
            _alert(userOpHash);
            validationData = SIG_VALIDATION_FAILED;
        }
        if (missingAccountFunds > 0) {
            (bool paid,) = payable(msg.sender).call{value: missingAccountFunds}("");
            paid; // EntryPoint reverts if the prefund is missing
        }
    }

    /// @dev External helper so malformed signatures can be caught instead of reverting validation.
    function decodeProof(bytes calldata signature) external view returns (FactorProof memory) {
        require(msg.sender == address(this), "internal");
        return abi.decode(signature, (FactorProof));
    }

    /// @dev External helper so a malformed post-quantum UserOperation envelope can be caught.
    function decodePQEnvelope(bytes calldata signature)
        external
        view
        returns (bytes memory proofBytes, bytes memory pqSignature, bytes memory pqPublicKey)
    {
        require(msg.sender == address(this), "internal");
        return abi.decode(signature, (bytes, bytes, bytes));
    }

    // ---------------------------------------------------------------- execution
    /// @notice Execute one call. EntryPoint path: must have been authorized by validateUserOp for
    ///         exactly this callData. Owner path: always rejected here (no proof) and alerted; the
    ///         owner uses executeWith2FA.
    function execute(address target, uint256 value, bytes calldata data) external nonReentrant {
        if (!_consumeEntryPointAuthorization()) return;
        _call(0, target, value, data);
        emit SmartAccountExecuted(target, value, _selector(data), true);
    }

    function executeBatch(address[] calldata targets, uint256[] calldata values, bytes[] calldata datas)
        external
        nonReentrant
    {
        if (!_consumeEntryPointAuthorization()) return;
        if (targets.length != values.length || targets.length != datas.length) revert LengthMismatch();
        for (uint256 i = 0; i < targets.length; i++) {
            _call(i, targets[i], values[i], datas[i]);
            emit SmartAccountExecuted(targets[i], values[i], _selector(datas[i]), true);
        }
    }

    /// @notice Direct (non-bundler) execution by the owner EOA, gated by the active 2FA policy.
    function executeWith2FA(address target, uint256 value, bytes calldata data, FactorProof calldata proof)
        external
        nonReentrant
    {
        if (msg.sender != owner) revert NotOwner();
        // Post-quantum enabled: the legacy path (seed + 2FA, no Falcon signature) can never move funds.
        if (pqMode != PQ_DISABLED) revert PostQuantumSignatureRequired();
        bytes32 opHash = keccak256(abi.encode("Smart2FAAccount.executeWith2FA", block.chainid, address(this), target, value, keccak256(data), vault.nonce()));
        if (vault.frozen() || !vault.authorizeSmartAccount(target, target, value, opHash, abi.encode(proof))) {
            emit UnauthorizedAccountAttempt(msg.sender, opHash, vault.factors(), vault.failed2FAAttempts());
            return;
        }
        _call(0, target, value, data);
        emit SmartAccountExecuted(target, value, _selector(data), false);
    }

    /// @notice Seed-only attempt with an empty / invalid proof: never moves funds, alert-only.
    ///         (Kept explicit so wallets can show the blocked attempt; identical outcome to any
    ///         executeWith2FA call without valid 2FA.) There is no allow / approve path.
    function executeBatchWith2FA(
        address[] calldata targets,
        uint256[] calldata values,
        bytes[] calldata datas,
        FactorProof calldata proof
    ) external nonReentrant {
        if (msg.sender != owner) revert NotOwner();
        if (pqMode != PQ_DISABLED) revert PostQuantumSignatureRequired();
        if (targets.length != values.length || targets.length != datas.length) revert LengthMismatch();
        bytes32 opHash = keccak256(abi.encode("Smart2FAAccount.executeBatchWith2FA", block.chainid, address(this), targets, values, keccak256(abi.encode(datas)), vault.nonce()));
        if (vault.frozen() || !vault.authorizeSmartAccount(address(0), address(this), 0, opHash, abi.encode(proof))) {
            emit UnauthorizedAccountAttempt(msg.sender, opHash, vault.factors(), vault.failed2FAAttempts());
            return;
        }
        for (uint256 i = 0; i < targets.length; i++) {
            _call(i, targets[i], values[i], datas[i]);
            emit SmartAccountExecuted(targets[i], values[i], _selector(datas[i]), false);
        }
    }


    // ---------------------------------------------------------------- Locked2FAShareToken integration
    /// @notice Link the MetaMask-visible 2FA-locked share token. One-time only.
    function linkShareToken(address token) external {
        if (msg.sender != owner) revert NotOwner();
        if (token == address(0)) revert ZeroAddress();
        if (shareToken != address(0)) revert AlreadyLinked();
        shareToken = token;
        emit ShareTokenLinked(token);
    }

    /// @notice 2FA verification relay for the linked share token (redeemWith2FA) and for the owner's
    ///         EIP-7702 delegated code (EIP7702GuardDelegate.executeWith2FA). The vault only accepts
    ///         authorization requests from its linked smart account, so these callers ask this account, which
    ///         forwards to Locked2FAVault.authorizeSmartAccount. The vault enforces the active flexible policy
    ///         (Passkey only, TOTP only, or both) and persists an alert on a bad proof. Locked2FAVault is unchanged.
    /// @dev Allowed callers: the linked share token, or the owner EOA itself. Under EIP-7702 the delegated
    ///      code executes in the EOA's context, so its external calls have msg.sender == owner. A direct call
    ///      by the seed holder gains nothing: a valid proof of the active 2FA policy is still required.
    function authorizeShareRedemption(address token, address to, uint256 amount, bytes32 opHash, bytes calldata encodedProof)
        external
        returns (bool)
    {
        bool fromToken = shareToken != address(0) && msg.sender == shareToken;
        if (!fromToken && msg.sender != owner) revert NotOwner();
        // The share-token / EIP-7702 relay carries no Falcon-512 signature: deny while PQ is enabled.
        if (pqMode != PQ_DISABLED) return false;
        return vault.authorizeSmartAccount(token, to, amount, opHash, encodedProof);
    }

    // ---------------------------------------------------------------- post-quantum configuration & execution
    /// @notice Digest the owner signs with the 2FA proof to enable / rotate / disable the PQ key or mode.
    function configurePostQuantumOpHash(address verifier, bytes32 pubKeyHash, uint8 mode) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                "Smart2FAAccount.configurePostQuantum", block.chainid, address(this), verifier, pubKeyHash, mode, vault.nonce()
            )
        );
    }

    /// @notice Enable, rotate or disable the post-quantum Falcon-512 key / mode.
    /// @dev Once 2FA is active (vault.protectionActive()) OR a PQ mode is already enabled, the call must carry a
    ///      valid proof of the active 2FA policy bound to configurePostQuantumOpHash. A stolen 12-word seed alone
    ///      therefore cannot disable, weaken or replace the Falcon key. Before 2FA is activated (setup phase,
    ///      when the vault blocks every outgoing transfer anyway) the owner may configure PQ without a proof.
    /// @param mode 0 disables PQ (verifier/pubKey ignored), 1 = hybrid, 2 = Falcon-only.
    function configurePostQuantum(address verifier, bytes calldata pubKey, uint8 mode, FactorProof calldata proof)
        external
    {
        if (msg.sender != owner) revert NotOwner();
        if (mode > PQ_ONLY) revert InvalidPostQuantumConfig();
        if (mode != PQ_DISABLED && (verifier == address(0) || pubKey.length == 0)) revert InvalidPostQuantumConfig();
        if (vault.protectionActive() || pqMode != PQ_DISABLED) {
            bytes32 opHash = configurePostQuantumOpHash(verifier, keccak256(pubKey), mode);
            if (vault.frozen() || !vault.authorizeSmartAccount(address(0), address(this), 0, opHash, abi.encode(proof))) {
                revert PostQuantumConfigRejected();
            }
        }
        if (mode == PQ_DISABLED) {
            pqVerifier = IPostQuantumVerifier(address(0));
            delete _pqPubKey;
            pqPubKeyHash = bytes32(0);
        } else {
            pqVerifier = IPostQuantumVerifier(verifier);
            _pqPubKey = pubKey;
            pqPubKeyHash = keccak256(pubKey);
        }
        pqMode = mode;
        emit PostQuantumConfigured(address(pqVerifier), pqPubKeyHash, mode);
    }

    /// @notice Domain-separated digest that the Falcon-512 key must sign for a post-quantum transfer.
    ///         Binds chain, account, target, value, calldata, the vault nonce, the PQ mode and the PQ key.
    function pqTransferDigest(address target, uint256 value, bytes calldata data) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                "Smart2FAAccount.executeWith2FAAndPQ",
                block.chainid,
                address(this),
                target,
                value,
                keccak256(data),
                vault.nonce(),
                pqMode,
                pqPubKeyHash
            )
        );
    }

    /// @notice Digest that the Falcon-512 key must sign for an ERC-4337 UserOperation (PQ modes).
    function pqUserOpDigest(bytes32 userOpHash) public view returns (bytes32) {
        return keccak256(
            abi.encode("Smart2FAAccount.pqUserOp", block.chainid, address(this), userOpHash, pqMode, pqPubKeyHash)
        );
    }

    /// @notice Post-quantum execution: requires a valid Falcon-512 signature over pqTransferDigest AND a valid
    ///         proof of the vault's active 2FA policy bound to the same digest.
    ///         Hybrid (1): caller must be the owner EOA (seed) as well. Falcon-only (2): anyone may submit.
    ///         Disabled (0): behaves like executeWith2FA (owner + 2FA), pqSignature ignored.
    /// @param pqPublicKey the Falcon public key; must hash to pqPubKeyHash (pass empty to use the stored key).
    function executeWith2FAAndPQ(
        address target,
        uint256 value,
        bytes calldata data,
        FactorProof calldata proof,
        bytes calldata pqSignature,
        bytes calldata pqPublicKey
    ) external nonReentrant {
        uint8 mode = pqMode;
        if (mode != PQ_ONLY && msg.sender != owner) revert NotOwner();
        bytes32 digest = pqTransferDigest(target, value, data);
        if (mode != PQ_DISABLED) {
            if (pqSignature.length == 0) revert PostQuantumSignatureRequired();
            if (!_pqVerify(digest, pqSignature, pqPublicKey)) revert InvalidPostQuantumSignature();
        }
        if (vault.frozen() || !vault.authorizeSmartAccount(target, target, value, digest, abi.encode(proof))) {
            emit UnauthorizedAccountAttempt(msg.sender, digest, vault.factors(), vault.failed2FAAttempts());
            return;
        }
        _call(0, target, value, data);
        emit SmartAccountExecuted(target, value, _selector(data), false);
        if (mode != PQ_DISABLED) emit PostQuantumExecuted(target, value, _selector(data), mode, msg.sender);
    }

    /// @dev Verifies the Falcon-512 signature on-chain through the registered IPostQuantumVerifier.
    ///      pqPublicKey may be empty (stored key used) or must equal the registered key.
    function _pqVerify(bytes32 digest, bytes memory pqSignature, bytes memory pqPublicKey)
        private
        view
        returns (bool)
    {
        address verifier = address(pqVerifier);
        if (verifier == address(0) || pqSignature.length == 0) return false;
        if (pqPublicKey.length != 0 && keccak256(pqPublicKey) != pqPubKeyHash) return false;
        bytes memory key = _pqPubKey;
        if (pqPublicKey.length != 0) key = pqPublicKey;
        try pqVerifier.verify(abi.encodePacked(digest), pqSignature, key) returns (bool ok) {
            return ok;
        } catch {
            return false;
        }
    }

    // ---------------------------------------------------------------- panic
    /// @notice Panic button (owner, no 2FA, like the vault): sweeps native balance to the vault's
    ///         recovery address, which cannot be changed without the active 2FA.
    function panicFreeze() external nonReentrant {
        if (msg.sender != owner) revert NotOwner();
        address rec = vault.recoveryAddress();
        uint256 bal = address(this).balance;
        if (bal != 0) {
            (bool ok,) = rec.call{value: bal}("");
            if (!ok) revert CallFailed(0);
        }
        emit AccountPanicFreeze(rec, bal);
    }

    // ---------------------------------------------------------------- views
    /// @notice Visible native balance held directly on this smart account address.
    function visibleBalance() external view returns (uint256) {
        return address(this).balance;
    }

    function visibleTokenBalance(address token) external view returns (uint256) {
        (bool ok, bytes memory ret) = token.staticcall(abi.encodeWithSelector(0x70a08231, address(this)));
        if (!ok || ret.length < 32) return 0;
        return abi.decode(ret, (uint256));
    }

    /// @notice Active flexible policy from the vault (1 Passkey only, 2 TOTP only, 3 both, +4 passphrase).
    function activePolicy() external view returns (uint8) {
        return vault.factors();
    }

    function getNonce() external view returns (uint256) {
        return entryPoint.getNonce(address(this), 0);
    }

    function addDeposit() external payable {
        entryPoint.depositTo{value: msg.value}(address(this));
    }

    // ---------------------------------------------------------------- internal
    /// @return authorized false when the owner EOA (seed) called execute directly without 2FA:
    ///         blocked, and the alert is persisted (no revert, so the alert is not rolled back).
    function _consumeEntryPointAuthorization() private returns (bool authorized) {
        if (msg.sender != address(entryPoint)) {
            if (msg.sender != owner) revert NotOwnerOrEntryPoint();
            _alert(keccak256(msg.data));
            return false;
        }
        if (_authorizedCall == bytes32(0) || _authorizedCall != keccak256(msg.data)) revert NotAuthorized();
        _authorizedCall = bytes32(0);
        return true;
    }

    function _call(uint256 index, address target, uint256 value, bytes calldata data) private {
        if (vault.frozen()) revert AccountFrozen();
        // Large native transfer -> forward into the vault's 24 h timelock instead of sending.
        if (value > 0 && data.length == 0 && target != address(vault) && vault.isLargeAmount(value)) {
            (bool sent,) = address(vault).call{value: value}("");
            if (!sent) revert CallFailed(index);
            uint256 id = vault.queueFromSmartAccount(address(0), target, value);
            emit LargeTransferForwardedToVault(address(0), target, value, id);
            return;
        }
        // Large ERC-20 transfer(to, amount) -> move tokens into the vault and queue them.
        if (value == 0 && data.length == 68 && _selector(data) == 0xa9059cbb) {
            address to = address(uint160(uint256(bytes32(data[4:36]))));
            uint256 amount = uint256(bytes32(data[36:68]));
            if (vault.isLargeAmount(amount)) {
                _tokenCall(index, target, abi.encodeWithSelector(0xa9059cbb, address(vault), amount));
                vault.queueFromSmartAccount(target, to, amount);
                emit LargeTransferForwardedToVault(target, to, amount, vault.queueLength());
                return;
            }
        }
        (bool ok, bytes memory ret) = target.call{value: value}(data);
        if (!ok) {
            assembly { revert(add(ret, 32), mload(ret)) }
        }
    }

    function _tokenCall(uint256 index, address token, bytes memory data) private {
        (bool ok, bytes memory ret) = token.call(data);
        if (!ok || (ret.length != 0 && !abi.decode(ret, (bool)))) revert CallFailed(index);
    }

    function _alert(bytes32 opHash) private {
        emit UnauthorizedAccountAttempt(msg.sender, opHash, vault.factors(), vault.failed2FAAttempts());
    }

    function _selector(bytes calldata data) private pure returns (bytes4) {
        return data.length >= 4 ? bytes4(data[:4]) : bytes4(0);
    }

    /// @dev Best-effort description (recipient, amount) of the callData for the vault alert / queue log.
    function _describe(bytes calldata callData) private pure returns (address to, uint256 amount) {
        if (callData.length >= 4 + 96 && bytes4(callData[:4]) == this.execute.selector) {
            to = address(uint160(uint256(bytes32(callData[4:36]))));
            amount = uint256(bytes32(callData[36:68]));
        } else {
            to = address(0);
            amount = 0;
        }
    }
}
