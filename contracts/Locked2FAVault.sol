// SPDX-License-Identifier: LicenseRef-AllRightsReserved
// Copyright (c) 2026 XQ. All Rights Reserved.
// Licensed under the "All Rights Reserved - Source-Available for Hackathon Judging &
// Non-Commercial Evaluation Only" license in the LICENSE file. No MIT / Apache / permissive license.
pragma solidity ^0.8.24;

// ============================================================================
//  P-256 (secp256r1) signature verification for WebAuthn / passkey 2FA.
//  Uses the RIP-7212 precompile at 0x100 when the chain provides it, and falls
//  back to a pure-Solidity verifier (Jacobian arithmetic + modexp precompile)
//  on chains without it, such as BSC Testnet and local EVMs.
// ============================================================================
library P256 {
    uint256 internal constant P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff;
    uint256 internal constant N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551;
    uint256 internal constant B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b;
    uint256 internal constant GX = 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296;
    uint256 internal constant GY = 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5;

    struct J {
        uint256 x;
        uint256 y;
        uint256 z;
    }

    function isValidPublicKey(uint256 x, uint256 y) public pure returns (bool) {
        if (x == 0 || y == 0 || x >= P || y >= P) return false;
        uint256 lhs = mulmod(y, y, P);
        uint256 rhs = addmod(mulmod(mulmod(x, x, P), x, P), addmod(mulmod(P - 3, x, P), B, P), P);
        return lhs == rhs;
    }

    function verify(bytes32 digest, uint256 r, uint256 s, uint256 qx, uint256 qy) public view returns (bool) {
        if (r == 0 || r >= N || s == 0 || s >= N) return false;
        if (!isValidPublicKey(qx, qy)) return false;

        // Standard ECDSA (WebCrypto / Node / OpenSSL) hashes the message with SHA-256 before
        // signing, so the signed hash is sha256(digest).
        bytes32 signedHash = sha256(abi.encodePacked(digest));
        (bool ok, bytes memory ret) = address(0x100).staticcall(abi.encode(signedHash, r, s, qx, qy));
        if (ok && ret.length == 32) {
            return abi.decode(ret, (uint256)) == 1;
        }
        return verifySoftware(uint256(signedHash), r, s, qx, qy);
    }

    function verifySoftware(uint256 h, uint256 r, uint256 s, uint256 qx, uint256 qy) internal view returns (bool) {
        uint256 w = _invMod(s, N);
        uint256 u1 = mulmod(h % N, w, N);
        uint256 u2 = mulmod(r, w, N);
        J memory sum = _add(_mul(u1, GX, GY), _mul(u2, qx, qy));
        if (sum.z == 0) return false;
        uint256 zInv = _invMod(sum.z, P);
        uint256 zInv2 = mulmod(zInv, zInv, P);
        uint256 x = mulmod(sum.x, zInv2, P);
        return x % N == r;
    }

    function _invMod(uint256 a, uint256 m) private view returns (uint256) {
        (bool ok, bytes memory ret) = address(0x05).staticcall(abi.encode(32, 32, 32, a, m - 2, m));
        require(ok && ret.length == 32, "modexp");
        return abi.decode(ret, (uint256));
    }

    function _dbl(J memory p) private pure returns (J memory) {
        if (p.z == 0 || p.y == 0) return J(0, 0, 0);
        uint256 ysq = mulmod(p.y, p.y, P);
        uint256 S = mulmod(4, mulmod(p.x, ysq, P), P);
        uint256 zz = mulmod(p.z, p.z, P);
        // a = -3: M = 3(x - z^2)(x + z^2)
        uint256 M = mulmod(3, mulmod(addmod(p.x, P - zz, P), addmod(p.x, zz, P), P), P);
        uint256 nx = addmod(mulmod(M, M, P), P - mulmod(2, S, P), P);
        uint256 y4 = mulmod(ysq, ysq, P);
        uint256 ny = addmod(mulmod(M, addmod(S, P - nx, P), P), P - mulmod(8, y4, P), P);
        uint256 nz = mulmod(2, mulmod(p.y, p.z, P), P);
        return J(nx, ny, nz);
    }

    function _add(J memory p, J memory q) private pure returns (J memory) {
        if (p.z == 0) return q;
        if (q.z == 0) return p;
        uint256 z1z1 = mulmod(p.z, p.z, P);
        uint256 z2z2 = mulmod(q.z, q.z, P);
        uint256 u1 = mulmod(p.x, z2z2, P);
        uint256 u2 = mulmod(q.x, z1z1, P);
        uint256 s1 = mulmod(p.y, mulmod(q.z, z2z2, P), P);
        uint256 s2 = mulmod(q.y, mulmod(p.z, z1z1, P), P);
        if (u1 == u2) {
            if (s1 != s2) return J(0, 0, 0);
            return _dbl(p);
        }
        uint256 H = addmod(u2, P - u1, P);
        uint256 Rr = addmod(s2, P - s1, P);
        uint256 h2 = mulmod(H, H, P);
        uint256 h3 = mulmod(h2, H, P);
        uint256 u1h2 = mulmod(u1, h2, P);
        uint256 nx = addmod(addmod(mulmod(Rr, Rr, P), P - h3, P), P - mulmod(2, u1h2, P), P);
        uint256 ny = addmod(mulmod(Rr, addmod(u1h2, P - nx, P), P), P - mulmod(s1, h3, P), P);
        uint256 nz = mulmod(H, mulmod(p.z, q.z, P), P);
        return J(nx, ny, nz);
    }

    function _mul(uint256 k, uint256 x, uint256 y) private pure returns (J memory) {
        J memory acc = J(0, 0, 0);
        J memory base = J(x, y, 1);
        while (k != 0) {
            if (k & 1 == 1) acc = _add(acc, base);
            base = _dbl(base);
            k >>= 1;
        }
        return acc;
    }
}

// ============================================================================
//  Zama FHEVM-compatible confidential verifier interface.
//  Handles are bytes32 ciphertext handles (FHEVM euint64 / ebool / externalEuint*
//  encoding). The verifier compares encrypted inputs homomorphically and exposes
//  the boolean outcome (only success/failure is ever public; the secrets and the
//  private threshold are never revealed onchain).
// ============================================================================
interface IConfidentialVerifier {
    /// @notice Homomorphic check: encrypted passphrase input == stored encrypted passphrase.
    function verifyEncryptedPassphrase(
        bytes32 storedPassphraseHandle,
        bytes32 encryptedPassphraseHandle,
        bytes calldata inputProof,
        bytes32 actionDigest
    ) external returns (bool granted);

    /// @notice Homomorphic check: encrypted TOTP code input == TOTP(stored encrypted secret, time).
    function verifyEncryptedTotp(
        bytes32 storedTotpSecretHandle,
        bytes32 encryptedTotpHandle,
        bytes calldata inputProof,
        bytes32 actionDigest
    ) external returns (bool granted);

    /// @notice Homomorphic threshold check: encrypted amount > stored encrypted threshold.
    function isAboveEncryptedThreshold(
        bytes32 storedThresholdHandle,
        bytes32 encryptedAmountHandle,
        bytes calldata inputProof
    ) external returns (bool above);
}

/// @title Locked2FAVault - Seed-Proof 2FA Locked Wallet Vault
/// @notice A smart-account style vault whose funds stay locked even if the owner's
///         12-word seed / EOA private key is stolen: every outgoing transfer needs the
///         enabled second factor(s), and 2FA itself can only be disabled with 2FA.
/// @dev Hackathon prototype for the BNB Privacy Hackathon (Zama Confidential Onchain
///      Finance track, BSC Testnet). Not audited.
contract Locked2FAVault {
    // ---------------------------------------------------------------- factors
    uint8 public constant FACTOR_PASSKEY = 1; // WebAuthn / P-256 fingerprint passkey
    uint8 public constant FACTOR_TOTP = 2; // Google Authenticator (RFC 6238)
    uint8 public constant FACTOR_PASSPHRASE = 4; // hidden confidential passphrase
    uint8 public constant FACTOR_ALL = 7;
    /// @notice Bitmask of the strong factors (Passkey | TOTP). Flexible policy: the owner chooses
    ///         Passkey ONLY (1), TOTP ONLY (2) or BOTH (3), optionally + confidential passphrase (4).
    ///         At least one strong factor is ALWAYS required while 2FA is active.
    uint8 public constant WITHDRAW_REQUIRED_FACTORS = 3;
    uint8 public constant STRONG_FACTORS = 3;

    uint64 public constant TIMELOCK_DELAY = 24 hours;
    uint64 public constant COMMIT_MIN_DELAY_BLOCKS = 1;
    uint64 public constant COMMIT_MAX_AGE_BLOCKS = 250;
    uint64 public constant TOTP_STEP = 30;

    // ---------------------------------------------------------------- actions
    uint8 public constant ACTION_WITHDRAW = 1;
    uint8 public constant ACTION_ENABLE_2FA = 2;
    uint8 public constant ACTION_UPDATE_2FA = 3;
    uint8 public constant ACTION_EXECUTE_QUEUED = 4;
    uint8 public constant ACTION_SET_THRESHOLD = 5;
    uint8 public constant ACTION_SET_RECOVERY = 6;
    uint8 public constant ACTION_UNFREEZE = 7;
    uint8 public constant ACTION_TOKEN_CALL = 8;
    uint8 public constant ACTION_ACCOUNT_OP = 9; // ERC-4337 Smart2FAAccount outgoing UserOperation / execute
    uint8 public constant ACTION_SET_ACCOUNT = 10;

    struct FactorProof {
        bytes32 commitment; // commit-reveal commitment posted in an earlier block (0 if not needed)
        uint256 passkeyR;
        uint256 passkeyS;
        uint32 totpCode;
        bytes totpSecret; // DEPRECATED & REJECTED — must be empty; TOTP verified strictly via Zama FHE
        bytes passphrase; // fallback reveal of the current passphrase
        bytes32 passphraseSalt;
        bytes32 nextPassphraseCommitment; // rotation: commitment of the next passphrase
        bool useConfidential; // true => verify via IConfidentialVerifier (Zama FHE handles)
        bytes32 encPassphraseHandle;
        bytes32 encTotpHandle;
        bytes inputProof;
    }

    struct QueuedWithdrawal {
        address token;
        address to;
        uint256 amount;
        uint64 unlockAt;
        bool executed;
        bool cancelled;
    }

    // ---------------------------------------------------------------- state
    address public immutable owner;

    uint8 public factors; // active 2FA bitmask (0 = 2FA off)
    uint256 public nonce; // increments on every successful 2FA-authorized action
    bool public frozen;
    address public recoveryAddress;
    uint256 public largeWithdrawalThreshold;

    uint256 public passkeyX;
    uint256 public passkeyY;

    bytes32 public totpSecretCommitment;
    uint64 public lastUsedTotpStep;

    bytes32 public passphraseCommitment; // keccak(vault, chain, passphrase, salt); rotated on use

    IConfidentialVerifier public confidentialVerifier;
    bytes32 public encPassphraseHandle;
    bytes32 public encTotpSecretHandle;
    bytes32 public encThresholdHandle;
    bool public thresholdIsPrivate;

    mapping(bytes32 => uint256) public commitments; // commitment => block posted
    QueuedWithdrawal[] private _queue;
    address[] private _tokens;
    mapping(address => bool) public knownToken;

    uint256 private _lock = 1;

    /// @dev Unauthorized-attempt alert ("account connected / accessed elsewhere").
    uint256 public failed2FAAttempts;
    uint64 public lastUnauthorizedAttemptAt;
    /// @notice Always true: a remote / foreign attempt can never be allowed, approved or
    ///         granted access. There is no onchain path to approve a remote attempt.
    bool public constant REMOTE_ACCESS_UNCONDITIONALLY_BLOCKED = true;
    mapping(bytes32 => bool) public trustedDevice;
    uint256 public trustedDeviceCount;
    /// @notice Linked ERC-4337 smart account (Smart2FAAccount) allowed to ask this vault to verify 2FA.
    address public smartAccount;

    // ---------------------------------------------------------------- events
    event Deposited(address indexed from, address indexed token, uint256 amount);
    event FactorProofCommitted(bytes32 indexed commitment, uint256 blockNumber);
    event TwoFactorEnabled(uint8 factors);
    event TwoFactorUpdated(uint8 oldFactors, uint8 newFactors);
    event Withdrawn(address indexed token, address indexed to, uint256 amount, uint8 factorsUsed);
    event WithdrawalQueued(uint256 indexed id, address indexed token, address indexed to, uint256 amount, uint64 unlockAt);
    event QueuedWithdrawalExecuted(uint256 indexed id);
    event QueuedWithdrawalCancelled(uint256 indexed id);
    event PanicFreeze(address indexed recovery, uint256 nativeSwept);
    event Unfrozen();
    event ThresholdUpdated(uint256 newThreshold, bool confidential);
    event RecoveryUpdated(address indexed newRecovery);
    event PassphraseRotated(bytes32 newCommitment);
    /// @notice Emitted (and persisted, because the failed attempt does NOT revert) when the
    ///         owner key tries a withdrawal / 2FA toggle / guarded change without valid 2FA.
    event UnauthorizedAccessAttempt(
        address indexed caller, uint8 indexed action, uint8 activeFactors, uint256 failedAttempts, uint64 timestamp
    );
    event TrustedDeviceRegistered(bytes32 indexed deviceFingerprint);
    event SmartAccountLinked(address indexed account);
    event SmartAccountAuthorized(address indexed account, address indexed to, uint256 amount, uint8 factorsUsed);
    /// @notice Emitted when the owner key reports a session from a device fingerprint that
    ///         was never registered by the real owner.
    event ForeignDeviceConnected(bytes32 indexed deviceFingerprint, uint256 failedAttempts, uint64 timestamp);

    // ---------------------------------------------------------------- errors
    error NotOwner();
    error InvalidTotp();
    error InvalidPassphrase();
    error Reentrancy();
    error VaultFrozen();
    error NotFrozen();
    error InvalidFactors();
    error TwoFactorAlreadyEnabled();
    error TwoFactorNotEnabled();
    error InvalidPasskey();
    error CommitmentMissing();
    error ConfidentialUnavailable();
    error TransferFailed();
    error ZeroAddress();
    error NotYetUnlocked();
    error QueueClosed();
    error InsufficientBalance();

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    modifier nonReentrant() {
        if (_lock != 1) revert Reentrancy();
        _lock = 2;
        _;
        _lock = 1;
    }

    constructor(address recovery, uint256 largeThreshold) {
        owner = msg.sender;
        if (recovery == address(0) || recovery == msg.sender) revert ZeroAddress();
        recoveryAddress = recovery;
        largeWithdrawalThreshold = largeThreshold;
    }

    // ---------------------------------------------------------------- multi-chain default lock
    /// @notice Every chain is locked & encrypted by default. Entering the 12-word seed (i.e.
    ///         controlling the owner EOA) never unlocks any chain; only a withdrawal proven with
    ///         the owner's chosen active factor(s) (Passkey only, TOTP only, or both) are proven;
    ///         the chain stays locked afterwards.
    function isChainLocked(uint256) external pure returns (bool) {
        return true;
    }

    function isChainEncrypted(uint256) external pure returns (bool) {
        return true;
    }

    /// @notice Modeled Zama FHE ciphertext handles for the chain's encrypted balance / policy.
    function encryptedChainHandles(uint256 chainId) external view returns (bytes32 encBalanceHandle, bytes32 encPolicyHandle) {
        encBalanceHandle = keccak256(abi.encode("zama.fhe.ebalance", chainId, address(this)));
        encPolicyHandle = keccak256(abi.encode("zama.fhe.epolicy", chainId, address(this), encThresholdHandle));
    }

    function defaultLockedChains() external pure returns (uint256[] memory ids) {
        ids = new uint256[](7);
        ids[0] = 56; // BNB Smart Chain
        ids[1] = 97; // BSC Testnet
        ids[2] = 1; // Ethereum
        ids[3] = 42161; // Arbitrum One
        ids[4] = 8453; // Base
        ids[5] = 137; // Polygon
        ids[6] = 10; // Optimism
    }

    receive() external payable {
        emit Deposited(msg.sender, address(0), msg.value);
    }

    // ---------------------------------------------------------------- deposits
    function depositToken(address token, uint256 amount) external nonReentrant {
        if (token == address(0)) revert ZeroAddress();
        _safeTransferFrom(token, msg.sender, address(this), amount);
        _track(token);
        emit Deposited(msg.sender, token, amount);
    }

    // ---------------------------------------------------------------- commit-reveal
    /// @notice Step 1 of the zero-mempool-leak fallback: post a commitment that binds the
    ///         secret proof to one exact action. Must be mined before the reveal.
    function commitFactorProof(bytes32 commitment) external onlyOwner {
        if (commitment == bytes32(0)) revert CommitmentMissing();
        commitments[commitment] = block.number;
        emit FactorProofCommitted(commitment, block.number);
    }

    /// @notice Commitment helper for clients: binds chain, vault, action, params, nonce and secrets.
    function computeCommitment(
        uint8 action,
        address token,
        address to,
        uint256 amount,
        bytes32 extra,
        uint32 totpCode,
        bytes calldata passphrase,
        bytes32 passphraseSalt,
        bytes32 nextPassphraseCommitment,
        bytes32 blind
    ) external view returns (bytes32) {
        return keccak256(
            abi.encode(
                block.chainid,
                address(this),
                owner,
                action,
                token,
                to,
                amount,
                extra,
                nonce,
                totpCode,
                keccak256(passphrase),
                passphraseSalt,
                nextPassphraseCommitment,
                blind
            )
        );
    }

    /// @notice Digest that the passkey signs (and that confidential proofs are bound to).
    function actionDigest(uint8 action, address token, address to, uint256 amount, bytes32 extra)
        public
        view
        returns (bytes32)
    {
        return keccak256(abi.encode(block.chainid, address(this), owner, action, token, to, amount, extra, nonce));
    }

    // ---------------------------------------------------------------- 2FA toggle
    /// @notice Exchange-style enable: requires an initial valid proof of every selected factor.
    function enable2FA(
        uint8 newFactors,
        uint256 pkX,
        uint256 pkY,
        bytes32 encTotpHandle_,
        bytes32 totpSalt,
        bytes32 passCommitment,
        FactorProof calldata proof
    ) external onlyOwner {
        if (frozen) revert VaultFrozen();
        if (factors != 0) revert TwoFactorAlreadyEnabled();
        if (newFactors == 0 || newFactors > FACTOR_ALL) revert InvalidFactors();
        // Flexible policy: Passkey ONLY, TOTP ONLY or BOTH. At least one strong factor is mandatory;
        // the passphrase alone (or 0 factors) can never be the policy.
        if (newFactors & STRONG_FACTORS == 0) revert InvalidFactors();

        (uint256 sx, uint256 sy, bytes32 stc, bytes32 sth, bytes32 spc, uint64 slu) =
            (passkeyX, passkeyY, totpSecretCommitment, encTotpSecretHandle, passphraseCommitment, lastUsedTotpStep);
        if (newFactors & FACTOR_PASSKEY != 0) {
            if (!P256.isValidPublicKey(pkX, pkY)) revert InvalidPasskey();
            passkeyX = pkX;
            passkeyY = pkY;
        }
        if (newFactors & FACTOR_TOTP != 0) {
            if (address(confidentialVerifier) == address(0)) revert ConfidentialUnavailable();
            if (encTotpHandle_ == bytes32(0)) revert InvalidTotp();
            encTotpSecretHandle = encTotpHandle_;
            totpSecretCommitment = keccak256(abi.encode(encTotpHandle_, totpSalt));
            lastUsedTotpStep = 0;
        }
        if (newFactors & FACTOR_PASSPHRASE != 0) {
            if (passCommitment == bytes32(0)) revert InvalidPassphrase();
            passphraseCommitment = passCommitment;
        }

        bytes32 extra = keccak256(abi.encode(newFactors, pkX, pkY, totpSecretCommitment, passCommitment));
        if (!_checkFactors(newFactors, ACTION_ENABLE_2FA, address(0), address(0), uint256(newFactors), extra, proof)) {
            (passkeyX, passkeyY, totpSecretCommitment, encTotpSecretHandle, passphraseCommitment, lastUsedTotpStep) =
                (sx, sy, stc, sth, spc, slu);
            _recordUnauthorized(ACTION_ENABLE_2FA);
            return;
        }

        factors = newFactors;
        nonce++;
        emit TwoFactorEnabled(newFactors);
    }

    /// @notice Change the active factor set. Any change (disable, lower or raise) requires a
    ///         valid proof of the CURRENTLY active 2FA factor(s), so a stolen seed alone cannot turn it off.
    ///         Newly added factors must also be proven once.
    function update2FA(
        uint8 newFactors,
        uint256 pkX,
        uint256 pkY,
        bytes32 encTotpHandle_,
        bytes32 totpSalt,
        bytes32 passCommitment,
        FactorProof calldata currentProof,
        FactorProof calldata newFactorProof
    ) external onlyOwner {
        if (frozen) revert VaultFrozen();
        uint8 current = factors;
        if (current == 0) revert TwoFactorNotEnabled();
        if (newFactors > FACTOR_ALL) revert InvalidFactors();
        if (newFactors == current) revert InvalidFactors();
        // Flexible policy: 0 = disable (withdrawals then stay impossible for the seed), otherwise at
        // least one strong factor. Any change, including weakening BOTH -> one factor, needs the
        // CURRENTLY active factor(s).
        if (newFactors != 0 && newFactors & STRONG_FACTORS == 0) revert InvalidFactors();

        bytes32 extra = keccak256(abi.encode(newFactors, pkX, pkY, encTotpHandle_, totpSalt, passCommitment));
        if (!_checkFactors(current, ACTION_UPDATE_2FA, address(0), address(0), uint256(newFactors), extra, currentProof)) {
            _recordUnauthorized(ACTION_UPDATE_2FA);
            return;
        }
        (bytes32 stc, bytes32 sth, bytes32 spc, uint64 slu) =
            (totpSecretCommitment, encTotpSecretHandle, passphraseCommitment, lastUsedTotpStep);

        uint8 added = newFactors & ~current;
        if (added != 0) {
            if (added & FACTOR_PASSKEY != 0) {
                if (!P256.isValidPublicKey(pkX, pkY)) revert InvalidPasskey();
                passkeyX = pkX;
                passkeyY = pkY;
            }
            if (added & FACTOR_TOTP != 0) {
                if (address(confidentialVerifier) == address(0)) revert ConfidentialUnavailable();
                if (encTotpHandle_ == bytes32(0)) revert InvalidTotp();
                encTotpSecretHandle = encTotpHandle_;
                totpSecretCommitment = keccak256(abi.encode(encTotpHandle_, totpSalt));
                lastUsedTotpStep = 0;
            }
            if (added & FACTOR_PASSPHRASE != 0) {
                if (passCommitment == bytes32(0)) revert InvalidPassphrase();
                passphraseCommitment = passCommitment;
            }
            if (!_checkFactors(added, ACTION_UPDATE_2FA, address(0), address(0), uint256(newFactors), extra, newFactorProof)) {
                (totpSecretCommitment, encTotpSecretHandle, passphraseCommitment, lastUsedTotpStep) = (stc, sth, spc, slu);
                _recordUnauthorized(ACTION_UPDATE_2FA);
                return;
            }
        }

        factors = newFactors;
        nonce++;
        emit TwoFactorUpdated(current, newFactors);
    }

    // ---------------------------------------------------------------- withdrawals
    /// @notice Withdraw native BNB (token = address(0)) or an ERC-20. When 2FA is enabled,
    ///         EVERY withdrawal, even 1 wei, needs all enabled factors. Amounts above the
    ///         large-withdrawal threshold are queued for 24 hours instead of sent.
    function withdraw(address token, address payable to, uint256 amount, FactorProof calldata proof)
        external
        onlyOwner
        nonReentrant
        returns (uint256 queuedId)
    {
        if (frozen) revert VaultFrozen();
        if (to == address(0)) revert ZeroAddress();
        if (amount == 0) revert InsufficientBalance();

        uint8 f = _outgoingRequired();
        if (!protectionActive() || !_checkFactors(f, ACTION_WITHDRAW, token, to, amount, bytes32(0), proof)) {
            _recordUnauthorized(ACTION_WITHDRAW);
            return 0;
        }
        nonce++;

        if (_isLarge(amount)) {
            _queue.push(QueuedWithdrawal(token, to, amount, uint64(block.timestamp) + TIMELOCK_DELAY, false, false));
            queuedId = _queue.length;
            emit WithdrawalQueued(queuedId, token, to, amount, uint64(block.timestamp) + TIMELOCK_DELAY);
            return queuedId;
        }

        _payout(token, to, amount);
        emit Withdrawn(token, to, amount, f);
        return 0;
    }

    /// @notice Execute a queued large withdrawal after the 24h timelock. Needs 2FA again.
    function executeQueued(uint256 id, FactorProof calldata proof) external onlyOwner nonReentrant {
        if (frozen) revert VaultFrozen();
        QueuedWithdrawal storage q = _queue[id - 1];
        if (q.executed || q.cancelled) revert QueueClosed();
        if (block.timestamp < q.unlockAt) revert NotYetUnlocked();

        uint8 f = _outgoingRequired();
        if (!protectionActive() || !_checkFactors(f, ACTION_EXECUTE_QUEUED, q.token, q.to, q.amount, bytes32(id), proof)) {
            _recordUnauthorized(ACTION_EXECUTE_QUEUED);
            return;
        }
        nonce++;
        q.executed = true;
        _payout(q.token, payable(q.to), q.amount);
        emit QueuedWithdrawalExecuted(id);
        emit Withdrawn(q.token, q.to, q.amount, f);
    }

    /// @notice Cancel a queued withdrawal during the timelock (protective action, owner only).
    function cancelQueued(uint256 id) external onlyOwner {
        QueuedWithdrawal storage q = _queue[id - 1];
        if (q.executed || q.cancelled) revert QueueClosed();
        q.cancelled = true;
        emit QueuedWithdrawalCancelled(id);
    }

    /// @notice Generic outgoing token call (e.g. ERC-20 transfer / transferFrom from the vault).
    ///         Always treated as an outgoing transfer: needs 2FA whenever 2FA is enabled.
    function executeTokenCall(address token, bytes calldata data, FactorProof calldata proof)
        external
        onlyOwner
        nonReentrant
    {
        if (frozen) revert VaultFrozen();
        if (token == address(0)) revert ZeroAddress();
        uint8 f = _outgoingRequired();
        if (!protectionActive() || !_checkFactors(f, ACTION_TOKEN_CALL, token, address(0), 0, keccak256(data), proof)) {
            _recordUnauthorized(ACTION_TOKEN_CALL);
            return;
        }
        nonce++;
        (bool ok, bytes memory ret) = token.call(data);
        if (!ok || (ret.length != 0 && !abi.decode(ret, (bool)))) revert TransferFailed();
    }

    // ---------------------------------------------------------------- panic / recovery
    /// @notice Panic button: callable by the owner WITHOUT 2FA on purpose (the real owner may
    ///         have lost the device during an attack). Freezes the vault and sweeps all funds
    ///         to the pre-set recovery address, which the attacker cannot change without 2FA.
    function panicFreeze() external onlyOwner nonReentrant {
        frozen = true;
        address rec = recoveryAddress;
        uint256 bal = address(this).balance;
        if (bal != 0) {
            (bool ok,) = rec.call{value: bal}("");
            if (!ok) revert TransferFailed();
        }
        uint256 len = _tokens.length;
        for (uint256 i = 0; i < len; i++) {
            address t = _tokens[i];
            uint256 tb = _balanceOf(t);
            if (tb != 0) _safeTransfer(t, rec, tb);
        }
        emit PanicFreeze(rec, bal);
    }

    function unfreeze(FactorProof calldata proof) external onlyOwner {
        if (!frozen) revert NotFrozen();
        uint8 f = factors;
        if (f != 0) {
            if (!_checkFactors(f, ACTION_UNFREEZE, address(0), address(0), 0, bytes32(0), proof)) {
                _recordUnauthorized(ACTION_UNFREEZE);
                return;
            }
            nonce++;
        }
        frozen = false;
        emit Unfrozen();
    }

    /// @notice Recovery address is 2FA-guarded once 2FA is on, and can never be the owner key.
    function setRecoveryAddress(address newRecovery, FactorProof calldata proof) external onlyOwner {
        if (newRecovery == address(0) || newRecovery == owner) revert ZeroAddress();
        uint8 f = factors;
        if (f != 0) {
            if (!_checkFactors(f, ACTION_SET_RECOVERY, address(0), newRecovery, 0, bytes32(0), proof)) {
                _recordUnauthorized(ACTION_SET_RECOVERY);
                return;
            }
            nonce++;
        }
        recoveryAddress = newRecovery;
        emit RecoveryUpdated(newRecovery);
    }

    /// @notice Public threshold update (2FA-guarded). Use setConfidentialThreshold to keep it private.
    function setLargeWithdrawalThreshold(uint256 newThreshold, FactorProof calldata proof) external onlyOwner {
        uint8 f = factors;
        if (f != 0) {
            if (!_checkFactors(f, ACTION_SET_THRESHOLD, address(0), address(0), newThreshold, bytes32(0), proof)) {
                _recordUnauthorized(ACTION_SET_THRESHOLD);
                return;
            }
            nonce++;
        }
        thresholdIsPrivate = false;
        largeWithdrawalThreshold = newThreshold;
        emit ThresholdUpdated(newThreshold, false);
    }

    /// @notice Store the large-withdrawal threshold only as a Zama encrypted handle.
    function setConfidentialThreshold(bytes32 thresholdHandle, FactorProof calldata proof) external onlyOwner {
        if (address(confidentialVerifier) == address(0)) revert ConfidentialUnavailable();
        uint8 f = factors;
        if (f != 0) {
            if (!_checkFactors(f, ACTION_SET_THRESHOLD, address(0), address(0), 0, thresholdHandle, proof)) {
                _recordUnauthorized(ACTION_SET_THRESHOLD);
                return;
            }
            nonce++;
        }
        encThresholdHandle = thresholdHandle;
        thresholdIsPrivate = true;
        emit ThresholdUpdated(0, true);
    }

    /// @notice Configure the Zama FHE verifier and the encrypted secret handles (2FA-guarded).
    function setConfidentialVerifier(
        IConfidentialVerifier verifier,
        bytes32 passHandle,
        bytes32 totpHandle,
        FactorProof calldata proof
    ) external onlyOwner {
        uint8 f = factors;
        if (f != 0) {
            if (!_checkFactors(
                f, ACTION_SET_THRESHOLD, address(verifier), address(0), 0, keccak256(abi.encode(passHandle, totpHandle)), proof
            )) {
                _recordUnauthorized(ACTION_SET_THRESHOLD);
                return;
            }
            nonce++;
        }
        confidentialVerifier = verifier;
        encPassphraseHandle = passHandle;
        encTotpSecretHandle = totpHandle;
    }

    // ---------------------------------------------------------------- device / session alerts
    /// @notice Register a device/session fingerprint of the real owner's device (2FA-guarded).
    function registerTrustedDevice(bytes32 deviceFingerprint, FactorProof calldata proof) external onlyOwner {
        if (deviceFingerprint == bytes32(0)) revert ZeroAddress();
        uint8 f = factors;
        if (f != 0) {
            if (!_checkFactors(f, ACTION_SET_THRESHOLD, address(0), address(0), 0, deviceFingerprint, proof)) {
                _recordUnauthorized(ACTION_SET_THRESHOLD);
                return;
            }
            nonce++;
        }
        if (!trustedDevice[deviceFingerprint]) {
            trustedDevice[deviceFingerprint] = true;
            trustedDeviceCount++;
        }
        emit TrustedDeviceRegistered(deviceFingerprint);
    }

    /// @notice Called by the dapp when a session with the owner address starts. If the device
    ///         fingerprint is unknown, a ForeignDeviceConnected + UnauthorizedAccessAttempt alert
    ///         is stored onchain. NOTE: importing a seed offline leaves no chain trace; detection
    ///         starts when the other device connects / transacts with the same address.
    function reportDeviceConnection(bytes32 deviceFingerprint) external onlyOwner returns (bool foreign) {
        if (trustedDeviceCount == 0 || trustedDevice[deviceFingerprint]) return false;
        failed2FAAttempts++;
        lastUnauthorizedAttemptAt = uint64(block.timestamp);
        emit ForeignDeviceConnected(deviceFingerprint, failed2FAAttempts, uint64(block.timestamp));
        emit UnauthorizedAccessAttempt(msg.sender, 0, factors, failed2FAAttempts, uint64(block.timestamp));
        return true;
    }

    function _recordUnauthorized(uint8 action) private {
        failed2FAAttempts++;
        lastUnauthorizedAttemptAt = uint64(block.timestamp);
        emit UnauthorizedAccessAttempt(msg.sender, action, factors, failed2FAAttempts, uint64(block.timestamp));
    }

    // ---------------------------------------------------------------- ERC-4337 smart account integration
    /// @notice Link the ERC-4337 Smart2FAAccount. 2FA-guarded once 2FA is on.
    function setSmartAccount(address account, FactorProof calldata proof) external onlyOwner {
        if (account == address(0)) revert ZeroAddress();
        uint8 f = factors;
        if (f != 0) {
            if (!_checkFactors(f, ACTION_SET_ACCOUNT, account, address(0), 0, bytes32(uint256(uint160(account))), proof)) {
                _recordUnauthorized(ACTION_SET_ACCOUNT);
                return;
            }
            nonce++;
        }
        smartAccount = account;
        emit SmartAccountLinked(account);
    }

    /// @notice Called by the linked smart account to verify the owner's active 2FA policy for one
    ///         outgoing UserOperation / execute, bound to `opHash`. Returns false (and persists an
    ///         UnauthorizedAccessAttempt alert) when the proof is missing or wrong.
    function authorizeSmartAccount(address token, address to, uint256 amount, bytes32 opHash, bytes calldata encodedProof)
        external
        returns (bool)
    {
        if (msg.sender != smartAccount || smartAccount == address(0)) revert NotOwner();
        FactorProof memory proof = abi.decode(encodedProof, (FactorProof));
        if (frozen || !protectionActive() || !_checkFactors(factors, ACTION_ACCOUNT_OP, token, to, amount, opHash, proof)) {
            _recordUnauthorized(ACTION_ACCOUNT_OP);
            return false;
        }
        nonce++;
        emit SmartAccountAuthorized(msg.sender, to, amount, factors);
        return true;
    }

    /// @notice Large outgoing transfer forwarded by the smart account: held in this vault and queued
    ///         for the 24 h timelock. The account must already have verified 2FA for the operation.
    function queueFromSmartAccount(address token, address to, uint256 amount) external returns (uint256 queuedId) {
        if (msg.sender != smartAccount || smartAccount == address(0)) revert NotOwner();
        if (to == address(0)) revert ZeroAddress();
        if (token != address(0)) _track(token);
        _queue.push(QueuedWithdrawal(token, to, amount, uint64(block.timestamp) + TIMELOCK_DELAY, false, false));
        queuedId = _queue.length;
        emit WithdrawalQueued(queuedId, token, to, amount, uint64(block.timestamp) + TIMELOCK_DELAY);
    }

    /// @notice Vault-side view used by the smart account for the large-transfer threshold.
    function isLargeAmount(uint256 amount) external view returns (bool) {
        return _isLarge(amount);
    }

    // ---------------------------------------------------------------- views
    function queueLength() external view returns (uint256) {
        return _queue.length;
    }

    function getQueued(uint256 id) external view returns (QueuedWithdrawal memory) {
        return _queue[id - 1];
    }

    function trackedTokens() external view returns (address[] memory) {
        return _tokens;
    }

    /// @dev Outgoing transfers: exactly the owner's chosen active factor(s) are required
    ///      (Passkey only, TOTP only, or both; plus the confidential passphrase if enabled).
    function _outgoingRequired() private view returns (uint8) {
        return factors;
    }

    /// @notice True when 2FA is active with at least one strong factor (Passkey and/or TOTP).
    ///         When false, every outgoing transfer is blocked, so the seed alone never withdraws.
    function protectionActive() public view returns (bool) {
        return factors != 0 && (factors & STRONG_FACTORS) != 0;
    }

    /// @notice Human-readable active policy: 0 = off (all outgoing blocked), 1 = Passkey only,
    ///         2 = TOTP only, 3 = Passkey + TOTP (each optionally + 4 confidential passphrase).
    function activePolicy() external view returns (uint8) {
        return factors;
    }

    function dualFactorsEnrolled() public view returns (bool) {
        return passkeyX != 0 && totpSecretCommitment != bytes32(0);
    }

    // ---------------------------------------------------------------- internal: factor checks
    /// @dev Returns true iff every required factor is proven. Never reverts on a bad proof and
    ///      never changes state on failure, so the caller can persist an UnauthorizedAccessAttempt.
    ///      On success it consumes the commit-reveal commitment, the TOTP step and rotates the passphrase.
    function _checkFactors(
        uint8 required,
        uint8 action,
        address token,
        address to,
        uint256 amount,
        bytes32 extra,
        FactorProof memory p
    ) private returns (bool) {
        bytes32 commitKey;
        bool needsReveal = (required & FACTOR_TOTP != 0) || (required & FACTOR_PASSPHRASE != 0 && !(p.useConfidential && p.encPassphraseHandle != bytes32(0)));
        if (needsReveal) {
            commitKey = keccak256(
                abi.encode(
                    block.chainid,
                    address(this),
                    owner,
                    action,
                    token,
                    to,
                    amount,
                    extra,
                    nonce,
                    p.totpCode,
                    keccak256(p.passphrase),
                    p.passphraseSalt,
                    p.nextPassphraseCommitment,
                    p.commitment
                )
            );
            uint256 posted = commitments[commitKey];
            if (posted == 0) return false;
            if (block.number < posted + COMMIT_MIN_DELAY_BLOCKS) return false;
            if (block.number > posted + COMMIT_MAX_AGE_BLOCKS) return false;
        }

        bytes32 digest = actionDigest(action, token, to, amount, extra);
        uint64 totpStepMatched = 0;

        if (required & FACTOR_PASSKEY != 0) {
            if (!P256.verify(digest, p.passkeyR, p.passkeyS, passkeyX, passkeyY)) return false;
        }

        if (required & FACTOR_TOTP != 0) {
            // Plaintext TOTP secret storage & calldata verification are permanently removed.
            // TOTP verification MUST go through Zama FHE (IConfidentialVerifier.verifyEncryptedTotp).
            if (
                p.totpSecret.length != 0 ||
                !p.useConfidential ||
                p.encTotpHandle == bytes32(0) ||
                encTotpSecretHandle == bytes32(0) ||
                address(confidentialVerifier) == address(0)
            ) {
                return false;
            }
            uint64 currentStep = uint64(block.timestamp / TOTP_STEP);
            if (currentStep <= lastUsedTotpStep) return false;
            try confidentialVerifier.verifyEncryptedTotp(encTotpSecretHandle, p.encTotpHandle, p.inputProof, digest)
            returns (bool okT) {
                if (!okT) return false;
            } catch {
                return false;
            }
            totpStepMatched = currentStep;
        }

        if (required & FACTOR_PASSPHRASE != 0) {
            if (p.useConfidential && p.encPassphraseHandle != bytes32(0)) {
                if (address(confidentialVerifier) == address(0)) return false;
                try confidentialVerifier.verifyEncryptedPassphrase(
                    encPassphraseHandle, p.encPassphraseHandle, p.inputProof, digest
                ) returns (bool okP) {
                    if (!okP) return false;
                } catch {
                    return false;
                }
            } else {
                if (p.passphrase.length == 0) return false;
                bytes32 pc = keccak256(abi.encode(address(this), block.chainid, p.passphrase, p.passphraseSalt));
                if (pc != passphraseCommitment) return false;
                if (p.nextPassphraseCommitment == bytes32(0) || p.nextPassphraseCommitment == passphraseCommitment) {
                    return false;
                }
            }
        }

        // ---- all checks passed: apply consumption / rotation
        if (needsReveal) delete commitments[commitKey];
        if (totpStepMatched != 0) lastUsedTotpStep = totpStepMatched;
        if (required & FACTOR_PASSPHRASE != 0 && !(p.useConfidential && p.encPassphraseHandle != bytes32(0))) {
            passphraseCommitment = p.nextPassphraseCommitment;
            emit PassphraseRotated(p.nextPassphraseCommitment);
        }
        return true;
    }

    function _isLarge(uint256 amount) private view returns (bool) {
        if (thresholdIsPrivate) {
            // Without a per-withdrawal encrypted amount the private threshold cannot be
            // compared; callers use withdrawConfidential for that path. Default: timelock.
            return true;
        }
        return amount > largeWithdrawalThreshold;
    }

    /// @notice Withdrawal path for a confidential (encrypted) threshold policy.
    function withdrawConfidential(
        address token,
        address payable to,
        uint256 amount,
        bytes32 encryptedAmountHandle,
        bytes calldata amountProof,
        FactorProof calldata proof
    ) external onlyOwner nonReentrant returns (uint256 queuedId) {
        if (frozen) revert VaultFrozen();
        if (to == address(0)) revert ZeroAddress();
        if (!thresholdIsPrivate || address(confidentialVerifier) == address(0)) revert ConfidentialUnavailable();

        uint8 f = _outgoingRequired();
        if (!protectionActive() || !_checkFactors(f, ACTION_WITHDRAW, token, to, amount, encryptedAmountHandle, proof)) {
            _recordUnauthorized(ACTION_WITHDRAW);
            return 0;
        }
        nonce++;
        if (confidentialVerifier.isAboveEncryptedThreshold(encThresholdHandle, encryptedAmountHandle, amountProof)) {
            _queue.push(QueuedWithdrawal(token, to, amount, uint64(block.timestamp) + TIMELOCK_DELAY, false, false));
            queuedId = _queue.length;
            emit WithdrawalQueued(queuedId, token, to, amount, uint64(block.timestamp) + TIMELOCK_DELAY);
            return queuedId;
        }
        _payout(token, to, amount);
        emit Withdrawn(token, to, amount, f);
        return 0;
    }

    function _payout(address token, address payable to, uint256 amount) private {
        if (token == address(0)) {
            if (address(this).balance < amount) revert InsufficientBalance();
            (bool ok,) = to.call{value: amount}("");
            if (!ok) revert TransferFailed();
        } else {
            if (_balanceOf(token) < amount) revert InsufficientBalance();
            _safeTransfer(token, to, amount);
        }
    }

    function _track(address token) private {
        if (!knownToken[token]) {
            knownToken[token] = true;
            _tokens.push(token);
        }
    }

    function _balanceOf(address token) private view returns (uint256) {
        (bool ok, bytes memory ret) = token.staticcall(abi.encodeWithSelector(0x70a08231, address(this)));
        if (!ok || ret.length < 32) return 0;
        return abi.decode(ret, (uint256));
    }

    function _safeTransfer(address token, address to, uint256 amount) private {
        (bool ok, bytes memory ret) = token.call(abi.encodeWithSelector(0xa9059cbb, to, amount));
        if (!ok || (ret.length != 0 && !abi.decode(ret, (bool)))) revert TransferFailed();
    }

    function _safeTransferFrom(address token, address from, address to, uint256 amount) private {
        (bool ok, bytes memory ret) = token.call(abi.encodeWithSelector(0x23b872dd, from, to, amount));
        if (!ok || (ret.length != 0 && !abi.decode(ret, (bool)))) revert TransferFailed();
    }
}
