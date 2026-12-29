// SPDX-License-Identifier: LicenseRef-AllRightsReserved
// Copyright (c) 2026 XQ. All Rights Reserved.
// Licensed under the "All Rights Reserved - Source-Available for Hackathon Judging &
// Non-Commercial Evaluation Only" license in the LICENSE file. No MIT / Apache / permissive license.
pragma solidity ^0.8.24;

/// @title IPostQuantumVerifier - modular post-quantum signature verifier interface
/// @notice Implemented by EthFalconVerifierAdapter (Falcon-512 / ETHFALCON). Future ML-DSA (Dilithium)
///         or SLH-DSA (SPHINCS+) adapters can implement the same interface and be plugged into
///         Smart2FAAccount without changing the account logic.
/// @dev Verification is pure on-chain Solidity: no server, no oracle, no off-chain callback.
interface IPostQuantumVerifier {
    /// @param message   the signed message (Smart2FAAccount passes the 32-byte domain-separated digest)
    /// @param signature scheme-specific signature bytes (ETHFALCON: salt (40 bytes) || s2 (32 x 32-byte words))
    /// @param publicKey scheme-specific public key bytes (ETHFALCON: abi.encode(uint256[] ntth), 1088 bytes)
    /// @return true iff the signature is valid for (message, publicKey). MUST NOT revert on malformed input.
    function verify(bytes calldata message, bytes calldata signature, bytes calldata publicKey)
        external
        view
        returns (bool);

    /// @notice Human-readable scheme identifier, e.g. "ETHFALCON-512".
    function scheme() external pure returns (string memory);
}
