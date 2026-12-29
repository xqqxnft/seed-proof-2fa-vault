// SPDX-License-Identifier: LicenseRef-AllRightsReserved
// Copyright (c) 2026 XQ. All Rights Reserved.
// Licensed under the "All Rights Reserved - Source-Available for Hackathon Judging &
// Non-Commercial Evaluation Only" license in the LICENSE file. No MIT / Apache / permissive license.
pragma solidity ^0.8.24;

import {IPostQuantumVerifier} from "./IPostQuantumVerifier.sol";
import {ZKNOX_ethfalcon} from "./vendor/ethfalcon/ZKNOX_ethfalcon.sol";

/// @title EthFalconVerifierAdapter - wraps the real ZKNox ETHFALCON (Falcon-512, Keccak-CTR) verifier
/// @notice Stateless, immutable adapter. It decodes the canonical ETHFALCON encodings and calls the
///         unmodified upstream ZKNOX_ethfalcon.verify(h, salt, s2, ntth) pure on-chain verification.
///         Malformed input returns false instead of reverting, so callers get a clean boolean.
/// @dev Encodings (ZKNox ETHFALCON, compacted form):
///      - publicKey = abi.encode(uint256[] ntth): 0x20 || 32 || 32 words, each word packs 16 big-endian
///        16-bit coefficients of the NTT-domain public key (1088 bytes). Every coefficient must be < q.
///      - signature = salt (40 bytes) || s2 (32 words = 1024 bytes), 1064 bytes total.
///      Upstream ZKNox code is MIT licensed; see THIRD_PARTY_NOTICES.md. This adapter is (c) 2026 XQ.
contract EthFalconVerifierAdapter is IPostQuantumVerifier {
    uint256 public constant SALT_LEN = 40;
    uint256 public constant SIG_LEN = 40 + 32 * 32; // 1064
    uint256 public constant PK_LEN = 64 + 32 * 32; // 1088

    ZKNOX_ethfalcon public immutable ethfalcon;

    constructor(ZKNOX_ethfalcon ethfalcon_) {
        require(address(ethfalcon_) != address(0), "zero verifier");
        ethfalcon = ethfalcon_;
    }

    function scheme() external pure returns (string memory) {
        return "ETHFALCON-512";
    }

    function verify(bytes calldata message, bytes calldata signature, bytes calldata publicKey)
        external
        view
        returns (bool)
    {
        if (signature.length != SIG_LEN || publicKey.length != PK_LEN) return false;
        // canonical abi.encode(uint256[] ntth) header: offset 0x20, length 32
        if (uint256(bytes32(publicKey[0:32])) != 0x20 || uint256(bytes32(publicKey[32:64])) != 32) return false;

        bytes memory salt = signature[0:SALT_LEN];
        uint256[] memory s2 = new uint256[](32);
        uint256[] memory ntth = new uint256[](32);
        for (uint256 i = 0; i < 32; i++) {
            s2[i] = uint256(bytes32(signature[SALT_LEN + 32 * i:SALT_LEN + 32 * i + 32]));
            ntth[i] = uint256(bytes32(publicKey[64 + 32 * i:64 + 32 * i + 32]));
        }
        try ethfalcon.verify(message, salt, s2, ntth) returns (bool ok) {
            return ok;
        } catch {
            return false;
        }
    }
}
