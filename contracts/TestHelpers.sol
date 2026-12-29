// SPDX-License-Identifier: LicenseRef-AllRightsReserved
// Copyright (c) 2026 XQ. All Rights Reserved.
// Test-only helpers (not deployed as part of the product).
pragma solidity ^0.8.24;

import {IConfidentialVerifier} from "./Locked2FAVault.sol";

/// @notice Local stand-in for a Zama FHEVM verifier / coprocessor.
/// @dev Real FHEVM keeps plaintexts off-chain and compares ciphertexts homomorphically.
///      This mock models the *interface*: it maps opaque bytes32 handles to plaintexts that
///      only the "coprocessor" knows, checks the input proof binds the handle to the action
///      digest, and makes every input handle single-use (replay protection).
contract MockConfidentialVerifier is IConfidentialVerifier {
    mapping(bytes32 => uint256) private _plain;
    mapping(bytes32 => bool) public consumed;

    event HandleRegistered(bytes32 indexed handle);
    event Dbg(uint8 code, bytes32 a, bytes32 b);

    /// @dev Test harness registers what an encrypted handle decrypts to (coprocessor side).
    function registerHandle(bytes32 handle, uint256 plaintext) external {
        _plain[handle] = plaintext;
        emit HandleRegistered(handle);
    }

    function _open(bytes32 handle, bytes calldata inputProof, bytes32 actionDigest) private returns (uint256) {
        if (consumed[handle]) { emit Dbg(1, handle, actionDigest); revert("handle replay"); }
        bytes32 expected = keccak256(abi.encode(handle, actionDigest));
        bool validProof = (inputProof.length == 32 && bytes32(inputProof) == expected)
            || (inputProof.length == 64 && (bytes32(inputProof[:32]) == expected || bytes32(inputProof[32:64]) == expected));
        if (!validProof) { emit Dbg(2, inputProof.length >= 32 ? bytes32(inputProof[:32]) : bytes32(0), expected); revert("bad input proof"); }
        consumed[handle] = true;
        return _plain[handle];
    }

    function verifyEncryptedPassphrase(bytes32 stored, bytes32 input, bytes calldata inputProof, bytes32 actionDigest)
        external
        returns (bool)
    {
        uint256 v = _open(input, inputProof, actionDigest);
        return v != 0 && v == _plain[stored];
    }

    function verifyEncryptedTotp(bytes32 storedSecret, bytes32 input, bytes calldata inputProof, bytes32 actionDigest)
        external
        returns (bool)
    {
        uint256 v = _open(input, inputProof, actionDigest);
        return v != 0 && v == _plain[storedSecret];
    }

    function isAboveEncryptedThreshold(bytes32 storedThreshold, bytes32 encryptedAmount, bytes calldata inputProof)
        external
        returns (bool)
    {
        require(!consumed[encryptedAmount], "handle replay");
        require(inputProof.length == 32 && bytes32(inputProof) == keccak256(abi.encode(encryptedAmount, storedThreshold)), "bad input proof");
        consumed[encryptedAmount] = true;
        return _plain[encryptedAmount] > _plain[storedThreshold];
    }
}

contract MockERC20 {
    string public name = "Confidential Test USD";
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        require(balanceOf[msg.sender] >= amount, "bal");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        require(balanceOf[from] >= amount, "bal");
        require(allowance[from][msg.sender] >= amount, "allow");
        allowance[from][msg.sender] -= amount;
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}

import {PackedUserOperation, IAccount} from "./Smart2FAAccount.sol";

/// @notice Minimal local stand-in for the ERC-4337 v0.7 EntryPoint (tests only):
///         calls validateUserOp, then runs the UserOperation callData only if validation succeeded.
contract MockEntryPoint {
    event Handled(address indexed sender, uint256 validationData, bool executed);

    function handleOps(PackedUserOperation calldata op, bytes32 userOpHash) external returns (uint256 validationData, bool executed) {
        validationData = IAccount(op.sender).validateUserOp(op, userOpHash, 0);
        if (validationData == 0) {
            (executed,) = op.sender.call(op.callData);
        }
        emit Handled(op.sender, validationData, executed);
    }

    function getNonce(address, uint192) external pure returns (uint256) {
        return 0;
    }

    function depositTo(address) external payable {}

    function balanceOf(address) external view returns (uint256) {
        return address(this).balance;
    }
}
