// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.31;

/// @title IERC20Minimal — Minimal ERC-20 Balance & Allowance View Interface
interface IERC20Minimal {
    function balanceOf(address account) external view returns (uint256);
    function allowance(address owner, address spender) external view returns (uint256);
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
}

/// @title IERC1271 — Standard Contract Signature Verification (ERC-1271)
interface IERC1271 {
    function isValidSignature(bytes32 hash, bytes calldata signature)
        external
        view
        returns (bytes4 magicValue);
}

/// @title ICaveatEnforcer — ERC-7710 Delegation Framework Caveat Enforcer Hook Interface
interface ICaveatEnforcer {
    function beforeHook(
        bytes calldata terms,
        bytes calldata args,
        bytes32 mode,
        bytes calldata executionCalldata,
        bytes32 delegationHash,
        address delegator,
        address redeemer
    ) external;

    function afterHook(
        bytes calldata terms,
        bytes calldata args,
        bytes32 mode,
        bytes calldata executionCalldata,
        bytes32 delegationHash,
        address delegator,
        address redeemer
    ) external;
}

/// @title IERC8004ValidationRegistry — Minimal ERC-8004 Validation Registry Interface
interface IERC8004ValidationRegistry {
    function validationRequest(
        address validatorAddress,
        uint256 agentId,
        string calldata requestURI,
        bytes32 requestHash
    ) external;

    function validationResponse(
        bytes32 requestHash,
        uint8 response,
        string calldata responseURI,
        bytes32 responseHash,
        string calldata tag
    ) external;
}

/// @title IDESTAView — Minimal Read-Only View of Paper 1 (`IDESTA`) Telemetry Continuity State
/// @notice Enables cyber-physical pre-condition gating without coupling core `IPAER` to IoT dependencies.
interface IDESTAView {
    struct PackedState {
        bytes12 head96;
        uint40  epoch;
        uint48  cumulativeGaps;
        uint40  cumulativeExcursions;
        uint32  cfg;
    }

    function getDeviceState(bytes32 deviceId) external view returns (PackedState memory state);
    function rootOf(bytes32 deviceId) external view returns (bytes32);
}
