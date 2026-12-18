// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.31;

import {IPAER} from "../interfaces/IPAER.sol";
import {ICaveatEnforcer, IERC20Minimal} from "../interfaces/IExternalStandards.sol";

/// @title ERC7710ReceiptEnforcer — ERC-7710 / EIP-7702 Caveat Enforcer Adapter for PAER
/// @notice Bridges ERC-7710 DelegationManager `beforeHook` / `afterHook` execution into PAER's
///         O(1) authority-closed receipt chain using EIP-1153 transient balance/allowance snapshots.
contract ERC7710ReceiptEnforcer is ICaveatEnforcer {
    IPAER   public immutable paer;
    address public immutable delegationManager;

    address public constant NATIVE_RETURN_SENTINEL = 0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE;

    uint32 internal constant FLAG_STRICT_INDIRECT_LOCK = 0x8000;

    uint16 internal constant LEAF_ALLOW_BOUNDED_APPROVE = 0x0001;
    uint16 internal constant LEAF_PIN_FIRST_ARG_ADDR    = 0x0004;

    bytes4 internal constant SEL_ERC20_APPROVE         = 0x095ea7b3;
    bytes4 internal constant SEL_INCREASE_ALLOWANCE    = 0x39509351;
    bytes4 internal constant SEL_SET_APPROVAL_FOR_ALL  = 0xa22cb465;
    bytes4 internal constant SEL_ERC2612_PERMIT        = 0xd505accf;
    bytes4 internal constant SEL_PERMIT2_APPROVE       = 0x87517c45;
    bytes4 internal constant SEL_PERMIT2_PERMIT_SINGLE = 0x2b67b570;
    bytes4 internal constant SEL_PERMIT2_PERMIT_BATCH  = 0x30f28b7a;

    // EIP-1153 Transient Storage Slots (keccak256("PAER_7710_TSTORE_V1") + offset)
    uint256 internal constant TSLOT_HOOK_LOCK   = 0x94b1e8c7f3a250194d6e83c2a1b07f5e4d3c2b1a09f8e7d6c5b4a39281706000;
    uint256 internal constant TSLOT_CTX_HASH    = 0x94b1e8c7f3a250194d6e83c2a1b07f5e4d3c2b1a09f8e7d6c5b4a39281706001;
    uint256 internal constant TSLOT_SPEND_PRE   = 0x94b1e8c7f3a250194d6e83c2a1b07f5e4d3c2b1a09f8e7d6c5b4a39281706002;
    uint256 internal constant TSLOT_ALLOW_PRE   = 0x94b1e8c7f3a250194d6e83c2a1b07f5e4d3c2b1a09f8e7d6c5b4a39281706003;
    uint256 internal constant TSLOT_RET_PRE     = 0x94b1e8c7f3a250194d6e83c2a1b07f5e4d3c2b1a09f8e7d6c5b4a39281706004;
    uint256 internal constant TSLOT_WATCH_SPEND = 0x94b1e8c7f3a250194d6e83c2a1b07f5e4d3c2b1a09f8e7d6c5b4a39281706005;

    error OnlyDelegationManager(address caller);
    error UnsupportedExecutionMode(bytes32 mode);
    error MalformedExecutionCalldata();
    error HookReentrancyOrMismatch();
    error MandateDelegatorMismatch(bytes32 expectedRotRoot, address expectedVault);
    error ExecutionIntentMismatch();

    constructor(IPAER _paer, address _delegationManager) {
        paer = _paer;
        delegationManager = _delegationManager;
    }

    /// @inheritdoc ICaveatEnforcer
    function beforeHook(
        bytes calldata terms,
        bytes calldata args,
        bytes32 mode,
        bytes calldata executionCalldata,
        bytes32 delegationHash,
        address delegator,
        address /*redeemer*/
    ) external override {
        if (msg.sender != delegationManager) revert OnlyDelegationManager(msg.sender);
        if (mode != bytes32(0)) revert UnsupportedExecutionMode(mode);
        if (terms.length != 32 || executionCalldata.length < 52) revert MalformedExecutionCalldata();

        uint256 locked;
        assembly ("memory-safe") { locked := tload(TSLOT_HOOK_LOCK) }
        if (locked != 0) revert HookReentrancyOrMismatch();

        bytes32 pinnedRotRoot = abi.decode(terms, (bytes32));
        (
            IPAER.ActionIntent memory intent,
            IPAER.PolicyLeaf memory leaf,
            bytes32[] memory _unusedProof,
            bytes memory _unusedSig
        ) = abi.decode(args, (IPAER.ActionIntent, IPAER.PolicyLeaf, bytes32[], bytes));
        _unusedProof;
        _unusedSig;

        if (
            pinnedRotRoot == bytes32(0)
                || paer.rotationRootOf(intent.mandateId) != pinnedRotRoot
                || paer.vaultOf(intent.mandateId) != delegator
        ) {
            revert MandateDelegatorMismatch(pinnedRotRoot, delegator);
        }

        address execTarget = address(bytes20(executionCalldata[0:20]));
        uint256 execValue  = uint256(bytes32(executionCalldata[20:52]));
        bytes calldata innerData = executionCalldata[52:];

        if (
            execTarget != intent.target
                || execTarget != leaf.target
                || execValue != intent.callValue
                || keccak256(innerData) != intent.calldataHash
        ) {
            revert ExecutionIntentMismatch();
        }

        IPAER.PackedMandateState memory st = paer.getMandateState(intent.mandateId);
        bytes4 sel = _validateInnerCalldata(st.cfg, execValue, leaf, innerData);

        address watchedSpender = (sel == SEL_ERC20_APPROVE && leaf.spendAsset == leaf.target)
            ? leaf.recipient
            : leaf.target;

        uint256 spendPre;
        uint256 allowPre;
        uint256 retPre;

        if (leaf.spendAsset == address(0)) {
            spendPre = delegator.balance;
        } else {
            spendPre = IERC20Minimal(leaf.spendAsset).balanceOf(delegator);
            if (watchedSpender != address(0)) {
                allowPre = IERC20Minimal(leaf.spendAsset).allowance(delegator, watchedSpender);
            }
        }
        if (leaf.returnAsset != address(0)) {
            retPre = leaf.returnAsset == NATIVE_RETURN_SENTINEL
                ? delegator.balance
                : IERC20Minimal(leaf.returnAsset).balanceOf(delegator);
        }

        bytes32 ctxHash = keccak256(
            abi.encode(delegationHash, delegator, keccak256(terms), keccak256(args), keccak256(executionCalldata))
        );
        uint256 wSpenderU = uint256(uint160(watchedSpender));

        assembly ("memory-safe") {
            tstore(TSLOT_HOOK_LOCK, 1)
            tstore(TSLOT_CTX_HASH, ctxHash)
            tstore(TSLOT_SPEND_PRE, spendPre)
            tstore(TSLOT_ALLOW_PRE, allowPre)
            tstore(TSLOT_RET_PRE, retPre)
            tstore(TSLOT_WATCH_SPEND, wSpenderU)
        }
    }

    /// @inheritdoc ICaveatEnforcer
    function afterHook(
        bytes calldata terms,
        bytes calldata args,
        bytes32 mode,
        bytes calldata executionCalldata,
        bytes32 delegationHash,
        address delegator,
        address /*redeemer*/
    ) external override {
        if (msg.sender != delegationManager) revert OnlyDelegationManager(msg.sender);
        if (mode != bytes32(0)) revert UnsupportedExecutionMode(mode);

        uint256 locked;
        bytes32 storedCtx;
        uint256 spendPre;
        uint256 allowPre;
        uint256 retPre;
        uint256 wSpenderU;

        assembly ("memory-safe") {
            locked    := tload(TSLOT_HOOK_LOCK)
            storedCtx := tload(TSLOT_CTX_HASH)
            spendPre  := tload(TSLOT_SPEND_PRE)
            allowPre  := tload(TSLOT_ALLOW_PRE)
            retPre    := tload(TSLOT_RET_PRE)
            wSpenderU := tload(TSLOT_WATCH_SPEND)

            tstore(TSLOT_HOOK_LOCK, 0)
            tstore(TSLOT_CTX_HASH, 0)
            tstore(TSLOT_SPEND_PRE, 0)
            tstore(TSLOT_ALLOW_PRE, 0)
            tstore(TSLOT_RET_PRE, 0)
            tstore(TSLOT_WATCH_SPEND, 0)
        }

        bytes32 expectedCtx = keccak256(
            abi.encode(delegationHash, delegator, keccak256(terms), keccak256(args), keccak256(executionCalldata))
        );
        if (locked != 1 || storedCtx != expectedCtx) revert HookReentrancyOrMismatch();

        (
            IPAER.ActionIntent memory intent,
            IPAER.PolicyLeaf memory leaf,
            bytes32[] memory policyProof,
            bytes memory agentSig
        ) = abi.decode(args, (IPAER.ActionIntent, IPAER.PolicyLeaf, bytes32[], bytes));

        bytes calldata innerData = executionCalldata[52:];
        bytes4 sel = innerData.length == 0 ? bytes4(0) : bytes4(innerData[0:4]);

        address watchedSpender = address(uint160(wSpenderU));
        uint256 spendPost;
        uint256 allowPost;
        if (leaf.spendAsset == address(0)) {
            spendPost = delegator.balance;
        } else {
            spendPost = IERC20Minimal(leaf.spendAsset).balanceOf(delegator);
            if (watchedSpender != address(0)) {
                allowPost = IERC20Minimal(leaf.spendAsset).allowance(delegator, watchedSpender);
            }
        }

        uint256 effOutflow = (spendPre > spendPost ? spendPre - spendPost : 0)
            + (allowPost > allowPre ? allowPost - allowPre : 0);

        uint256 retInflow;
        if (leaf.returnAsset != address(0)) {
            uint256 retPost = leaf.returnAsset == NATIVE_RETURN_SENTINEL
                ? delegator.balance
                : IERC20Minimal(leaf.returnAsset).balanceOf(delegator);
            retInflow = retPost > retPre ? retPost - retPre : 0;
        }

        paer.commitEnforcedAction(intent, leaf, policyProof, sel, effOutflow, retInflow, agentSig);
    }

    function _validateInnerCalldata(
        uint32 cfg,
        uint256 callValue,
        IPAER.PolicyLeaf memory leaf,
        bytes calldata innerData
    ) internal pure returns (bytes4 sel) {
        if (leaf.spendAsset != address(0) && callValue != 0) {
            revert IPAER.NativeValueNotAuthorized(callValue);
        }
        if (innerData.length == 0) {
            if (leaf.selector != bytes4(0) || leaf.spendAsset != address(0)) {
                revert IPAER.InvalidCalldataSelector();
            }
            if (leaf.recipient != address(0) && leaf.target != leaf.recipient) {
                revert IPAER.RecipientMismatch(leaf.recipient, leaf.target);
            }
            return bytes4(0);
        }
        if (innerData.length < 4) revert IPAER.InvalidCalldataSelector();
        sel = bytes4(innerData[0:4]);
        if (sel == bytes4(0) || sel != leaf.selector) revert IPAER.InvalidCalldataSelector();

        if ((cfg & FLAG_STRICT_INDIRECT_LOCK) != 0) {
            bool isIndirect = (sel == SEL_ERC20_APPROVE)
                || (sel == SEL_INCREASE_ALLOWANCE)
                || (sel == SEL_SET_APPROVAL_FOR_ALL)
                || (sel == SEL_ERC2612_PERMIT)
                || (sel == SEL_PERMIT2_APPROVE)
                || (sel == SEL_PERMIT2_PERMIT_SINGLE)
                || (sel == SEL_PERMIT2_PERMIT_BATCH);
            if (isIndirect) {
                bool okApprove = (sel == SEL_ERC20_APPROVE)
                    && ((leaf.leafFlags & LEAF_ALLOW_BOUNDED_APPROVE) != 0)
                    && (innerData.length == 68)
                    && (leaf.spendAsset == leaf.target)
                    && (leaf.recipient != address(0));
                if (!okApprove) revert IPAER.IndirectAuthorityBlocked(sel);
                address spender = _decodeCleanAddr(innerData[4:36]);
                if (spender != leaf.recipient) revert IPAER.RecipientMismatch(leaf.recipient, spender);
            }
        }
        if (leaf.recipient != address(0) && (leaf.leafFlags & LEAF_PIN_FIRST_ARG_ADDR) != 0) {
            if (innerData.length < 36) revert IPAER.InvalidCalldataSelector();
            address arg0 = _decodeCleanAddr(innerData[4:36]);
            if (arg0 != leaf.recipient) revert IPAER.RecipientMismatch(leaf.recipient, arg0);
        }
    }

    function _decodeCleanAddr(bytes calldata word32) internal pure returns (address) {
        uint256 raw = uint256(bytes32(word32));
        if ((raw >> 160) != 0) revert IPAER.InvalidCalldataSelector();
        return address(uint160(raw));
    }
}
