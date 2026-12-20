// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.31;

import {IPAER} from "../interfaces/IPAER.sol";
import {ICaveatEnforcer, IERC20Minimal} from "../interfaces/IExternalStandards.sol";

/// @title ERC7710ReceiptEnforcer -- ERC-7710 / EIP-7702 Caveat Enforcer Adapter for PAER
/// @notice Bridges ERC-7710 DelegationManager `beforeHook` / `afterHook` execution into PAER's
///         O(1) authority-closed receipt chain using EIP-1153 transient snapshots and calldata-deduplicated
///         `CompactIntent` reconstruction from ERC-7579 `executionCalldata`.
contract ERC7710ReceiptEnforcer is ICaveatEnforcer {
    /// @notice Deduplicated single-sig intent payload omitting `target`, `callValue`, and `calldataHash`
    ///         (reconstructed directly from ERC-7579 `executionCalldata` to save 96 B of ABI calldata).
    struct CompactIntent {
        bytes32 mandateId;
        uint64  seq;
        bytes32 prevReceiptHead;
        bytes32 intentHash;
        uint256 maxRawOutflow;
        uint256 minRawReturn;
        uint8   daMode;
        bytes32 daCommitment;
    }

    IPAER   public immutable paer;
    address public immutable delegationManager;

    address public constant NATIVE_RETURN_SENTINEL = 0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE;

    uint8 internal constant DA_NONE  = 0x00;
    uint8 internal constant DA_CIDV1 = 0x02;

    uint32 internal constant FLAG_REQUIRE_COUNTERPARTY_SIG = 0x2000;
    uint32 internal constant FLAG_STRICT_INDIRECT_LOCK     = 0x8000;

    uint16 internal constant LEAF_ALLOW_BOUNDED_APPROVE = 0x0001;
    uint16 internal constant LEAF_PIN_FIRST_ARG_ADDR    = 0x0004;

    bytes4 internal constant SEL_ERC20_APPROVE            = 0x095ea7b3;
    bytes4 internal constant SEL_INCREASE_ALLOWANCE       = 0x39509351;
    bytes4 internal constant SEL_SET_APPROVAL_FOR_ALL     = 0xa22cb465;
    bytes4 internal constant SEL_ERC2612_PERMIT           = 0xd505accf;
    bytes4 internal constant SEL_DAI_PERMIT               = 0x8fcbaf0c;
    bytes4 internal constant SEL_PERMIT2_APPROVE          = 0x87517c45;
    bytes4 internal constant SEL_PERMIT2_PERMIT_SINGLE    = 0x2b67b570;
    bytes4 internal constant SEL_PERMIT2_PERMIT_BATCH     = 0x2a2d80d1;
    bytes4 internal constant SEL_PERMIT2_XFER_SINGLE      = 0x30f28b7a;
    bytes4 internal constant SEL_PERMIT2_XFER_BATCH       = 0xedd9444b;
    bytes4 internal constant SEL_PERMIT2_WITNESS_SINGLE   = 0x137c29fe;
    bytes4 internal constant SEL_PERMIT2_WITNESS_BATCH    = 0xfe8ec1a7;
    bytes4 internal constant SEL_ERC6909_SET_OPERATOR     = 0x558a7297;
    bytes4 internal constant SEL_ERC777_AUTH_OPERATOR     = 0x959b8c3f;
    bytes4 internal constant SEL_AAVE_APPROVE_DELEGATION  = 0xc04a8a10;
    bytes4 internal constant SEL_AAVE_DELEGATION_WITH_SIG = 0x0b52d558;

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
        if (terms.length != 32 || executionCalldata.length < 52 || args.length < 608) {
            revert MalformedExecutionCalldata();
        }

        uint256 locked;
        assembly ("memory-safe") { locked := tload(TSLOT_HOOK_LOCK) }
        if (locked != 0 || paer.getActiveContext().locked) revert HookReentrancyOrMismatch();

        bytes32 pinnedRotRoot = abi.decode(terms, (bytes32));
        // Static-prefix decode: CompactIntent (8 words = 256 B) + PolicyLeaf (9 words = 288 B) = 544 B
        (CompactIntent memory ci, IPAER.PolicyLeaf memory leaf) =
            abi.decode(args[0:544], (CompactIntent, IPAER.PolicyLeaf));

        if (
            pinnedRotRoot == bytes32(0)
                || paer.rotationRootOf(ci.mandateId) != pinnedRotRoot
                || paer.vaultOf(ci.mandateId) != delegator
        ) {
            revert MandateDelegatorMismatch(pinnedRotRoot, delegator);
        }

        address execTarget = address(bytes20(executionCalldata[0:20]));
        uint256 execValue  = uint256(bytes32(executionCalldata[20:52]));
        bytes calldata innerData = executionCalldata[52:];
        if (execTarget != leaf.target) revert ExecutionIntentMismatch();

        IPAER.PackedMandateState memory st = paer.getMandateState(ci.mandateId);
        _validateCompactEnvelope(ci.mandateId, st.cfg, ci.daMode, ci.daCommitment);
        _validateInnerCalldata(st.cfg, execValue, ci.maxRawOutflow, leaf, innerData);

        address watchedSpender = (leaf.spendAsset != address(0) && leaf.spendAsset == leaf.target)
            ? (leaf.recipient != address(0) ? leaf.recipient : leaf.target)
            : address(0);

        (uint256 spendPre, uint256 allowPre, uint256 retPre) =
            _readBalances(delegator, leaf.spendAsset, leaf.returnAsset, watchedSpender);

        bytes32 ctxHash = keccak256(
            abi.encode(delegationHash, delegator, pinnedRotRoot, keccak256(args), keccak256(executionCalldata))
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

        bytes32 pinnedRotRoot = abi.decode(terms, (bytes32));
        bytes32 expectedCtx = keccak256(
            abi.encode(delegationHash, delegator, pinnedRotRoot, keccak256(args), keccak256(executionCalldata))
        );
        if (locked != 1 || storedCtx != expectedCtx) revert HookReentrancyOrMismatch();

        (
            CompactIntent memory ci,
            IPAER.PolicyLeaf memory leaf,
            bytes32[] memory policyProof,
            bytes memory agentSig
        ) = abi.decode(args, (CompactIntent, IPAER.PolicyLeaf, bytes32[], bytes));

        address execTarget = address(bytes20(executionCalldata[0:20]));
        uint256 execValue  = uint256(bytes32(executionCalldata[20:52]));
        bytes calldata innerData = executionCalldata[52:];
        bytes4 sel = innerData.length == 0 ? bytes4(0) : bytes4(innerData[0:4]);

        IPAER.ActionIntent memory intent = IPAER.ActionIntent({
            mandateId: ci.mandateId,
            seq: ci.seq,
            prevReceiptHead: ci.prevReceiptHead,
            intentHash: ci.intentHash,
            target: execTarget,
            callValue: execValue,
            calldataHash: keccak256(innerData),
            maxRawOutflow: ci.maxRawOutflow,
            minRawReturn: ci.minRawReturn,
            daMode: ci.daMode,
            daCommitment: ci.daCommitment
        });

        (uint256 spendPost, uint256 allowPost, uint256 retPost) =
            _readBalances(delegator, leaf.spendAsset, leaf.returnAsset, address(uint160(wSpenderU)));

        uint256 effOutflow = (spendPre > spendPost ? spendPre - spendPost : 0)
            + (allowPost > allowPre ? allowPost - allowPre : 0);
        uint256 retInflow = (leaf.returnAsset != address(0) && retPost > retPre) ? (retPost - retPre) : 0;

        paer.commitEnforcedAction(intent, leaf, policyProof, sel, effOutflow, retInflow, agentSig);
    }

    function _validateCompactEnvelope(
        bytes32 mandateId,
        uint32 cfg,
        uint8 daMode,
        bytes32 daCommitment
    ) internal pure {
        if ((cfg & FLAG_REQUIRE_COUNTERPARTY_SIG) != 0) {
            revert IPAER.InvalidCounterpartySignature(mandateId, address(0));
        }
        if (daMode == DA_NONE) {
            if (daCommitment != bytes32(0)) {
                revert IPAER.InvalidDACommitment(daMode, bytes32(0), daCommitment);
            }
        } else if (daMode == DA_CIDV1) {
            if (daCommitment == bytes32(0)) {
                revert IPAER.InvalidDACommitment(daMode, bytes32(uint256(1)), bytes32(0));
            }
        } else {
            revert IPAER.InvalidDACommitment(daMode, daCommitment, bytes32(0));
        }
    }

    function _readBalances(
        address delegator,
        address spendAsset,
        address returnAsset,
        address watchedSpender
    ) private view returns (uint256 spendBal, uint256 allowBal, uint256 retBal) {
        if (spendAsset == address(0)) {
            spendBal = delegator.balance;
        } else {
            spendBal = IERC20Minimal(spendAsset).balanceOf(delegator);
            if (watchedSpender != address(0)) {
                allowBal = IERC20Minimal(spendAsset).allowance(delegator, watchedSpender);
            }
        }
        if (returnAsset != address(0)) {
            retBal = returnAsset == NATIVE_RETURN_SENTINEL
                ? delegator.balance
                : IERC20Minimal(returnAsset).balanceOf(delegator);
        }
    }

    function _validateInnerCalldata(
        uint32 cfg,
        uint256 callValue,
        uint256 maxRawOutflow,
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
            if (_isIndirectSelector(sel)) {
                bool okApprove = (sel == SEL_ERC20_APPROVE)
                    && ((leaf.leafFlags & LEAF_ALLOW_BOUNDED_APPROVE) != 0)
                    && (innerData.length == 68)
                    && (leaf.spendAsset == leaf.target)
                    && (leaf.recipient != address(0));
                if (!okApprove) revert IPAER.IndirectAuthorityBlocked(sel);
                address spender = _decodeCleanAddr(innerData[4:36]);
                if (spender != leaf.recipient) revert IPAER.RecipientMismatch(leaf.recipient, spender);
                uint256 approveAmt = uint256(bytes32(innerData[36:68]));
                if (approveAmt > maxRawOutflow) revert IPAER.OutflowExceedsIntentBound(approveAmt, maxRawOutflow);
            }
        }
        if (leaf.recipient != address(0) && (leaf.leafFlags & LEAF_PIN_FIRST_ARG_ADDR) != 0) {
            if (innerData.length < 36) revert IPAER.InvalidCalldataSelector();
            address arg0 = _decodeCleanAddr(innerData[4:36]);
            if (arg0 != leaf.recipient) revert IPAER.RecipientMismatch(leaf.recipient, arg0);
        }
    }

    function _isIndirectSelector(bytes4 sel) internal pure returns (bool) {
        return (sel == SEL_ERC20_APPROVE)
            || (sel == SEL_INCREASE_ALLOWANCE)
            || (sel == SEL_SET_APPROVAL_FOR_ALL)
            || (sel == SEL_ERC2612_PERMIT)
            || (sel == SEL_DAI_PERMIT)
            || (sel == SEL_PERMIT2_APPROVE)
            || (sel == SEL_PERMIT2_PERMIT_SINGLE)
            || (sel == SEL_PERMIT2_PERMIT_BATCH)
            || (sel == SEL_PERMIT2_XFER_SINGLE)
            || (sel == SEL_PERMIT2_XFER_BATCH)
            || (sel == SEL_PERMIT2_WITNESS_SINGLE)
            || (sel == SEL_PERMIT2_WITNESS_BATCH)
            || (sel == SEL_ERC6909_SET_OPERATOR)
            || (sel == SEL_ERC777_AUTH_OPERATOR)
            || (sel == SEL_AAVE_APPROVE_DELEGATION)
            || (sel == SEL_AAVE_DELEGATION_WITH_SIG);
    }

    function _decodeCleanAddr(bytes calldata word32) internal pure returns (address) {
        uint256 raw = uint256(bytes32(word32));
        if ((raw >> 160) != 0) revert IPAER.InvalidCalldataSelector();
        return address(uint160(raw));
    }
}
