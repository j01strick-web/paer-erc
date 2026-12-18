// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.31;

import {IPAER, IPAERSlashHook, IPAERVault} from "./interfaces/IPAER.sol";
import {IERC20Minimal} from "./interfaces/IExternalStandards.sol";

/// @title PAER â€” Policy-Bound Autonomous Agent Execution Receipt Registry
/// @notice Reference post-Fusaka (`EIP-7951` `0x100` & `EIP-1153` `TSTORE`) implementation of `IPAER`.
contract PAER is IPAER {
    uint8 internal constant ALG_SECP256K1 = 0x01;
    uint8 internal constant ALG_SECP256R1 = 0x02;
    uint8 internal constant ALG_ERC1271   = 0x03;

    uint8 internal constant DA_NONE     = 0x00;
    uint8 internal constant DA_CALLDATA = 0x01;
    uint8 internal constant DA_CIDV1    = 0x02;
    uint8 internal constant DA_EIP4844  = 0x03;

    uint8 internal constant OUTCOME_EXECUTED_OK = 0x01;
    uint8 internal constant OUTCOME_SOFT_BREACH = 0x02;
    uint8 internal constant OUTCOME_ASYNC_OK    = 0x03;

    uint8 internal constant FRAUD_EQUIVOCATION     = 0x01;
    uint8 internal constant FRAUD_POLICY_VIOLATION = 0x02;

    uint32 internal constant FLAG_REHASH_SHA256            = 0x0001;
    uint32 public constant FLAG_ACTIVE                   = 0x0002;
    uint32 internal constant FLAG_ROTATED                  = 0x0004;
    uint32 public constant FLAG_SLASHED                  = 0x0008;
    uint32 public constant FLAG_PAUSED                   = 0x0010;
    uint32 internal constant FLAG_REQUIRE_COUNTERPARTY_SIG = 0x2000;
    uint32 internal constant FLAG_ALLOW_ASYNC_ANCHOR       = 0x4000;
    uint32 internal constant FLAG_STRICT_INDIRECT_LOCK     = 0x8000;

    uint32 internal constant MASK_LIVE     = FLAG_ACTIVE | FLAG_SLASHED | FLAG_PAUSED;
    uint16 internal constant USER_CFG_MASK = 0xE001;

    uint16 internal constant LEAF_ALLOW_BOUNDED_APPROVE = 0x0001;
    uint16 internal constant LEAF_REQUIRE_RETURN        = 0x0002;
    uint16 internal constant LEAF_PIN_FIRST_ARG_ADDR    = 0x0004;
    uint16 internal constant LEAF_ENFORCE_PAR_BPS       = 0x0008;
    uint16 internal constant LEAF_CUSTOM_SCALE          = 0x0010;

    address internal constant NATIVE_RETURN_SENTINEL = 0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE;

    uint8 internal constant MAX_DEPTH          = 7;
    uint8 internal constant MAX_SCALE_EXP      = 31;
    uint8 internal constant MAX_POLICY_DEPTH   = 8;
    uint8 internal constant MAX_ROTATIONS      = 64;
    uint8 internal constant MAX_FAMILY_MEMBERS = 32;

    bytes4 internal constant ERC1271_MAGIC                = 0x1626ba7e;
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

    uint256 internal constant TSLOT_LOCK        = 0x62f8c7a3d2194b109c5e74f20a81b3d4e5f60718293a4b5c6d7e8f90a1b2c300;
    uint256 internal constant TSLOT_MANDATE_ID  = 0x62f8c7a3d2194b109c5e74f20a81b3d4e5f60718293a4b5c6d7e8f90a1b2c301;
    uint256 internal constant TSLOT_SPEND_ASSET = 0x62f8c7a3d2194b109c5e74f20a81b3d4e5f60718293a4b5c6d7e8f90a1b2c302;
    uint256 internal constant TSLOT_SPEND_PRE   = 0x62f8c7a3d2194b109c5e74f20a81b3d4e5f60718293a4b5c6d7e8f90a1b2c303;
    uint256 internal constant TSLOT_ALLOW_PRE   = 0x62f8c7a3d2194b109c5e74f20a81b3d4e5f60718293a4b5c6d7e8f90a1b2c304;
    uint256 internal constant TSLOT_RET_PRE     = 0x62f8c7a3d2194b109c5e74f20a81b3d4e5f60718293a4b5c6d7e8f90a1b2c305;

    uint256 internal constant K1_HALF_N =
        0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0;
    uint256 internal constant R1_P =
        0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff;
    uint256 internal constant R1_B =
        0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b;
    uint256 internal constant R1_N =
        0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551;
    uint256 internal constant R1_HALF_N =
        0x7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8;

    bytes32 internal constant EIP712_DOMAIN_TYPEHASH = keccak256(
        "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
    );
    bytes32 public constant ACTION_INTENT_TYPEHASH = keccak256(
        "ActionIntent(bytes32 mandateId,uint64 seq,bytes32 prevReceiptHead,bytes32 intentHash,address target,uint256 callValue,bytes32 calldataHash,uint256 maxRawOutflow,uint256 minRawReturn,uint8 daMode,bytes32 daCommitment)"
    );
    bytes32 public constant EXECUTION_RECEIPT_TYPEHASH = keccak256(
        "ExecutionReceipt(bytes32 mandateId,uint64 seq,bytes32 receiptHead,bytes32 intentHash,bytes32 deltaHash,uint64 quantizedSpend,uint8 outcomeStatus,uint8 daMode,bytes32 daCommitment)"
    );
    bytes32 public constant ATTENUATE_MANDATE_TYPEHASH = keccak256(
        "AttenuateMandate(bytes32 parentMandateId,uint64 parentSeq,uint8 childAlg,uint16 childCfgFlags,bytes32 childPkHash,address childCounterparty,uint256 childLeafMask,uint256 packedChildGuard,bytes32 salt)"
    );
    bytes32 public constant KEY_ROTATION_TYPEHASH = keccak256(
        "AgentKeyRotation(bytes32 oldMandateId,uint64 rotSeq,uint8 newAlg,bool newRehashSha256,bytes32 newPkHash,bytes32 newSalt)"
    );
    bytes32 public constant MANDATE_REVOCATION_TYPEHASH = keccak256(
        "MandateRevocation(bytes32 mandateId,uint8 reasonCode,uint64 finalSeq)"
    );

    bytes32 internal constant NAME_HASH    = keccak256("PAER");
    bytes32 internal constant VERSION_HASH = keccak256("1");

    uint256 internal immutable _CACHED_CHAIN_ID;
    bytes32 internal immutable _CACHED_DOMAIN_SEP;

    mapping(bytes32 => uint256) internal _packedState;
    mapping(bytes32 => uint256) internal _packedGuard;
    mapping(bytes32 => address) internal _counterparty;
    mapping(bytes32 => address) internal _keyAddr;
    mapping(bytes32 => uint256) internal _p256Qx;
    mapping(bytes32 => uint256) internal _p256Qy;
    mapping(bytes32 => bool)    internal _registeredKeys;
    mapping(bytes32 => bytes32[]) internal _familyMembers;
    mapping(bytes32 => bool)    internal _familySlashed;

    mapping(bytes32 => address) public override principalOf;
    mapping(bytes32 => address) public override vaultOf;
    mapping(bytes32 => bytes32) public override policyRootOf;
    mapping(bytes32 => uint256) public override leafMaskOf;
    mapping(bytes32 => bytes32) internal _rootMandate;
    mapping(bytes32 => bytes32) internal _rotationRoot;
    mapping(bytes32 => bytes32) internal _activeMandate;
    mapping(bytes32 => bytes32) public override parentOf;
    mapping(bytes32 => bytes32) public override predecessorOf;
    mapping(bytes32 => bytes32) public override successorOf;

    mapping(address => mapping(address => bool)) public isVaultEnforcer;

    constructor() {
        _CACHED_CHAIN_ID = block.chainid;
        _CACHED_DOMAIN_SEP = _buildDomainSeparator();
    }

    // =========================================================================
    // 1. Mandate Registration & Sub-Agent Monotone Attenuation
    // =========================================================================

    function registerMandate(
        uint8 alg,
        uint8 scaleExp,
        uint16 cfgFlags,
        bytes calldata agentPkEncoded,
        address principal,
        address vault,
        address counterparty,
        bytes32 policyRoot,
        uint256 leafMask,
        MandateGuard calldata guard,
        bytes32 salt
    ) external override returns (bytes32 mandateId) {
        if (principal == address(0) || vault == address(0)) revert InvalidPrincipalOrVault();
        if (scaleExp > MAX_SCALE_EXP) revert InvalidScaleExponent(scaleExp);
        if ((cfgFlags & ~USER_CFG_MASK) != 0) revert InvalidSchemeOrKey(alg);
        if (leafMask == 0 || guard.maxCumSpend == 0 || guard.maxPerAction > guard.maxCumSpend) {
            revert AttenuationViolation();
        }
        if (guard.validUntil != 0 && guard.validUntil < guard.validAfter) revert AttenuationViolation();

        bytes32 pkHash = keccak256(agentPkEncoded);
        _reserveAndValidateUniqueKey(alg, agentPkEncoded, pkHash);

        mandateId = _deriveMandateId(principal, vault, alg, pkHash, policyRoot, salt);
        if (_packedState[mandateId] != 0) revert MandateAlreadyExists(mandateId);

        _initMandateRecord(
            mandateId,
            mandateId,
            bytes32(0),
            alg,
            scaleExp,
            0,
            cfgFlags,
            agentPkEncoded,
            principal,
            vault,
            counterparty,
            policyRoot,
            leafMask,
            _packGuard(guard)
        );
        emit MandateRegistered(mandateId, principal, vault, alg, scaleExp, policyRoot);
    }

    function attenuateMandate(
        AttenuateParams calldata p,
        bytes calldata parentAgentSig
    ) external override returns (bytes32 childMandateId) {
        uint256 parentPacked = _packedState[p.parentMandateId];
        uint32 parentCfg = uint32(parentPacked);
        if ((parentCfg & MASK_LIVE) != FLAG_ACTIVE) revert MandateNotLive(p.parentMandateId, parentCfg);

        uint8 parentDepth = uint8((parentCfg >> 5) & 0x07);
        bytes32 rootId = rootMandateOf(p.parentMandateId);
        if (parentDepth >= MAX_DEPTH || _familyMembers[rootId].length + 1 >= MAX_FAMILY_MEMBERS) {
            revert MaxDepthOrFamilyExceeded();
        }
        if ((p.childCfgFlags & ~USER_CFG_MASK) != 0) revert InvalidSchemeOrKey(p.childAlg);

        _syncAncestors(p.parentMandateId, 0, p.childGuard.maxCumSpend, true);
        _enforceMonotoneAttenuation(p.parentMandateId, parentPacked, parentCfg, p);

        uint256 packedChildGuard = _packGuard(p.childGuard);
        bytes32 childPkHash = keccak256(p.childPkEncoded);
        bytes32 attDigest = _hashTypedData(
            keccak256(
                abi.encode(
                    ATTENUATE_MANDATE_TYPEHASH,
                    p.parentMandateId,
                    uint64(uint40(parentPacked >> 120)),
                    p.childAlg,
                    p.childCfgFlags,
                    childPkHash,
                    p.childCounterparty,
                    p.childLeafMask,
                    packedChildGuard,
                    p.salt
                )
            )
        );
        if (!_verifySig(p.parentMandateId, parentCfg, attDigest, parentAgentSig)) {
            revert InvalidSignature(p.parentMandateId, uint8(parentCfg >> 16));
        }

        _reserveAndValidateUniqueKey(p.childAlg, p.childPkEncoded, childPkHash);

        address principal = principalOf[p.parentMandateId];
        address vault     = vaultOf[p.parentMandateId];
        bytes32 polRoot   = policyRootOf[p.parentMandateId];

        childMandateId = _deriveMandateId(principal, vault, p.childAlg, childPkHash, polRoot, p.salt);
        if (_packedState[childMandateId] != 0) revert MandateAlreadyExists(childMandateId);

        address parentCp = _counterparty[p.parentMandateId];
        address effCp = parentCp != address(0) ? parentCp : p.childCounterparty;

        _initMandateRecord(
            childMandateId,
            rootId,
            p.parentMandateId,
            p.childAlg,
            uint8((parentCfg >> 8) & 0x1f),
            parentDepth + 1,
            p.childCfgFlags,
            p.childPkEncoded,
            principal,
            vault,
            effCp,
            polRoot,
            p.childLeafMask,
            packedChildGuard
        );

        emit MandateAttenuated(
            rootId,
            p.parentMandateId,
            childMandateId,
            parentDepth + 1,
            p.childLeafMask,
            p.childGuard.maxCumSpend
        );
    }

    // =========================================================================
    // 2. Synchronous Onchain Execution Bracket & ERC-7710 Enforcer Commit
    // =========================================================================

    function executeWithReceipt(
        ActionIntent calldata intent,
        PolicyLeaf calldata leaf,
        bytes32[] calldata policyProof,
        bytes calldata targetCalldata,
        bytes calldata agentSig,
        bytes calldata counterpartySig,
        bytes calldata daAux
    ) external override returns (bytes memory callResult) {
        _enterTransientLock();

        (uint256 packed, uint32 cfg, MandateGuard memory guard, uint64 expectedSeq) =
            _validateIntentCommon(intent, leaf, policyProof, agentSig);

        if (keccak256(targetCalldata) != intent.calldataHash) {
            revert CalldataHashMismatch(intent.calldataHash, keccak256(targetCalldata));
        }
        if ((cfg & FLAG_REQUIRE_COUNTERPARTY_SIG) != 0) {
            _verifyCounterpartySig(intent.mandateId, _hashTypedData(_structHashIntent(intent)), counterpartySig);
        }

        address vault = vaultOf[intent.mandateId];
        bytes4 sel = _validateCalldataAndIndirectLock(cfg, intent, leaf, targetCalldata);
        bytes32 resolvedDaPtr = _resolveAndValidateDA(intent.daMode, intent.daCommitment, daAux);

        address watchedSpender = (leaf.spendAsset != address(0) && leaf.spendAsset == leaf.target)
            ? (leaf.recipient != address(0) ? leaf.recipient : leaf.target)
            : address(0);
        (uint256 spendPre, uint256 allowPre, uint256 retPre) =
            _snapshotPreState(intent.mandateId, vault, leaf.spendAsset, leaf.returnAsset, watchedSpender);

        callResult = IPAERVault(vault).executeFromPAER(
            intent.mandateId,
            leaf.target,
            intent.callValue,
            targetCalldata
        );

        (uint256 effOutflow, uint256 retInflow) = _measurePostDelta(
            vault,
            leaf.spendAsset,
            leaf.returnAsset,
            watchedSpender,
            spendPre,
            allowPre,
            retPre
        );

        _finalizeSynchronousCommit(
            intent,
            packed,
            cfg,
            guard,
            leaf,
            expectedSeq,
            sel,
            effOutflow,
            retInflow,
            resolvedDaPtr
        );
        _exitTransientLock();
    }

    function commitEnforcedAction(
        ActionIntent calldata intent,
        PolicyLeaf calldata leaf,
        bytes32[] calldata policyProof,
        bytes4 executedSelector,
        uint256 effOutflow,
        uint256 retInflow,
        bytes calldata agentSig
    ) external override returns (bytes32 newReceiptHead) {
        _requireNotLocked();

        address vault = vaultOf[intent.mandateId];
        if (!isVaultEnforcer[vault][msg.sender]) revert UnauthorizedEnforcer(msg.sender);

        (uint256 packed, uint32 cfg, MandateGuard memory guard, uint64 expectedSeq) =
            _validateIntentCommon(intent, leaf, policyProof, agentSig);
        if (executedSelector != leaf.selector) revert InvalidCalldataSelector();

        newReceiptHead = _finalizeSynchronousCommit(
            intent,
            packed,
            cfg,
            guard,
            leaf,
            expectedSeq,
            executedSelector,
            effOutflow,
            retInflow,
            intent.daCommitment
        );
    }

    // =========================================================================
    // 3. Asynchronous / Offchain (`x402` / MCP / L2) Receipt Anchoring & Batching
    // =========================================================================

    function anchorReceipt(
        ExecutionReceipt calldata rcpt,
        bytes32 prevReceiptHead,
        bytes calldata agentSig,
        bytes calldata counterpartySig,
        bytes calldata daAux
    ) external override {
        bytes32 mandateId = rcpt.mandateId;
        (uint256 packed, uint32 cfg, MandateGuard memory guard) = _checkAsyncHeader(mandateId, prevReceiptHead);

        uint64 expectedSeq = uint64(uint40(packed >> 120)) + 1;
        bytes32 newHead = _validateAsyncStep(
            mandateId, cfg, guard, rcpt, prevReceiptHead, expectedSeq, agentSig, counterpartySig, daAux
        );
        _commitAsyncTail(
            mandateId,
            packed,
            cfg,
            guard,
            newHead,
            expectedSeq,
            rcpt.quantizedSpend,
            rcpt.outcomeStatus == OUTCOME_SOFT_BREACH ? 1 : 0
        );
    }

    function anchorReceiptBatch(
        ExecutionReceipt[] calldata rcpts,
        bytes32 initialPrevHead,
        bytes[] calldata agentSigs,
        bytes[] calldata counterpartySigs,
        bytes[] calldata daAuxs
    ) external override {
        uint256 m = rcpts.length;
        if (m == 0 || m != agentSigs.length || m != daAuxs.length) revert InvalidSequence(1, 0);

        bytes32 mandateId = rcpts[0].mandateId;
        (uint256 packed, uint32 cfg, MandateGuard memory guard) = _checkAsyncHeader(mandateId, initialPrevHead);

        bool needCp = (cfg & FLAG_REQUIRE_COUNTERPARTY_SIG) != 0;
        if (needCp && counterpartySigs.length != m) revert InvalidSequence(uint64(m), uint64(counterpartySigs.length));

        uint64 curSeq      = uint64(uint40(packed >> 120));
        uint64 baseSpend   = uint64(packed >> 56);
        uint64 batchDelta  = 0;
        uint24 breachDelta = 0;
        bytes32 runningHead = initialPrevHead;
        bytes calldata emptySig = msg.data[0:0];

        for (uint256 i = 0; i < m; ++i) {
            ExecutionReceipt calldata r = rcpts[i];
            if (r.mandateId != mandateId) revert MandateNotLive(r.mandateId, 0);
            curSeq += 1;
            runningHead = _validateAsyncStep(
                mandateId,
                cfg,
                guard,
                r,
                runningHead,
                curSeq,
                agentSigs[i],
                needCp ? counterpartySigs[i] : emptySig,
                daAuxs[i]
            );
            runningHead = bytes32(bytes12(runningHead));
            batchDelta += r.quantizedSpend;
            if (baseSpend + batchDelta > guard.maxCumSpend) {
                revert SpendCapExceeded(mandateId, baseSpend + batchDelta, guard.maxCumSpend);
            }
            if (r.outcomeStatus == OUTCOME_SOFT_BREACH) breachDelta += 1;
        }

        _commitAsyncTail(mandateId, packed, cfg, guard, runningHead, curSeq, batchDelta, breachDelta);
    }

    function _callP256Verify(bytes32 m, uint256 r, uint256 s, bytes32 mandateId)
        private
        view
        returns (bool ok)
    {
        uint256 qx = _p256Qx[mandateId];
        uint256 qy = _p256Qy[mandateId];
        assembly ("memory-safe") {
            let p := mload(0x40)
            mstore(p, m)
            mstore(add(p, 0x20), r)
            mstore(add(p, 0x40), s)
            mstore(add(p, 0x60), qx)
            mstore(add(p, 0x80), qy)
            let callOk := staticcall(gas(), 0x100, p, 0xa0, p, 0x20)
            ok := and(callOk, and(eq(returndatasize(), 0x20), eq(mload(p), 1)))
        }
    }

    function _computeDeltaHash(
        address target,
        bytes4 sel,
        address spendAsset,
        uint256 effOutflow,
        uint256 retInflow,
        uint8 status
    ) private pure returns (bytes32 h) {
        assembly ("memory-safe") {
            let p := mload(0x40)
            mstore(p, shl(96, target))
            mstore(add(p, 20), and(sel, shl(224, 0xffffffff)))
            mstore(add(p, 24), shl(96, spendAsset))
            mstore(add(p, 44), effOutflow)
            mstore(add(p, 76), retInflow)
            mstore8(add(p, 108), status)
            h := keccak256(p, 109)
        }
    }

    function _computeSyncDeltaAndHead(
        ActionIntent calldata intent,
        PolicyLeaf calldata leaf,
        uint64 expectedSeq,
        bytes4 sel,
        uint256 effOutflow,
        uint256 retInflow,
        uint64 qSpend
    ) private pure returns (bytes32 deltaHash, bytes32 newHead) {
        deltaHash = _computeDeltaHash(
            leaf.target, sel, leaf.spendAsset, effOutflow, retInflow, OUTCOME_EXECUTED_OK
        );
        bytes32 intentDigest = _structHashIntent(intent);
        newHead = _computeReceiptHead(
            intent.prevReceiptHead,
            expectedSeq,
            intentDigest,
            deltaHash,
            qSpend,
            OUTCOME_EXECUTED_OK
        );
    }

    function _checkAsyncHeader(bytes32 mandateId, bytes32 prevHead)
        internal
        view
        returns (uint256 packed, uint32 cfg, MandateGuard memory guard)
    {
        packed = _packedState[mandateId];
        cfg = uint32(packed);
        if ((cfg & MASK_LIVE) != FLAG_ACTIVE) revert MandateNotLive(mandateId, cfg);
        if ((cfg & FLAG_ALLOW_ASYNC_ANCHOR) == 0) revert AsyncAnchorDisabled(mandateId);
        guard = _unpackGuard(_packedGuard[mandateId]);
        _checkTimeWindow(guard);
        _validatePrevHead(bytes12(uint96(packed >> 160)), prevHead);
    }

    function _commitAsyncTail(
        bytes32 mandateId,
        uint256 packed,
        uint32 cfg,
        MandateGuard memory guard,
        bytes32 finalHead,
        uint64 finalSeq,
        uint64 spendDelta,
        uint24 breachDelta
    ) internal {
        uint64 newSpend = uint64(packed >> 56) + spendDelta;
        if (newSpend > guard.maxCumSpend) revert SpendCapExceeded(mandateId, newSpend, guard.maxCumSpend);
        if ((cfg & 0x00E0) != 0) _syncAncestors(mandateId, spendDelta, 0, false);

        uint24 newBreaches = uint24(packed >> 32) + breachDelta;
        uint32 finalCfg = cfg;
        if (newBreaches > guard.maxBreaches) {
            finalCfg = cfg | FLAG_PAUSED;
            emit MandatePauseUpdated(mandateId, true);
        }
        _packedState[mandateId] = _packState(bytes12(finalHead), uint40(finalSeq), newSpend, newBreaches, finalCfg);
    }

    // =========================================================================
    // 4. Stateless Fraud Proofs, Key Rotation, Pause & Revocation
    // =========================================================================

    function challengeReceiptEquivocation(
        ExecutionReceipt calldata rcptA,
        bytes calldata sigA,
        ExecutionReceipt calldata rcptB,
        bytes calldata sigB
    ) external override {
        bytes32 idA = rcptA.mandateId;
        bytes32 idB = rcptB.mandateId;
        bytes32 rotRootA = rotationRootOf(idA);
        if (rotRootA == bytes32(0) || rotRootA != rotationRootOf(idB)) revert FraudProofInvalid();
        if (rcptA.seq == 0 || rcptA.seq != rcptB.seq) revert FraudProofInvalid();

        bytes32 shA = _structHashReceipt(rcptA);
        bytes32 shB = _structHashReceipt(rcptB);
        if (idA == idB && shA == shB) revert FraudProofInvalid();

        if (!_verifySig(idA, uint32(_packedState[idA]), _hashTypedData(shA), sigA)) revert FraudProofInvalid();
        if (!_verifySig(idB, uint32(_packedState[idB]), _hashTypedData(shB), sigB)) revert FraudProofInvalid();

        _slashFamily(rootMandateOf(idA), idA, rcptA.seq, FRAUD_EQUIVOCATION);
    }

    function challengePolicyViolationReceipt(
        ExecutionReceipt calldata rcpt,
        bytes calldata agentSig
    ) external override {
        bytes32 mandateId = rcpt.mandateId;
        bytes32 rootId = rootMandateOf(mandateId);
        if (rootId == bytes32(0)) revert FraudProofInvalid();

        uint32 cfg = uint32(_packedState[mandateId]);
        if (!_verifySig(mandateId, cfg, _hashTypedData(_structHashReceipt(rcpt)), agentSig)) {
            revert FraudProofInvalid();
        }

        MandateGuard memory guard = _unpackGuard(_packedGuard[mandateId]);
        bool violated = (rcpt.seq == 0)
            || (rcpt.outcomeStatus == 0 || rcpt.outcomeStatus > OUTCOME_ASYNC_OK)
            || (rcpt.quantizedSpend > guard.maxPerAction)
            || (rcpt.quantizedSpend > guard.maxCumSpend)
            || ((cfg & FLAG_ALLOW_ASYNC_ANCHOR) == 0)
            || _isStatefulBudgetOverflow(mandateId, rcpt.seq, rcpt.quantizedSpend);
        if (!violated) revert FraudProofInvalid();

        _slashFamily(rootId, mandateId, rcpt.seq, FRAUD_POLICY_VIOLATION);
    }

    function rotateAgentKey(
        bytes32 oldMandateId,
        uint8 newAlg,
        bool newRehashSha256,
        bytes calldata newPkEncoded,
        bytes32 newSalt,
        bytes calldata dualAuthSig
    ) external override returns (bytes32 newMandateId) {
        uint256 oldPacked = _packedState[oldMandateId];
        uint32 oldCfg = uint32(oldPacked);
        if ((oldCfg & MASK_LIVE) != FLAG_ACTIVE) revert MandateNotLive(oldMandateId, oldCfg);

        uint8 rotCount = uint8(oldCfg >> 24);
        bytes32 rootId = rootMandateOf(oldMandateId);
        if (rotCount >= MAX_ROTATIONS || _familyMembers[rootId].length + 1 >= MAX_FAMILY_MEMBERS) {
            revert MaxRotationsExceeded(oldMandateId);
        }
        if (newRehashSha256 && newAlg != ALG_SECP256R1) revert InvalidSchemeOrKey(newAlg);

        bytes32 newPkHash = keccak256(newPkEncoded);
        _reserveAndValidateUniqueKey(newAlg, newPkEncoded, newPkHash);

        address principal = principalOf[oldMandateId];
        address vault     = vaultOf[oldMandateId];
        bytes32 polRoot   = policyRootOf[oldMandateId];

        newMandateId = _deriveMandateId(principal, vault, newAlg, newPkHash, polRoot, newSalt);
        if (_packedState[newMandateId] != 0) revert MandateAlreadyExists(newMandateId);

        _storeKeyMaterial(newMandateId, newAlg, newPkEncoded);

        uint16 preservedLocks = uint16(oldCfg & 0xE000) | (newRehashSha256 ? uint16(FLAG_REHASH_SHA256) : 0);
        uint32 newCfg = _buildCfg(
            newAlg,
            uint8((oldCfg >> 8) & 0x1f),
            uint8((oldCfg >> 5) & 0x07),
            rotCount + 1,
            preservedLocks
        );

        uint40 curSeq = uint40(oldPacked >> 120);
        bytes32 rotDigest = _hashTypedData(
            keccak256(
                abi.encode(
                    KEY_ROTATION_TYPEHASH,
                    oldMandateId,
                    uint64(curSeq),
                    newAlg,
                    newRehashSha256,
                    newPkHash,
                    newSalt
                )
            )
        );

        (bytes memory oldSig, bytes memory newSig) = abi.decode(dualAuthSig, (bytes, bytes));
        if (!_verifySig(oldMandateId, oldCfg, rotDigest, oldSig)) {
            revert InvalidSignature(oldMandateId, uint8(oldCfg >> 16));
        }
        if (!_verifySig(newMandateId, newCfg, rotDigest, newSig)) {
            revert InvalidSignature(newMandateId, newAlg);
        }

        _packedState[oldMandateId] = (oldPacked & ~uint256(FLAG_ACTIVE)) | uint256(FLAG_ROTATED);

        principalOf[newMandateId]    = principal;
        vaultOf[newMandateId]        = vault;
        policyRootOf[newMandateId]   = polRoot;
        leafMaskOf[newMandateId]     = leafMaskOf[oldMandateId];
        _packedGuard[newMandateId]   = _packedGuard[oldMandateId];
        address cp = _counterparty[oldMandateId];
        if (cp != address(0)) _counterparty[newMandateId] = cp;

        bytes32 rotRoot = rotationRootOf(oldMandateId);
        _rootMandate[newMandateId]   = rootId;
        _rotationRoot[newMandateId]  = rotRoot;
        _activeMandate[rotRoot]      = newMandateId;
        if ((oldCfg & 0x00E0) != 0) parentOf[newMandateId] = parentOf[oldMandateId];
        predecessorOf[newMandateId]  = oldMandateId;
        successorOf[oldMandateId]    = newMandateId;
        _familyMembers[rootId].push(newMandateId);

        _packedState[newMandateId] = (oldPacked & ~uint256(0xffffffff)) | uint256(newCfg);
        emit AgentKeyRotated(rootId, oldMandateId, newMandateId, uint64(curSeq));
    }

    function setVaultEnforcer(address vault, address enforcer, bool allowed) external override {
        if (msg.sender != vault) revert UnauthorizedCaller(msg.sender);
        isVaultEnforcer[vault][enforcer] = allowed;
        emit EnforcerUpdated(vault, enforcer, allowed);
    }

    function setMandatePause(bytes32 mandateId, bool paused) external override {
        if (msg.sender != principalOf[mandateId] && msg.sender != vaultOf[mandateId]) {
            revert UnauthorizedCaller(msg.sender);
        }
        uint256 packed = _packedState[mandateId];
        uint32 cfg = uint32(packed);
        if ((cfg & FLAG_ACTIVE) == 0 || (cfg & FLAG_SLASHED) != 0) revert MandateNotLive(mandateId, cfg);
        _packedState[mandateId] = paused
            ? (packed | uint256(FLAG_PAUSED))
            : (packed & ~uint256(FLAG_PAUSED));
        emit MandatePauseUpdated(mandateId, paused);
    }

    function revokeMandate(
        bytes32 mandateId,
        uint8 reasonCode,
        bytes calldata selfSig
    ) external override {
        uint256 packed = _packedState[mandateId];
        uint32 cfg = uint32(packed);
        if ((cfg & FLAG_ACTIVE) == 0) revert MandateNotLive(mandateId, cfg);

        uint40 finalSeq = uint40(packed >> 120);
        if (msg.sender != principalOf[mandateId] && msg.sender != vaultOf[mandateId]) {
            bytes32 revDigest = _hashTypedData(
                keccak256(abi.encode(MANDATE_REVOCATION_TYPEHASH, mandateId, reasonCode, uint64(finalSeq)))
            );
            if (!_verifySig(mandateId, cfg, revDigest, selfSig)) revert UnauthorizedCaller(msg.sender);
        }
        _packedState[mandateId] = packed & ~uint256(FLAG_ACTIVE);
        emit MandateRevoked(mandateId, reasonCode, uint64(finalSeq));
    }

    // =========================================================================
    // 5. View Getters & Pure Positional Policy Merkle Verifier
    // =========================================================================

    function rootMandateOf(bytes32 mandateId) public view override returns (bytes32) {
        if (_packedState[mandateId] == 0) return bytes32(0);
        bytes32 r = _rootMandate[mandateId];
        return r == bytes32(0) ? mandateId : r;
    }

    function rotationRootOf(bytes32 mandateId) public view override returns (bytes32) {
        if (_packedState[mandateId] == 0) return bytes32(0);
        bytes32 r = _rotationRoot[mandateId];
        return r == bytes32(0) ? mandateId : r;
    }

    function activeMandateOf(bytes32 mandateId) public view override returns (bytes32 liveId) {
        uint256 p;
        (liveId, p) = _resolveLiveMandate(mandateId);
        if (p == 0) return bytes32(0);
    }

    function getMandateState(bytes32 mandateId) external view override returns (PackedMandateState memory s) {
        uint256 p = _packedState[mandateId];
        s.head96      = bytes12(uint96(p >> 160));
        s.seq         = uint40(p >> 120);
        s.cumSpend    = uint64(p >> 56);
        s.breachCount = uint24(p >> 32);
        s.cfg         = uint32(p);
    }

    function getMandateGuard(bytes32 mandateId) external view override returns (MandateGuard memory) {
        return _unpackGuard(_packedGuard[mandateId]);
    }

    function getActiveContext() external view override returns (ActiveContext memory ctx) {
        uint256 locked;
        bytes32 mId;
        uint256 sAsset;
        uint256 sPre;
        uint256 aPre;
        uint256 rPre;
        assembly ("memory-safe") {
            locked := tload(TSLOT_LOCK)
            mId    := tload(TSLOT_MANDATE_ID)
            sAsset := tload(TSLOT_SPEND_ASSET)
            sPre   := tload(TSLOT_SPEND_PRE)
            aPre   := tload(TSLOT_ALLOW_PRE)
            rPre   := tload(TSLOT_RET_PRE)
        }
        ctx.locked     = locked != 0;
        ctx.mandateId  = mId;
        ctx.spendAsset = address(uint160(sAsset));
        ctx.spendPre   = sPre;
        ctx.allowPre   = aPre;
        ctx.retPre     = rPre;
    }

    function isAgentKeyRegistered(uint8 alg, bytes calldata pkEncoded) external view override returns (bool) {
        return _registeredKeys[keccak256(abi.encodePacked(alg, keccak256(pkEncoded)))];
    }

    function domainSeparator() public view override returns (bytes32) {
        return block.chainid == _CACHED_CHAIN_ID ? _CACHED_DOMAIN_SEP : _buildDomainSeparator();
    }

    function verifyPolicyCapability(
        bytes32 policyRoot,
        uint256 leafMask,
        PolicyLeaf calldata leaf,
        bytes32[] calldata proof
    ) public pure override returns (bool) {
        uint256 d = proof.length;
        if (leaf.leafIdx >= 256 || d > MAX_POLICY_DEPTH || (leaf.leafIdx >> d) != 0) return false;
        if (((leafMask >> leaf.leafIdx) & 1) == 0) return false;

        bytes32 node = keccak256(
            abi.encodePacked(
                uint8(0x00),
                leaf.leafIdx,
                leaf.target,
                leaf.selector,
                leaf.spendAsset,
                leaf.returnAsset,
                leaf.recipient,
                leaf.leafMaxCap,
                leaf.leafMinReturnBps,
                leaf.leafFlags
            )
        );
        uint256 idx = leaf.leafIdx;
        for (uint256 i = 0; i < d; ++i) {
            (bytes32 l, bytes32 r) = (idx & 1) == 0 ? (node, proof[i]) : (proof[i], node);
            node = keccak256(abi.encodePacked(uint8(0x01), l, r));
            idx >>= 1;
        }
        return node == policyRoot;
    }

    // =========================================================================
    // Consolidated Internal Kernel
    // =========================================================================

    function _initMandateRecord(
        bytes32 mandateId,
        bytes32 rootId,
        bytes32 parentId,
        uint8 alg,
        uint8 scaleExp,
        uint8 depth,
        uint16 cfgFlags,
        bytes calldata pkEncoded,
        address principal,
        address vault,
        address counterparty,
        bytes32 policyRoot,
        uint256 leafMask,
        uint256 packedGuard
    ) internal {
        _storeKeyMaterial(mandateId, alg, pkEncoded);
        principalOf[mandateId]  = principal;
        vaultOf[mandateId]      = vault;
        policyRootOf[mandateId] = policyRoot;
        leafMaskOf[mandateId]   = leafMask;
        if (counterparty != address(0)) _counterparty[mandateId] = counterparty;

        if (rootId != mandateId) {
            _rootMandate[mandateId] = rootId;
            _familyMembers[rootId].push(mandateId);
        }
        if (parentId != bytes32(0)) parentOf[mandateId] = parentId;

        _packedGuard[mandateId] = packedGuard;
        uint32 cfg = _buildCfg(alg, scaleExp, depth, 0, cfgFlags);
        _packedState[mandateId] = _packState(bytes12(_genesisHead(mandateId)), 0, 0, 0, cfg);
    }

    function _validateIntentCommon(
        ActionIntent calldata intent,
        PolicyLeaf calldata leaf,
        bytes32[] calldata policyProof,
        bytes calldata agentSig
    )
        internal
        view
        returns (uint256 packed, uint32 cfg, MandateGuard memory guard, uint64 expectedSeq)
    {
        packed = _packedState[intent.mandateId];
        cfg = uint32(packed);
        if ((cfg & MASK_LIVE) != FLAG_ACTIVE) revert MandateNotLive(intent.mandateId, cfg);

        guard = _unpackGuard(_packedGuard[intent.mandateId]);
        _checkTimeWindow(guard);

        expectedSeq = uint64(uint40(packed >> 120)) + 1;
        if (intent.seq != expectedSeq) revert InvalidSequence(expectedSeq, intent.seq);
        _validatePrevHead(bytes12(uint96(packed >> 160)), intent.prevReceiptHead);

        address vault = vaultOf[intent.mandateId];
        if (intent.target != leaf.target || intent.target == address(this) || intent.target == vault) {
            revert TargetMismatchOrSelfCall(intent.target);
        }
        uint256 lMask = leafMaskOf[intent.mandateId];
        if (leaf.leafIdx >= 256 || ((lMask >> leaf.leafIdx) & 1) == 0) {
            revert PolicyLeafDisabled(leaf.leafIdx);
        }
        if (!verifyPolicyCapability(policyRootOf[intent.mandateId], lMask, leaf, policyProof)) {
            revert InvalidPolicyProof();
        }
        if (!_verifySig(intent.mandateId, cfg, _hashTypedData(_structHashIntent(intent)), agentSig)) {
            revert InvalidSignature(intent.mandateId, uint8(cfg >> 16));
        }
    }

    function _validateCalldataAndIndirectLock(
        uint32 cfg,
        ActionIntent calldata intent,
        PolicyLeaf calldata leaf,
        bytes calldata targetCalldata
    ) internal pure returns (bytes4 sel) {
        if (leaf.spendAsset != address(0) && intent.callValue != 0) {
            revert NativeValueNotAuthorized(intent.callValue);
        }
        if (targetCalldata.length == 0) {
            if (leaf.selector != bytes4(0) || leaf.spendAsset != address(0)) revert InvalidCalldataSelector();
            if (leaf.recipient != address(0) && leaf.target != leaf.recipient) {
                revert RecipientMismatch(leaf.recipient, leaf.target);
            }
            return bytes4(0);
        }
        if (targetCalldata.length < 4) revert InvalidCalldataSelector();
        sel = bytes4(targetCalldata[0:4]);
        if (sel == bytes4(0) || sel != leaf.selector) revert InvalidCalldataSelector();

        if ((cfg & FLAG_STRICT_INDIRECT_LOCK) != 0) {
            if (_isIndirectSelector(sel)) {
                bool okApprove = (sel == SEL_ERC20_APPROVE)
                    && ((leaf.leafFlags & LEAF_ALLOW_BOUNDED_APPROVE) != 0)
                    && (targetCalldata.length == 68)
                    && (leaf.spendAsset == leaf.target)
                    && (leaf.recipient != address(0));
                if (!okApprove) revert IndirectAuthorityBlocked(sel);
                address spender = _decodeCleanAddressWord(targetCalldata[4:36]);
                if (spender != leaf.recipient) revert RecipientMismatch(leaf.recipient, spender);
                uint256 approveAmt = uint256(bytes32(targetCalldata[36:68]));
                if (approveAmt > intent.maxRawOutflow) revert OutflowExceedsIntentBound(approveAmt, intent.maxRawOutflow);
            }
        }
        if (leaf.recipient != address(0) && (leaf.leafFlags & LEAF_PIN_FIRST_ARG_ADDR) != 0) {
            if (targetCalldata.length < 36) revert InvalidCalldataSelector();
            address arg0 = _decodeCleanAddressWord(targetCalldata[4:36]);
            if (arg0 != leaf.recipient) revert RecipientMismatch(leaf.recipient, arg0);
        }
    }

    function _finalizeSynchronousCommit(
        ActionIntent calldata intent,
        uint256 packed,
        uint32 cfg,
        MandateGuard memory guard,
        PolicyLeaf calldata leaf,
        uint64 expectedSeq,
        bytes4 sel,
        uint256 effOutflow,
        uint256 retInflow,
        bytes32 resolvedDaPtr
    ) internal returns (bytes32 newHead) {
        if (effOutflow > intent.maxRawOutflow) revert OutflowExceedsIntentBound(effOutflow, intent.maxRawOutflow);
        if (retInflow < intent.minRawReturn) revert ReturnBelowMinimum(retInflow, intent.minRawReturn);
        if ((leaf.leafFlags & LEAF_REQUIRE_RETURN) != 0 && retInflow == 0) revert ReturnBelowMinimum(0, 1);

        uint16 effBps = leaf.leafMinReturnBps > guard.minReturnBps ? leaf.leafMinReturnBps : guard.minReturnBps;
        if ((leaf.leafFlags & LEAF_ENFORCE_PAR_BPS) != 0 && effBps > 0 && effOutflow > 0) {
            uint256 parFloor = (effOutflow * uint256(effBps)) / 10_000;
            if (retInflow < parFloor) revert ReturnBelowMinimum(retInflow, parFloor);
        }

        uint64 qSpend = _quantizeCeiling(effOutflow, uint8((cfg >> 8) & 0x1f), leaf.leafFlags);
        if (qSpend > leaf.leafMaxCap || qSpend > guard.maxPerAction) {
            revert SpendCapExceeded(intent.mandateId, qSpend, leaf.leafMaxCap < guard.maxPerAction ? leaf.leafMaxCap : guard.maxPerAction);
        }

        uint64 newSpend = uint64(packed >> 56) + qSpend;
        if (newSpend > guard.maxCumSpend) revert SpendCapExceeded(intent.mandateId, newSpend, guard.maxCumSpend);

        if ((cfg & 0x00E0) != 0) _syncAncestors(intent.mandateId, qSpend, 0, false);

        bytes32 deltaHash;
        (deltaHash, newHead) = _computeSyncDeltaAndHead(
            intent,
            leaf,
            expectedSeq,
            sel,
            effOutflow,
            retInflow,
            qSpend
        );

        _packedState[intent.mandateId] = _packState(
            bytes12(newHead),
            uint40(expectedSeq),
            newSpend,
            uint24(packed >> 32),
            cfg
        );
        emit ReceiptCommitted(
            intent.mandateId,
            expectedSeq,
            newHead,
            intent.intentHash,
            deltaHash,
            qSpend,
            OUTCOME_EXECUTED_OK,
            intent.daMode,
            resolvedDaPtr
        );
    }

    function _validateAsyncStep(
        bytes32 mandateId,
        uint32 cfg,
        MandateGuard memory guard,
        ExecutionReceipt calldata r,
        bytes32 prevHead,
        uint64 expectedSeq,
        bytes calldata agentSig,
        bytes calldata cpSig,
        bytes calldata daAux
    ) internal returns (bytes32 computedHead) {
        if (r.seq != expectedSeq) revert InvalidSequence(expectedSeq, r.seq);
        if (r.outcomeStatus == 0 || r.outcomeStatus > OUTCOME_ASYNC_OK) {
            revert InvalidOutcomeStatus(r.outcomeStatus);
        }
        if (r.quantizedSpend > guard.maxPerAction) {
            revert SpendCapExceeded(mandateId, r.quantizedSpend, guard.maxPerAction);
        }
        computedHead = _computeReceiptHead(
            prevHead, expectedSeq, r.intentHash, r.deltaHash, r.quantizedSpend, r.outcomeStatus
        );
        if (computedHead != r.receiptHead) revert InvalidReceiptHead(computedHead, r.receiptHead);

        bytes32 resolvedDaPtr = _resolveAndValidateDA(r.daMode, r.daCommitment, daAux);
        _verifyAsyncReceiptSigs(mandateId, cfg, r, agentSig, cpSig);
        emit ReceiptCommitted(
            mandateId,
            expectedSeq,
            computedHead,
            r.intentHash,
            r.deltaHash,
            r.quantizedSpend,
            r.outcomeStatus,
            r.daMode,
            resolvedDaPtr
        );
    }

    function _verifyAsyncReceiptSigs(
        bytes32 mandateId,
        uint32 cfg,
        ExecutionReceipt calldata r,
        bytes calldata agentSig,
        bytes calldata cpSig
    ) private view {
        bytes32 dig = _hashTypedData(_structHashReceipt(r));
        if (!_verifySig(mandateId, cfg, dig, agentSig)) {
            revert InvalidSignature(mandateId, uint8(cfg >> 16));
        }
        if ((cfg & FLAG_REQUIRE_COUNTERPARTY_SIG) != 0) {
            _verifyCounterpartySig(mandateId, dig, cpSig);
        }
    }

    /// @dev Unified O(depth) ancestor walk handling liveness checks, spend debiting, and attenuation cap verification.
    function _syncAncestors(
        bytes32 startId,
        uint64 debitAmount,
        uint64 capCheckOnly,
        bool includeSelf
    ) internal {
        bytes32 cur = includeSelf ? startId : parentOf[startId];
        for (uint256 d = 0; d <= MAX_DEPTH && cur != bytes32(0); ++d) {
            (bytes32 liveAnc, uint256 ancPacked) = _resolveLiveMandate(cur);
            uint32 ancCfg = uint32(ancPacked);
            if ((ancCfg & MASK_LIVE) != FLAG_ACTIVE) revert AncestorMandateNotLive(liveAnc, ancCfg);

            MandateGuard memory ancGuard = _unpackGuard(_packedGuard[liveAnc]);
            if (!includeSelf) _checkTimeWindow(ancGuard);

            uint64 ancSpent = uint64(ancPacked >> 56);
            if (capCheckOnly > 0) {
                if (ancSpent + capCheckOnly > ancGuard.maxCumSpend) revert AttenuationViolation();
            } else if (debitAmount > 0) {
                uint64 nextSpend = ancSpent + debitAmount;
                if (nextSpend > ancGuard.maxCumSpend) {
                    revert SpendCapExceeded(liveAnc, nextSpend, ancGuard.maxCumSpend);
                }
                _packedState[liveAnc] = (ancPacked & ~(uint256(type(uint64).max) << 56)) | (uint256(nextSpend) << 56);
            }
            cur = parentOf[liveAnc];
        }
    }

    function _resolveLiveMandate(bytes32 id) internal view returns (bytes32 liveId, uint256 packed) {
        liveId = id;
        packed = _packedState[id];
        if ((uint32(packed) & FLAG_ROTATED) != 0) {
            bytes32 rotRoot = _rotationRoot[id];
            if (rotRoot == bytes32(0)) rotRoot = id;
            liveId = _activeMandate[rotRoot];
            packed = _packedState[liveId];
        }
    }

    function _isStatefulBudgetOverflow(bytes32 mandateId, uint64 rcptSeq, uint64 qSpend)
        internal
        view
        returns (bool)
    {
        if (qSpend == 0) return false;
        bytes32 cur = mandateId;
        for (uint256 d = 0; d <= MAX_DEPTH && cur != bytes32(0); ++d) {
            (bytes32 liveId, uint256 p) = _resolveLiveMandate(cur);
            if (d == 0 && rcptSeq <= uint40(p >> 120)) return false;
            if (uint256(uint64(p >> 56)) + qSpend > uint64(_packedGuard[liveId] >> 128)) return true;
            cur = parentOf[liveId];
        }
        return false;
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

    function _enforceMonotoneAttenuation(
        bytes32 parentId,
        uint256 parentPacked,
        uint32 parentCfg,
        AttenuateParams calldata p
    ) internal view {
        MandateGuard memory pg = _unpackGuard(_packedGuard[parentId]);
        uint256 pMask = leafMaskOf[parentId];
        address parentCp = _counterparty[parentId];

        bool bad = (p.childLeafMask == 0 || (p.childLeafMask & pMask) != p.childLeafMask)
            || (p.childGuard.maxCumSpend == 0 || p.childGuard.maxPerAction > p.childGuard.maxCumSpend)
            || (p.childGuard.maxPerAction > pg.maxPerAction)
            || (uint64(parentPacked >> 56) + p.childGuard.maxCumSpend > pg.maxCumSpend)
            || (p.childGuard.validAfter < pg.validAfter)
            || (pg.validUntil != 0 && (p.childGuard.validUntil == 0 || p.childGuard.validUntil > pg.validUntil))
            || (p.childGuard.validUntil != 0 && p.childGuard.validUntil < p.childGuard.validAfter)
            || (p.childGuard.minReturnBps < pg.minReturnBps || p.childGuard.maxBreaches > pg.maxBreaches)
            || ((p.childGuard.policyFlags & pg.policyFlags) != pg.policyFlags)
            || ((parentCfg & FLAG_STRICT_INDIRECT_LOCK) != 0 && (p.childCfgFlags & FLAG_STRICT_INDIRECT_LOCK) == 0)
            || ((parentCfg & FLAG_ALLOW_ASYNC_ANCHOR) == 0 && (p.childCfgFlags & FLAG_ALLOW_ASYNC_ANCHOR) != 0)
            || ((parentCfg & FLAG_REQUIRE_COUNTERPARTY_SIG) != 0 && (p.childCfgFlags & FLAG_REQUIRE_COUNTERPARTY_SIG) == 0)
            || (parentCp != address(0) && p.childCounterparty != address(0) && p.childCounterparty != parentCp);

        if (bad) revert AttenuationViolation();
    }

    function _requireNotLocked() internal view {
        uint256 locked;
        assembly ("memory-safe") { locked := tload(TSLOT_LOCK) }
        if (locked != 0) revert ReentrancyLocked();
    }

    function _enterTransientLock() internal {
        _requireNotLocked();
        assembly ("memory-safe") { tstore(TSLOT_LOCK, 1) }
    }

    function _exitTransientLock() internal {
        assembly ("memory-safe") {
            tstore(TSLOT_LOCK, 0)
            tstore(TSLOT_MANDATE_ID, 0)
            tstore(TSLOT_SPEND_ASSET, 0)
            tstore(TSLOT_SPEND_PRE, 0)
            tstore(TSLOT_ALLOW_PRE, 0)
            tstore(TSLOT_RET_PRE, 0)
        }
    }

    function _readBalances(
        address vault,
        address spendAsset,
        address returnAsset,
        address watchedSpender
    ) private view returns (uint256 spendBal, uint256 allowBal, uint256 retBal) {
        if (spendAsset == address(0)) {
            spendBal = vault.balance;
        } else {
            spendBal = IERC20Minimal(spendAsset).balanceOf(vault);
            if (watchedSpender != address(0)) allowBal = IERC20Minimal(spendAsset).allowance(vault, watchedSpender);
        }
        if (returnAsset != address(0)) {
            retBal = returnAsset == NATIVE_RETURN_SENTINEL
                ? vault.balance
                : IERC20Minimal(returnAsset).balanceOf(vault);
        }
    }

    function _snapshotPreState(
        bytes32 mandateId,
        address vault,
        address spendAsset,
        address returnAsset,
        address watchedSpender
    ) internal returns (uint256 spendPre, uint256 allowPre, uint256 retPre) {
        (spendPre, allowPre, retPre) = _readBalances(vault, spendAsset, returnAsset, watchedSpender);
        uint256 sAssetU = uint256(uint160(spendAsset));
        assembly ("memory-safe") {
            tstore(TSLOT_MANDATE_ID, mandateId)
            tstore(TSLOT_SPEND_ASSET, sAssetU)
            tstore(TSLOT_SPEND_PRE, spendPre)
            tstore(TSLOT_ALLOW_PRE, allowPre)
            tstore(TSLOT_RET_PRE, retPre)
        }
    }

    function _measurePostDelta(
        address vault,
        address spendAsset,
        address returnAsset,
        address watchedSpender,
        uint256 spendPre,
        uint256 allowPre,
        uint256 retPre
    ) internal view returns (uint256 effOutflow, uint256 retInflow) {
        (uint256 spendPost, uint256 allowPost, uint256 retPost) =
            _readBalances(vault, spendAsset, returnAsset, watchedSpender);
        effOutflow = (spendPre > spendPost ? spendPre - spendPost : 0)
            + (allowPost > allowPre ? allowPost - allowPre : 0);
        if (returnAsset != address(0)) {
            retInflow = retPost > retPre ? retPost - retPre : 0;
        }
    }

    function _decodeCleanAddressWord(bytes calldata word32) internal pure returns (address) {
        uint256 raw = uint256(bytes32(word32));
        if ((raw >> 160) != 0) revert InvalidCalldataSelector();
        return address(uint160(raw));
    }

    function _validatePrevHead(bytes12 expected96, bytes32 provided) internal pure {
        if (bytes12(provided) != expected96) {
            revert InvalidChainLink(expected96, bytes12(provided));
        }
        if (provided != bytes32(expected96)) {
            revert InvalidReceiptHead(bytes32(expected96), provided);
        }
    }

    function _quantizeCeiling(uint256 rawAmount, uint8 mandateScale, uint16 leafFlags)
        internal
        pure
        returns (uint64)
    {
        if (rawAmount == 0) return 0;
        uint8 scaleExp = (leafFlags & LEAF_CUSTOM_SCALE) != 0
            ? uint8((leafFlags >> 8) & 0x1f)
            : mandateScale;
        uint256 mult = (uint256(leafFlags) >> 13) + 1;
        if (rawAmount > type(uint256).max / mult) revert SpendCapExceeded(bytes32(0), type(uint256).max, type(uint64).max);
        uint256 q = ((rawAmount * mult - 1) / (10 ** uint256(scaleExp))) + 1;
        if (q > type(uint64).max) revert SpendCapExceeded(bytes32(0), q, type(uint64).max);
        return uint64(q);
    }

    function _slashFamily(bytes32 rootId, bytes32 offendingId, uint64 seq, uint8 fraudType) internal {
        if (_familySlashed[rootId]) return;
        _familySlashed[rootId] = true;

        _packedState[rootId] = (_packedState[rootId] & ~uint256(FLAG_ACTIVE)) | uint256(FLAG_SLASHED);
        bytes32[] storage members = _familyMembers[rootId];
        uint256 len = members.length;
        for (uint256 i = 0; i < len; ++i) {
            bytes32 mId = members[i];
            _packedState[mId] = (_packedState[mId] & ~uint256(FLAG_ACTIVE)) | uint256(FLAG_SLASHED);
        }
        emit MandateSlashed(rootId, offendingId, seq, fraudType, msg.sender);

        address hookTarget = principalOf[rootId];
        if (hookTarget.code.length > 0) {
            (bool ok, ) = hookTarget.call{gas: 150_000}(
                abi.encodeWithSelector(
                    IPAERSlashHook.onMandateSlashed.selector,
                    rootId,
                    offendingId,
                    seq,
                    fraudType,
                    msg.sender
                )
            );
            ok;
        }
    }

    function _resolveAndValidateDA(
        uint8 daMode,
        bytes32 daCommitment,
        bytes calldata daAux
    ) internal view returns (bytes32) {
        if (daMode == DA_NONE) {
            if (daCommitment != bytes32(0)) revert InvalidDACommitment(daMode, bytes32(0), daCommitment);
            return bytes32(0);
        }
        if (daMode == DA_CALLDATA) {
            bytes32 actual = keccak256(daAux);
            if (daCommitment == bytes32(0) || actual != daCommitment) {
                revert InvalidDACommitment(daMode, daCommitment, actual);
            }
            return actual;
        }
        if (daMode == DA_CIDV1) {
            if (daCommitment == bytes32(0)) revert InvalidDACommitment(daMode, bytes32(uint256(1)), bytes32(0));
            return daCommitment;
        }
        if (daMode == DA_EIP4844) {
            if (daAux.length != 1 && daAux.length != 5) revert InvalidDACommitment(daMode, daCommitment, bytes32(0));
            bytes32 liveBlob = blobhash(uint8(daAux[0]));
            if (liveBlob == bytes32(0) || (daCommitment != bytes32(0) && daCommitment != liveBlob)) {
                revert InvalidDACommitment(daMode, daCommitment, liveBlob);
            }
            return liveBlob;
        }
        revert InvalidDACommitment(daMode, daCommitment, bytes32(0));
    }

    function _reserveAndValidateUniqueKey(uint8 alg, bytes calldata pkEncoded, bytes32 pkHash) internal {
        if (alg == ALG_SECP256K1) {
            if (pkEncoded.length != 20 || address(bytes20(pkEncoded)) == address(0)) {
                revert InvalidSchemeOrKey(alg);
            }
        } else if (alg == ALG_SECP256R1) {
            if (pkEncoded.length != 64) revert InvalidSchemeOrKey(alg);
            if (!_isOnP256Curve(uint256(bytes32(pkEncoded[0:32])), uint256(bytes32(pkEncoded[32:64])))) {
                revert InvalidSchemeOrKey(alg);
            }
        } else if (alg == ALG_ERC1271) {
            if (pkEncoded.length != 20) revert InvalidSchemeOrKey(alg);
            address gw = address(bytes20(pkEncoded));
            if (gw == address(0) || gw.code.length == 0) revert InvalidSchemeOrKey(alg);
        } else {
            revert InvalidSchemeOrKey(alg);
        }
        bytes32 uniqueKeyId = keccak256(abi.encodePacked(alg, pkHash));
        if (_registeredKeys[uniqueKeyId]) revert AgentKeyAlreadyRegistered(uniqueKeyId);
        _registeredKeys[uniqueKeyId] = true;
    }

    function _storeKeyMaterial(bytes32 mandateId, uint8 alg, bytes calldata pkEncoded) internal {
        if (alg == ALG_SECP256K1 || alg == ALG_ERC1271) {
            _keyAddr[mandateId] = address(bytes20(pkEncoded));
        } else {
            _p256Qx[mandateId] = uint256(bytes32(pkEncoded[0:32]));
            _p256Qy[mandateId] = uint256(bytes32(pkEncoded[32:64]));
        }
    }

    function _isOnP256Curve(uint256 qx, uint256 qy) internal pure returns (bool) {
        if (qx >= R1_P || qy >= R1_P || (qx == 0 && qy == 0)) return false;
        uint256 lhs = mulmod(qy, qy, R1_P);
        uint256 x3  = mulmod(mulmod(qx, qx, R1_P), qx, R1_P);
        uint256 rhs = addmod(addmod(x3, R1_P - mulmod(3, qx, R1_P), R1_P), R1_B, R1_P);
        return lhs == rhs;
    }

    function _verifySig(bytes32 mandateId, uint32 cfg, bytes32 digest, bytes memory sig) internal view returns (bool ok) {
        uint8 alg = uint8(cfg >> 16);
        if (alg == ALG_SECP256K1) return _verifyK1Addr(_keyAddr[mandateId], digest, sig);
        if (alg == ALG_SECP256R1) {
            if (sig.length != 64) return false;
            uint256 r;
            uint256 s;
            assembly ("memory-safe") {
                r := mload(add(sig, 0x20))
                s := mload(add(sig, 0x40))
            }
            if (r == 0 || r >= R1_N || s == 0 || s > R1_HALF_N) return false;
            bytes32 m = (cfg & FLAG_REHASH_SHA256) != 0 ? sha256(abi.encodePacked(digest)) : digest;
            return _callP256Verify(m, r, s, mandateId);
        }
        if (alg == ALG_ERC1271) return _verify1271Addr(_keyAddr[mandateId], digest, sig);
        return false;
    }

    function _verifyCounterpartySig(bytes32 mandateId, bytes32 digest, bytes memory cpSig) internal view {
        address cp = _counterparty[mandateId];
        if (cp == address(0)) revert InvalidCounterpartySignature(mandateId, address(0));
        bool valid = cp.code.length > 0 ? _verify1271Addr(cp, digest, cpSig) : _verifyK1Addr(cp, digest, cpSig);
        if (!valid) revert InvalidCounterpartySignature(mandateId, cp);
    }

    function _verifyK1Addr(address expected, bytes32 digest, bytes memory sig) internal pure returns (bool) {
        if (expected == address(0) || sig.length != 65) return false;
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly ("memory-safe") {
            r := mload(add(sig, 0x20))
            s := mload(add(sig, 0x40))
            v := byte(0, mload(add(sig, 0x60)))
        }
        if (r == bytes32(0) || uint256(s) == 0 || uint256(s) > K1_HALF_N || (v != 27 && v != 28)) return false;
        address rec = ecrecover(digest, v, r, s);
        return rec != address(0) && rec == expected;
    }

    function _verify1271Addr(address gw, bytes32 digest, bytes memory sig) internal view returns (bool) {
        if (gw == address(0) || gw.code.length == 0) return false;
        (bool callOk, bytes memory ret) = gw.staticcall{gas: 100_000}(
            abi.encodeWithSelector(ERC1271_MAGIC, digest, sig)
        );
        if (!callOk || ret.length < 32) return false;
        bytes32 word;
        assembly ("memory-safe") { word := mload(add(ret, 0x20)) }
        return bytes4(word) == ERC1271_MAGIC;
    }

    function _checkTimeWindow(MandateGuard memory g) internal view {
        if (block.timestamp < g.validAfter || (g.validUntil != 0 && block.timestamp > g.validUntil)) {
            revert MandateTimeWindowViolation(uint64(block.timestamp), g.validAfter, g.validUntil);
        }
    }

    function _deriveMandateId(
        address principal,
        address vault,
        uint8 alg,
        bytes32 pkHash,
        bytes32 policyRoot,
        bytes32 salt
    ) internal view returns (bytes32) {
        return keccak256(
            abi.encodePacked("PAER_MANDATE_V1", block.chainid, address(this), principal, vault, alg, pkHash, policyRoot, salt)
        );
    }

    function _genesisHead(bytes32 mandateId) internal view returns (bytes32) {
        return keccak256(abi.encodePacked("PAER_V1", block.chainid, address(this), mandateId));
    }

    function _computeReceiptHead(
        bytes32 prevHead,
        uint64 seq,
        bytes32 intentHash,
        bytes32 deltaHash,
        uint64 quantizedSpend,
        uint8 outcomeStatus
    ) internal pure returns (bytes32 h) {
        assembly ("memory-safe") {
            let p := mload(0x40)
            mstore(p, and(prevHead, shl(160, 0xffffffffffffffffffffffff)))
            mstore(add(p, 32), shl(192, seq))
            mstore(add(p, 40), intentHash)
            mstore(add(p, 72), deltaHash)
            mstore(add(p, 104), shl(192, quantizedSpend))
            mstore8(add(p, 112), outcomeStatus)
            h := keccak256(p, 113)
        }
    }

    function _buildCfg(uint8 alg, uint8 scaleExp, uint8 depth, uint8 rotCount, uint16 userFlags) internal pure returns (uint32) {
        if ((userFlags & FLAG_REHASH_SHA256) != 0 && alg != ALG_SECP256R1) revert InvalidSchemeOrKey(alg);
        return uint32(userFlags)
            | FLAG_ACTIVE
            | (uint32(depth & 0x07) << 5)
            | (uint32(scaleExp & 0x1f) << 8)
            | (uint32(alg) << 16)
            | (uint32(rotCount) << 24);
    }

    function _packState(bytes12 head96, uint40 seq, uint64 cumSpend, uint24 breachCount, uint32 cfg) internal pure returns (uint256) {
        return (uint256(uint96(head96)) << 160)
            | (uint256(seq) << 120)
            | (uint256(cumSpend) << 56)
            | (uint256(breachCount) << 32)
            | uint256(cfg);
    }

    function _packGuard(MandateGuard calldata g) internal pure returns (uint256) {
        return (uint256(g.maxPerAction) << 192)
            | (uint256(g.maxCumSpend) << 128)
            | (uint256(g.validAfter) << 88)
            | (uint256(g.validUntil) << 48)
            | (uint256(g.minReturnBps) << 32)
            | (uint256(g.maxBreaches) << 16)
            | uint256(g.policyFlags);
    }

    function _unpackGuard(uint256 p) internal pure returns (MandateGuard memory g) {
        g.maxPerAction = uint64(p >> 192);
        g.maxCumSpend  = uint64(p >> 128);
        g.validAfter   = uint40(p >> 88);
        g.validUntil   = uint40(p >> 48);
        g.minReturnBps = uint16(p >> 32);
        g.maxBreaches  = uint16(p >> 16);
        g.policyFlags  = uint16(p);
    }

    function _structHashIntent(ActionIntent calldata a) internal pure returns (bytes32) {
        return keccak256(
            abi.encode(
                ACTION_INTENT_TYPEHASH,
                a.mandateId,
                a.seq,
                a.prevReceiptHead,
                a.intentHash,
                a.target,
                a.callValue,
                a.calldataHash,
                a.maxRawOutflow,
                a.minRawReturn,
                a.daMode,
                a.daCommitment
            )
        );
    }

    function _structHashReceipt(ExecutionReceipt calldata r) internal pure returns (bytes32) {
        return keccak256(
            abi.encode(
                EXECUTION_RECEIPT_TYPEHASH,
                r.mandateId,
                r.seq,
                r.receiptHead,
                r.intentHash,
                r.deltaHash,
                r.quantizedSpend,
                r.outcomeStatus,
                r.daMode,
                r.daCommitment
            )
        );
    }

    function _buildDomainSeparator() internal view returns (bytes32) {
        return keccak256(abi.encode(EIP712_DOMAIN_TYPEHASH, NAME_HASH, VERSION_HASH, block.chainid, address(this)));
    }

    function _hashTypedData(bytes32 structHash) internal view returns (bytes32) {
        return keccak256(abi.encodePacked(hex"1901", domainSeparator(), structHash));
    }
}
