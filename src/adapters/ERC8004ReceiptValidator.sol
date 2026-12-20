// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.31;

import {IPAER} from "../interfaces/IPAER.sol";
import {IERC8004ValidationRegistry} from "../interfaces/IExternalStandards.sol";

/// @title ERC8004ReceiptValidator -- Sybil-Resistant ERC-8004 Validation Bridge for PAER
/// @notice Translates PAER O(1) execution trajectories into graded 0..100 ERC-8004 ValidationRegistry
///         responses over non-overlapping rotation-safe sequence checkpoints with lineage-bound agentId
///         enforcement and multi-counterparty anti-laundering failed-window latches.
contract ERC8004ReceiptValidator {
    /// @dev Fits inside a single 256-bit EVM storage word (40 + 64 + 24 + 32 + 64 + 8 = 232 bits).
    struct ValidationCheckpoint {
        uint40 seq;
        uint64 cumSpend;
        uint24 breaches;
        uint32 failedWindows;
        uint64 passedWindows;
        bool   slashSettled;
    }

    struct LineagePolicy {
        uint256 boundAgentId;
        bool    agentBound;
    }

    struct FailedWindowLatch {
        uint40  fromSeq;
        uint40  toSeq;
        bytes12 head96;
        bool    active;
    }

    IPAER                      public immutable paer;
    IERC8004ValidationRegistry public immutable validationRegistry;
    uint40                     public immutable minWindowActions;
    uint16                     public immutable maxBreachBps;
    uint64                     public immutable maxWindowActions;

    uint32 internal constant FLAG_ACTIVE  = 0x0002;
    uint32 internal constant FLAG_ROTATED = 0x0004;
    uint32 internal constant FLAG_SLASHED = 0x0008;
    uint32 internal constant FLAG_PAUSED  = 0x0010;
    uint32 internal constant MASK_LIVE    = FLAG_ACTIVE | FLAG_SLASHED | FLAG_PAUSED;

    bytes4 internal constant SEL_GET_VALIDATION_STATUS = bytes4(keccak256("getValidationStatus(bytes32)"));

    /// @notice Keyed by `paer.rotationRootOf(mandateId)` so checkpoints persist seamlessly across key rotations.
    mapping(bytes32 => ValidationCheckpoint) public lastCheckpoint;
    mapping(bytes32 => bool) public settledRequests;
    mapping(bytes32 => LineagePolicy) public lineagePolicy;
    mapping(bytes32 => mapping(address => bool)) public isCheckpointSubmitter;
    mapping(bytes32 => FailedWindowLatch) public latestFailedLatch;

    error InvalidValidatorConfig();
    error DuplicateRequest(bytes32 requestHash);
    error UnauthorizedCheckpointCaller(address caller);
    error AgentIdMismatch(bytes32 rotationRootId, uint256 expectedAgentId, uint256 providedAgentId);
    error RequestTargetMismatch(bytes32 requestHash, address reqValidator, uint256 reqAgentId);
    error MandateNotLiveTip(bytes32 mandateId, uint32 cfg);
    error InsufficientWindowActions(bytes32 rotationRootId, uint40 deltaActions, uint40 minRequired);
    error WindowExceedsMaxActions(bytes32 rotationRootId, uint40 deltaActions, uint64 maxAllowed);
    error WindowBreachRateExceeded(bytes32 rotationRootId, uint256 breachBps, uint16 maxAllowedBps);
    error WindowCompliant(bytes32 rotationRootId, uint8 passingScore);

    event LineageAgentConfigured(
        bytes32 indexed rotationRootId,
        uint256 indexed agentId,
        address indexed submitter
    );

    event CheckpointSubmitterUpdated(
        bytes32 indexed rotationRootId,
        address indexed submitter,
        bool allowed
    );

    event CheckpointValidated(
        bytes32 indexed rotationRootId,
        bytes32 indexed activeMandateId,
        uint256 indexed agentId,
        bytes32 requestHash,
        uint40 fromSeq,
        uint40 toSeq,
        uint64 deltaSpend,
        uint8 score,
        bytes32 evidenceHash
    );

    event FailedCheckpointSettled(
        bytes32 indexed rotationRootId,
        bytes32 indexed activeMandateId,
        uint256 indexed agentId,
        bytes32 requestHash,
        uint40 fromSeq,
        uint40 toSeq,
        uint32 totalFailedWindows,
        bytes32 evidenceHash
    );

    constructor(
        IPAER _paer,
        IERC8004ValidationRegistry _validationRegistry,
        uint40 _minWindowActions,
        uint16 _maxBreachBps,
        uint64 _maxWindowActions
    ) {
        if (
            address(_paer) == address(0)
                || address(_validationRegistry) == address(0)
                || _minWindowActions == 0
                || _maxBreachBps > 10_000
                || (_maxWindowActions != 0 && _maxWindowActions < _minWindowActions)
        ) {
            revert InvalidValidatorConfig();
        }
        paer               = _paer;
        validationRegistry = _validationRegistry;
        minWindowActions   = _minWindowActions;
        maxBreachBps       = _maxBreachBps;
        maxWindowActions   = _maxWindowActions;
    }

    /// @notice Pins an ERC-8004 `agentId` (and optional authorized checkpoint submitter) to a PAER rotation lineage.
    function configureLineageAgent(
        bytes32 mandateId,
        uint256 agentId,
        address submitter
    ) external {
        bytes32 rotRoot = _requirePrincipalOrVault(mandateId);
        lineagePolicy[rotRoot] = LineagePolicy({boundAgentId: agentId, agentBound: true});
        if (submitter != address(0)) {
            isCheckpointSubmitter[rotRoot][submitter] = true;
        }
        emit LineageAgentConfigured(rotRoot, agentId, submitter);
    }

    /// @notice Grants or revokes compliant-checkpoint submission permission for an operator or relayer address.
    function setCheckpointSubmitter(
        bytes32 mandateId,
        address submitter,
        bool allowed
    ) external {
        bytes32 rotRoot = _requirePrincipalOrVault(mandateId);
        isCheckpointSubmitter[rotRoot][submitter] = allowed;
        emit CheckpointSubmitterUpdated(rotRoot, submitter, allowed);
    }

    function submitCheckpointValidation(
        bytes32 activeMandateId,
        uint256 agentId,
        bytes32 requestHash,
        string calldata responseURI,
        string calldata tag
    ) external returns (uint8 score, bytes32 evidenceHash) {
        if (settledRequests[requestHash]) revert DuplicateRequest(requestHash);

        bytes32 rotRoot = paer.rotationRootOf(activeMandateId);
        (uint40 fromSeq, uint40 toSeq, uint64 dSpend) = (0, 0, 0);
        (score, evidenceHash, fromSeq, toSeq, dSpend) =
            _validateAndAdvancePass(rotRoot, activeMandateId, agentId, requestHash);

        validationRegistry.validationResponse(requestHash, score, responseURI, evidenceHash, tag);

        emit CheckpointValidated(
            rotRoot,
            activeMandateId,
            agentId,
            requestHash,
            fromSeq,
            toSeq,
            dSpend,
            score,
            evidenceHash
        );
    }

    function settleFailedCheckpoint(
        bytes32 activeMandateId,
        uint256 agentId,
        bytes32 requestHash,
        string calldata responseURI,
        string calldata tag
    ) external returns (bytes32 evidenceHash) {
        if (settledRequests[requestHash]) revert DuplicateRequest(requestHash);

        bytes32 rotRoot = paer.rotationRootOf(activeMandateId);
        (uint40 fromSeq, uint40 toSeq, uint32 nextFails) = (0, 0, 0);
        (evidenceHash, fromSeq, toSeq, nextFails) =
            _validateAndAdvanceFail(rotRoot, activeMandateId, agentId, requestHash);

        validationRegistry.validationResponse(requestHash, 0, responseURI, evidenceHash, tag);

        emit FailedCheckpointSettled(
            rotRoot,
            activeMandateId,
            agentId,
            requestHash,
            fromSeq,
            toSeq,
            nextFails,
            evidenceHash
        );
    }

    function _validateAndAdvancePass(
        bytes32 rotRoot,
        bytes32 activeMandateId,
        uint256 agentId,
        bytes32 requestHash
    )
        internal
        returns (
            uint8 score,
            bytes32 evidenceHash,
            uint40 fromSeq,
            uint40 toSeq,
            uint64 dSpend
        )
    {
        bytes32 famRoot = paer.rootMandateOf(activeMandateId);
        IPAER.PackedMandateState memory s = paer.getMandateState(activeMandateId);

        if (rotRoot == bytes32(0) || (s.cfg & MASK_LIVE) != FLAG_ACTIVE) {
            revert MandateNotLiveTip(activeMandateId, s.cfg);
        }

        _authorizeCompliantSubmit(rotRoot, activeMandateId, agentId, requestHash);

        ValidationCheckpoint memory cp = lastCheckpoint[rotRoot];
        if (s.seq <= cp.seq || (s.seq - cp.seq) < minWindowActions) {
            revert InsufficientWindowActions(
                rotRoot,
                s.seq > cp.seq ? (s.seq - cp.seq) : 0,
                minWindowActions
            );
        }

        uint40 dSeq = s.seq - cp.seq;
        if (maxWindowActions != 0 && uint64(dSeq) > maxWindowActions) {
            revert WindowExceedsMaxActions(rotRoot, dSeq, maxWindowActions);
        }

        dSpend = s.cumSpend >= cp.cumSpend ? (s.cumSpend - cp.cumSpend) : 0;
        uint24 dBreach = s.breachCount >= cp.breaches ? (s.breachCount - cp.breaches) : 0;
        uint256 breachBps = (uint256(dBreach) * 10_000) / uint256(dSeq);
        if (breachBps > maxBreachBps) {
            revert WindowBreachRateExceeded(rotRoot, breachBps, maxBreachBps);
        }

        score = _computePassingScore(breachBps);
        fromSeq = cp.seq;
        toSeq = s.seq;

        lastCheckpoint[rotRoot] = ValidationCheckpoint({
            seq: s.seq,
            cumSpend: s.cumSpend,
            breaches: s.breachCount,
            failedWindows: cp.failedWindows,
            passedWindows: cp.passedWindows + 1,
            slashSettled: cp.slashSettled
        });
        if (latestFailedLatch[rotRoot].active) {
            delete latestFailedLatch[rotRoot];
        }
        settledRequests[requestHash] = true;

        evidenceHash = keccak256(
            abi.encode(
                "PAER_ERC8004_V1",
                block.chainid,
                address(paer),
                famRoot,
                rotRoot,
                activeMandateId,
                agentId,
                fromSeq,
                toSeq,
                dSpend,
                dBreach,
                s.head96,
                score
            )
        );
    }

    function _validateAndAdvanceFail(
        bytes32 rotRoot,
        bytes32 activeMandateId,
        uint256 agentId,
        bytes32 requestHash
    )
        internal
        returns (
            bytes32 evidenceHash,
            uint40 fromSeq,
            uint40 toSeq,
            uint32 nextFails
        )
    {
        bytes32 famRoot = paer.rootMandateOf(activeMandateId);
        IPAER.PackedMandateState memory s = paer.getMandateState(activeMandateId);

        if (rotRoot == bytes32(0) || (s.cfg & FLAG_ROTATED) != 0) {
            revert MandateNotLiveTip(activeMandateId, s.cfg);
        }

        _verifyBoundAgentAndRequest(rotRoot, agentId, requestHash);

        bool isSlashed;
        (fromSeq, nextFails, isSlashed) = _resolveFailedWindow(rotRoot, famRoot, s);
        toSeq = s.seq;
        settledRequests[requestHash] = true;

        evidenceHash = keccak256(
            abi.encode(
                "PAER_ERC8004_FAIL_V1",
                block.chainid,
                address(paer),
                famRoot,
                rotRoot,
                activeMandateId,
                agentId,
                fromSeq,
                toSeq,
                s.head96,
                isSlashed
            )
        );
    }

    function _resolveFailedWindow(
        bytes32 rotRoot,
        bytes32 famRoot,
        IPAER.PackedMandateState memory s
    ) internal returns (uint40 fromSeq, uint32 nextFails, bool isSlashed) {
        ValidationCheckpoint memory cp = lastCheckpoint[rotRoot];
        uint32 rootCfg = paer.getMandateState(paer.activeMandateOf(famRoot)).cfg;
        isSlashed = ((s.cfg | rootCfg) & FLAG_SLASHED) != 0;

        fromSeq = cp.seq;
        nextFails = cp.failedWindows;

        if (isSlashed) {
            if (!cp.slashSettled) {
                nextFails = cp.failedWindows + 1;
                lastCheckpoint[rotRoot] = ValidationCheckpoint({
                    seq: s.seq,
                    cumSpend: s.cumSpend,
                    breaches: s.breachCount,
                    failedWindows: nextFails,
                    passedWindows: cp.passedWindows,
                    slashSettled: true
                });
                latestFailedLatch[rotRoot] = FailedWindowLatch({
                    fromSeq: cp.seq,
                    toSeq: s.seq,
                    head96: s.head96,
                    active: true
                });
            } else {
                FailedWindowLatch memory latch = latestFailedLatch[rotRoot];
                fromSeq = latch.active ? latch.fromSeq : cp.seq;
            }
        } else if (s.seq == cp.seq) {
            FailedWindowLatch memory latch = latestFailedLatch[rotRoot];
            if (!latch.active || latch.toSeq != s.seq || latch.head96 != s.head96) {
                revert InsufficientWindowActions(rotRoot, 0, minWindowActions);
            }
            fromSeq = latch.fromSeq;
        } else {
            bool haltedOrRevoked = ((s.cfg & FLAG_PAUSED) != 0) || ((s.cfg & FLAG_ACTIVE) == 0);
            if (s.seq < cp.seq || (!haltedOrRevoked && (s.seq - cp.seq) < minWindowActions)) {
                revert InsufficientWindowActions(
                    rotRoot,
                    s.seq > cp.seq ? (s.seq - cp.seq) : 0,
                    minWindowActions
                );
            }
            uint40 dSeq = s.seq - cp.seq;
            uint24 dBreach = s.breachCount >= cp.breaches ? (s.breachCount - cp.breaches) : 0;
            uint256 breachBps = (uint256(dBreach) * 10_000) / uint256(dSeq);
            bool overWindow = (maxWindowActions != 0 && uint64(dSeq) > maxWindowActions);
            if (!overWindow && breachBps <= maxBreachBps) {
                revert WindowCompliant(rotRoot, _computePassingScore(breachBps));
            }

            nextFails = cp.failedWindows + 1;
            lastCheckpoint[rotRoot] = ValidationCheckpoint({
                seq: s.seq,
                cumSpend: s.cumSpend,
                breaches: s.breachCount,
                failedWindows: nextFails,
                passedWindows: cp.passedWindows,
                slashSettled: cp.slashSettled
            });
            latestFailedLatch[rotRoot] = FailedWindowLatch({
                fromSeq: cp.seq,
                toSeq: s.seq,
                head96: s.head96,
                active: true
            });
        }
    }

    function _requirePrincipalOrVault(bytes32 mandateId) internal view returns (bytes32 rotRoot) {
        rotRoot = paer.rotationRootOf(mandateId);
        if (rotRoot == bytes32(0)) revert MandateNotLiveTip(mandateId, 0);
        if (msg.sender != paer.principalOf(mandateId) && msg.sender != paer.vaultOf(mandateId)) {
            revert UnauthorizedCheckpointCaller(msg.sender);
        }
    }

    function _authorizeCompliantSubmit(
        bytes32 rotRoot,
        bytes32 activeMandateId,
        uint256 agentId,
        bytes32 requestHash
    ) internal {
        bool isOwner = (msg.sender == paer.principalOf(activeMandateId))
            || (msg.sender == paer.vaultOf(activeMandateId));
        if (!isOwner && !isCheckpointSubmitter[rotRoot][msg.sender]) {
            revert UnauthorizedCheckpointCaller(msg.sender);
        }
        LineagePolicy memory pol = lineagePolicy[rotRoot];
        if (pol.agentBound) {
            if (agentId != pol.boundAgentId) {
                revert AgentIdMismatch(rotRoot, pol.boundAgentId, agentId);
            }
        } else {
            lineagePolicy[rotRoot] = LineagePolicy({boundAgentId: agentId, agentBound: true});
            emit LineageAgentConfigured(rotRoot, agentId, msg.sender);
        }
        _checkRegistryRequestTarget(requestHash, agentId);
    }

    function _verifyBoundAgentAndRequest(
        bytes32 rotRoot,
        uint256 agentId,
        bytes32 requestHash
    ) internal view {
        LineagePolicy memory pol = lineagePolicy[rotRoot];
        if (pol.agentBound && agentId != pol.boundAgentId) {
            revert AgentIdMismatch(rotRoot, pol.boundAgentId, agentId);
        }
        _checkRegistryRequestTarget(requestHash, agentId);
    }

    function _checkRegistryRequestTarget(bytes32 requestHash, uint256 expectedAgentId) internal view {
        (bool ok, bytes memory ret) = address(validationRegistry).staticcall(
            abi.encodeWithSelector(SEL_GET_VALIDATION_STATUS, requestHash)
        );
        if (ok && ret.length >= 64) {
            address reqValidator;
            uint256 reqAgentId;
            assembly ("memory-safe") {
                reqValidator := mload(add(ret, 0x20))
                reqAgentId   := mload(add(ret, 0x40))
            }
            if (reqValidator != address(0) && (reqValidator != address(this) || reqAgentId != expectedAgentId)) {
                revert RequestTargetMismatch(requestHash, reqValidator, reqAgentId);
            }
        }
    }

    function _computePassingScore(uint256 breachBps) internal view returns (uint8) {
        if (breachBps == 0 || maxBreachBps == 0) return 100;
        uint256 penalty = (breachBps * 50) / uint256(maxBreachBps);
        return uint8(100 - penalty);
    }
}
