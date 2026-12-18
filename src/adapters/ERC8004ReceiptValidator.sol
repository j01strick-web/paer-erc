// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.31;

import {IPAER} from "../interfaces/IPAER.sol";
import {IERC8004ValidationRegistry} from "../interfaces/IExternalStandards.sol";

/// @title ERC8004ReceiptValidator — Sybil-Resistant ERC-8004 Validation Bridge for PAER
/// @notice Translates PAER O(1) execution trajectories into graded 0..100 ERC-8004 ValidationRegistry
///         responses over non-overlapping rotation-safe sequence checkpoints with anti-dilution locks.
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

    /// @notice Keyed by `paer.rotationRootOf(mandateId)` so checkpoints persist seamlessly across key rotations.
    mapping(bytes32 => ValidationCheckpoint) public lastCheckpoint;
    mapping(bytes32 => bool) public settledRequests;

    error InvalidValidatorConfig();
    error DuplicateRequest(bytes32 requestHash);
    error MandateNotLiveTip(bytes32 mandateId, uint32 cfg);
    error InsufficientWindowActions(bytes32 rotationRootId, uint40 deltaActions, uint40 minRequired);
    error WindowExceedsMaxActions(bytes32 rotationRootId, uint40 deltaActions, uint64 maxAllowed);
    error WindowBreachRateExceeded(bytes32 rotationRootId, uint256 breachBps, uint16 maxAllowedBps);
    error WindowCompliant(bytes32 rotationRootId, uint8 passingScore);
    error SlashedWindowAlreadySettled(bytes32 rotationRootId);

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

    function submitCheckpointValidation(
        bytes32 activeMandateId,
        uint256 agentId,
        bytes32 requestHash,
        string calldata responseURI,
        string calldata tag
    ) external returns (uint8 score, bytes32 evidenceHash) {
        if (settledRequests[requestHash]) revert DuplicateRequest(requestHash);

        bytes32 rotRoot = paer.rotationRootOf(activeMandateId);
        bytes32 famRoot = paer.rootMandateOf(activeMandateId);
        IPAER.PackedMandateState memory s = paer.getMandateState(activeMandateId);

        if (rotRoot == bytes32(0) || (s.cfg & MASK_LIVE) != FLAG_ACTIVE) {
            revert MandateNotLiveTip(activeMandateId, s.cfg);
        }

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

        uint64 dSpend  = s.cumSpend >= cp.cumSpend ? (s.cumSpend - cp.cumSpend) : 0;
        uint24 dBreach = s.breachCount >= cp.breaches ? (s.breachCount - cp.breaches) : 0;
        uint256 breachBps = (uint256(dBreach) * 10_000) / uint256(dSeq);
        if (breachBps > maxBreachBps) {
            revert WindowBreachRateExceeded(rotRoot, breachBps, maxBreachBps);
        }

        score = _computePassingScore(breachBps);
        lastCheckpoint[rotRoot] = ValidationCheckpoint({
            seq: s.seq,
            cumSpend: s.cumSpend,
            breaches: s.breachCount,
            failedWindows: cp.failedWindows,
            passedWindows: cp.passedWindows + 1,
            slashSettled: cp.slashSettled
        });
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
                cp.seq,
                s.seq,
                dSpend,
                dBreach,
                s.head96,
                score
            )
        );

        validationRegistry.validationResponse(requestHash, score, responseURI, evidenceHash, tag);

        emit CheckpointValidated(
            rotRoot,
            activeMandateId,
            agentId,
            requestHash,
            cp.seq,
            s.seq,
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
        bytes32 famRoot = paer.rootMandateOf(activeMandateId);
        IPAER.PackedMandateState memory s = paer.getMandateState(activeMandateId);

        if (rotRoot == bytes32(0) || (s.cfg & FLAG_ROTATED) != 0) {
            revert MandateNotLiveTip(activeMandateId, s.cfg);
        }

        ValidationCheckpoint memory cp = lastCheckpoint[rotRoot];
        uint32 rootCfg = paer.getMandateState(paer.activeMandateOf(famRoot)).cfg;
        bool isSlashed = ((s.cfg | rootCfg) & FLAG_SLASHED) != 0;

        if (isSlashed) {
            if (cp.slashSettled) revert SlashedWindowAlreadySettled(rotRoot);
        } else {
            bool haltedOrRevoked = ((s.cfg & FLAG_PAUSED) != 0) || ((s.cfg & FLAG_ACTIVE) == 0);
            if (s.seq <= cp.seq || (!haltedOrRevoked && (s.seq - cp.seq) < minWindowActions)) {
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
        }

        uint32 nextFails = cp.failedWindows + 1;
        lastCheckpoint[rotRoot] = ValidationCheckpoint({
            seq: s.seq,
            cumSpend: s.cumSpend,
            breaches: s.breachCount,
            failedWindows: nextFails,
            passedWindows: cp.passedWindows,
            slashSettled: cp.slashSettled || isSlashed
        });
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
                cp.seq,
                s.seq,
                s.head96,
                isSlashed
            )
        );

        validationRegistry.validationResponse(requestHash, 0, responseURI, evidenceHash, tag);

        emit FailedCheckpointSettled(
            rotRoot,
            activeMandateId,
            agentId,
            requestHash,
            cp.seq,
            s.seq,
            nextFails,
            evidenceHash
        );
    }

    function _computePassingScore(uint256 breachBps) internal view returns (uint8) {
        if (breachBps == 0 || maxBreachBps == 0) return 100;
        uint256 penalty = (breachBps * 50) / uint256(maxBreachBps);
        return uint8(100 - penalty);
    }
}
