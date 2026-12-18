// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.31;

/// @title IPAERSlashHook — Optional Collateral-Slashing Callback Interface
/// @notice Implemented by bonded agent staking vaults or principal escrow contracts.
interface IPAERSlashHook {
    /// @notice Invoked (gas-capped at 150,000 gas, non-blocking) when a mandate family is slashed.
    /// @param rootMandateId Canonical root mandate identifier for the mandate tree.
    /// @param offendingMandateId Specific mandate record against which fraud was proven.
    /// @param seq Sequence index of the offending execution receipt.
    /// @param fraudType 0x01 = split-view receipt equivocation, 0x02 = signed policy-violating receipt.
    /// @param challenger Address that submitted the valid fraud proof.
    function onMandateSlashed(
        bytes32 rootMandateId,
        bytes32 offendingMandateId,
        uint64 seq,
        uint8 fraudType,
        address challenger
    ) external;
}

/// @title IPAERVault — Minimal Delegated Execution Vault Interface
/// @notice Implemented by EIP-7702 delegated accounts, ERC-7579 modules, or treasury vaults.
interface IPAERVault {
    /// @notice Executes an authorized external call on behalf of the vault when invoked by PAER.
    /// @param mandateId Active mandate authorizing the call.
    /// @param target External callee contract or recipient address.
    /// @param value Native ETH value forwarded with the call.
    /// @param data Calldata forwarded to `target`.
    /// @return result Raw return bytes from `target`.
    function executeFromPAER(
        bytes32 mandateId,
        address target,
        uint256 value,
        bytes calldata data
    ) external returns (bytes memory result);
}

/// @title IPAER — Policy-Bound Autonomous Agent Execution Receipts
/// @notice Curve-agile, O(1)-storage, authority-closed execution guardrail and omission-evident receipt standard.
interface IPAER {
    // =========================================================================
    // Canonical Data Structures
    // =========================================================================

    /// @notice Quantitative and temporal guardrails packed into one immutable 256-bit slot.
    struct MandateGuard {
        uint64 maxPerAction;    // Max quantized spend per action (in 10**scaleExp raw units)
        uint64 maxCumSpend;     // Max cumulative quantized spend across mandate lifetime
        uint40 validAfter;      // Inclusive start Unix timestamp
        uint40 validUntil;      // Inclusive expiry Unix timestamp (0 = no expiry)
        uint16 minReturnBps;    // Minimum return ratio in basis points when par check is enabled
        uint16 maxBreaches;     // Max soft breaches allowed before automatic mandate pause
        uint16 policyFlags;     // Application/DA constraint bitmask inherited by sub-agents
    }

    /// @notice Positional Merkle leaf authorizing a specific (target, selector, asset, recipient) capability.
    struct PolicyLeaf {
        uint16  leafIdx;          // Positional leaf index (0..255) inside root policyRoot
        address target;           // Permitted external callee contract or recipient
        bytes4  selector;         // Permitted 4-byte function selector (0x00000000 = native ETH transfer)
        address spendAsset;       // Outflow ERC-20 token (address(0) = native ETH)
        address returnAsset;      // Expected inflow ERC-20 token (0xEeee..EEeE = native ETH, address(0) = none)
        address recipient;        // Pinned recipient/spender (address(0) = unconstrained)
        uint64  leafMaxCap;       // Capability-specific quantized spend cap (<= maxPerAction)
        uint16  leafMinReturnBps; // Capability-specific par return floor in bps (same-decimal pairs)
        uint16  leafFlags;        // [0]=allowBoundedApprove,[1]=requireReturn,[2]=pinFirstArgAddr,[3]=enforceParBps,
                                  // [4]=customLeafScale,[8..12]=leafScaleExp(0..31),[13..15]=leafWeightMinusOne(1..8x)
    }

    /// @notice Pre-execution intent signed by an agent for synchronous `executeWithReceipt` calls.
    struct ActionIntent {
        bytes32 mandateId;        // Domain-separated mandate identifier
        uint64  seq;              // Strictly monotonic sequence index (k = k_prev + 1)
        bytes32 prevReceiptHead;  // Canonical zero-padded 96-bit predecessor head (bytes32(head96) = tilde_h_{k-1} || 0^160)
        bytes32 intentHash;       // Digest of offchain prompt, MCP tool call, or solver intent context
        address target;           // Must match PolicyLeaf.target
        uint256 callValue;        // Native ETH value to forward
        bytes32 calldataHash;     // Keccak256(targetCalldata)
        uint256 maxRawOutflow;    // Agent-committed upper bound on raw effective outflow
        uint256 minRawReturn;     // Agent-committed lower bound on raw inflow of returnAsset
        uint8   daMode;           // 0x00=None, 0x01=Calldata, 0x02=CIDv1, 0x03=EIP4844Blob
        bytes32 daCommitment;     // Transcript digest, CIDv1 sha256 multihash, or versioned blob hash
    }

    /// @notice Post-execution receipt envelope for offchain/L2/x402 anchoring and fraud challenges.
    struct ExecutionReceipt {
        bytes32 mandateId;        // Domain-separated mandate identifier
        uint64  seq;              // Strictly monotonic sequence index (k = k_prev + 1)
        bytes32 receiptHead;      // Rolling chain head h_k = Keccak256((tilde_h_{k-1}||0^160) || seq || intentDigest || deltaHash || qSpend || status)
        bytes32 intentHash;       // Digest of offchain prompt, MCP tool call, or x402 payment request
        bytes32 deltaHash;        // Keccak256(target || selector || spendAsset || effOutflow || retInflow || status)
        uint64  quantizedSpend;   // Ceiling-quantized spend debited at sequence k
        uint8   outcomeStatus;    // 0x01=ExecutedOk, 0x02=SoftBreachLogged, 0x03=AsyncSettled
        uint8   daMode;           // 0x00=None, 0x01=Calldata, 0x02=CIDv1, 0x03=EIP4844Blob
        bytes32 daCommitment;     // Transcript digest, CIDv1 sha256 multihash, or versioned blob hash
    }

    /// @notice Parameters for spawning a monotonically attenuated child sub-agent mandate.
    struct AttenuateParams {
        bytes32      parentMandateId;
        uint8        childAlg;
        uint16       childCfgFlags;
        bytes        childPkEncoded;
        address      childCounterparty;
        uint256      childLeafMask;
        MandateGuard childGuard;
        bytes32      salt;
    }

    /// @notice Unpacked view of the single 256-bit mutable mandate storage word.
    struct PackedMandateState {
        bytes12 head96;      // [255..160] MSB_96(h_k) truncated rolling receipt-chain head
        uint40  seq;         // [159..120] Latest anchored monotonic action sequence
        uint64  cumSpend;    // [119..56]  Cumulative quantized spend (subtree-inclusive on ancestors)
        uint24  breachCount; // [55..32]   Cumulative logged soft breaches
        uint32  cfg;         // [31..0]    Flags, depth, scaleExp, locks, alg & rotCount
    }

    /// @notice Transient execution context readable mid-transaction via EIP-1153 TLOAD.
    struct ActiveContext {
        bool    locked;
        bytes32 mandateId;
        address spendAsset;
        uint256 spendPre;
        uint256 allowPre;
        uint256 retPre;
    }

    // =========================================================================
    // Custom Errors
    // =========================================================================

    error ReentrancyLocked();
    error InvalidSchemeOrKey(uint8 alg);
    error AgentKeyAlreadyRegistered(bytes32 keyHash);
    error MandateAlreadyExists(bytes32 mandateId);
    error InvalidScaleExponent(uint8 scaleExp);
    error InvalidPrincipalOrVault();
    error MandateNotLive(bytes32 mandateId, uint32 cfg);
    error AncestorMandateNotLive(bytes32 ancestorId, uint32 cfg);
    error MandateTimeWindowViolation(uint64 timestamp, uint40 validAfter, uint40 validUntil);
    error InvalidSequence(uint64 expected, uint64 provided);
    error InvalidChainLink(bytes12 expectedHead96, bytes12 providedHead96);
    error InvalidReceiptHead(bytes32 expected, bytes32 provided);
    error InvalidOutcomeStatus(uint8 status);
    error AsyncAnchorDisabled(bytes32 mandateId);
    error PolicyLeafDisabled(uint16 leafIdx);
    error InvalidPolicyProof();
    error TargetMismatchOrSelfCall(address target);
    error InvalidCalldataSelector();
    error IndirectAuthorityBlocked(bytes4 selector);
    error RecipientMismatch(address expected, address actual);
    error NativeValueNotAuthorized(uint256 callValue);
    error CalldataHashMismatch(bytes32 expected, bytes32 actual);
    error OutflowExceedsIntentBound(uint256 actual, uint256 maxAllowed);
    error ReturnBelowMinimum(uint256 actual, uint256 minRequired);
    error SpendCapExceeded(bytes32 mandateId, uint256 requested, uint256 available);
    error InvalidDACommitment(uint8 daMode, bytes32 expected, bytes32 actual);
    error InvalidSignature(bytes32 mandateId, uint8 alg);
    error InvalidCounterpartySignature(bytes32 mandateId, address counterparty);
    error AttenuationViolation();
    error MaxDepthOrFamilyExceeded();
    error MaxRotationsExceeded(bytes32 mandateId);
    error UnauthorizedCaller(address caller);
    error UnauthorizedEnforcer(address caller);
    error FraudProofInvalid();

    // =========================================================================
    // Events
    // =========================================================================

    event MandateRegistered(
        bytes32 indexed mandateId,
        address indexed principal,
        address indexed vault,
        uint8 alg,
        uint8 scaleExp,
        bytes32 policyRoot
    );

    event MandateAttenuated(
        bytes32 indexed rootMandateId,
        bytes32 indexed parentMandateId,
        bytes32 indexed childMandateId,
        uint8 childDepth,
        uint256 childLeafMask,
        uint64 childMaxCumSpend
    );

    event ReceiptCommitted(
        bytes32 indexed mandateId,
        uint64 indexed seq,
        bytes32 receiptHead,
        bytes32 intentHash,
        bytes32 deltaHash,
        uint64 quantizedSpend,
        uint8 outcomeStatus,
        uint8 daMode,
        bytes32 resolvedDaPtr
    );

    event AgentKeyRotated(
        bytes32 indexed rootMandateId,
        bytes32 indexed oldMandateId,
        bytes32 indexed newMandateId,
        uint64 rotSeq
    );

    event MandatePauseUpdated(bytes32 indexed mandateId, bool paused);
    event MandateRevoked(bytes32 indexed mandateId, uint8 reasonCode, uint64 finalSeq);
    event EnforcerUpdated(address indexed vault, address indexed enforcer, bool allowed);

    event MandateSlashed(
        bytes32 indexed rootMandateId,
        bytes32 indexed offendingMandateId,
        uint64 seq,
        uint8 fraudType,
        address indexed challenger
    );

    // =========================================================================
    // Core Lifecycle, Synchronous Bracket, Async/Batch Anchoring & Fraud Proofs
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
    ) external returns (bytes32 mandateId);

    function attenuateMandate(
        AttenuateParams calldata params,
        bytes calldata parentAgentSig
    ) external returns (bytes32 childMandateId);

    function executeWithReceipt(
        ActionIntent calldata intent,
        PolicyLeaf calldata leaf,
        bytes32[] calldata policyProof,
        bytes calldata targetCalldata,
        bytes calldata agentSig,
        bytes calldata counterpartySig,
        bytes calldata daAux
    ) external returns (bytes memory callResult);

    function commitEnforcedAction(
        ActionIntent calldata intent,
        PolicyLeaf calldata leaf,
        bytes32[] calldata policyProof,
        bytes4 executedSelector,
        uint256 effOutflow,
        uint256 retInflow,
        bytes calldata agentSig
    ) external returns (bytes32 newReceiptHead);

    function anchorReceipt(
        ExecutionReceipt calldata rcpt,
        bytes32 prevReceiptHead,
        bytes calldata agentSig,
        bytes calldata counterpartySig,
        bytes calldata daAux
    ) external;

    function anchorReceiptBatch(
        ExecutionReceipt[] calldata rcpts,
        bytes32 initialPrevHead,
        bytes[] calldata agentSigs,
        bytes[] calldata counterpartySigs,
        bytes[] calldata daAuxs
    ) external;

    function challengeReceiptEquivocation(
        ExecutionReceipt calldata rcptA,
        bytes calldata sigA,
        ExecutionReceipt calldata rcptB,
        bytes calldata sigB
    ) external;

    function challengePolicyViolationReceipt(
        ExecutionReceipt calldata rcpt,
        bytes calldata agentSig
    ) external;

    function rotateAgentKey(
        bytes32 oldMandateId,
        uint8 newAlg,
        bool newRehashSha256,
        bytes calldata newPkEncoded,
        bytes32 newSalt,
        bytes calldata dualAuthSig
    ) external returns (bytes32 newMandateId);

    function setVaultEnforcer(address vault, address enforcer, bool allowed) external;
    function setMandatePause(bytes32 mandateId, bool paused) external;
    function revokeMandate(bytes32 mandateId, uint8 reasonCode, bytes calldata selfSig) external;

    // =========================================================================
    // View & Pure Verifiers
    // =========================================================================

    function getMandateState(bytes32 mandateId) external view returns (PackedMandateState memory);
    function getMandateGuard(bytes32 mandateId) external view returns (MandateGuard memory);
    function getActiveContext() external view returns (ActiveContext memory);
    function rootMandateOf(bytes32 mandateId) external view returns (bytes32);
    function rotationRootOf(bytes32 mandateId) external view returns (bytes32);
    function activeMandateOf(bytes32 mandateId) external view returns (bytes32);
    function parentOf(bytes32 mandateId) external view returns (bytes32);
    function predecessorOf(bytes32 mandateId) external view returns (bytes32);
    function successorOf(bytes32 mandateId) external view returns (bytes32);
    function principalOf(bytes32 mandateId) external view returns (address);
    function vaultOf(bytes32 mandateId) external view returns (address);
    function policyRootOf(bytes32 mandateId) external view returns (bytes32);
    function leafMaskOf(bytes32 mandateId) external view returns (uint256);
    function isAgentKeyRegistered(uint8 alg, bytes calldata pkEncoded) external view returns (bool);
    function domainSeparator() external view returns (bytes32);

    function verifyPolicyCapability(
        bytes32 policyRoot,
        uint256 leafMask,
        PolicyLeaf calldata leaf,
        bytes32[] calldata proof
    ) external pure returns (bool);
}
