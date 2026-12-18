---
eip: XXXX
title: Policy-Bound Autonomous Agent Execution Receipts (PAER)
description: Curve-agile, O(1)-storage, authority-closed execution guardrail and omission-evident receipt chain supporting EIP-7951, EIP-1153, ERC-7710, and ERC-8004.
author: James Wesley Strickland (@j01strick-web)
discussions-to: https://ethereum-magicians.org/
status: Draft
type: Standards Track
category: ERC
created: 2026-12-18
requires: 712, 1153, 1271, 4844, 7951
---

## Abstract

This ERC defines `IPAER`, a minimal stateful guardrail and execution-receipt commitment interface for delegated autonomous agents operating over EVM smart accounts, treasury vaults, and offchain/hybrid tool and micropayment rails (`MCP`, `A2A`, `x402`). `IPAER` unifies cryptographic verification across `secp256k1` (`0x01`), NIST P-256 / `secp256r1` via `EIP-7951` precompile `0x100` (`0x02`), and `ERC-1271` smart-contract gateways (`0x03`) under canonical `EIP-712` typed-data envelopes.

Each registered mandate occupies one mutable 256-bit continuity and spend word (`head96 | seq40 | cumSpend64 | breachCount24 | cfg32`) paired with one immutable 256-bit quantitative guardrail word and a positional domain-separated Merkle `policyRoot`. Synchronous onchain calls (`executeWithReceipt`) bracket delegated execution in `EIP-1153` transient storage (`TSTORE` / `TLOAD`) to enforce authority closure—blocking unapproved indirect allowance/operator grants (`approve`, `increaseAllowance`, `setApprovalForAll`, `ERC-2612`, `Permit2`) and debiting newly granted residual allowances alongside realized balance drops—while asynchronous and batched anchoring (`anchorReceipt`, `anchorReceiptBatch`) commit offchain/L2/`x402` execution trajectories and soft-breach logs into the same rolling receipt chain. `IPAER` further standardizes bounded multi-hop sub-agent attenuation with atomic root-budget conservation, dual-signed key rotation, sibling-safe equivocation slashing, and composable adapters for `ERC-7710` (`ICaveatEnforcer`) and `ERC-8004` (`IValidationRegistry`).

## Motivation

Autonomous AI and algorithmic agents increasingly hold delegated execution authority over onchain assets via `EIP-7702` EOA code delegations, `ERC-4337` / `ERC-7579` modular accounts, and `ERC-7710` delegation managers, while discovering counterparties and posting reputation claims through `ERC-8004`. Existing standards leave four structural security and state-scaling gaps unresolved:

1. **Indirect Authority Escape in Naive Calldata Caveats:** Pinning a target contract or transfer cap without closing indirect authority selectors allows a prompt-injected or compromised agent runtime to invoke `ERC20.approve`, `Permit2`, or `setApprovalForAll`—leaking unbounded delayed spend authority without triggering immediate balance-delta checks.
2. **Sybil Sub-Agent Budget Multiplication:** Multi-agent orchestrators routinely spawn specialized worker sub-agents. Without monotone capability subsetting and shared ancestor budget accounting, an agent with a `1,000 USDC` mandate can spawn multiple sub-mandates whose aggregate spend exceeds the principal's cap.
3. **Selective Receipt Omission & Reputation Sybil Attacks:** Standalone transaction hashes do not bind offchain tool intents to realized post-execution state deltas, and stateless reputation/validation registries cannot distinguish an honest agent trajectory from one that silently omits failed, reverted, or out-of-policy attempts—or fabricates Sybil self-attestations without underlying execution volume.
4. **Per-Receipt State Growth vs. Multi-Contract Enforcer Overhead:** Persisting a new storage struct per agent action incurs $O(M)$ state growth (penalized heavily under `EIP-2929` cold zero-to-nonzero `SSTORE` rules and scheduled state-creation repricings), whereas chaining 4–6 external caveat-enforcer contracts per transaction multiplies cold account-access and storage-read overhead.

`IPAER` resolves these four gaps inside a single $O(1)$-storage state machine.

## Specification

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in RFC 2119 and RFC 8174.

### 1. Mandate Identity, Curve-Agile Key Uniqueness, and Genesis Anchor

Each mandate MUST be registered with signature scheme `alg` (`0x01` = `secp256k1`, `0x02` = `secp256r1`, `0x03` = `ERC-1271`), default quantization exponent `scaleExp` ($0 \le \text{scaleExp} \le 31$, overridable per capability leaf via `leafFlags` bits `[4]`, `[8..12]`, and `[13..15]`), configuration flags `cfgFlags`, encoded public key `agentPkEncoded`, `principal` address (an EOA or `IPAERSlashHook` bond vault), delegated `vault` address (`IPAERVault`), optional `counterparty` address, Merkle `policyRoot`, 256-bit `leafMask` (`leafMask != 0`), `MandateGuard`, and 32-byte `salt`:

- `alg == 0x01`: `agentPkEncoded` MUST be 20 bytes encoding a non-zero Ethereum address.
- `alg == 0x02`: `agentPkEncoded` MUST be 64 bytes `(qx || qy)` satisfying $0 \le q_x, q_y < p_r$, $(q_x, q_y) \neq (0, 0)$, and $q_y^2 \equiv q_x^3 - 3q_x + b_r \pmod{p_r}$.
- `alg == 0x03`: `agentPkEncoded` MUST be 20 bytes encoding a contract address with `code.length > 0`.

To block fresh-salt budget resets and post-slashing key recycling, implementations MUST record `uniqueKeyId = keccak256(uint8(alg) || keccak256(agentPkEncoded))` across all registrations, attenuations, and rotations, and MUST revert with `AgentKeyAlreadyRegistered(uniqueKeyId)` if previously enrolled.

The registry MUST derive `mandateId` and genesis receipt-chain head `h_0` as:

```text
mandateId = keccak256("PAER_MANDATE_V1" || uint256(block.chainid) || address(this) || principal || vault || uint8(alg) || keccak256(agentPkEncoded) || policyRoot || salt)
h_0       = keccak256("PAER_V1"         || uint256(block.chainid) || address(this) || mandateId)
```

At root registration, `rootMandateOf[mandateId]` and `rotationRootOf[mandateId]` MUST both be initialized to `mandateId`.

### 2. Packed $O(1)$ Continuity Word and Immutable Guardrail Word

Each `mandateId` MUST occupy one mutable 256-bit state word (`_packedState`) packed MSB-to-LSB:

| Bits | Width | Field | Semantics |
|---|---:|---|---|
| `255..160` | 96 | `head96` | `bytes12(h_k)` (most-significant 96 bits of rolling receipt-chain head) |
| `159..120` | 40 | `seq` | Latest anchored strictly monotonic action sequence counter (`0` at genesis) |
| `119..56` | 64 | `cumSpend` | Cumulative ceiling-quantized spend $C_k$ (inclusive of descendant sub-agents) |
| `55..32` | 24 | `breachCount` | Cumulative logged soft breaches $B_k$ (`outcomeStatus == 0x02`) |
| `31..0` | 32 | `cfg` | `[0]=rehashSha256`, `[1]=active`, `[2]=rotated`, `[3]=slashed`, `[4]=paused`, `[5..7]=depth`, `[8..12]=scaleExp`, `[13]=requireCounterpartySig`, `[14]=allowAsyncAnchor`, `[15]=strictIndirectLock`, `[16..23]=alg`, `[24..31]=rotCount` |

Quantitative thresholds (`MandateGuard`) SHOULD be packed into one immutable 256-bit word (`_packedGuard`): `maxPerAction` (`[255..192]`), `maxCumSpend` (`[191..128]`), `validAfter` (`[127..88]`), `validUntil` (`[87..48]`), `minReturnBps` (`[47..32]`), `maxBreaches` (`[31..16]`), and `policyFlags` (`[15..0]`).

### 3. Positional Capability Merkle Tree and Authority-Closure Rules

Each authorized capability leaf `PolicyLeaf` ($0 \le \text{leafIdx} < 256$) MUST be domain-separated with leading byte `0x00` and folded positionally (`0x01 || left || right`) up to `policyRoot` ($d \le 8$):

```text
leafNode = keccak256(0x00 || uint16(leafIdx) || address(target) || bytes4(selector) || address(spendAsset) || address(returnAsset) || address(recipient) || uint64(leafMaxCap) || uint16(leafMinReturnBps) || uint16(leafFlags))
```

During synchronous execution (`executeWithReceipt` and `ERC7710ReceiptEnforcer`), verifiers MUST enforce:

1. **Active Bitmask & Self-Call Prohibition:** `((leafMask >> leaf.leafIdx) & 1) == 1`, `target == leaf.target`, `target != address(this)`, and `target != vault`.
2. **Cross-Asset ETH Smuggling Guard:** If `leaf.spendAsset != address(0)`, `callValue` MUST equal `0`.
3. **Indirect-Authority Lock (`FLAG_STRICT_INDIRECT_LOCK`):** When bit `15` of `cfg` is set, all 16 standardized indirect-authority selectors — `0x095ea7b3` (`approve`), `0x39509351` (`increaseAllowance`), `0xa22cb465` (`setApprovalForAll`), `0xd505accf` (ERC-2612 `permit`), `0x8fcbaf0c` (DAI `permit`), `0x87517c45` (`Permit2.approve`), `0x2b67b570` / `0x2a2d80d1` (`Permit2.permit` single/batch), `0x30f28b7a` / `0xedd9444b` (`Permit2.permitTransferFrom` single/batch), `0x137c29fe` / `0xfe8ec1a7` (`Permit2.permitWitnessTransferFrom` single/batch), `0x558a7297` (ERC-6909 `setOperator`), `0x959b8c3f` (ERC-777 `authorizeOperator`), and `0xc04a8a10` / `0x0b52d558` (Aave V3 `approveDelegation` / `delegationWithSig`) — MUST revert with `IndirectAuthorityBlocked(selector)` UNLESS `selector == 0x095ea7b3`, `(leaf.leafFlags & 0x0001) != 0` (`LEAF_ALLOW_BOUNDED_APPROVE`), `targetCalldata.length == 68`, `leaf.spendAsset == leaf.target`, `leaf.recipient != address(0)`, the 32-byte ABI spender word has zero upper-96 bits and equals `leaf.recipient`, and the approved amount satisfies `amount <= intent.maxRawOutflow`.
4. **Clean-Word Recipient Pinning (`LEAF_PIN_FIRST_ARG_ADDR`):** When `(leaf.leafFlags & 0x0004) != 0` and `leaf.recipient != address(0)`, `targetCalldata` MUST be at least 36 bytes, `(uint256(bytes32(targetCalldata[4:36])) >> 160) == 0`, and the decoded address MUST equal `leaf.recipient`.
5. **EIP-1153 Effective Outflow & Ceiling Quantization:** Using `TSTORE`/`TLOAD` reentrancy and balance/allowance snapshots around the external vault call, realized effective outflow MUST be computed as:
   $$\Delta v_{\text{eff}} = \max(0, \text{bal}_{\text{pre}} - \text{bal}_{\text{post}}) + \max(0, \text{allow}_{\text{post}} - \text{allow}_{\text{pre}})$$
   and quantized via ceiling division $q = \lceil \Delta v_{\text{eff}} / 10^{\text{scaleExp}} 
ceil$ (so non-zero dust transfers always debit $\ge 1$ unit). Verifiers MUST check $\Delta v_{\text{eff}} \le \text{intent.maxRawOutflow}$, $\Delta r_{\text{in}} \ge \text{intent.minRawReturn}$, $q \le \min(\text{leaf.leafMaxCap}, \text{guard.maxPerAction})$, and $C_{k-1} + q \le \text{guard.maxCumSpend}$.

### 4. Monotone Sub-Agent Attenuation and Ancestor Spend Conservation

`attenuateMandate` spawns a child sub-mandate at `childDepth = parentDepth + 1` ($d \le 7$) authorized by the parent agent's signature over `AttenuateMandate`. Implementations MUST enforce:

- `(childLeafMask & parentLeafMask) == childLeafMask` and `childLeafMask != 0`.
- `childGuard.maxPerAction <= parentGuard.maxPerAction` and `parentCumSpend + childGuard.maxCumSpend <= parentGuard.maxCumSpend` (and across every live ancestor up to `rootMandateOf`).
- `childGuard.validAfter >= parentGuard.validAfter` and (if `parentGuard.validUntil != 0`) `0 < childGuard.validUntil <= parentGuard.validUntil`.
- `childGuard.minReturnBps >= parentGuard.minReturnBps`, `childGuard.maxBreaches <= parentGuard.maxBreaches`, and `(childGuard.policyFlags & parentGuard.policyFlags) == parentGuard.policyFlags`.
- Parent security lock flags (`FLAG_STRICT_INDIRECT_LOCK`, `!FLAG_ALLOW_ASYNC_ANCHOR`, `FLAG_REQUIRE_COUNTERPARTY_SIG`, and pinned `counterparty`) MUST NOT be relaxed.
- Child mandates inherit `rootMandateOf[childId] = rootMandateOf[parentId]` while initializing an independent sequence root `rotationRootOf[childId] = childId`. Every non-zero spend $q$ by a descendant MUST atomically increment `cumSpend` on every live ancestor (following `successorOf` across rotated parent keys) and revert if any ancestor is paused, revoked, slashed, out of time window, or exceeds `maxCumSpend`.

### 5. Rolling Receipt Chain and Canonical `EIP-712` Envelopes

The `EIP-712` domain MUST use `name = "PAER"`, `version = "1"`, `chainId = block.chainid`, and `verifyingContract = address(this)`. At sequence $k = k_{\text{prev}} + 1$, the rolling receipt head advances as:

```text
h_k = keccak256((bytes12(h_{k-1}) || 0^160) || uint64(k) || bytes32(intentDigest) || bytes32(deltaHash) || uint64(quantizedSpend) || uint8(outcomeStatus))
```
where `prevReceiptHead` MUST equal `bytes32(head96)` (rejecting non-zero lower 160 bits with `InvalidReceiptHead`), and synchronous execution binds `intentDigest = structHash(ActionIntent)`.

where synchronous commits bind `deltaHash = keccak256(address(target) || bytes4(sel) || address(spendAsset) || uint256(effOutflow) || uint256(retInflow) || uint8(0x01))`. Canonical primary typehashes are:

```text
ActionIntent(bytes32 mandateId,uint64 seq,bytes32 prevReceiptHead,bytes32 intentHash,address target,uint256 callValue,bytes32 calldataHash,uint256 maxRawOutflow,uint256 minRawReturn,uint8 daMode,bytes32 daCommitment)
ExecutionReceipt(bytes32 mandateId,uint64 seq,bytes32 receiptHead,bytes32 intentHash,bytes32 deltaHash,uint64 quantizedSpend,uint8 outcomeStatus,uint8 daMode,bytes32 daCommitment)
AttenuateMandate(bytes32 parentMandateId,uint64 parentSeq,uint8 childAlg,uint16 childCfgFlags,bytes32 childPkHash,address childCounterparty,uint256 childLeafMask,uint256 packedChildGuard,bytes32 salt)
AgentKeyRotation(bytes32 oldMandateId,uint64 rotSeq,uint8 newAlg,bool newRehashSha256,bytes32 newPkHash,bytes32 newSalt)
MandateRevocation(bytes32 mandateId,uint8 reasonCode,uint64 finalSeq)
```

Signature verification MUST enforce canonical low-$s$ bounds ($0 < s \le \lfloor n / 2 
floor$) for `0x01` and `0x02`, MUST check `callOk && returndatasize() == 32 && returnWord == 1` on `STATICCALL` to `0x100`, and MUST apply a `100,000`-gas `STATICCALL` cap for `0x03`.

### 6. Data-Availability Modes, Fraud Proofs, and Rotation

- **DA Modes (`daMode`):** `0x00` (`daCommitment == 0`), `0x01` (`keccak256(daAux) == daCommitment`), `0x02` (`CIDv1` non-zero multihash), and `0x03` (`EIP-4844` `blobhash(uint8(daAux[0]))`, supporting both pre-bound `v_B` and late-bound `daCommitment == 0` wildcard emission in `ReceiptCommitted`).
- **Stateless Fraud Proofs:**
  - `challengeReceiptEquivocation`: Convicts two valid signed `ExecutionReceipt` envelopes sharing `rotationRootOf(idA) == rotationRootOf(idB)` at the same `seq >= 1` whenever `idA != idB` (cross-rotation double-sign) or `structHashA != structHashB` (same-key split-view fork). Benign same-key fresh-nonce re-signatures (`idA == idB && structHashA == structHashB`) and concurrent sibling sub-agents (`rotationRootOf(idA) != rotationRootOf(idB)`) MUST NOT slash.
  - `challengePolicyViolationReceipt`: Convicts a valid signed offchain `ExecutionReceipt` that violates `maxPerAction`, `maxCumSpend`, valid `outcomeStatus`, `FLAG_ALLOW_ASYNC_ANCHOR`, or stateful remaining live lineage/ancestor budget capacity (`rcpt.seq > liveSeq && liveCumSpend + rcpt.quantizedSpend > liveMaxCumSpend`).
  - Conviction MUST clear `active` and set `slashed = 1` across all members of `rootMandateOf` strictly once, and invoke `IPAERSlashHook(principal).onMandateSlashed(...)` capped at `150,000` gas if `principal` is a contract.
- **Dual-Signed Key Rotation (`rotateAgentKey`):** MUST verify signatures from BOTH outgoing and incoming agent keys over `AgentKeyRotation`, freeze `oldMandateId` (`active = 0`, `rotated = 1`), preserve `(head96, seq, cumSpend, breachCount)`, `rootMandateOf`, `rotationRootOf`, `parentOf`, and security lock flags, and record `successorOf[oldMandateId] = newMandateId`.

## Rationale

- **Pre-Signed `ActionIntent` Bounds vs. Post-Signed `ExecutionReceipt`:** Onchain DEX swaps and AMM routes often yield positive surplus (`retInflow > minRawReturn`). Signing `ActionIntent` bounds (`maxRawOutflow`, `minRawReturn`, `calldataHash`) lets the agent authorize execution in a single transaction while the EVM measures exact post-call `(effOutflow, retInflow)` via `EIP-1153` and seals `deltaHash` into `h_k`. Offchain `x402` / MCP actions have already completed prior to L1 settlement and therefore sign `ExecutionReceipt` directly.
- **Separating `rotationRootOf` from `rootMandateOf`:** Concurrent worker sub-agents under a common root orchestrator each start their own sequence at `seq = 1`. Keying equivocation by `rotationRootOf` (while keying budget conservation and family slashing by `rootMandateOf`) eliminates false sibling equivocation collisions while preserving family-wide collateral accountability.

## Backwards Compatibility

`IPAER` introduces no breaking changes to existing standards and composes directly with `EIP-7702` / `ERC-7710` via `ERC7710ReceiptEnforcer` (`ICaveatEnforcer`), `ERC-8004` via `ERC8004ReceiptValidator`, and hardware telemetry registries (`IDESTA`) via read-only pre-condition escrow gates.

## Reference Implementation

- Core registry & interfaces: [`src/PAER.sol`](../src/PAER.sol), [`src/interfaces/IPAER.sol`](../src/interfaces/IPAER.sol)
- `ERC-7710` & `ERC-8004` bridges: [`src/adapters/ERC7710ReceiptEnforcer.sol`](../src/adapters/ERC7710ReceiptEnforcer.sol), [`src/adapters/ERC8004ReceiptValidator.sol`](../src/adapters/ERC8004ReceiptValidator.sol)
- Conformance, A1–A4 adversarial, fuzz & cold-storage benchmark suites: [`test/PAER.t.sol`](../test/PAER.t.sol), [`test/PAERBench.t.sol`](../test/PAERBench.t.sol)

## Security Considerations

- **Rebate / Fee-on-Transfer & Rebasing Tokens:** Pre/post `balanceOf` and `allowance` snapshotting accurately measures actual vault balance deltas for standard and fee-on-transfer ERC-20 tokens, but external airdrops pushed into the vault mid-call could offset outflow if an untrusted target contract colludes with the agent. Principals SHOULD restrict `PolicyLeaf.target` to audited routers, escrow contracts, or pinned token transfers.
- **Asynchronous Receipt Scope:** `anchorReceipt` and `anchorReceiptBatch` authenticate signed offchain/L2/`x402` receipts against `maxPerAction`, `maxCumSpend`, sequence monotonicity, and optional counterparty co-signatures (`FLAG_REQUIRE_COUNTERPARTY_SIG`), without re-executing external EVM calls. Mandates restricted exclusively to synchronous EVM-enforced balance deltas MUST leave `FLAG_ALLOW_ASYNC_ANCHOR` unset (`0`).
- **EIP-7951 Silent Failure & Mode `0x03` Signer Mutability:** Verifiers MUST enforce `returndatasize() == 32` on `0x100`, and `ERC-1271` agent gateways requiring historical equivocation slashability MUST preserve immutable or sequence-indexed signer quorums.

## Copyright

Copyright and related rights waived via [CC0](../LICENSE).
