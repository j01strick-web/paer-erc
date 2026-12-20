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

Each registered mandate occupies one mutable 256-bit continuity and spend word (`head96 | seq40 | cumSpend64 | breachCount24 | cfg32`) paired with one immutable 256-bit quantitative guardrail word and a positional domain-separated Merkle `policyRoot`. Synchronous onchain calls (`executeWithReceipt` and vault-authorized `commitEnforcedAction`) bracket delegated execution in `EIP-1153` transient storage (`TSTORE` / `TLOAD`) to enforce authority closure—blocking all 16 standardized indirect allowance, permit, operator, and credit-delegation selectors outside a five-clause bounded-approve carve-out, validating clean upper-96-bit ABI address words, and debiting newly granted residual allowances alongside realized balance drops using per-leaf scientific ceiling quantization—while asynchronous and batched anchoring (`anchorReceipt`, `anchorReceiptBatch`) commit offchain/L2/`x402` trajectories and soft-breach logs into the same canonical zero-padded 96-bit receipt chain. `IPAER` further standardizes bounded multi-hop sub-agent attenuation with $O(d)$ rotated-ancestor budget conservation (`activeMandateOf`), dual-signed key rotation, sibling-safe equivocation and stateful budget-overflow slashing, and composable bridges for `ERC-7710` (`ICaveatEnforcer`) and `ERC-8004` (`IValidationRegistry`).

## Motivation

Autonomous AI and algorithmic agents increasingly hold delegated execution authority over onchain assets via `EIP-7702` EOA code delegations, `ERC-4337` / `ERC-7579` modular accounts, and `ERC-7710` delegation managers, while discovering counterparties and posting reputation claims through `ERC-8004`. Existing standards leave four structural security and state-scaling gaps unresolved:

1. **Indirect Authority Escape & Mixed-Decimal Blind Spots:** Pinning a target contract or single-divisor transfer cap without closing indirect authority selectors allows a prompt-injected or compromised agent runtime to invoke `ERC20.approve`, `increaseAllowance`, `setApprovalForAll`, `ERC-2612`/DAI `permit`, `Permit2` (`approve`, single/batch `permit`, single/batch `permitTransferFrom`, single/batch `permitWitnessTransferFrom`), `ERC-6909.setOperator`, `ERC-777.authorizeOperator`, or Aave V3 credit delegation—leaking delayed spend authority or mispricing cross-asset outflows.
2. **Sybil Sub-Agent Budget Multiplication & Rotation Drift:** Multi-agent orchestrators routinely spawn specialized worker sub-agents and rotate signing keys. Without monotone capability subsetting, $O(1)$ live-ancestor tip resolution across rotations, and stateful async overflow slashing, sibling sub-agents can exceed the principal's root cap onchain or over-commit signed receipts offchain.
3. **Selective Receipt Omission & Reputation Dilution:** Standalone transaction hashes do not bind offchain tool intents to realized post-execution state deltas, and stateless validation registries cannot block omission of breaching windows, key-rotation laundering, or front-run/Sybil checkpoint manipulation.
4. **Per-Receipt State Growth vs. Multi-Contract Enforcer Overhead:** Persisting a new storage struct per agent action incurs $O(M)$ state growth (heavily penalized under `EIP-2929` and Glamsterdam `EIP-8037` state-creation repricing), whereas chaining 4–6 external caveat-enforcer contracts per transaction multiplies cold account-access overhead (`EIP-8038`).

`IPAER` resolves these four gaps inside a single $O(1)$-storage state machine deployable within `EIP-170`.

## Specification

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in RFC 2119 and RFC 8174.

### 1. Mandate Identity, Curve-Agile Key Uniqueness, and Zero-Default Root Elision

Each mandate MUST be registered via `registerMandate` with signature scheme `alg` (`0x01` = `secp256k1`, `0x02` = `secp256r1`, `0x03` = `ERC-1271`), default quantization exponent `scaleExp` ($0 \le \text{scaleExp} \le 31$, overridable per capability leaf via `leafFlags`), configuration flags `cfgFlags`, encoded public key `agentPkEncoded`, `principal` address (an EOA, multisig, or `IPAERSlashHook` bond vault), delegated `vault` address (`IPAERVault`), optional `counterparty` address, Merkle `policyRoot`, 256-bit `leafMask` (`leafMask != 0`), `MandateGuard`, and 32-byte `salt`:

- `alg == 0x01`: `agentPkEncoded` MUST be 20 bytes encoding a non-zero Ethereum address.
- `alg == 0x02`: `agentPkEncoded` MUST be 64 bytes `(qx || qy)` satisfying $0 \le q_x, q_y < p_r$, $(q_x, q_y) \neq (0, 0)$, and $q_y^2 \equiv q_x^3 - 3q_x + b_r \pmod{p_r}$.
- `alg == 0x03`: `agentPkEncoded` MUST be 20 bytes encoding a contract address with `code.length > 0`.

To block fresh-salt budget resets and post-slashing key recycling, implementations MUST record `uniqueKeyId = keccak256(uint8(alg) || keccak256(agentPkEncoded))` across all registrations, attenuations, and rotations, and MUST revert with `AgentKeyAlreadyRegistered(uniqueKeyId)` if previously enrolled.

The registry MUST derive `mandateId` and genesis receipt-chain head `h_0` as:

```text
mandateId = keccak256("PAER_MANDATE_V1" || uint256(block.chainid) || address(this) || principal || vault || uint8(alg) || keccak256(agentPkEncoded) || policyRoot || salt)
h_0       = keccak256("PAER_V1"         || uint256(block.chainid) || address(this) || mandateId)
```

At root registration, `rootMandateOf(mandateId)`, `rotationRootOf(mandateId)`, and `activeMandateOf(mandateId)` MUST resolve to `mandateId`. Implementations SHOULD elide cold storage writes at root registration by leaving `_rootMandate[mandateId]`, `_rotationRoot[mandateId]`, and `_activeMandate[mandateId]` at zero (`0x0`) and resolving zero words to `mandateId` in view functions.

### 2. Packed $O(1)$ Continuity Word and Immutable Guardrail Word

Each `mandateId` MUST occupy one mutable 256-bit state word (`_packedState`) packed MSB-to-LSB:

| Bits | Width | Field | Semantics |
|---|---:|---|---|
| `255..160` | 96 | `head96` | `bytes12(h_k)` (most-significant 96 bits of rolling receipt-chain head) |
| `159..120` | 40 | `seq` | Latest anchored strictly monotonic action sequence counter (`0` at genesis) |
| `119..56` | 64 | `cumSpend` | Cumulative ceiling-quantized spend $S_k$ (inclusive of descendant sub-agents) |
| `55..32` | 24 | `breachCount` | Cumulative logged soft breaches $\beta_k$ (`outcomeStatus == 0x02`) |
| `31..0` | 32 | `cfg` | `[0]=rehashSha256`, `[1]=active`, `[2]=rotated`, `[3]=slashed`, `[4]=paused`, `[5..7]=depth`, `[8..12]=scaleExp`, `[13]=requireCounterpartySig`, `[14]=allowAsyncAnchor`, `[15]=strictIndirectLock`, `[16..23]=alg`, `[24..31]=rotCount` |

Quantitative thresholds (`MandateGuard`) SHOULD be packed into one immutable 256-bit word (`_packedGuard`): `maxPerAction` (`[255..192]`), `maxCumSpend` (`[191..128]`), `validAfter` (`[127..88]`), `validUntil` (`[87..48]`), `minReturnBps` (`[47..32]`), `maxBreaches` (`[31..16]`), and extensible adapter/hook bitmask `policyFlags` (`[15..0]`).

### 3. Positional Capability Merkle Tree, Per-Leaf Scaling, and Authority-Closure Rules

Each authorized capability leaf `PolicyLeaf` ($0 \le \text{leafIdx} < 256$) MUST be domain-separated with leading byte `0x00` and folded positionally (`0x01 || left || right`) up to `policyRoot` ($d \le 8$):

```text
leafNode = keccak256(0x00 || uint16(leafIdx) || address(target) || bytes4(selector) || address(spendAsset) || address(returnAsset) || address(recipient) || uint64(leafMaxCap) || uint16(leafMinReturnBps) || uint16(leafFlags))
```

During synchronous execution (`executeWithReceipt`, and `ERC7710ReceiptEnforcer` paired with vault-authorized `commitEnforcedAction` governed by `setVaultEnforcer(vault, enforcer, allowed)`), verifiers MUST enforce:

1. **Active Bitmask, Mutual Reentrancy Lock & Self-Call Prohibition:** `((leafMask >> leaf.leafIdx) & 1) == 1`, `target == leaf.target`, `target != address(this)`, `target != vault`, and cross-path `EIP-1153` mutual exclusion (`getActiveContext().locked == false`).
2. **Cross-Asset ETH Smuggling Guard:** If `leaf.spendAsset != address(0)`, `callValue` MUST equal `0`.
3. **16-Selector Indirect-Authority Lock (`FLAG_STRICT_INDIRECT_LOCK`):** When bit `15` of `cfg` is set, all 16 standardized indirect-authority selectors — `0x095ea7b3` (`approve`), `0x39509351` (`increaseAllowance`), `0xa22cb465` (`setApprovalForAll`), `0xd505accf` (ERC-2612 `permit`), `0x8fcbaf0c` (DAI `permit`), `0x87517c45` (`Permit2.approve`), `0x2b67b570` / `0x2a2d80d1` (`Permit2.permit` single/batch), `0x30f28b7a` / `0xedd9444b` (`Permit2.permitTransferFrom` single/batch), `0x137c29fe` / `0xfe8ec1a7` (`Permit2.permitWitnessTransferFrom` single/batch), `0x558a7297` (ERC-6909 `setOperator`), `0x959b8c3f` (ERC-777 `authorizeOperator`), and `0xc04a8a10` / `0x0b52d558` (Aave V3 `approveDelegation` / `delegationWithSig`) — MUST revert with `IndirectAuthorityBlocked(selector)` UNLESS `selector == 0x095ea7b3`, `(leaf.leafFlags & 0x0001) != 0` (`LEAF_ALLOW_BOUNDED_APPROVE`), `targetCalldata.length == 68`, `leaf.spendAsset == leaf.target`, `leaf.recipient != address(0)`, the 32-byte ABI spender word has zero upper-96 bits and equals `leaf.recipient`, and `approveAmt <= intent.maxRawOutflow`.
4. **Clean-Word Recipient Pinning (`LEAF_PIN_FIRST_ARG_ADDR`):** When `(leaf.leafFlags & 0x0004) != 0` and `leaf.recipient != address(0)`, `targetCalldata` MUST be at least 36 bytes, `(uint256(bytes32(targetCalldata[4:36])) >> 160) == 0`, and the decoded address MUST equal `leaf.recipient`.
5. **EIP-1153 Effective Outflow & Per-Leaf Scientific Ceiling Quantization:** Using pre/post snapshots around the external vault call, realized effective outflow MUST be computed as:
   $$\Delta v_{\text{eff}} = \max(0, \text{bal}_{\text{pre}} - \text{bal}_{\text{post}}) + \max(0, \text{allow}_{\text{post}} - \text{allow}_{\text{pre}})$$
   Let $s_L = (\text{leafFlags} \gg 8) \mathbin{\&} \text{0x1f}$ when $(\text{leafFlags} \mathbin{\&} \text{0x0010}) \neq 0$ (`LEAF_CUSTOM_SCALE`) and $s_L = \text{scaleExp}$ otherwise, and let $m_L = ((\text{leafFlags} \gg 13) \mathbin{\&} \text{0x07}) + 1 \in \{1,\dots,8\}$. Effective outflow MUST be quantized via ceiling division:
   $$q_k = \left\lceil \frac{\Delta v_{\text{eff}} \cdot m_L}{10^{s_L}} \right\rceil$$
   so non-zero dust transfers always debit $\ge 1$ unit. Verifiers MUST check $\Delta v_{\text{eff}} \le \text{intent.maxRawOutflow}$, $\Delta v_{\text{ret}} \ge \text{intent.minRawReturn}$, return/par-bps floors (`0x0002`, `0x0008`), $q_k \le \min(\text{leaf.leafMaxCap}, \text{guard.maxPerAction})$, and $S_{k-1} + q_k \le \text{guard.maxCumSpend}$. Single-signature `CompactIntent` `ERC-7710` adapters calling `commitEnforcedAction` MUST reject mandates with `FLAG_REQUIRE_COUNTERPARTY_SIG` set (routing bilateral co-signed calls to `executeWithReceipt`) and MUST validate `daMode` (`0x00` with zero commitment or `0x02` with non-zero `CIDv1` commitment).

### 4. Monotone Sub-Agent Attenuation and $O(d)$ Rotated-Ancestor Spend Sync

`attenuateMandate` spawns a child sub-mandate at `childDepth = parentDepth + 1` ($d \le 7$, family size $< 32$) authorized by the parent agent's signature over `AttenuateMandate`. Implementations MUST enforce:

- `(childLeafMask & parentLeafMask) == childLeafMask` and `childLeafMask != 0`.
- `0 < childGuard.maxPerAction <= parentGuard.maxPerAction`, `childGuard.maxPerAction <= childGuard.maxCumSpend`, and `ancCumSpend + childGuard.maxCumSpend <= ancGuard.maxCumSpend` across the parent and every live ancestor up to `rootMandateOf`.
- `childGuard.validAfter >= parentGuard.validAfter` and (if `parentGuard.validUntil != 0`) `0 < childGuard.validUntil <= parentGuard.validUntil`.
- `childGuard.minReturnBps >= parentGuard.minReturnBps`, `childGuard.maxBreaches <= parentGuard.maxBreaches`, and `(childGuard.policyFlags & parentGuard.policyFlags) == parentGuard.policyFlags`.
- Parent security lock flags (`FLAG_STRICT_INDIRECT_LOCK`, `!FLAG_ALLOW_ASYNC_ANCHOR`, `FLAG_REQUIRE_COUNTERPARTY_SIG`, and pinned `counterparty`) MUST NOT be relaxed.
- Child mandates inherit `rootMandateOf(childId) = rootMandateOf(parentId)` while initializing an independent sequence root `rotationRootOf(childId) = childId`. Every non-zero spend $q_k$ by a descendant MUST atomically increment `cumSpend` on every live ancestor in $O(d)$ storage reads by resolving each rotated ancestor's active tip via `_activeMandate[rotationRootOf(anc)]` (`activeMandateOf`), reverting if any live ancestor is paused, revoked, slashed, out of time window, or exceeds `maxCumSpend`.

### 5. Rolling Receipt Chain and Canonical `EIP-712` Envelopes

The `EIP-712` domain MUST use `name = "PAER"`, `version = "1"`, `chainId = block.chainid`, and `verifyingContract = address(this)`. At sequence $k = k_{\text{prev}} + 1$, the rolling receipt head advances as:

```text
h_k = keccak256((bytes12(h_{k-1}) || 0^160) || uint64(k) || bytes32(intentDigest) || bytes32(deltaHash) || uint64(quantizedSpend) || uint8(outcomeStatus))
```

where `prevReceiptHead` MUST equal `bytes32(head96)` (checking the upper 96-bit link and rejecting non-zero lower 160 bits with `InvalidReceiptHead`), synchronous execution binds `intentDigest = structHash(ActionIntent)` and `deltaHash = keccak256(address(target) || bytes4(sel) || address(spendAsset) || uint256(effOutflow) || uint256(retInflow) || uint8(0x01))`, and asynchronous anchoring binds `intentDigest = rcpt.intentHash` and `rcpt.deltaHash`. Canonical primary typehashes are:

```text
ActionIntent(bytes32 mandateId,uint64 seq,bytes32 prevReceiptHead,bytes32 intentHash,address target,uint256 callValue,bytes32 calldataHash,uint256 maxRawOutflow,uint256 minRawReturn,uint8 daMode,bytes32 daCommitment)
ExecutionReceipt(bytes32 mandateId,uint64 seq,bytes32 receiptHead,bytes32 intentHash,bytes32 deltaHash,uint64 quantizedSpend,uint8 outcomeStatus,uint8 daMode,bytes32 daCommitment)
AttenuateMandate(bytes32 parentMandateId,uint64 parentSeq,uint8 childAlg,uint16 childCfgFlags,bytes32 childPkHash,address childCounterparty,uint256 childLeafMask,uint256 packedChildGuard,bytes32 salt)
AgentKeyRotation(bytes32 oldMandateId,uint64 rotSeq,uint8 newAlg,bool newRehashSha256,bytes32 newPkHash,bytes32 newSalt)
MandateRevocation(bytes32 mandateId,uint8 reasonCode,uint64 finalSeq)
```

Signature verification MUST enforce canonical low-$s$ bounds ($0 < s \le \lfloor n / 2 \rfloor$) for `0x01` and `0x02`, MUST check `callOk && returndatasize() == 32 && returnWord == 1` on `STATICCALL` to `0x100`, and MUST apply a `100,000`-gas `STATICCALL` cap for `0x03`.

### 6. Data-Availability Modes, Fraud Proofs, Rotation, and Validation Bridges

- **DA Modes (`daMode`):** `0x00` (`daCommitment == 0`), `0x01` (`keccak256(daAux) == daCommitment` with non-zero commitment), `0x02` (`CIDv1` non-zero multihash), and `0x03` (`EIP-4844` `blobhash(uint8(daAux[0]))`, supporting both pre-bound blob hashes and late-bound `daCommitment == 0` wildcard emission in `ReceiptCommitted`).
- **Stateless & Stateful-Overflow Fraud Proofs:**
  - `challengeReceiptEquivocation`: Convicts two valid signed `ExecutionReceipt` envelopes sharing `rotationRootOf(idA) == rotationRootOf(idB) != 0` at the same `seq >= 1` whenever `idA != idB` (cross-rotation fork) or `structHashA != structHashB` (same-key split-view fork). Benign same-key fresh-nonce re-signatures and concurrent sibling sub-agents (`rotationRootOf(idA) != rotationRootOf(idB)`) MUST NOT slash.
  - `challengePolicyViolationReceipt`: Convicts a valid signed `ExecutionReceipt` that violates static guardrails (`seq == 0`, invalid `outcomeStatus`, `quantizedSpend > maxPerAction`, `quantizedSpend > maxCumSpend`, or `FLAG_ALLOW_ASYNC_ANCHOR` unset) or overflows remaining live lineage/ancestor cumulative budget (`rcpt.seq > liveSeq` and `liveAncCumSpend + rcpt.quantizedSpend > liveAncMaxCumSpend` once prior spend-accumulating prefix receipts up to `liveSeq` are anchored onchain).
  - Conviction MUST clear `active` and set `slashed = 1` across `rootMandateOf` and all family members idempotently, and invoke `IPAERSlashHook(principal).onMandateSlashed(...)` capped at `150,000` gas if `principal` has runtime code.
- **Dual-Signed Key Rotation (`rotateAgentKey`):** MUST verify signatures from BOTH outgoing and incoming agent keys over `AgentKeyRotation` (up to `64` rotations and `< 32` family members), retire `oldMandateId` (`active = 0`, `rotated = 1`), update `_activeMandate[rotRoot] = newMandateId` alongside `predecessorOf`/`successorOf`, and carry forward `(head96, seq, cumSpend, breachCount)`, lineage roots, and security lock flags.
- **`ERC-8004` Checkpoint Bridges (`ERC8004ReceiptValidator`):** Bridges translating `IPAER` continuity state into `ERC-8004` validation responses SHOULD pin `agentId` per `rotationRootOf` (restricting compliant window submissions to the principal, vault, or authorized submitters and verifying `getValidationStatus(requestHash)` target bindings when supported) and SHOULD latch failed/slashed tips so multiple counterparties holding distinct `requestHash` tickets can settle `score = 0` without self-front-run laundering or failure-counter inflation.

## Rationale

- **Pre-Signed `ActionIntent` Bounds vs. Post-Signed `ExecutionReceipt`:** Onchain DEX swaps and AMM routes often yield positive surplus (`retInflow > minRawReturn`). Signing `ActionIntent` bounds (`maxRawOutflow`, `minRawReturn`, `calldataHash`) lets the agent authorize execution in a single transaction while the EVM measures exact post-call `(effOutflow, retInflow)` via `EIP-1153` and seals `deltaHash` and `structHash(ActionIntent)` into `h_k`. Offchain `x402` / MCP actions complete prior to L1 settlement and therefore sign `ExecutionReceipt` directly.
- **Separating `rotationRootOf` from `rootMandateOf` with $O(1)$ `_activeMandate` Pointers:** Concurrent worker sub-agents under a common root orchestrator each start their own sequence at `seq = 1`. Keying equivocation and `ERC-8004` watermarks by `rotationRootOf` (while keying budget conservation and family slashing by `rootMandateOf` and resolving rotated ancestors in $O(1)$ via `_activeMandate[rotRoot]`) prevents false sibling slashes and keeps ancestor synchronization $O(d)$ across arbitrary rotation histories.

## Backwards Compatibility

`IPAER` introduces no breaking changes to existing standards and composes directly with `EIP-7702` / `ERC-7710` via `ERC7710ReceiptEnforcer`, `ERC-8004` via `ERC8004ReceiptValidator`, external decentralized price-oracle target wrappers, and hardware telemetry registries (`IDESTA`) via dual-rail escrow gates.

## Reference Implementation

- Core registry & interfaces: [`src/PAER.sol`](../src/PAER.sol), [`src/interfaces/IPAER.sol`](../src/interfaces/IPAER.sol)
- `ERC-7710` & `ERC-8004` bridges: [`src/adapters/ERC7710ReceiptEnforcer.sol`](../src/adapters/ERC7710ReceiptEnforcer.sol), [`src/adapters/ERC8004ReceiptValidator.sol`](../src/adapters/ERC8004ReceiptValidator.sol)
- Conformance, A1–A4 adversarial, F1–F2 adapter hardening, fuzz & cold-storage benchmark suites: [`test/PAER.t.sol`](../test/PAER.t.sol), [`test/PAERBench.t.sol`](../test/PAERBench.t.sol)

## Security Considerations

- **Allowance Netting, Rebasing & Fee-on-Transfer Tokens:** Because $O(1)$ storage omits per-mandate spender ledgers, standalone bounded `approve` followed by `swap` conservatively debits $2\times$ spend; production DeFi vaults SHOULD pre-approve audited swap routers/wrappers on the vault and expose only swap leaves to agents. External mid-call airdrops or rebasing tokens require leaf-pinned target wrappers.
- **Asynchronous Prefix Anchorability:** Stateful offchain budget-overflow conviction (`rcpt.seq > liveSeq`) requires prior spend-accumulating prefix receipts up to `liveSeq` to be anchored (or anchorable with available DA payloads before mandate pause, revocation, or expiry). Offchain counterparties accepting `seq > 1` SHOULD require `seq - 1` to be anchored or obtain the complete anchorable prefix bundle (using `0x00`/`0x02` DA modes) prior to service delivery.
- **EIP-7951 Silent Failure & Mode `0x03` Signer Mutability:** Verifiers MUST enforce `returndatasize() == 32` on `0x100`, and `ERC-1271` agent gateways requiring historical fraud-proof slashability SHOULD preserve immutable or epoch-pinned signer quorums.

## Copyright

Copyright and related rights waived via [CC0](../LICENSE).
