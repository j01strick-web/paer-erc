# PAER — Policy-Bound Autonomous Agent Execution Receipts

[![PAER Conformance & Gas CI](https://github.com/j01strick-web/paer-erc/actions/workflows/ci.yml/badge.svg)](https://github.com/j01strick-web/paer-erc/actions/workflows/ci.yml)
[![License: CC0-1.0](https://img.shields.io/badge/License-CC0_1.0-lightgrey.svg)](LICENSE)
[![Solidity 0.8.31](https://img.shields.io/badge/Solidity-0.8.31%20(osaka)-363636.svg)](foundry.toml)

Clean-room reference implementation (`v1.1.0`), `IPAER` ERC draft specification, Foundry post-Fusaka (`EIP-7951` `0x100` `P256VERIFY` + `EIP-1153` `TSTORE`/`TLOAD`) conformance and cold-storage benchmark suite, `ERC-7710` and `ERC-8004` ecosystem adapters, and deterministic 30,000-action + 2,000 live-crypto simulator accompanying Paper 2 of the verifiable EVM state series:

> **James Wesley Strickland**, *"PAER: Policy-Bound Autonomous Agent Execution Receipts with Authority-Closed Guardrails and Omission-Evident Continuity on EVM"* (ORCID `0009-0009-0867-3043`).

All contracts, interfaces, adapters, tests, documentation, and benchmark scripts are dedicated to the public domain under **CC0-1.0** to support open ERC standardization.

---

## Architecture & Security Highlights

- **Four-Stage Policy-to-Delta Receipt Binding:** Links principal policy (`policyRoot`, `leafMask`, `MandateGuard`) $\to$ signed agent intent (`ActionIntent`, committed via full `EIP-712` struct hash) $\to$ `EIP-1153` pre/post EVM balance-and-allowance delta (`deltaHash`) $\to$ canonical zero-padded 96-bit rolling receipt chain ($\tilde{h}_{k-1} \parallel 0^{160} \to h_k$) inside one 256-bit mutable storage word (`[head96 | seq40 | cumSpend64 | breachCount24 | cfg32]`).
- **Two-Layer In-Kernel Authority Closure (`FLAG_STRICT_INDIRECT_LOCK`):** Combines a positional Merkle capability whitelist ($R_{\mathcal{P}}$, $d \le 8$) with a 16-selector standardized indirect-authority firewall blocking `approve`, `increaseAllowance`, `setApprovalForAll`, `ERC-2612` `permit`, DAI `permit`, `Permit2` (`approve`, single/batch `permit`, single/batch `permitTransferFrom`, single/batch `permitWitnessTransferFrom`), `ERC-6909` `setOperator`, `ERC-777` `authorizeOperator`, and Aave V3 `approveDelegation` / `delegationWithSig`—while admitting a 5-clause bounded `approve` carve-out (`amount <= maxRawOutflow`) that debits newly granted residual allowances ($\Delta v_{\text{eff}} = \Delta \text{bal} + \Delta \text{allow}^+$) under per-leaf scientific ceiling quantization ($m_L \cdot 10^{-s_L}$, $s_L \in [0,31]$, $m_L \in \{1,\dots,8\}$ packed in `leafFlags`).
- **Bounded Sub-Agent Attenuation & $O(d)$ Root Budget Conservation:** `attenuateMandate` enforces bitwise capability subsetting (`childLeafMask ⊆ parentLeafMask`), monotone spend/time/slippage tightening, and non-relaxable security locks up to depth `7`. Every child spend atomically debits live ancestors up to `rootMandateOf` in $O(d)$ reads via zero-default `_activeMandate[rotRoot]` (`activeMandateOf`), eliminating $O(d \cdot R_{\max})$ pointer chasing across rotated parents.
- **Dual-Path Execution (Sync `EIP-1153` Bracket + Async/Batched `x402` / MCP Anchoring):** Supports synchronous onchain smart-account calls (`executeWithReceipt` and `commitEnforcedAction` under mutual `EIP-1153` locking) alongside single and batched offchain/L2/`x402` receipt anchoring (`anchorReceipt`, `anchorReceiptBatch`) with bilateral counterparty co-signatures and soft-breach auto-pause thresholds.
- **Sibling-Safe Lineage Equivocation, Stateful Overflow Slashing & `IPAERSlashHook`:** Separates `rotationRootOf` (sequence lineage) from `rootMandateOf` (family budget & collateral root) so concurrent sibling sub-agents executing `seq = 1` cannot trigger false slashes, while split-view forks, static guardrail violations, and unanchored async budget overflows (`rcpt.seq > liveSeq` exceeding live lineage or ancestor `maxCumSpend`) deterministically slash the entire mandate family once and trigger a `150,000`-gas-capped `IPAERSlashHook` bond payout.
- **Drop-In `ERC-7710` & `ERC-8004` Bridges (+ Paper 1 `IDESTA` Gate):**
  - `ERC7710ReceiptEnforcer.sol`: `ICaveatEnforcer` (`beforeHook`/`afterHook`) with `CompactIntent` 96-byte calldata deduplication, 16-selector closure, cross-path `EIP-1153` reentrancy exclusion, and rotation-surviving `terms` for `EIP-7702` / `ERC-7710` delegated accounts.
  - `ERC8004ReceiptValidator.sol`: Translates non-overlapping `rotationRootOf`-keyed `PAER` checkpoints into graded `50..100` `ERC-8004` `ValidationRegistry` responses with `settledRequests` replay deduplication, family-root slash propagation, and anti-dilution `settleFailedCheckpoint` (including short auto-paused/revoked breach windows).
  - `MockColdChainEscrow` (`test/PAER.t.sol`): Demonstrates cyber-physical stack composition with Paper 1 (`IDESTA`), gating autonomous agent USDC escrow releases on zero-excursion hardware telemetry state.

---

## Live Cold-Storage Post-Fusaka (`osaka`) L1 Gas Benchmarks (`v1.1.0`)

Measured via `forge test --match-contract PAERBench -vv` (`Foundry 1.11.0-nightly`, `solc 0.8.31`, `evm_version = "osaka"`, `via_ir = true`, `optimizer_runs = 200`, `isolate = true` with 100% cold `EIP-2929` storage and exact `EIP-2028`/`EIP-7623` L1 transaction gas; CI Run `50378406516`):

| # | Operation (`IPAER` / Adapters / Baselines) | Cold L1 Tx Gas | Exec Part | Calldata (B) | Per-Action / Note |
|---:|---|---:|---:|---:|---|
| 01 | `registerMandate` (`0x02 secp256r1`, zero-default roots) | `233,178` | `207,586` | `644` | `−27.6%` vs. non-elided (`322,115`) |
| 02 | `attenuateMandate` (depth-1 child, `0x02 secp256r1`) | `360,795` | `334,635` | `708` | Monotone sub-agent spawn |
| **03** | **`executeWithReceipt` (`0x02` P-256 + `TSTORE` DEX swap)** | **`133,801`** | `102,001` | `1,284` | **`−17.7%` vs. 5-enforcer 7710** |
| 04 | `executeWithReceipt` (`0x01 secp256k1` + native ETH) | `80,276` | `50,880` | `1,124` | Direct ETH payment + receipt |
| 05 | `executeWithReceipt` (depth-1 child + root budget sync) | `112,453` | `81,841` | `1,188` | Atomic $O(d)$ ancestor debit |
| **06** | **`anchorReceipt` (`0x01 secp256k1`, DA `0x02`)** | **`48,945`** | `22,473` | `612` | **Sub-49k cold L1 receipt (`−68.9%`)** |
| **07** | **`anchorReceipt` (`0x02 secp256r1 EIP-7951`, DA `0x02`)** | **`54,701`** | `28,381` | `580` | **`−65.2%` vs. Naive $O(M)$** |
| 08 | `anchorReceipt` (`0x02 secp256r1 + SHA-256`) | `55,097` | `28,777` | `580` | FIPS/WebAuthn wrapper (`+396` gas) |
| 09 | `anchorReceipt` (`0x02` P-256 + `x402` k1 co-sig) | `64,743` | `37,259` | `676` | Bilateral agent + facilitator |
| 10 | `anchorReceipt` (`0x02` P-256, DA `0x03` `EIP-4844` Blob) | `54,630` | `28,554` | `612` | Late-bound PeerDAS blob ptr |
| 11 | `anchorReceipt` (`0x03 ERC-1271` 2-of-3 gateway) | `62,846` | `35,338` | `676` | Gas-capped smart gateway (`−60.1%`) |
| 12 | `anchorReceiptBatch` ($m=16$, `0x02 secp256r1`) | `366,584` | `269,104` | `7,972` | `22,912` gas/action (`−85.4%`) |
| **13** | **`anchorReceiptBatch` ($m=64$, `0x02 secp256r1`)** | **`1,359,256`** | `1,035,840` | `31,012` | **`21,238` gas/action (`−86.5%`)** |
| 14 | `anchorReceiptBatch` ($m=64$, `0x01 secp256k1`) | `1,115,417` | `783,281` | `33,060` | `17,428` gas/action (`−88.9%`) |
| 15 | `challengeReceiptEquivocation` ($2\times$ `0x100` + slash) | `95,978` | `66,054` | `836` | Family slash + hook |
| 16 | `rotateAgentKey` (dual-sig `0x02 secp256r1`) | `432,259` | `405,987` | `580` | Sets $O(1)$ `_activeMandate[rotRoot]` |
| **17** | **`ERC-7710 + PAER` (`CompactIntent`, 1 enforcer + receipt)** | **`168,012`** | `134,964` | `1,380` | **`−2.0%` vs. B18 under Glamsterdam** |
| 18 | *Baseline:* `ERC-7710` (5 external caveat enforcers, no receipt) | `162,509` | `133,017` | `1,124` | 10 cold contracts, no receipt chain |
| 19 | *Baseline:* Naive $O(M)$ per-receipt registry (5 slots/action) | `157,378` | `131,890` | `420` | Unbounded state growth |
| 20 | `ERC8004ReceiptValidator.submitCheckpointValidation` | `181,359` | `158,015` | `292` | Graded `50..100` + replay lock |
| 21 | `ERC8004ReceiptValidator.settleFailedCheckpoint` | `184,404` | `161,060` | `292` | Family-slash + anti-dilution (`0`) |
| 22 | `verifyPolicyCapability` ($d=8$, internal `STATICCALL` / L1 tx) | `9,122` / `38,140` | `10,284` | `676` | `EIP-7623` floor bound on L1 |
| 23 | *Baseline:* Minimal $O(1)$ rolling head (no auth/policy) | `29,008` | `6,932` | `68` | Bare 1-slot `keccak256` + event |

**Deployed Bytecode Footprints (`forge build --sizes`, `EIP-170` limit = `24,576` B, `EIP-3860` initcode limit = `49,152` B):**
- `PAER.sol`: **`24,423` B** runtime (`+153` B margin), `24,651` B initcode (`+24,501` B margin)
- `ERC7710ReceiptEnforcer.sol`: **`6,248` B** runtime (`+18,328` B margin), `6,460` B initcode (`+42,692` B margin)
- `ERC8004ReceiptValidator.sol`: **`6,013` B** runtime (`+18,563` B margin), `6,553` B initcode (`+42,599` B margin)
- `BenchmarkMultiCaveatManager`: `2,082` B runtime (`+22,494` B margin), `2,108` B initcode
- `BenchmarkNaivePerReceiptRegistry`: `1,757` B runtime (`+22,819` B margin), `1,783` B initcode
- `BenchmarkMinimalO1RollingHead`: `317` B runtime (`+24,259` B margin), `343` B initcode

---

## Verified 30,000-Action Workload & 2,000 Live Cryptographic Trial Results (`PAER-BENCH-V1`)

Executed via `python3 scripts/bench_sim.py --json-out sim-report.json` against a bit-exact Python mirror of `PAER.sol` (`v1.1.0`) using Ethereum `Keccak-256`, positional domain-separated Merkle policy trees, `EIP-712` typed-data digests, and low-$s$ `NIST P-256` (`secp256r1`) ECDSA signatures:

### 1. Multi-Regime Autonomous Workload Sweep (`3 × 10,000 = 30,000` Actions)

| Agent Workload Regime | Actions | Sync Executed | Async Settled | Soft Breaches Logged | Out-of-Policy Blocked | Auto-Pause Recoveries | Quantized Spend | Exact Root Conservation |
|---|---:|---:|---:|---:|---:|---:|---:|:---:|
| **`DeFi_Rebalancer`** | `10,000` | `7,200` | `2,013` | `478` | `309` | `36` | `2,341,871` | Yes |
| **`x402_MCP_ToolAgent`** | `10,000` | `1,531` | `7,309` | `760` | `400` | `58` | `375,620` | Yes |
| **`SubAgent_Swarm_D2` (6 workers)** | `10,000` | `4,482` | `4,212` | `590` | `716` | `43` | `1,111,021` | Yes |

### 2. Live Cryptographic Adversarial Matrix (`2,000` Adversarial/Challenge Trials + `1,400` Honest Baselines)

| Category | Attack / Property Classes Tested | Trials | Outcome |
|---|---|---:|---:|
| **Honest Baselines** | Valid P-256 `executeWithReceipt` & `anchorReceipt` commits | `1,400` | `1,400 / 1,400` accepted |
| **A1: Authority Escape** | Unflagged `approve`, `Permit2`, dirty high-bit recipient word, cross-asset ETH smuggle, AMM slippage breach | `500` | `500 / 500` rejected |
| **A2: Budget & Replay** | Sibling Sybil budget multiplication, `leafMask` expansion, lock stripping, high-$s$ malleability, cross-chain `chainId` replay | `500` | `500 / 500` rejected |
| **A3: Receipt Omission** | Sequence gap (`seq` skip), same-seq replay, forged `head96` splice / dirty lower-160-bit link poisoning, uncounted allowance parking, async-on-sync injection | `500` | `500 / 500` rejected |
| **A4a: Malicious Forks & Overflow** | Same-key `x402` vs. L1 split-view fork, cross-rotation double-sign, over-cap offchain receipt, stateful async Sybil sibling overflow | `250` | `250 / 250` family-slashed |
| **A4b: Honest Non-Slash** | Benign fresh-nonce ECDSA re-signatures, concurrent sibling `seq = 1` receipts, compliant receipt challenges, anchored-receipt replay checks | `250` | `0 / 250` false slashes |

---

## Canonical Worked Autonomous Session Vector (`N = 4` Steps, `v1.1.0`)

Instantiated in `test_WorkedVector_AutonomousSession_N4` (`PK_R1_ROOT = 0x50414552`, `scaleExp = 6`, `maxPerAction = 500`, `maxCumSpend = 2,000`, `salt = "PAER-SESSION-01"`, `chainId = 31337`, canonical `bytes32(head96)` predecessor chaining and `ActionIntent` struct-hash binding):

1. **Step `k = 1` (Synchronous DEX Swap):** `200 USDC` $\to$ `0.102 WETH` (`minRawReturn = 0.100 WETH` positive surplus, `DA_CIDV1`, debits `200` units).
2. **Step `k = 2` (Synchronous Bounded Approve):** `ERC20.approve(swapPool, 150 USDC)` under `LEAF_ALLOW_BOUNDED_APPROVE` (`DA_CALLDATA` inline JSON transcript, debits `+150` residual allowance units despite zero immediate balance drop).
3. **Step `k = 3` (Asynchronous `x402` Settlement):** Offchain `x402` inference micropayment receipt (`outcomeStatus = 0x03`, `DA_CIDV1`, debits `25` units).
4. **Step `k = 4` (Omission-Evident Soft-Breach Log):** Aborted quote slippage receipt (`outcomeStatus = 0x02`, `DA_NONE`, debits `0` units, increments `breachCount = 1`), yielding terminal packed state `(seq = 4, cumSpend = 375, breachCount = 1)`.

| Field | Canonical `Keccak256` Digest |
|---|---|
| `mandateId` ($\mathsf{id}_{\mathcal{M}}$) | `0x4bdfdd30208aae8d506343e3fb5a9cc7d82e77d038b0af5cb8cb23e4664ff921` |
| `policyRoot` ($\mathsf{R}_{\mathcal{P}}$) | `0x1cbc73620f11d0b2eafcc0685946a64e0a787d7ce456efa7dd8e9d1cce9e6312` |
| Genesis head ($h_0$) | `0x163b2122249ff1bb254252d75e6c5155c471c8f6879864c4d29a671129e3d0cc` |
| Step-1 sync head ($h_1$) | `0x563ec5bb1a1864994a1d1fc5a93dc76e4b228026f7efd72a86d0d6344b72e7e5` |
| Terminal step-4 head ($h_4$) | `0x20b8dd4641dd8904ed6ec427d5c21a129efddde79058291653b65ad32fc2355c` |
| Step-4 `EIP-712` digest ($\zeta_4$) | `0x31ea06cafebd881844878b71bee87ecd18ee2dcdd118c962c686092449561a7d` |

---

## Repository Structure & Reproducing Locally

```text
paer-erc/
├── LICENSE                                   # CC0-1.0 Universal Public Domain Dedication
├── foundry.toml                              # solc 0.8.31, evm_version="osaka", via_ir=true, optimizer_runs=200, isolate=true
├── .github/workflows/ci.yml                  # Job 1: Foundry 53-test suite & cold L1 gas; Job 2: 30k-action live crypto sim
├── docs/
│   └── ERC-PAER.md                           # EIP-1 formatted ERC draft specification
├── src/
│   ├── interfaces/
│   │   ├── IPAER.sol                         # Core ERC interface, structs, custom errors, events & IPAERSlashHook
│   │   └── IExternalStandards.sol            # Minimal ICaveatEnforcer (7710), IERC8004ValidationRegistry & IDESTAView
│   ├── PAER.sol                              # Core O(1) registry, EIP-1153 TSTORE bracket, Merkle policy & fraud guards
│   └── adapters/
│       ├── ERC7710ReceiptEnforcer.sol        # Rotation-safe CompactIntent ICaveatEnforcer for EIP-7702 / ERC-7710
│       └── ERC8004ReceiptValidator.sol       # Sybil-resistant ERC-8004 ValidationRegistry checkpoint bridge
├── test/
│   ├── PAER.t.sol                            # 30 conformance, A1-A4 + M1-M5 hardening, IDESTA gate, N=4 vector & 3,000-run fuzz tests
│   └── PAERBench.t.sol                       # 23 isolated cold-storage L1 benchmarks (incl. 5-enforcer 7710, O(M) & minimal O(1) baselines)
└── scripts/
    └── bench_sim.py                          # 30,000-action 3-regime sweep + 2,000 live Keccak-256/P-256 trials + Osaka/Glam model
```

```bash
# 1. Build contracts & verify EIP-170 runtime bytecode sizes
forge build --sizes

# 2. Run all 30 conformance, A1-A4 + M1-M5 hardening, adapter, IDESTA-composability & 3x1,000 fuzz tests
forge test --match-contract PAERTest -vv --gas-report

# 3. Run all 23 isolated cold-storage L1 gas benchmarks
forge test --match-contract PAERBench -vv

# 4. Extract canonical N=4 autonomous session worked test vector digests (PAER_WORKED_*)
forge test --match-test test_WorkedVector_AutonomousSession_N4 -vv

# 5. Run the 30,000-action sweep, 2,000 live Keccak-256/P-256 trials & calibrated Osaka/Glamsterdam model
python3 scripts/bench_sim.py --json-out sim-report.json
```
