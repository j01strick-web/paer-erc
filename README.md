# PAER — Policy-Bound Autonomous Agent Execution Receipts

[![PAER Conformance & Gas CI](https://github.com/j01strick-web/paer-erc/actions/workflows/ci.yml/badge.svg)](https://github.com/j01strick-web/paer-erc/actions/workflows/ci.yml)
[![License: CC0-1.0](https://img.shields.io/badge/License-CC0_1.0-lightgrey.svg)](LICENSE)
[![Solidity 0.8.31](https://img.shields.io/badge/Solidity-0.8.31%20(osaka)-363636.svg)](foundry.toml)

Clean-room reference implementation, `IPAER` ERC draft specification, Foundry post-Fusaka (`EIP-7951` `0x100` `P256VERIFY` + `EIP-1153` `TSTORE`/`TLOAD`) conformance and cold-storage benchmark suite, `ERC-7710` and `ERC-8004` ecosystem adapters, and deterministic 30,000-action + 2,000 live-crypto simulator accompanying Paper 2 of the verifiable EVM state series:

> **James Wesley Strickland**, *"PAER: Policy-Bound Autonomous Agent Execution Receipts with Authority-Closed Guardrails and Omission-Evident Continuity on EVM"* (ORCID `0009-0009-0867-3043`).

All contracts, interfaces, adapters, tests, documentation, and benchmark scripts are dedicated to the public domain under **CC0-1.0** to support open ERC standardization.

---

## Architecture & Security Highlights

- **Four-Stage Policy-to-Delta Receipt Binding:** Links principal policy (`policyRoot`, `leafMask`, `MandateGuard`) $\to$ signed agent intent (`ActionIntent`) $\to$ `EIP-1153` pre/post EVM balance-and-allowance delta (`deltaHash`) $\to$ rolling receipt chain ($h_k$) inside one 256-bit mutable storage word (`[head96 | seq40 | cumSpend64 | breachCount24 | cfg32]`).
- **In-Kernel Authority Closure (`FLAG_STRICT_INDIRECT_LOCK`):** Blocks indirect spend and operator-grant escapes (`approve`, `increaseAllowance`, `setApprovalForAll`, `ERC-2612` `permit`, `Permit2`), self-calls, dirty high-bit ABI address words, and cross-asset native ETH smuggling—while debiting newly granted residual allowances ($\Delta v_{\text{eff}} = \Delta \text{bal} + \Delta \text{allow}^+$) via ceiling quantization whenever `LEAF_ALLOW_BOUNDED_APPROVE` is explicitly enabled.
- **Bounded Sub-Agent Attenuation & Root Budget Conservation:** `attenuateMandate` enforces bitwise capability subsetting (`childLeafMask ⊆ parentLeafMask`), monotone spend/time/slippage tightening, and non-relaxable security locks up to depth `7`. Every child spend atomically debits live ancestors up to `rootMandateOf` (traversing `successorOf` across rotated parent keys), preventing Sybil sub-agent budget multiplication.
- **Dual-Path Execution (Sync `EIP-1153` Bracket + Async/Batched `x402` / MCP Anchoring):** Supports synchronous onchain smart-account calls (`executeWithReceipt`) alongside single and batched offchain/L2/`x402` receipt anchoring (`anchorReceipt`, `anchorReceiptBatch`) with bilateral counterparty co-signatures and soft-breach auto-pause thresholds.
- **Sibling-Safe Lineage Equivocation & `IPAERSlashHook`:** Separates `rotationRootOf` (sequence lineage) from `rootMandateOf` (family budget & collateral root) so concurrent sibling sub-agents executing `seq = 1` cannot trigger false slashes, while genuine split-view forks or signed policy-violating receipts slash the entire mandate family once and trigger a `150,000`-gas-capped `IPAERSlashHook` bond payout.
- **Drop-In `ERC-7710` & `ERC-8004` Bridges (+ Paper 1 `IDESTA` Gate):**
  - `ERC7710ReceiptEnforcer.sol`: `ICaveatEnforcer` (`beforeHook`/`afterHook`) with `CompactIntent` 96-byte calldata deduplication and rotation-surviving `terms` for `EIP-7702` / `ERC-7710` delegated accounts.
  - `ERC8004ReceiptValidator.sol`: Translates non-overlapping `PAER` checkpoints into graded `0..100` `ERC-8004` `ValidationRegistry` responses with anti-dilution `settleFailedCheckpoint`.
  - `MockColdChainEscrow` (`test/PAER.t.sol`): Demonstrates cyber-physical stack composition with Paper 1 (`IDESTA`), gating autonomous agent USDC escrow releases on zero-excursion hardware telemetry state.

---

## Live Cold-Storage Post-Fusaka (`osaka`) L1 Gas Benchmarks

Measured via `forge test --match-contract PAERBench -vv` (`Foundry 1.10.2-nightly`, `solc 0.8.31`, `evm_version = "osaka"`, `via_ir = true`, `optimizer_runs = 200`, `isolate = true` with 100% cold `EIP-2929` storage and exact `EIP-2028`/`EIP-7623` L1 transaction gas):

| # | Operation (`IPAER` / Adapters / Baselines) | Cold L1 Tx Gas | Exec Part | Calldata (B) | Per-Action / Note |
|---:|---|---:|---:|---:|---|
| 01 | `registerMandate` (`0x02 secp256r1`, zero-default roots) | `233,188` | `207,596` | `644` | One-time root enrollment |
| 02 | `attenuateMandate` (depth-1 child, `0x02 secp256r1`) | `361,065` | `334,905` | `708` | Monotone sub-agent spawn |
| **03** | **`executeWithReceipt` (`0x02` P-256 + `TSTORE` DEX swap)** | **`132,609`** | `100,581` | `1,284` | **−18.4% vs. 5-enforcer 7710** |
| 04 | `executeWithReceipt` (`0x01 secp256k1` + native ETH) | `79,540` | `49,904` | `1,124` | Direct ETH payment + receipt |
| 05 | `executeWithReceipt` (depth-1 child + root budget sync) | `111,346` | `80,482` | `1,188` | Atomic ancestor debit |
| **06** | **`anchorReceipt` (`0x01 secp256k1`, DA `0x02`)** | **`49,065`** | `22,353` | `612` | **Sub-50k cold L1 receipt** |
| **07** | **`anchorReceipt` (`0x02 secp256r1 EIP-7951`, DA `0x02`)** | **`54,809`** | `28,261` | `580` | **−65.2% vs. Naive $O(M)$** |
| 08 | `anchorReceipt` (`0x02 secp256r1 + SHA-256`) | `55,205` | `28,657` | `580` | FIPS/WebAuthn wrapper (`+396` gas) |
| 09 | `anchorReceipt` (`0x02` P-256 + `x402` k1 co-sig) | `64,853` | `37,117` | `676` | Bilateral agent + facilitator |
| 10 | `anchorReceipt` (`0x02` P-256, DA `0x03` `EIP-4844` Blob) | `54,750` | `28,434` | `612` | Late-bound PeerDAS blob ptr |
| 11 | `anchorReceipt` (`0x03 ERC-1271` 2-of-3 gateway) | `62,954` | `35,218` | `676` | Gas-capped smart gateway |
| 12 | `anchorReceiptBatch` ($m=16$, `0x02 secp256r1`) | `364,869` | `267,137` | `7,972` | `22,804` gas/action |
| **13** | **`anchorReceiptBatch` ($m=64$, `0x02 secp256r1`)** | **`1,352,102`** | `1,028,206` | `31,012` | **`21,127` gas/action (−86.6%)** |
| 14 | `anchorReceiptBatch` ($m=64$, `0x01 secp256k1`) | `1,108,133` | `775,829` | `33,060` | `17,315` gas/action (−89.0%) |
| 15 | `challengeReceiptEquivocation` ($2\times$ `0x100` + slash) | `96,000` | `66,064` | `836` | Family slash + hook |
| 16 | `rotateAgentKey` (dual-sig `0x02 secp256r1`) | `410,079` | `383,807` | `580` | Preserves state & `rotationRootOf` |
| **17** | **`ERC-7710 + PAER` (`CompactIntent`, 1 enforcer + receipt)** | **`164,076`** | **`130,800`** | `1,380` | **Lower exec gas than Baseline 18** |
| 18 | *Baseline:* `ERC-7710` (5 external caveat enforcers, no receipt) | `162,509` | `133,017` | `1,124` | 10 cold contracts, no receipt chain |
| 19 | *Baseline:* Naive $O(M)$ per-receipt registry (5 slots/action) | `157,378` | `131,890` | `420` | Unbounded state growth |
| 20 | `ERC8004ReceiptValidator.submitCheckpointValidation` | `158,871` | `135,527` | `292` | Graded `50..100` score write |
| 21 | `ERC8004ReceiptValidator.settleFailedCheckpoint` | `158,450` | `135,106` | `292` | Permissionless anti-dilution (`0`) |
| 22 | `verifyPolicyCapability` ($d=8$, internal `STATICCALL` / L1 tx) | `8,972` / `38,140` | `10,284` | `676` | `EIP-7623` floor bound on L1 |

**Deployed Bytecode Footprints (`forge build --sizes`, `EIP-170` limit = `24,576` B):**
- `PAER.sol`: **`23,770` B** runtime (`+806` B margin), `23,998` B initcode (`5,196,387` deploy gas)
- `ERC7710ReceiptEnforcer.sol`: **`5,734` B** runtime (`+18,842` B margin), `5,939` B initcode
- `ERC8004ReceiptValidator.sol`: **`5,139` B** runtime (`+19,437` B margin), `5,644` B initcode

---

## Verified 30,000-Action Workload & 2,000 Live Cryptographic Trial Results (`PAER-BENCH-V1`)

Executed via `python3 scripts/bench_sim.py --json-out sim-report.json` against a bit-exact Python mirror of `PAER.sol` using Ethereum `Keccak-256`, positional domain-separated Merkle policy trees, `EIP-712` typed-data digests, and low-$s$ `NIST P-256` (`secp256r1`) ECDSA signatures:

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
| **A3: Receipt Omission** | Sequence gap (`seq` skip), same-seq replay, forged `head96` splice, uncounted allowance parking, async-on-sync injection | `500` | `500 / 500` rejected |
| **A4a: Malicious Forks** | Same-key `x402` vs. L1 split-view fork, cross-rotation double-sign, signed over-cap offchain receipt | `250` | `250 / 250` family-slashed |
| **A4b: Honest Non-Slash** | Benign fresh-nonce ECDSA re-signatures, concurrent sibling `seq = 1` receipts, compliant receipt challenges | `250` | `0 / 250` false slashes |

---

## Canonical Worked Autonomous Session Vector (`N = 4` Steps)

Instantiated in `test_WorkedVector_AutonomousSession_N4` (`PK_R1_ROOT = 0x50414552`, `scaleExp = 6`, `maxPerAction = 500`, `maxCumSpend = 2,000`, `salt = "PAER-SESSION-01"`, `chainId = 31337`):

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
├── .github/workflows/ci.yml                  # Job 1: Foundry 46-test suite & cold L1 gas; Job 2: 30k-action live crypto sim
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

# 2. Run all 24 conformance, A1-A4 adversarial, adapter, IDESTA-composability & 3x1,000 fuzz tests
forge test --match-contract PAERTest -vv --gas-report

# 3. Run all 22 isolated cold-storage L1 gas benchmarks
forge test --match-contract PAERBench -vv

# 4. Extract canonical N=4 autonomous session worked test vector digests (PAER_WORKED_*)
forge test --match-test test_WorkedVector_AutonomousSession_N4 -vv

# 5. Run the 30,000-action sweep, 2,000 live Keccak-256/P-256 trials & calibrated Osaka/Glamsterdam model
python3 scripts/bench_sim.py --json-out sim-report.json
```
