# PAER — Policy-Bound Autonomous Agent Execution Receipts

[![PAER Conformance & Gas CI](https://github.com/j01strick-web/paer-erc/actions/workflows/ci.yml/badge.svg)](https://github.com/j01strick-web/paer-erc/actions/workflows/ci.yml)
[![License: CC0-1.0](https://img.shields.io/badge/License-CC0_1.0-lightgrey.svg)](LICENSE)
[![Solidity 0.8.31](https://img.shields.io/badge/Solidity-0.8.31%20(osaka)-363636.svg)](foundry.toml)

Clean-room reference implementation, `IPAER` ERC draft specification, Foundry post-Fusaka (`EIP-7951` `0x100` `P256VERIFY` + `EIP-1153` `TSTORE`/`TLOAD`) conformance and cold-storage benchmark suite, `ERC-7710` and `ERC-8004` ecosystem adapters, and deterministic 30,000-action + 2,000 live-crypto simulator accompanying Paper 2 of the verifiable EVM state series:

> **James Wesley Strickland**, *"PAER: Policy-Bound Autonomous Agent Execution Receipts with Authority-Closed Guardrails and Omission-Evident Continuity on EVM"* (ORCID `0009-0009-0867-3043`).

All contracts, interfaces, adapters, tests, documentation, and benchmark scripts are dedicated to the public domain under **CC0-1.0** to support open ERC standardization.

---

## Architecture & Security Highlights

- **Four-Stage Policy-to-Delta Receipt Binding:** Links principal policy (`policyRoot`, `leafMask`, `MandateGuard`) $	o$ signed agent intent (`ActionIntent`) $	o$ `EIP-1153` pre/post EVM balance-and-allowance delta (`deltaHash`) $	o$ rolling receipt chain ($h_k$) inside one 256-bit mutable storage word (`[head96 | seq40 | cumSpend64 | breachCount24 | cfg32]`).
- **In-Kernel Authority Closure (`FLAG_STRICT_INDIRECT_LOCK`):** Blocks indirect spend and operator-grant escapes (`approve`, `increaseAllowance`, `setApprovalForAll`, `ERC-2612` `permit`, `Permit2`), self-calls, dirty high-bit ABI address words, and cross-asset native ETH smuggling—while debiting newly granted residual allowances ($\Delta v_{	ext{eff}} = \Delta 	ext{bal} + \Delta 	ext{allow}^+$) via ceiling quantization whenever `LEAF_ALLOW_BOUNDED_APPROVE` is explicitly enabled.
- **Bounded Sub-Agent Attenuation & Root Budget Conservation:** `attenuateMandate` enforces bitwise capability subsetting (`childLeafMask ⊆ parentLeafMask`), monotone spend/time/slippage tightening, and non-relaxable security locks up to depth `7`. Every child spend atomically debits live ancestors up to `rootMandateOf` (traversing `successorOf` across rotated parent keys), preventing Sybil sub-agent budget multiplication.
- **Dual-Path Execution (Sync `EIP-1153` Bracket + Async/Batched `x402` / MCP Anchoring):** Supports synchronous onchain smart-account calls (`executeWithReceipt`) alongside single and batched offchain/L2/`x402` receipt anchoring (`anchorReceipt`, `anchorReceiptBatch`) with bilateral counterparty co-signatures and soft-breach auto-pause thresholds.
- **Sibling-Safe Lineage Equivocation & `IPAERSlashHook`:** Separates `rotationRootOf` (sequence lineage) from `rootMandateOf` (family budget & collateral root) so concurrent sibling sub-agents executing `seq = 1` cannot trigger false slashes, while genuine split-view forks or signed policy-violating receipts slash the entire mandate family once and trigger a `150,000`-gas-capped `IPAERSlashHook` bond payout.
- **Drop-In `ERC-7710` & `ERC-8004` Bridges (+ Paper 1 `IDESTA` Gate):**
  - `ERC7710ReceiptEnforcer.sol`: `ICaveatEnforcer` (`beforeHook`/`afterHook`) bringing authority-closed `PAER` receipts to `EIP-7702` / `ERC-7710` delegated accounts with rotation-surviving `terms`.
  - `ERC8004ReceiptValidator.sol`: Translates non-overlapping `PAER` checkpoints into graded `0..100` `ERC-8004` `ValidationRegistry` responses with anti-dilution `settleFailedCheckpoint`.
  - `MockColdChainEscrow` (`test/PAER.t.sol`): Demonstrates cyber-physical stack composition with Paper 1 (`IDESTA`), gating autonomous agent USDC escrow releases on zero-excursion hardware telemetry state.

---

## Repository Structure

```text
paer-erc/
├── LICENSE                                   # CC0-1.0 Universal Public Domain Dedication
├── foundry.toml                              # solc 0.8.31, evm_version="osaka", via_ir=true, optimizer_runs=800, isolate=true
├── .github/workflows/ci.yml                  # Job 1: Foundry 46-test suite & cold L1 gas; Job 2: 30k-action live crypto sim
├── docs/
│   └── ERC-PAER.md                           # EIP-1 formatted ERC draft specification
├── src/
│   ├── interfaces/
│   │   ├── IPAER.sol                         # Core ERC interface, structs, custom errors, events & IPAERSlashHook
│   │   └── IExternalStandards.sol            # Minimal ICaveatEnforcer (7710), IERC8004ValidationRegistry & IDESTAView
│   ├── PAER.sol                              # Core O(1) registry, EIP-1153 TSTORE bracket, Merkle policy & fraud guards
│   └── adapters/
│       ├── ERC7710ReceiptEnforcer.sol        # Rotation-safe ICaveatEnforcer adapter for EIP-7702 / ERC-7710 wallets
│       └── ERC8004ReceiptValidator.sol       # Sybil-resistant ERC-8004 ValidationRegistry checkpoint bridge
├── test/
│   ├── PAER.t.sol                            # 24 conformance, A1-A4 adversarial, IDESTA gate, N=4 vector & 3,000-run fuzz tests
│   └── PAERBench.t.sol                       # 22 isolated cold-storage L1 benchmarks (incl. 5-enforcer 7710 & O(M) baselines)
└── scripts/
    └── bench_sim.py                          # 30,000-action 3-regime sweep + 2,000 live Keccak-256/P-256 trials + Glamsterdam model
```

---

## Verified 30,000-Action Workload & 2,000 Live Cryptographic Trial Results (`PAER-BENCH-V1`)

Executed via `python3 scripts/bench_sim.py --json-out sim-report.json` against a bit-exact Python mirror of `PAER.sol` using Ethereum `Keccak-256`, positional domain-separated Merkle policy trees, `EIP-712` typed-data digests, and low-$s$ `NIST P-256` (`secp256r1`) ECDSA signatures:

### 1. Multi-Regime Autonomous Workload Sweep (`3 × 10,000 = 30,000` Actions)

| Agent Workload Regime | Actions | Sync Executed | Async Settled | Soft Breaches Logged | Out-of-Policy Blocked | Quantized Spend | Exact Root Conservation |
|---|---:|---:|---:|---:|---:|---:|:---:|
| **`DeFi_Rebalancer`** | `10,000` | `7,200` | `2,013` | `478` | `309` | `2,341,871` | Yes |
| **`x402_MCP_ToolAgent`** | `10,000` | `1,531` | `7,309` | `760` | `400` | `375,620` | Yes |
| **`SubAgent_Swarm_D2` (6 workers)** | `10,000` | `4,482` | `4,212` | `590` | `716` | `1,111,021` | Yes |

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

## Reproducing All EVM Benchmarks & Worked Test Vectors

Run the full 46-test Foundry suite (`24` conformance/adversarial/fuzz tests + `22` isolated cold-storage L1 benchmarks) locally or via GitHub Actions CI:

```bash
# 1. Build contracts & inspect EIP-170 runtime bytecode sizes
forge build --sizes

# 2. Run all 24 conformance, A1-A4 adversarial, adapter, IDESTA-composability & 3x1,000 fuzz tests
forge test --match-contract PAERTest -vv --gas-report

# 3. Run all 22 isolated cold-storage L1 gas benchmarks (captures exact vm.lastCallGas().gasTotalUsed)
forge test --match-contract PAERBench -vv

# 4. Extract canonical N=4 autonomous session worked test vector digests (PAER_WORKED_*)
forge test --match-test test_WorkedVector_AutonomousSession_N4 -vv

# 5. Run the 30,000-action sweep, 2,000 live Keccak-256/P-256 trials & Osaka/Glamsterdam cost model
python3 scripts/bench_sim.py --json-out sim-report.json
```

---

## Canonical Worked Autonomous Session Vector (`N = 4` Steps)

Instantiated in `test_WorkedVector_AutonomousSession_N4` (`PK_R1_ROOT = 0x50414552`, `scaleExp = 6`, `maxPerAction = 500`, `maxCumSpend = 2,000`, `salt = "PAER-SESSION-01"`):

1. **Step `k = 1` (Synchronous DEX Swap):** `200 USDC` $	o$ `0.102 WETH` (`minRawReturn = 0.100 WETH` positive surplus, `DA_CIDV1`, debits `200` units).
2. **Step `k = 2` (Synchronous Bounded Approve):** `ERC20.approve(swapPool, 150 USDC)` under `LEAF_ALLOW_BOUNDED_APPROVE` (`DA_CALLDATA` inline JSON transcript, debits `+150` residual allowance units despite zero immediate balance drop).
3. **Step `k = 3` (Asynchronous `x402` Settlement):** Offchain `x402` inference micropayment receipt (`outcomeStatus = 0x03`, `DA_CIDV1`, debits `25` units).
4. **Step `k = 4` (Omission-Evident Soft-Breach Log):** Aborted quote slippage receipt (`outcomeStatus = 0x02`, `DA_NONE`, debits `0` units, increments `breachCount = 1`), yielding terminal packed state `(seq = 4, cumSpend = 375, breachCount = 1)`.
